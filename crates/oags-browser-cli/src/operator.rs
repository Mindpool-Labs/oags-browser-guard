//! Operator messages are newline-delimited JSON. Signed responses are bare
//! grant / approval objects. Checkpoint acknowledgments echo both pins.
use crate::{egress_proxy::Policy, Result};
use ed25519_dalek::{SigningKey, VerifyingKey};
use oags_browser_core::{
    approval::{ApprovalRequired, BrowserApprovalV1},
    domain_tags::GENESIS_V1,
    grant::*,
    method_gate::MethodGate,
    receipt::*,
    tools::DenyReason::{self, *},
    url_guard::validate_prefix,
    wire::*,
};
use oags_browser_transport::{
    cdp_pipe::{unix, Session},
    Operator, Result as Decision,
};
use serde_json::{json, Value};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    os::unix::{
        fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
        net::UnixStream,
    },
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

#[derive(clap::Args, Default)]
pub struct Keys {
    /// Base64 Ed25519 key or a file containing that key.
    #[arg(long, conflicts_with = "issuer_keyring")]
    pub issuer_pubkey: Option<String>,
    /// JSON object mapping key identifiers to base64 Ed25519 keys.
    #[arg(long)]
    pub issuer_keyring: Option<PathBuf>,
}
fn key(s: &str) -> Result<VerifyingKey> {
    let k = VerifyingKey::from_bytes(&decode(s.trim())?.try_into().map_err(|_| "KEY")?)?;
    if k.is_weak() {
        return Err("KEY".into());
    }
    Ok(k)
}
fn read(path: &Path, max: usize) -> Result<String> {
    let mut input = String::new();
    File::open(path)?
        .take(max as u64 + 1)
        .read_to_string(&mut input)?;
    if input.len() > max {
        return Err("LIMIT".into());
    }
    Ok(input)
}
impl Keys {
    fn load(&self, grant: &Value) -> Result<IssuerKeyring> {
        if let Some(s) = &self.issuer_pubkey {
            let k = key(s).or_else(|_| key(&read(Path::new(s), 1024)?))?;
            return Ok(IssuerKeyring::from([(
                grant["issuer_kid"].as_str().ok_or("ISSUER")?.into(),
                k,
            )]));
        }
        let mut keys = IssuerKeyring::new();
        if let Some(path) = &self.issuer_keyring {
            let raw = parse(&read(path, 65536)?)?;
            for (k, v) in raw.as_object().ok_or("KEYRING")? {
                keys.insert(k.clone(), key(v.as_str().ok_or("KEY")?)?);
            }
            if keys.is_empty() {
                return Err("KEYRING".into());
            }
        }
        Ok(keys)
    }
}
pub fn verify(
    path: &Path,
    keys: &Keys,
    options: &VerificationOptions,
) -> Result<VerificationReport> {
    let input = read(path, MAX_LEDGER_BYTES)?;
    let records = if input.trim_start().starts_with('[') {
        parse(&input)?
    } else {
        if !input.ends_with('\n') {
            return Err("TRUNCATED".into());
        }
        Value::Array(
            input
                .lines()
                .map(parse)
                .collect::<oags_browser_core::Result<_>>()?,
        )
    };
    let keys = keys.load(&records[0]["grant"])?;
    Ok(verify_ledger(&records.to_string(), &keys, options)?)
}

fn socket(path: &Path) -> Result<UnixStream> {
    let m = path.symlink_metadata()?;
    let uid = nix::unistd::geteuid();
    if !m.file_type().is_socket() || m.uid() != uid.as_raw() || m.mode() & 0o7777 != 0o600 {
        return Err("SOCKET".into());
    }
    let stream = UnixStream::connect(path)?;
    #[cfg(target_os = "linux")]
    let peer =
        nix::sys::socket::getsockopt(&stream, nix::sys::socket::sockopt::PeerCredentials)?.uid();
    #[cfg(not(target_os = "linux"))]
    let peer = nix::unistd::getpeereid(&stream)?.0.as_raw();
    let after = path.symlink_metadata()?;
    if peer != uid.as_raw()
        || after.ino() != m.ino()
        || after.dev() != m.dev()
        || after.mode() != m.mode()
    {
        return Err("SOCKET".into());
    }
    Ok(stream)
}
fn exchange(mut stream: &UnixStream, message: &Value) -> Result<String> {
    let deadline = Instant::now() + Duration::from_secs(15);
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let mut bytes = serde_json::to_vec(message)?;
    bytes.push(b'\n');
    stream.write_all(&bytes)?;
    let mut response = Vec::new();
    loop {
        stream.set_read_timeout(Some(
            deadline
                .checked_duration_since(Instant::now())
                .ok_or("TIMEOUT")?,
        ))?;
        let mut buf = [0; 4096];
        let n = stream.read(&mut buf)?;
        if n == 0 || response.len() + n > 131072 {
            return Err("OPERATOR".into());
        }
        response.extend_from_slice(&buf[..n]);
        if response.contains(&b'\n') {
            if response.pop() != Some(b'\n') || response.contains(&b'\n') {
                return Err("FRAMING".into());
            }
            return Ok(String::from_utf8(response)?);
        }
    }
}
struct Audit {
    file: File,
    chain: LedgerChain,
    seq: u64,
    stream: Option<UnixStream>,
    closed: bool,
    poisoned: bool,
}
impl Audit {
    fn exchange(&mut self, message: &Value) -> Decision<String> {
        let stream = self.stream.take().ok_or(ReadOnly)?;
        let reply = exchange(&stream, message).map_err(|_| InvalidApproval)?;
        self.stream = Some(stream);
        Ok(reply)
    }
    fn append(&mut self, r: ReceiptRecordV1) -> Result<()> {
        if self.poisoned {
            return Err("LEDGER_IO".into());
        }
        let r = self.chain.append(r)?;
        self.poisoned = true;
        self.seq = r.seq;
        let mut line = canonical(&serde_json::to_value(&r)?)?;
        line.push(b'\n');
        self.file.write_all(&line)?;
        if matches!(
            r.outcome,
            ReceiptOutcome::Intent | ReceiptOutcome::SessionTerminated
        ) {
            self.file.sync_all()?
        }
        self.poisoned = false;
        self.closed = r.outcome == ReceiptOutcome::SessionTerminated;
        Ok(())
    }
}
impl Operator for Audit {
    fn approve(&mut self, request: &ApprovalRequired) -> Decision<String> {
        self.exchange(&json!({"type":"ApprovalRequired","request":request}))
    }
    fn checkpoint(&mut self) -> Decision<()> {
        let msg =
            json!({"type":"checkpoint","receipt_seq":self.seq,"head_digest":self.chain.head()});
        let reply = self.exchange(&msg)?;
        if parse(&reply).map_err(|_| InvalidApproval)?
            != json!({"type":"ack","durable":true,"receipt_seq":self.seq,"head_digest":self.chain.head()})
        {
            return Err(InvalidApproval);
        }
        Ok(())
    }
    fn record(
        &mut self,
        call: Option<&str>,
        outcome: ReceiptOutcome,
        reason_code: Option<DenyReason>,
        action_digest: Option<DigestSha256>,
        approval: Option<BrowserApprovalV1>,
    ) -> Decision<()> {
        self.append(ReceiptRecordV1 {
            schema: String::new(),
            seq: 0,
            ledger_id: String::new(),
            prev_receipt_sha256: None,
            tool_call_id: call.map(String::from),
            origin: None,
            tool_call_digest: None,
            action_digest,
            approval,
            outcome,
            reason_code,
            signature_b64: String::new(),
        })
        .map_err(|_| BudgetExceeded)
    }
}
impl Drop for Audit {
    fn drop(&mut self) {
        if !self.closed && !self.poisoned {
            let _ = self.record(None, ReceiptOutcome::SessionTerminated, None, None, None);
        }
    }
}

pub fn session(
    sock: Option<&Path>,
    local: Option<&Path>,
    keys: &Keys,
    ledger: &Path,
    screenshots: Option<PathBuf>,
) -> Result<(Session, Policy)> {
    let started = Instant::now();
    let mut seed = [0; 32];
    getrandom::fill(&mut seed).map_err(|_| "RANDOM")?;
    let signing = SigningKey::from_bytes(&seed);
    let mut random = [0; 16];
    getrandom::fill(&mut random).map_err(|_| "RANDOM")?;
    let nonce = format!("{:032x}", u128::from_be_bytes(random));
    let h = SessionHandshake::new(&signing.verifying_key(), nonce.clone())?;
    let mut genesis = GenesisRecordV1 {
        schema: GENESIS_V1.into(),
        ledger_id: nonce.clone(),
        seq: 0,
        prev_receipt_sha256: None,
        audience_sha256: h.audience_sha256.clone(),
        session_pubkey_b64: h.session_pubkey_b64.clone(),
        session_nonce: nonce,
        grant: None,
        grant_sha256: None,
        readonly_policy_sha256: None,
        attestation_ref: None,
        signature_b64: String::new(),
    };
    let stream = sock.map(socket).transpose()?;
    let mut issuers = IssuerKeyring::new();
    let (gate, policy, cap) = match (&stream, local) {
        (Some(stream), None) => {
            let raw = exchange(stream, &json!(h))?;
            issuers = keys.load(&parse(&raw)?)?;
            let g = VerifiedGrant::accept(
                &raw,
                &issuers,
                h,
                unix(),
                started.elapsed().as_millis() as u64,
            )?;
            genesis.grant = Some(g.signed_object().clone());
            genesis.grant_sha256 = Some(g.digest().clone());
            let p = g.policy();
            let policy = Policy {
                origins: p.allowed_origins.clone(),
                extra: p.allowed_subresource_origins.clone(),
                paths: p.allowed_read_path_prefixes.clone(),
                cidrs: p.allowed_ip_cidrs.clone(),
                #[cfg(test)]
                fixture: None,
            };
            let cap = p.max_snapshot_bytes;
            (MethodGate::new(g), policy, cap)
        }
        (None, Some(path)) => {
            let raw = parse(&read(path, 65536)?)?;
            if raw.as_object().is_none_or(|o| o.len() != 2) {
                return Err("POLICY".into());
            }
            let p = ReadOnlyPolicy {
                allowed_origins: serde_json::from_value(raw["allowed_origins"].clone())?,
                allowed_read_path_prefixes: serde_json::from_value(
                    raw["allowed_read_path_prefixes"].clone(),
                )?,
            };
            for o in &p.allowed_origins {
                o.check_literal(&[])?
            }
            for path in &p.allowed_read_path_prefixes {
                validate_prefix(path)?
            }
            genesis.readonly_policy_sha256 = Some(p.readonly_policy_sha256()?);
            let policy = Policy {
                origins: p.allowed_origins.clone(),
                paths: p.allowed_read_path_prefixes.clone(),
                ..Default::default()
            };
            (MethodGate::read_only(p), policy, 65536)
        }
        _ => return Err("POLICY".into()),
    };
    let chain = LedgerChain::new(genesis, signing, &issuers)?;
    let parent = File::open(
        ledger
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new(".")),
    )?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(ledger)?;
    file.write_all(&chain.bytes()[1..chain.bytes().len() - 1])?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    parent.sync_all()?;
    let operator = Box::new(Audit {
        chain,
        file,
        seq: 0,
        stream,
        closed: false,
        poisoned: false,
    });
    Ok((
        Session {
            gate,
            origins: policy.origins.clone(),
            prefixes: policy.paths.clone(),
            max_snapshot_bytes: cap,
            screenshots,
            started,
            operator,
        },
        policy,
    ))
}
