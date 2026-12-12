//! Canonical JSON array ledger. The caller persists records and pins the head
//! externally. Signature verification alone cannot detect a truncated suffix.
use crate::{
    approval::{BrowserApprovalV1, ConsumedNonceSet},
    domain_tags::*,
    grant::{IssuerKeyring, SessionHandshake, VerifiedGrant},
    tools::DenyReason,
    url_guard::NormalizedOrigin,
    wire::*,
    CoreError::*,
    Result,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{to_value, Value};
use std::collections::BTreeMap;

pub const MAX_LEDGER_BYTES: usize = 16 * 1024 * 1024;
// Terminal records contain only fixed fields, a bounded ledger ID and digests.
const TERMINAL_SPACE: usize = 2048;
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenesisRecordV1 {
    pub schema: String,
    pub ledger_id: String,
    pub seq: u64,
    pub prev_receipt_sha256: Option<DigestSha256>,
    pub audience_sha256: DigestSha256,
    pub session_pubkey_b64: String,
    pub session_nonce: String,
    pub grant: Option<Value>,
    pub grant_sha256: Option<DigestSha256>,
    pub readonly_policy_sha256: Option<DigestSha256>,
    pub attestation_ref: Option<String>,
    pub signature_b64: String,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptOutcome {
    Intent,
    Executed,
    Denied,
    ApprovalRequired,
    Aborted,
    Uncertain,
    SessionTerminated,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptRecordV1 {
    pub schema: String,
    pub ledger_id: String,
    pub seq: u64,
    pub prev_receipt_sha256: Option<DigestSha256>,
    pub tool_call_id: Option<String>,
    pub origin: Option<NormalizedOrigin>,
    pub action_digest: Option<DigestSha256>,
    pub tool_call_digest: Option<DigestSha256>,
    pub outcome: ReceiptOutcome,
    pub reason_code: Option<DenyReason>,
    pub approval: Option<BrowserApprovalV1>,
    pub signature_b64: String,
}
#[derive(Debug, PartialEq, Eq)]
pub enum LedgerTrustMode {
    IssuerAnchored,
    UnanchoredReadOnly,
}
/// Implementations must authenticate the evidence and check the expected
/// measurement, fresh challenge, session nonce and exact public key binding.
pub trait AttestationVerifier {
    fn verify(&self, attestation_ref: &str, session_nonce: &str, session_pubkey_b64: &str) -> bool;
}
#[derive(Default)]
pub struct VerificationOptions<'a> {
    pub require_anchored: bool,
    pub require_attestation: bool,
    pub attestation: Option<&'a dyn AttestationVerifier>,
    pub expected_ledger_id: Option<&'a str>,
    pub expected_min_seq: Option<u64>,
    pub expected_head_digest: Option<&'a DigestSha256>,
}
#[derive(Debug)]
pub struct VerificationReport {
    pub trust_mode: LedgerTrustMode,
    /// Unclosed approved intents, grouped by tool call.
    pub uncertain_tool_calls: Vec<String>,
    pub head_digest: DigestSha256,
    pub seq: u64,
    pub attested: bool,
}
struct State {
    key: VerifyingKey,
    id: String,
    grant: Option<VerifiedGrant>,
    nonces: ConsumedNonceSet,
    head: DigestSha256,
    seq: u64,
    closed: bool,
    open: BTreeMap<String, BTreeMap<String, usize>>,
}
impl State {
    fn start(v: &Value, keys: &IssuerKeyring) -> Result<Self> {
        exact_keys(
            v,
            &[
                "schema",
                "ledger_id",
                "seq",
                "prev_receipt_sha256",
                "audience_sha256",
                "session_pubkey_b64",
                "session_nonce",
                "grant",
                "grant_sha256",
                "readonly_policy_sha256",
                "attestation_ref",
                "signature_b64",
            ],
        )?;
        let g: GenesisRecordV1 = serde_json::from_value(v.clone())?;
        if g.schema != GENESIS_V1
            || g.seq != 0
            || v.get("prev_receipt_sha256") != Some(&Value::Null)
            || !identifier(&g.ledger_id)
        {
            return Err(InvalidLedger);
        }
        let raw = decode(&g.session_pubkey_b64)?
            .try_into()
            .map_err(|_| InvalidLedger)?;
        let key = VerifyingKey::from_bytes(&raw).map_err(|_| InvalidLedger)?;
        let session = SessionHandshake::new(&key, g.session_nonce)?;
        if g.audience_sha256 != session.audience_sha256 {
            return Err(InvalidLedger);
        }
        verify(GENESIS_V1, v, &key)?;
        let grant = match (g.grant, g.grant_sha256, g.readonly_policy_sha256) {
            (Some(raw), Some(d), None) => {
                let verified = VerifiedGrant::authenticate(raw, keys, &session)?;
                if verified.digest() != &d || verified.policy().audience_sha256 != g.audience_sha256
                {
                    return Err(InvalidLedger);
                }
                Some(verified)
            }
            (None, None, Some(_)) => None,
            _ => return Err(InvalidLedger),
        };
        Ok(Self {
            key,
            id: g.ledger_id,
            grant,
            nonces: ConsumedNonceSet::default(),
            head: canonical_object_sha256(v)?,
            seq: 0,
            closed: false,
            open: BTreeMap::new(),
        })
    }
    fn accept(&mut self, v: &Value, r: &ReceiptRecordV1) -> Result<()> {
        if self.closed
            || r.schema != RECEIPT_V1
            || self.id != r.ledger_id
            || r.seq != self.seq + 1
            || r.prev_receipt_sha256.as_ref() != Some(&self.head)
            || r.tool_call_id.as_deref().is_some_and(|s| !identifier(s))
        {
            return Err(InvalidLedger);
        }
        verify(RECEIPT_V1, v, &self.key)?;
        let head = canonical_object_sha256(v)?;
        match (r.outcome, &r.approval) {
            (ReceiptOutcome::Intent, Some(a)) => {
                let id = r.tool_call_id.as_ref().ok_or(InvalidLedger)?;
                let digest = r.action_digest.as_ref().ok_or(InvalidLedger)?;
                a.authenticate(self.grant.as_ref().ok_or(InvalidLedger)?, digest)?;
                self.nonces.consume(&a.nonce)?;
                *self
                    .open
                    .entry(id.clone())
                    .or_default()
                    .entry(digest.to_string())
                    .or_default() += 1;
            }
            (ReceiptOutcome::Intent, _) | (_, Some(_)) => return Err(InvalidLedger),
            (ReceiptOutcome::Executed | ReceiptOutcome::Aborted, None) => {
                if let Some(digest) = &r.action_digest {
                    let id = r.tool_call_id.as_ref().ok_or(InvalidLedger)?;
                    let actions = self.open.get_mut(id).ok_or(InvalidLedger)?;
                    let key = digest.to_string();
                    let count = actions.get_mut(&key).ok_or(InvalidLedger)?;
                    *count -= 1;
                    if *count == 0 {
                        actions.remove(&key);
                    }
                    if actions.is_empty() {
                        self.open.remove(id);
                    }
                } else if r
                    .tool_call_id
                    .as_ref()
                    .is_some_and(|id| self.open.contains_key(id))
                {
                    return Err(InvalidLedger);
                }
            }
            _ => {}
        }
        self.closed = r.outcome == ReceiptOutcome::SessionTerminated;
        self.head = head;
        self.seq = r.seq;
        Ok(())
    }
}
pub fn verify_ledger(
    input: &str,
    keys: &IssuerKeyring,
    options: &VerificationOptions<'_>,
) -> Result<VerificationReport> {
    if input.len() > MAX_LEDGER_BYTES {
        return Err(InvalidLedger);
    }
    let value = parse(input)?;
    let (genesis, records) = value
        .as_array()
        .and_then(|a| a.split_first())
        .ok_or(InvalidLedger)?;
    let mut state = State::start(genesis, keys)?;
    if options.expected_ledger_id.is_some_and(|id| id != state.id)
        || ((options.require_anchored || !keys.is_empty()) && state.grant.is_none())
    {
        return Err(InvalidLedger);
    }
    let g: GenesisRecordV1 = serde_json::from_value(genesis.clone())?;
    let attested = options
        .attestation
        .zip(g.attestation_ref.as_deref())
        .is_some_and(|(verifier, evidence)| {
            verifier.verify(evidence, &g.session_nonce, &g.session_pubkey_b64)
        });
    if options.require_attestation && !attested {
        return Err(InvalidLedger);
    }
    for v in records {
        exact_keys(
            v,
            &[
                "schema",
                "ledger_id",
                "seq",
                "prev_receipt_sha256",
                "tool_call_id",
                "origin",
                "action_digest",
                "tool_call_digest",
                "outcome",
                "reason_code",
                "approval",
                "signature_b64",
            ],
        )?;
        if !v["approval"].is_null() {
            BrowserApprovalV1::check_keys(&v["approval"])?;
        }
        let r: ReceiptRecordV1 = serde_json::from_value(v.clone())?;
        state.accept(v, &r)?;
    }
    if options.expected_min_seq.is_some_and(|n| state.seq < n)
        || options
            .expected_head_digest
            .is_some_and(|h| *h != state.head)
    {
        return Err(InvalidLedger);
    }
    let uncertain_tool_calls = state.open.into_keys().collect();
    Ok(VerificationReport {
        trust_mode: if state.grant.is_some() {
            LedgerTrustMode::IssuerAnchored
        } else {
            LedgerTrustMode::UnanchoredReadOnly
        },
        uncertain_tool_calls,
        head_digest: state.head,
        seq: state.seq,
        attested,
    })
}

pub struct LedgerChain {
    key: SigningKey,
    state: State,
    bytes: Vec<u8>,
}
impl LedgerChain {
    pub fn new(
        mut genesis: GenesisRecordV1,
        key: SigningKey,
        issuers: &IssuerKeyring,
    ) -> Result<Self> {
        genesis.signature_b64 = sign(GENESIS_V1, &to_value(&genesis)?, &key)?;
        let v = to_value(genesis)?;
        let state = State::start(&v, issuers)?;
        if state.key != key.verifying_key() {
            return Err(InvalidLedger);
        }
        let bytes = canonical(&Value::Array(vec![v]))?;
        if bytes.len() + TERMINAL_SPACE > MAX_LEDGER_BYTES {
            return Err(LedgerFull);
        }
        Ok(Self { state, key, bytes })
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn head(&self) -> &DigestSha256 {
        &self.state.head
    }
    /// Fill chain fields before signing. Keep the previous head on failure.
    pub fn append(&mut self, mut r: ReceiptRecordV1) -> Result<ReceiptRecordV1> {
        r.schema = RECEIPT_V1.into();
        r.ledger_id = self.state.id.clone();
        r.seq = self.state.seq + 1;
        r.prev_receipt_sha256 = Some(self.state.head.clone());
        r.signature_b64 = sign(RECEIPT_V1, &to_value(&r)?, &self.key)?;
        let v = to_value(&r)?;
        let encoded = canonical(&v)?;
        let reserve = if r.outcome == ReceiptOutcome::SessionTerminated {
            0
        } else {
            TERMINAL_SPACE
        };
        if self.bytes.len() + 1 + encoded.len() + reserve > MAX_LEDGER_BYTES {
            return Err(LedgerFull);
        }
        self.state.accept(&v, &r)?;
        self.bytes.pop();
        self.bytes.push(b',');
        self.bytes.extend(encoded);
        self.bytes.push(b']');
        Ok(r)
    }
    pub fn terminate(&mut self) -> Result<ReceiptRecordV1> {
        self.append(ReceiptRecordV1 {
            schema: String::new(),
            ledger_id: String::new(),
            seq: 0,
            prev_receipt_sha256: None,
            tool_call_id: None,
            origin: None,
            action_digest: None,
            tool_call_digest: None,
            outcome: ReceiptOutcome::SessionTerminated,
            reason_code: None,
            approval: None,
            signature_b64: String::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn capacity_preserves_space_for_signed_termination() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let genesis = GenesisRecordV1 {
            schema: GENESIS_V1.into(),
            ledger_id: "x".repeat(128),
            seq: 0,
            prev_receipt_sha256: None,
            audience_sha256: audience_sha256(key.verifying_key().as_bytes()),
            session_pubkey_b64: encode(key.verifying_key().as_bytes()),
            session_nonce: "01".repeat(16),
            grant: None,
            grant_sha256: None,
            readonly_policy_sha256: Some(sha256(b"local")),
            attestation_ref: None,
            signature_b64: String::new(),
        };
        let keys = IssuerKeyring::new();
        let mut chain = LedgerChain::new(genesis, key, &keys).unwrap();
        // Simulate a full buffer with legal JSON whitespace, without signing
        // thousands of records to reach the boundary.
        chain.bytes.pop();
        chain
            .bytes
            .resize(MAX_LEDGER_BYTES - TERMINAL_SPACE - 1, b' ');
        chain.bytes.push(b']');
        let head = chain.head().clone();
        let next = ReceiptRecordV1 {
            schema: String::new(),
            ledger_id: String::new(),
            seq: 0,
            prev_receipt_sha256: None,
            tool_call_id: Some("call-1".into()),
            origin: None,
            action_digest: None,
            tool_call_digest: None,
            outcome: ReceiptOutcome::Denied,
            reason_code: Some(DenyReason::ReadOnly),
            approval: None,
            signature_b64: String::new(),
        };
        assert_eq!(chain.append(next).unwrap_err(), LedgerFull);
        assert_eq!(chain.head(), &head);
        chain.terminate().unwrap();
        assert!(chain.bytes().len() <= MAX_LEDGER_BYTES);
        let report = verify_ledger(
            std::str::from_utf8(chain.bytes()).unwrap(),
            &keys,
            &VerificationOptions::default(),
        )
        .unwrap();
        assert_eq!(report.seq, 1);
        assert_eq!(chain.head(), &report.head_digest);
    }
}
