use crate::{
    domain_tags::GRANT_V1,
    tools::{ToolAction, ToolClass},
    url_guard::{validate_prefix, NormalizedOrigin, PrivateCidr},
    wire::*,
    CoreError::*,
    Result,
};
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

pub type IssuerKeyring = HashMap<String, VerifyingKey>;
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionHandshake {
    pub session_pubkey_b64: String,
    pub audience_sha256: DigestSha256,
    pub session_nonce: String,
}
impl SessionHandshake {
    pub fn new(key: &VerifyingKey, nonce: String) -> Result<Self> {
        if !lower_hex(&nonce, 32) || key.is_weak() {
            return Err(InvalidGrant);
        }
        Ok(Self {
            session_pubkey_b64: encode(key.as_bytes()),
            audience_sha256: audience_sha256(key.as_bytes()),
            session_nonce: nonce,
        })
    }
    pub fn key(&self) -> Result<VerifyingKey> {
        let raw = decode(&self.session_pubkey_b64)?
            .try_into()
            .map_err(|_| InvalidGrant)?;
        let k = VerifyingKey::from_bytes(&raw).map_err(|_| InvalidGrant)?;
        if Self::new(&k, self.session_nonce.clone())?.audience_sha256 != self.audience_sha256 {
            return Err(InvalidGrant);
        }
        Ok(k)
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserGrantV1 {
    pub schema: String,
    pub grant_id: String,
    pub issuer_kid: String,
    pub audience_sha256: DigestSha256,
    pub session_nonce: String,
    pub allowed_origins: Vec<NormalizedOrigin>,
    pub allowed_subresource_origins: Vec<NormalizedOrigin>,
    pub allowed_read_path_prefixes: Vec<String>,
    pub allowed_ip_cidrs: Vec<PrivateCidr>,
    pub allowed_actions: Vec<ToolAction>,
    pub max_tool_calls: u64,
    pub max_navigations: u64,
    pub max_mutations: u64,
    pub max_snapshot_bytes: u64,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub signature_b64: String,
}
#[derive(Debug, Clone, Copy)]
pub(crate) struct Deadline {
    start: u64,
    end: u64,
}
impl Deadline {
    pub(crate) fn new(start: u64, ms: u64) -> Result<Self> {
        Ok(Self {
            start,
            end: start.checked_add(ms).ok_or(Expired)?,
        })
    }
    pub(crate) fn check(self, now: u64) -> Result<()> {
        if now < self.start || now >= self.end {
            Err(Expired)
        } else {
            Ok(())
        }
    }
    pub(crate) fn accept(issued: u64, expires: u64, now: u64, mono: u64) -> Result<Self> {
        if issued > now.saturating_add(30) || expires <= now {
            return Err(Expired);
        }
        Self::new(mono, (expires - now) * 1000)
    }
}
/// Keep the exact signed object, including the signature.
pub struct VerifiedGrant {
    pub(crate) grant: BrowserGrantV1,
    pub(crate) raw: Value,
    pub(crate) digest: DigestSha256,
    pub(crate) deadline: Deadline,
    pub(crate) issuer: VerifyingKey,
}
impl VerifiedGrant {
    pub fn policy(&self) -> &BrowserGrantV1 {
        &self.grant
    }
    pub fn signed_object(&self) -> &Value {
        &self.raw
    }
    pub fn digest(&self) -> &DigestSha256 {
        &self.digest
    }
    pub fn check_live(&self, mono_now_ms: u64) -> Result<()> {
        self.deadline.check(mono_now_ms)
    }
    pub fn accept(
        input: &str,
        keys: &IssuerKeyring,
        session: SessionHandshake,
        now_unix: u64,
        mono_now_ms: u64,
    ) -> Result<Self> {
        let mut verified = Self::authenticate(parse(input)?, keys, &session)?;
        let g = &verified.grant;
        verified.deadline =
            Deadline::accept(g.issued_at_unix, g.expires_at_unix, now_unix, mono_now_ms)?;
        Ok(verified)
    }
    pub(crate) fn authenticate(
        raw: Value,
        keys: &IssuerKeyring,
        session: &SessionHandshake,
    ) -> Result<Self> {
        session.key()?;
        exact_keys(
            &raw,
            &[
                "schema",
                "grant_id",
                "issuer_kid",
                "audience_sha256",
                "session_nonce",
                "allowed_origins",
                "allowed_subresource_origins",
                "allowed_read_path_prefixes",
                "allowed_ip_cidrs",
                "allowed_actions",
                "max_tool_calls",
                "max_navigations",
                "max_mutations",
                "max_snapshot_bytes",
                "issued_at_unix",
                "expires_at_unix",
                "signature_b64",
            ],
        )?;
        let g: BrowserGrantV1 = serde_json::from_value(raw.clone())?;
        let issuer = *keys.get(&g.issuer_kid).ok_or(InvalidGrant)?;
        verify(GRANT_V1, &raw, &issuer)?;
        if g.schema != GRANT_V1
            || g.grant_id.is_empty()
            || g.issuer_kid.is_empty()
            || g.session_nonce != session.session_nonce
            || g.audience_sha256 != session.audience_sha256
            || g.allowed_origins.is_empty()
            || g.allowed_actions.iter().collect::<HashSet<_>>().len() != g.allowed_actions.len()
            || g.max_snapshot_bytes > 65536
            || g.expires_at_unix <= g.issued_at_unix
            || g.expires_at_unix - g.issued_at_unix > 3600
        {
            return Err(InvalidGrant);
        }
        for origin in g
            .allowed_origins
            .iter()
            .chain(&g.allowed_subresource_origins)
        {
            origin.check_literal(&g.allowed_ip_cidrs)?;
        }
        for p in &g.allowed_read_path_prefixes {
            validate_prefix(p)?
        }
        Ok(Self {
            digest: canonical_object_sha256(&raw)?,
            raw,
            grant: g,
            issuer,
            deadline: Deadline::new(0, 0)?,
        })
    }
}

#[derive(Debug)]
pub struct SessionBudgets {
    remaining: [u64; 3],
    owner: Arc<()>,
}
#[must_use]
#[derive(Debug)]
pub struct Reservation {
    cost: [u64; 3],
    owner: Arc<()>,
}
impl SessionBudgets {
    pub fn new(g: &BrowserGrantV1) -> Self {
        Self {
            remaining: [g.max_tool_calls, g.max_navigations, g.max_mutations],
            owner: Arc::new(()),
        }
    }
    pub fn remaining(&self) -> [u64; 3] {
        self.remaining
    }
    pub fn reserve_tool(&mut self, a: ToolAction) -> Result<Reservation> {
        self.reserve([1, u64::from(a == ToolAction::Navigate), 0])
    }
    pub fn reserve_mutation(&mut self) -> Result<Reservation> {
        self.reserve([0, 0, 1])
    }
    fn reserve(&mut self, cost: [u64; 3]) -> Result<Reservation> {
        if self.remaining.iter().zip(cost).any(|(n, c)| *n < c) {
            return Err(BudgetExceeded);
        }
        for (n, c) in self.remaining.iter_mut().zip(cost) {
            *n -= c
        }
        Ok(Reservation {
            cost,
            owner: self.owner.clone(),
        })
    }
    pub fn release(&mut self, r: Reservation) -> Result<()> {
        if !Arc::ptr_eq(&r.owner, &self.owner) {
            return Err(BudgetExceeded);
        }
        for (n, c) in self.remaining.iter_mut().zip(r.cost) {
            *n += c
        }
        Ok(())
    }
}
impl Reservation {
    pub fn commit(self) {}
}
#[derive(Debug, Serialize)]
pub struct ReadOnlyPolicy {
    pub allowed_origins: Vec<NormalizedOrigin>,
    pub allowed_read_path_prefixes: Vec<String>,
}
impl ReadOnlyPolicy {
    pub fn permits(&self, a: ToolAction) -> bool {
        a.class() == ToolClass::Read && a != ToolAction::Screenshot
    }
    pub fn readonly_policy_sha256(&self) -> Result<DigestSha256> {
        canonical_object_sha256(&serde_json::to_value(self)?)
    }
}
