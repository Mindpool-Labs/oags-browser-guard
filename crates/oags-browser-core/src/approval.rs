use crate::{
    domain_tags::APPROVAL_V1,
    grant::{Deadline, VerifiedGrant},
    wire::*,
    CoreError::*,
    Result,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SemanticHeaders {
    pub content_type: Option<String>,
    pub x_http_method_override: Option<String>,
    pub x_method_override: Option<String>,
    pub has_authorization_header: bool,
}
pub fn compute_action_digest(
    method: &str,
    url: &str,
    semantic_headers: &SemanticHeaders,
    body: &[u8],
    initiating_origin: &str,
    tool_call_id: &str,
) -> Result<DigestSha256> {
    canonical_object_sha256(&json!({
        "method": method,
        "url": url,
        "semantic_headers": semantic_headers,
        "body_sha256": sha256(body),
        "initiating_origin": initiating_origin,
        "tool_call_id": tool_call_id
    }))
}
#[derive(Serialize)]
pub struct ApprovalRequired {
    pub pause_handle: String,
    pub action_digest: DigestSha256,
    pub method: String,
    pub full_url_with_query: String,
    pub semantic_headers: SemanticHeaders,
    pub structured_body_preview: Value,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserApprovalV1 {
    pub schema: String,
    pub approval_id: String,
    pub nonce: String,
    pub issuer_kid: String,
    pub grant_sha256: DigestSha256,
    pub audience_sha256: DigestSha256,
    pub session_nonce: String,
    pub pause_handle: String,
    pub action_digest: DigestSha256,
    pub approved_at_unix: u64,
    pub expires_at_unix: u64,
    pub signature_b64: String,
}
impl BrowserApprovalV1 {
    /// Reject positional arrays and duplicate fields before signature checks.
    pub fn parse(input: &str) -> Result<Self> {
        let v = parse(input)?;
        Self::check_keys(&v)?;
        Ok(serde_json::from_value(v)?)
    }
    pub(crate) fn check_keys(v: &Value) -> Result<()> {
        exact_keys(
            v,
            &[
                "schema",
                "approval_id",
                "nonce",
                "issuer_kid",
                "grant_sha256",
                "audience_sha256",
                "session_nonce",
                "pause_handle",
                "action_digest",
                "approved_at_unix",
                "expires_at_unix",
                "signature_b64",
            ],
        )
    }
    pub(crate) fn authenticate(&self, g: &VerifiedGrant, digest: &DigestSha256) -> Result<()> {
        verify(APPROVAL_V1, &serde_json::to_value(self)?, &g.issuer)?;
        let p = g.policy();
        if self.schema != APPROVAL_V1
            || self.approval_id.is_empty()
            || self.nonce.is_empty()
            || self.pause_handle.is_empty()
            || self.grant_sha256 != *g.digest()
            || self.issuer_kid != p.issuer_kid
            || self.audience_sha256 != p.audience_sha256
            || self.session_nonce != p.session_nonce
            || self.action_digest != *digest
            || self.expires_at_unix <= self.approved_at_unix
            || self.expires_at_unix - self.approved_at_unix > 60
            || self.expires_at_unix > p.expires_at_unix
            || self.approved_at_unix.saturating_add(30) < p.issued_at_unix
        {
            return Err(InvalidApproval);
        }
        Ok(())
    }
    pub fn verify(
        &self,
        g: &VerifiedGrant,
        handle: &str,
        digest: &DigestSha256,
        now_unix: u64,
        mono_now_ms: u64,
    ) -> Result<VerifiedApproval> {
        self.authenticate(g, digest)?;
        if self.pause_handle != handle {
            return Err(InvalidApproval);
        }
        g.check_live(mono_now_ms)?;
        Ok(VerifiedApproval {
            approval: self.clone(),
            grant: g.deadline,
            deadline: Deadline::accept(
                self.approved_at_unix,
                self.expires_at_unix,
                now_unix,
                mono_now_ms,
            )?,
        })
    }
}
pub struct VerifiedApproval {
    pub(crate) approval: BrowserApprovalV1,
    grant: Deadline,
    pub(crate) deadline: Deadline,
}
impl VerifiedApproval {
    pub fn check_live(&self, mono_now_ms: u64) -> Result<()> {
        self.grant.check(mono_now_ms)?;
        self.deadline.check(mono_now_ms)
    }
    pub fn signed(&self) -> &BrowserApprovalV1 {
        &self.approval
    }
}
#[derive(Default)]
pub struct ConsumedNonceSet(HashSet<String>);
impl ConsumedNonceSet {
    /// Exclusive access makes the check and insertion one operation.
    pub fn consume(&mut self, nonce: &str) -> Result<()> {
        if nonce.is_empty() || !self.0.insert(nonce.into()) {
            Err(Replay)
        } else {
            Ok(())
        }
    }
}

/// Keep the entire preview inspectable. Never silently omit fields.
pub const MAX_PREVIEW_BYTES: usize = 8192;
pub(crate) fn body_preview(
    headers: &SemanticHeaders,
    bytes: &[u8],
) -> std::result::Result<Value, crate::tools::DenyReason> {
    use crate::tools::DenyReason::UninspectableRequestBody as Deny;
    if bytes.is_empty() {
        return Ok(json!({"empty":true}));
    }
    if bytes.len() > MAX_PREVIEW_BYTES {
        return Err(Deny);
    }
    let body = std::str::from_utf8(bytes).map_err(|_| Deny)?;
    let content_type = headers.content_type.as_deref().ok_or(Deny)?;
    if !content_type
        .bytes()
        .all(|b| b.is_ascii_graphic() || matches!(b, b' ' | b'\t'))
    {
        return Err(Deny);
    }
    let mut parts = content_type.split(';').map(str::trim);
    let mime = parts.next().ok_or(Deny)?;
    if let Some(parameter) = parts.next() {
        let (key, value) = parameter.split_once('=').ok_or(Deny)?;
        if !key.trim().eq_ignore_ascii_case("charset")
            || !["utf-8", "\"utf-8\""]
                .iter()
                .any(|v| value.trim().eq_ignore_ascii_case(v))
            || parts.next().is_some()
        {
            return Err(Deny);
        }
    }
    let preview = if mime.eq_ignore_ascii_case("application/json") {
        json!({"json":parse_body_json(body).map_err(|_| Deny)?})
    } else if mime.eq_ignore_ascii_case("application/x-www-form-urlencoded") {
        let decode_field = |field: &str| {
            for (i, _) in field.match_indices('%') {
                if !field
                    .as_bytes()
                    .get(i + 1..i + 3)
                    .is_some_and(|pair| pair.iter().all(u8::is_ascii_hexdigit))
                {
                    return Err(Deny);
                }
            }
            percent_encoding::percent_decode_str(&field.replace('+', " "))
                .decode_utf8()
                .map(|s| s.into_owned())
                .map_err(|_| Deny)
        };
        let mut fields = Vec::new();
        for pair in body.split('&').filter(|s| !s.is_empty()) {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            fields.push(json!([decode_field(k)?, decode_field(v)?]));
        }
        json!({"form":fields})
    } else {
        return Err(Deny);
    };
    if serde_json::to_vec(&preview).map_err(|_| Deny)?.len() > MAX_PREVIEW_BYTES {
        return Err(Deny);
    }
    Ok(preview)
}
