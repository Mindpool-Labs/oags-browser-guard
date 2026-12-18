//! Integer-only JCS profile. Parse before deserializing any untrusted object.
use crate::{CoreError::*, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{
    de::{self, MapAccess, SeqAccess, Visitor},
    Deserialize, Serialize,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fmt;

const MAX: u64 = (1 << 53) - 1;
struct Strict<const BODY: bool>(Value);
impl<'de, const BODY: bool> Deserialize<'de> for Strict<BODY> {
    fn deserialize<D: de::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct Json<const BODY: bool>;
        impl<'de, const BODY: bool> Visitor<'de> for Json<BODY> {
            type Value = Strict<BODY>;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("unambiguous protocol JSON")
            }
            fn visit_unit<E>(self) -> std::result::Result<Strict<BODY>, E> {
                Ok(Strict(Value::Null))
            }
            fn visit_bool<E>(self, b: bool) -> std::result::Result<Strict<BODY>, E> {
                Ok(Strict(b.into()))
            }
            fn visit_str<E>(self, s: &str) -> std::result::Result<Strict<BODY>, E> {
                Ok(Strict(s.into()))
            }
            fn visit_i64<E: de::Error>(self, n: i64) -> std::result::Result<Strict<BODY>, E> {
                if n.unsigned_abs() > MAX {
                    return Err(E::custom("integer range"));
                }
                Ok(Strict(n.into()))
            }
            fn visit_u64<E: de::Error>(self, n: u64) -> std::result::Result<Strict<BODY>, E> {
                if n > MAX {
                    return Err(E::custom("integer range"));
                }
                Ok(Strict(n.into()))
            }
            fn visit_f64<E: de::Error>(self, n: f64) -> std::result::Result<Self::Value, E> {
                if !BODY || !n.is_finite() || n.abs() > MAX as f64 {
                    return Err(E::custom("number range"));
                }
                Ok(Strict(n.into()))
            }
            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut a: A,
            ) -> std::result::Result<Strict<BODY>, A::Error> {
                let mut v = Vec::new();
                while let Some(Strict(x)) = a.next_element::<Strict<BODY>>()? {
                    v.push(x)
                }
                Ok(Strict(Value::Array(v)))
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut a: A,
            ) -> std::result::Result<Strict<BODY>, A::Error> {
                let mut m = serde_json::Map::new();
                while let Some(k) = a.next_key::<String>()? {
                    if m.contains_key(&k) {
                        return Err(de::Error::custom("duplicate key"));
                    }
                    m.insert(k, a.next_value::<Strict<BODY>>()?.0);
                }
                Ok(Strict(Value::Object(m)))
            }
        }
        d.deserialize_any(Json::<BODY>)
    }
}
pub fn parse(input: &str) -> Result<Value> {
    Ok(serde_json::from_str::<Strict<false>>(input)?.0)
}
/// For unsigned transport frames only. Allows fractional timings and rejects duplicate keys.
/// MUST NEVER be used on signed `oags.browser.*.v1` records. Use [`parse`] for those.
#[doc(hidden)]
pub fn parse_transport_frame(input: &str) -> Result<Value> {
    Ok(serde_json::from_str::<Strict<true>>(input)?.0)
}

pub(crate) fn parse_body_json(input: &str) -> Result<Value> {
    let parsed = serde_json::from_str::<Strict<true>>(input)?.0;
    // The visitor sees rounded floats. Revisit the validated tokens, skipping
    // strings (including escaped quotes), while the source is still available.
    let mut bytes = input.bytes().enumerate().peekable();
    while let Some((start, byte)) = bytes.next() {
        match byte {
            b'"' => {
                while let Some((_, c)) = bytes.next() {
                    match c {
                        b'\\' => {
                            bytes.next();
                        }
                        b'"' => break,
                        _ => {}
                    }
                }
            }
            b'-' | b'0'..=b'9' => {
                while bytes
                    .next_if(|(_, c)| matches!(c, b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-'))
                    .is_some()
                {}
                let end = bytes.peek().map_or(input.len(), |&(i, _)| i);
                let token = &input[start..end];
                if token.contains(['.', 'e', 'E']) {
                    let n: serde_json::Number = serde_json::from_str(token)?;
                    let value = n.as_f64().ok_or(InputAmbiguous)?;
                    // A binary64 denominator divides 2^1074. This precision
                    // gives the exact decimal expansion, even for subnormals.
                    let source = decimal(token)?;
                    if source != decimal(&format!("{value:.1074}"))?
                        || source != decimal(&n.to_string())?
                    {
                        return Err(InputAmbiguous);
                    }
                }
            }
            _ => {}
        }
    }
    Ok(parsed)
}

// Compare decimal magnitudes as significant digits and a power of ten.
// The JSON parser preserves the sign, including for negative zero.
fn decimal(token: &str) -> Result<(String, i32)> {
    let (mantissa, exp) = token
        .trim_start_matches('-')
        .split_once(['e', 'E'])
        .unwrap_or((token.trim_start_matches('-'), "0"));
    let digits = mantissa.replace('.', "");
    let significant = digits.trim_start_matches('0');
    if significant.is_empty() {
        return Ok((String::new(), 0));
    }
    let trimmed = significant.trim_end_matches('0');
    let fraction = mantissa.split_once('.').map_or(0, |(_, f)| f.len());
    let power = exp
        .parse::<i32>()
        .map_err(|_| InputAmbiguous)?
        .checked_add((significant.len() - trimmed.len()) as i32 - fraction as i32)
        .ok_or(InputAmbiguous)?;
    Ok((trimmed.to_owned(), power))
}
pub fn canonical(v: &Value) -> Result<Vec<u8>> {
    fn emit(v: &Value, out: &mut Vec<u8>, depth: usize) -> Result<()> {
        if depth > 128 {
            return Err(InputAmbiguous);
        }
        match v {
            Value::Object(m) => {
                out.push(b'{');
                let mut keys: Vec<_> = m.keys().collect();
                keys.sort_unstable_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
                for (i, k) in keys.into_iter().enumerate() {
                    if i > 0 {
                        out.push(b',')
                    }
                    serde_json::to_writer(&mut *out, k)?;
                    out.push(b':');
                    emit(&m[k], out, depth + 1)?
                }
                out.push(b'}');
            }
            Value::Array(a) => {
                out.push(b'[');
                for (i, x) in a.iter().enumerate() {
                    if i > 0 {
                        out.push(b',')
                    }
                    emit(x, out, depth + 1)?
                }
                out.push(b']');
            }
            Value::Number(n) if n.as_i64().is_none_or(|i| i.unsigned_abs() > MAX) => {
                return Err(InputAmbiguous)
            }
            _ => serde_json::to_writer(out, v)?,
        }
        Ok(())
    }
    let mut out = Vec::new();
    emit(v, &mut out, 0)?;
    Ok(out)
}
pub fn encode(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}
pub fn decode(s: &str) -> Result<Vec<u8>> {
    STANDARD.decode(s).map_err(|_| InputAmbiguous)
}
pub(crate) fn lower_hex(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct DigestSha256(String);
impl TryFrom<String> for DigestSha256 {
    type Error = crate::CoreError;
    fn try_from(s: String) -> Result<Self> {
        if s.strip_prefix("sha-256:").is_some_and(|h| lower_hex(h, 64)) {
            Ok(Self(s))
        } else {
            Err(InputAmbiguous)
        }
    }
}
impl fmt::Display for DigestSha256 {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(&self.0)
    }
}
pub fn sha256(b: &[u8]) -> DigestSha256 {
    DigestSha256(format!("sha-256:{:x}", Sha256::digest(b)))
}
pub fn audience_sha256(key: &[u8; 32]) -> DigestSha256 {
    sha256(key)
}
pub fn canonical_object_sha256(v: &Value) -> Result<DigestSha256> {
    Ok(sha256(&canonical(v)?))
}
pub fn preimage(domain: &str, v: &Value) -> Result<Vec<u8>> {
    use crate::domain_tags::*;
    if !matches!(domain, GRANT_V1 | APPROVAL_V1 | GENESIS_V1 | RECEIPT_V1) {
        return Err(InputAmbiguous);
    }
    let mut obj = v.as_object().ok_or(InputAmbiguous)?.clone();
    obj.remove("signature_b64");
    let mut bytes = domain.as_bytes().to_vec();
    bytes.push(0);
    bytes.extend(canonical(&Value::Object(obj))?);
    Ok(bytes)
}
pub fn sign(domain: &str, v: &Value, key: &SigningKey) -> Result<String> {
    Ok(encode(&key.sign(&preimage(domain, v)?).to_bytes()))
}
pub fn verify(domain: &str, v: &Value, key: &VerifyingKey) -> Result<()> {
    let bytes = decode(
        v.get("signature_b64")
            .and_then(Value::as_str)
            .ok_or(InvalidSignature)?,
    )?;
    let sig = Signature::from_slice(&bytes).map_err(|_| InvalidSignature)?;
    key.verify_strict(&preimage(domain, v)?, &sig)
        .map_err(|_| InvalidSignature)
}

pub(crate) fn identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
}

/// Serde otherwise treats omitted Option fields as null and accepts positional arrays.
pub(crate) fn exact_keys(value: &Value, fields: &[&str]) -> Result<()> {
    let object = value.as_object().ok_or(InputAmbiguous)?;
    if object.len() != fields.len() || !fields.iter().all(|field| object.contains_key(*field)) {
        return Err(InputAmbiguous);
    }
    Ok(())
}

// A derived struct decoder also accepts positional arrays. Require a JSON
// object even for callers that deserialize directly through Serde.
impl<'de> Deserialize<'de> for crate::BrowserGuardInterceptV1 {
    fn deserialize<D: de::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let Strict(mut value) = Strict::<false>::deserialize(d)?;
        exact_keys(&value, &["guard_reason_code", "allowed_alternative_code"])
            .map_err(de::Error::custom)?;
        let guard_reason_code: crate::BrowserGuardReasonCode =
            serde_json::from_value(value["guard_reason_code"].take()).map_err(de::Error::custom)?;
        let allowed_alternative_code: crate::AllowedAlternativeCode =
            serde_json::from_value(value["allowed_alternative_code"].take())
                .map_err(de::Error::custom)?;
        let expected = Self::from(guard_reason_code);
        if allowed_alternative_code != expected.allowed_alternative_code {
            return Err(de::Error::custom(InputAmbiguous));
        }
        Ok(expected)
    }
}

impl crate::BrowserGuardInterceptV1 {
    pub fn parse(input: &str) -> Result<Self> {
        Ok(serde_json::from_str(input)?)
    }
}
