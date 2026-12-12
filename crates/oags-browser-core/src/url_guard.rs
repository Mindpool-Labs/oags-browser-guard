//! URL policy is applied at each hop. Check each resolved address separately.
use crate::{CoreError::InvalidUrl, Result};
use ipnet::IpNet;
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use url::Url;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct NormalizedOrigin(String);
impl TryFrom<String> for NormalizedOrigin {
    type Error = crate::CoreError;
    fn try_from(s: String) -> Result<Self> {
        let o = Self::parse(&s)?;
        if o.0 != s {
            return Err(InvalidUrl);
        }
        Ok(o)
    }
}
impl NormalizedOrigin {
    pub fn as_str(&self) -> &str {
        &self.0
    }
    /// DNS names still require an IP check at the point of resolution.
    pub fn check_literal(&self, allowed: &[PrivateCidr]) -> Result<()> {
        let url = Url::parse(&self.0).map_err(|_| InvalidUrl)?;
        let ip = match url.host().ok_or(InvalidUrl)? {
            url::Host::Domain(_) => return Ok(()),
            url::Host::Ipv4(v) => IpAddr::V4(v),
            url::Host::Ipv6(v) => IpAddr::V6(v),
        };
        if ip_allowed(ip, allowed) {
            Ok(())
        } else {
            Err(InvalidUrl)
        }
    }
    pub fn parse(s: &str) -> Result<Self> {
        let (url, tail) = split(s)?;
        if !matches!(tail, "" | "/") {
            return Err(InvalidUrl);
        }
        Ok(Self(url.origin().ascii_serialization()))
    }
}
fn split(s: &str) -> Result<(Url, &str)> {
    if s.chars().any(|c| c.is_control() || c == '\\' || c == ' ') {
        return Err(InvalidUrl);
    }
    let (scheme, rest) = s.split_once("://").ok_or(InvalidUrl)?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    if !scheme.eq_ignore_ascii_case("https") || end == 0 || rest[..end].contains('@') {
        return Err(InvalidUrl);
    }
    let u = Url::parse(s).map_err(|_| InvalidUrl)?;
    let host = u.host_str().ok_or(InvalidUrl)?;
    if host.ends_with('.')
        || host.contains('*')
        || host.contains("..")
        || host.starts_with('.')
        || rest[..end].ends_with('.')
    {
        return Err(InvalidUrl);
    }
    Ok((u, &rest[end..]))
}

fn decoded(path: &str) -> Result<String> {
    let b = path.as_bytes();
    for (i, c) in b.iter().enumerate() {
        if *c == b'%' {
            let pair = b.get(i + 1..i + 3).ok_or(InvalidUrl)?;
            if !pair.iter().all(u8::is_ascii_hexdigit)
                || pair == b"25"
                || pair.eq_ignore_ascii_case(b"2f")
                || pair.eq_ignore_ascii_case(b"5c")
            {
                return Err(InvalidUrl);
            }
        }
    }
    let p = percent_decode_str(path)
        .decode_utf8()
        .map_err(|_| InvalidUrl)?;
    if p.contains('\\')
        || p.chars().any(char::is_control)
        || p.split('/')
            .any(|s| matches!(s.split_once(';'), Some(("." | "..", _))))
    {
        return Err(InvalidUrl);
    }
    Ok(p.into_owned())
}
pub fn validate_prefix(p: &str) -> Result<()> {
    if !p.starts_with('/')
        || p.contains(['?', '#'])
        || decoded(p)? != p
        || p.split('/').any(|s| matches!(s, "." | ".."))
    {
        return Err(InvalidUrl);
    }
    Ok(())
}
pub fn check_navigation(
    s: &str,
    origins: &[NormalizedOrigin],
    prefixes: &[String],
) -> Result<NormalizedOrigin> {
    let (u, tail) = split(s)?;
    decoded(tail.split(['?', '#']).next().unwrap_or_default())?;
    let origin = NormalizedOrigin(u.origin().ascii_serialization());
    let path = decoded(u.path())?;
    if !origins.contains(&origin)
        || !prefixes.iter().any(|p| {
            validate_prefix(p).is_ok()
                && path.strip_prefix(p).is_some_and(|rest| {
                    rest.is_empty() || p.ends_with('/') || rest.starts_with('/')
                })
        })
    {
        return Err(InvalidUrl);
    }
    Ok(origin)
}
pub use check_navigation as check_redirect;
pub fn check_subresource(
    s: &str,
    origins: &[NormalizedOrigin],
    extra: &[NormalizedOrigin],
) -> Result<NormalizedOrigin> {
    let all = [String::from("/")];
    check_navigation(s, origins, &all).or_else(|_| check_navigation(s, extra, &all))
}

fn within(ip: IpAddr, ranges: &[&str]) -> bool {
    ranges
        .iter()
        .any(|s| s.parse::<IpNet>().expect("constant network").contains(&ip))
}
const PRIVATE: &[&str] = &["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"];
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PrivateCidr(IpNet);
impl From<PrivateCidr> for String {
    fn from(c: PrivateCidr) -> Self {
        c.0.to_string()
    }
}
impl TryFrom<String> for PrivateCidr {
    type Error = crate::CoreError;
    fn try_from(s: String) -> Result<Self> {
        let net = s.parse::<IpNet>().map_err(|_| InvalidUrl)?;
        if net.trunc() != net
            || net.to_string() != s
            || !PRIVATE
                .iter()
                .any(|r| r.parse::<IpNet>().unwrap().contains(&net))
        {
            return Err(InvalidUrl);
        }
        Ok(Self(net))
    }
}
pub fn ip_allowed(ip: IpAddr, allowed: &[PrivateCidr]) -> bool {
    let ip = ip.to_canonical();
    if within(ip, PRIVATE) {
        return allowed.iter().any(|net| net.0.contains(&ip));
    }
    match ip {
        IpAddr::V4(_) => !within(
            ip,
            &[
                "0.0.0.0/8",
                "100.64.0.0/10",
                "127.0.0.0/8",
                "169.254.0.0/16",
                "192.0.0.0/24",
                "192.0.2.0/24",
                "192.88.99.0/24",
                "198.18.0.0/15",
                "198.51.100.0/24",
                "203.0.113.0/24",
                "224.0.0.0/4",
                "240.0.0.0/4",
            ],
        ),
        IpAddr::V6(_) => {
            within(ip, &["2000::/3"])
                && !within(
                    ip,
                    &["2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20"],
                )
        }
    }
}
#[cfg(test)]
pub struct TestLoopbackPin {
    pub fixture_port: u16,
    pub proxy_port: u16,
}
#[cfg(test)]
impl TestLoopbackPin {
    pub fn origin(&self, s: &str) -> Result<NormalizedOrigin> {
        if self.fixture_port != 0
            && self.fixture_port != self.proxy_port
            && s == format!("http://127.0.0.1:{}", self.fixture_port)
        {
            Ok(NormalizedOrigin(s.into()))
        } else {
            Err(InvalidUrl)
        }
    }
}
