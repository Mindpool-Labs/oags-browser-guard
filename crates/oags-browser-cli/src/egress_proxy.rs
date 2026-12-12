//! HTTPS paths are checked at Fetch.requestPaused. CONNECT exposes only
//! the authority. The v1 core has no policy representation for cleartext HTTP.
use oags_browser_core::{
    tools::DenyReason::{self, InvalidRequest, UrlDenied},
    url_guard::*,
};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{lookup_host, TcpListener, TcpStream},
    sync::Semaphore,
    time::timeout,
};
use url::Url;

#[derive(Default)]
pub struct Policy {
    pub origins: Vec<NormalizedOrigin>,
    pub extra: Vec<NormalizedOrigin>,
    pub paths: Vec<String>,
    pub cidrs: Vec<PrivateCidr>,
    #[cfg(test)]
    pub fixture: Option<SocketAddr>,
}
impl Policy {
    pub fn pin(
        &self,
        addresses: impl Iterator<Item = SocketAddr>,
    ) -> Result<SocketAddr, DenyReason> {
        let mut first = None;
        for address in addresses {
            let ip = address.ip().to_canonical();
            if !ip_allowed(ip, &self.cidrs) {
                return Err(UrlDenied);
            }
            first.get_or_insert(SocketAddr::new(ip, address.port()));
        }
        first.ok_or(UrlDenied)
    }
    async fn destination(&self, target: &str, proxy_port: u16) -> Result<SocketAddr, DenyReason> {
        #[cfg(test)]
        if let Some(addr) = self.fixture {
            if addr.ip() == std::net::Ipv4Addr::LOCALHOST
                && addr.port() != 0
                && addr.port() != proxy_port
                && target == addr.to_string()
            {
                return Ok(addr);
            }
        }
        let _ = proxy_port;
        let (host, port) = target.rsplit_once(':').ok_or(UrlDenied)?;
        let number = port.parse::<u16>().map_err(|_| UrlDenied)?;
        if number == 0
            || number.to_string() != port
            || host.contains(['/', '?', '#', '@', '\\', '%'])
        {
            return Err(UrlDenied);
        }
        let raw = format!("https://{target}");
        check_subresource(&raw, &self.origins, &self.extra).map_err(|_| UrlDenied)?;
        let url = Url::parse(&raw).map_err(|_| UrlDenied)?;
        let canonical = url.host_str().ok_or(UrlDenied)?;
        if !canonical.eq_ignore_ascii_case(host) || url.port_or_known_default() != Some(number) {
            return Err(UrlDenied);
        }
        let addresses = lookup_host((canonical.trim_matches(['[', ']']), number))
            .await
            .map_err(|_| UrlDenied)?;
        self.pin(addresses)
    }

    async fn open(
        &self,
        client: &mut TcpStream,
        port: u16,
        expected: &[u8],
    ) -> Result<Option<TcpStream>, DenyReason> {
        let mut buf = [0; 16384];
        let mut used = 0;
        let end = loop {
            let n = client
                .read(&mut buf[used..])
                .await
                .map_err(|_| InvalidRequest)?;
            if n == 0 {
                return Err(InvalidRequest);
            }
            let start = used.saturating_sub(3);
            used += n;
            if let Some(i) = buf[start..used].windows(4).position(|w| w == b"\r\n\r\n") {
                break start + i + 4;
            }
        };
        let mut headers = [httparse::EMPTY_HEADER; 64];
        let mut req = httparse::Request::new(&mut headers);
        if !req
            .parse(&buf[..end])
            .map_err(|_| InvalidRequest)?
            .is_complete()
        {
            return Err(InvalidRequest);
        }
        let mut auth = req
            .headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case("Proxy-Authorization"));
        if !auth.next().is_some_and(|h| equal_header(h.value, expected)) || auth.next().is_some() {
            client.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"oags-browser-guard\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.map_err(|_|InvalidRequest)?;
            return Ok(None);
        }
        if req.method != Some("CONNECT")
            || req.headers.iter().any(|h| {
                ["content-length", "transfer-encoding", "upgrade"]
                    .iter()
                    .any(|k| h.name.eq_ignore_ascii_case(k))
            })
        {
            return Err(InvalidRequest);
        }
        let addr = self
            .destination(req.path.ok_or(InvalidRequest)?, port)
            .await?;
        let mut upstream = TcpStream::connect(addr).await.map_err(|_| UrlDenied)?;
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .map_err(|_| InvalidRequest)?;
        upstream
            .write_all(&buf[end..used])
            .await
            .map_err(|_| InvalidRequest)?;
        Ok(Some(upstream))
    }
}

// The encoded credential length is public. Accumulate every byte difference
// behind an optimization barrier so the loop cannot become an early-exit memcmp.
fn equal_header(actual: &[u8], expected: &[u8]) -> bool {
    actual.len() == expected.len()
        && actual
            .iter()
            .zip(expected)
            .fold(0u8, |diff, (a, b)| std::hint::black_box(diff | (a ^ b)))
            == 0
}
fn authorization(password: &str) -> String {
    format!(
        "Basic {}",
        oags_browser_core::wire::encode(format!("guard:{password}").as_bytes())
    )
}
const IDLE: Duration = Duration::from_secs(120);
async fn relay(mut client: TcpStream, mut upstream: TcpStream) -> std::io::Result<()> {
    let (mut cr, mut cw) = client.split();
    let (mut ur, mut uw) = upstream.split();
    let (activity, mut ticks) = tokio::sync::watch::channel(());
    async fn pump(
        mut reader: impl tokio::io::AsyncRead + Unpin,
        mut writer: impl tokio::io::AsyncWrite + Unpin,
        activity: &tokio::sync::watch::Sender<()>,
    ) -> std::io::Result<()> {
        let mut buf = [0; 8192];
        loop {
            let n = reader.read(&mut buf).await?;
            if n == 0 {
                return writer.shutdown().await;
            }
            writer.write_all(&buf[..n]).await?;
            activity.send_replace(());
        }
    }
    let transfer = async {
        tokio::try_join!(
            pump((&mut cr).take(16 << 20), &mut uw, &activity),
            pump((&mut ur).take(64 << 20), &mut cw, &activity)
        )?;
        Ok(())
    };
    tokio::select! {
        r=transfer=>r,
        _=async {while let Ok(Ok(()))=timeout(IDLE,ticks.changed()).await {}}=>Err(std::io::ErrorKind::TimedOut.into())
    }
}
pub async fn start(policy: Policy) -> std::io::Result<(u16, String, tokio::task::JoinHandle<()>)> {
    let mut secret = [0u8; 32];
    getrandom::fill(&mut secret).map_err(|_| std::io::Error::other("RANDOM"))?;
    let password = oags_browser_core::wire::encode(&secret);
    let expected = Arc::new(authorization(&password));
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let port = listener.local_addr()?.port();
    let policy = Arc::new(policy);
    let slots = Arc::new(Semaphore::new(64));
    let task = tokio::spawn(async move {
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            while tasks.try_join_next().is_some() {}
            let Ok((mut client, _)) = listener.accept().await else {
                break;
            };
            let Ok(slot) = slots.clone().try_acquire_owned() else {
                continue;
            };
            let policy = policy.clone();
            let expected = expected.clone();
            tasks.spawn(async move {
                let _slot = slot;
                match timeout(
                    Duration::from_secs(10),
                    policy.open(&mut client, port, expected.as_bytes()),
                )
                .await
                {
                    Ok(Ok(Some(upstream))) => {
                        let _ = relay(client, upstream).await;
                    }
                    Ok(Ok(None)) => {}
                    _ => {
                        let _ = client
                            .write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                }
            });
        }
    });
    Ok((port, password, task))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn connect_authorities_use_production_policy() {
        let policy = Policy {
            origins: vec![
                NormalizedOrigin::parse("https://1.1.1.1").unwrap(),
                NormalizedOrigin::parse("https://127.0.0.1").unwrap(),
            ],
            extra: vec![NormalizedOrigin::parse("https://8.8.8.8:8443").unwrap()],
            ..Default::default()
        };
        for target in [
            "@1.1.1.1:443",
            "evil@1.1.1.1:443",
            "1.1.1.1:443/",
            "1.1.1.1/path:443",
            "1.1.1.1?x:443",
            "1.1.1.1#x:443",
            "1.1.1.1\\evil:443",
            "1.1.1.1:80",
            "1.1.1.1:0443",
            "1.1.1.1",
            "1.1.1.1:65536",
            "1.1.1.1:443:443",
            "0x01010101:443",
            "127.0.0.1:443",
            "[::1]:443",
            "[::ffff:127.0.0.1]:443",
            "169.254.169.254:443",
            "evil.example:443",
            "8.8.8.8:443",
        ] {
            assert_eq!(
                policy.destination(target, 1234).await,
                Err(UrlDenied),
                "{target}"
            );
        }
        for target in ["1.1.1.1:443", "8.8.8.8:8443"] {
            assert_eq!(
                policy.destination(target, 1234).await,
                Ok(target.parse().unwrap())
            );
        }
    }
    #[tokio::test]
    async fn fixture_requires_exact_session_authentication() {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let policy = Policy {
            fixture: Some(addr),
            ..Default::default()
        };
        assert_eq!(
            policy.destination(&addr.to_string(), addr.port()).await,
            Err(UrlDenied)
        );
        let (port, password, handle) = start(policy).await.unwrap();
        let header = format!("Proxy-Authorization: {}\r\n", authorization(&password));
        for auth in [
            String::new(),
            "Proxy-Authorization: Basic bad\r\n".into(),
            header.repeat(2),
        ] {
            let mut c = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            c.write_all(format!("CONNECT {addr} HTTP/1.1\r\n{auth}\r\n").as_bytes())
                .await
                .unwrap();
            let mut reply = String::new();
            c.read_to_string(&mut reply).await.unwrap();
            assert!(reply.starts_with("HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"oags-browser-guard\""));
        }
        assert!(timeout(Duration::from_millis(30), server.accept())
            .await
            .is_err());
        let mut tunnel = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        tunnel
            .write_all(format!("CONNECT {addr} HTTP/1.1\r\n{header}\r\ntest").as_bytes())
            .await
            .unwrap();
        let (mut peer, _) = timeout(Duration::from_secs(2), server.accept())
            .await
            .unwrap()
            .unwrap();
        let mut ok = [0; 39];
        tunnel.read_exact(&mut ok).await.unwrap();
        assert_eq!(&ok, b"HTTP/1.1 200 Connection Established\r\n\r\n");
        let mut payload = [0; 4];
        peer.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"test");
        handle.abort();
    }
}
