//! Ephemeral local HTTP→SOCKS5 loopback bridge for Android WebView (ADR-0013).
//!
//! Android's `androidx.webkit.ProxyController` natively supports HTTP `CONNECT` proxies rather
//! than `socks5h://` remote DNS. `ProxyBridge` binds a loopback-only listener (`127.0.0.1:0`),
//! accepts HTTP `CONNECT` (and plain HTTP) requests from WebView, and tunnels every connection
//! through [`TcpConnector`] (`socks5h://`, RFC 1928 `ATYP = 0x03`) so hostnames are resolved
//! strictly on the proxy side with zero local DNS leaks and no direct fallback.

use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

use crate::tcp::TcpConnector;
use crate::NetError;

const MAX_HEADER_BYTES: usize = 16 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// Running ephemeral loopback HTTP proxy forwarding to an upstream [`TcpConnector`].
#[derive(Debug)]
pub struct ProxyBridge {
    addr: SocketAddr,
    upstream: String,
    cancel: CancellationToken,
}

impl ProxyBridge {
    /// Binds `127.0.0.1:0` and spawns the accept loop on the current Tokio runtime.
    pub async fn start(upstream_proxy: &str) -> Result<Self, NetError> {
        let connector = TcpConnector::from_proxy(Some(upstream_proxy))?;
        let upstream = connector
            .proxy_url()
            .ok_or_else(|| NetError::Proxy("empty upstream proxy for ProxyBridge".into()))?
            .to_string();
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| NetError::Proxy(format!("loopback bridge bind failed: {e}")))?;
        let addr = listener
            .local_addr()
            .map_err(|e| NetError::Proxy(format!("loopback bridge local_addr failed: {e}")))?;
        let cancel = CancellationToken::new();
        let child_cancel = cancel.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = child_cancel.cancelled() => break,
                    accepted = listener.accept() => {
                        let Ok((client, _peer)) = accepted else { continue; };
                        let conn = connector.clone();
                        tokio::spawn(async move {
                            let _ = handle_client(client, conn).await;
                        });
                    }
                }
            }
        });

        Ok(Self {
            addr,
            upstream,
            cancel,
        })
    }

    /// Loopback HTTP proxy URL suitable for `ProxyConfig.Builder().addProxyRule(...)`.
    pub fn http_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.addr.port())
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Normalized upstream proxy URL (`socks5h://...` or `http://...`).
    pub fn upstream(&self) -> &str {
        &self.upstream
    }

    /// Stops accepting new connections on the loopback listener.
    pub fn shutdown(&self) {
        self.cancel.cancel();
    }
}

impl Drop for ProxyBridge {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

async fn handle_client(mut client: TcpStream, connector: TcpConnector) -> Result<(), NetError> {
    let raw = match tokio::time::timeout(HANDSHAKE_TIMEOUT, read_http_head(&mut client)).await {
        Ok(Ok(buf)) => buf,
        Ok(Err(_)) | Err(_) => {
            let _ = write_status(&mut client, "400 Bad Request").await;
            return Ok(());
        }
    };
    let head_end = find_head_end(&raw).unwrap_or(raw.len());
    let head_str = String::from_utf8_lossy(&raw[..head_end]);
    let leftover = &raw[head_end..];

    let mut lines = head_str.split("\r\n");
    let first_line = lines.next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("HTTP/1.1");

    if method.eq_ignore_ascii_case("CONNECT") {
        let Some((host, port)) = parse_authority(target, 443) else {
            let _ = write_status(&mut client, "400 Bad Request").await;
            return Ok(());
        };
        let Ok(mut upstream) = connector.dial_proxy(&host, port, HANDSHAKE_TIMEOUT).await else {
            let _ = write_status(&mut client, "502 Bad Gateway").await;
            return Ok(());
        };
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        if !leftover.is_empty() {
            upstream.write_all(leftover).await?;
        }
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        return Ok(());
    }

    // Plain HTTP proxy request: `GET http://host[:port]/path?q HTTP/1.1`
    let Ok(parsed_url) = url::Url::parse(target) else {
        let _ = write_status(&mut client, "400 Bad Request").await;
        return Ok(());
    };
    let Some(host) = parsed_url.host_str() else {
        let _ = write_status(&mut client, "400 Bad Request").await;
        return Ok(());
    };
    let port = parsed_url.port_or_known_default().unwrap_or(80);
    let Ok(mut upstream) = connector
        .dial_proxy(host.trim_matches(['[', ']']), port, HANDSHAKE_TIMEOUT)
        .await
    else {
        let _ = write_status(&mut client, "502 Bad Gateway").await;
        return Ok(());
    };

    let mut origin_path = parsed_url.path().to_string();
    if let Some(q) = parsed_url.query() {
        origin_path.push('?');
        origin_path.push_str(q);
    }
    let mut rewritten = format!("{method} {origin_path} {version}\r\n");
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("proxy-connection:") || lower.starts_with("proxy-authorization:") {
            continue;
        }
        rewritten.push_str(line);
        rewritten.push_str("\r\n");
    }
    rewritten.push_str("\r\n");
    upstream.write_all(rewritten.as_bytes()).await?;
    if !leftover.is_empty() {
        upstream.write_all(leftover).await?;
    }
    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    Ok(())
}

async fn read_http_head(s: &mut TcpStream) -> Result<Vec<u8>, NetError> {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 1024];
    loop {
        let n = s.read(&mut chunk).await?;
        if n == 0 {
            return Err(NetError::Proxy("EOF before end of HTTP headers".into()));
        }
        buf.extend_from_slice(&chunk[..n]);
        if find_head_end(&buf).is_some() {
            return Ok(buf);
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err(NetError::Proxy("HTTP proxy header exceeds limit".into()));
        }
    }
}

fn find_head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

async fn write_status(s: &mut TcpStream, status: &str) -> std::io::Result<()> {
    let msg = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    s.write_all(msg.as_bytes()).await
}

fn parse_authority(target: &str, default_port: u16) -> Option<(String, u16)> {
    let t = target.trim();
    if t.is_empty() || t.bytes().any(|b| b == b'\r' || b == b'\n' || b == b' ') {
        return None;
    }
    if let Some(rest) = t.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        if host.is_empty() {
            return None;
        }
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>().ok()?
        } else if after.is_empty() {
            default_port
        } else {
            return None;
        };
        return Some((host.to_string(), port));
    }
    if let Some((host, p)) = t.rsplit_once(':') {
        if host.is_empty() {
            return None;
        }
        let port = p.parse::<u16>().ok()?;
        Some((host.to_string(), port))
    } else {
        Some((t.to_string(), default_port))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn spawn_mock_socks5_echo() -> (u16, tokio::sync::oneshot::Receiver<(u8, String, u16)>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut greeting = [0u8; 3];
            s.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            s.write_all(&[5, 0]).await.unwrap();

            let mut hdr = [0u8; 4];
            s.read_exact(&mut hdr).await.unwrap();
            let atyp = hdr[3];
            assert_eq!(atyp, 3, "bridge must forward domain with ATYP=0x03");
            let mut len = [0u8; 1];
            s.read_exact(&mut len).await.unwrap();
            let mut domain = vec![0u8; len[0] as usize];
            s.read_exact(&mut domain).await.unwrap();
            let mut port_bytes = [0u8; 2];
            s.read_exact(&mut port_bytes).await.unwrap();
            let target_port = u16::from_be_bytes(port_bytes);
            let _ = tx.send((atyp, String::from_utf8(domain).unwrap(), target_port));

            s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();

            // Echo payload back to verify bidirectional tunnel
            let mut buf = [0u8; 64];
            if let Ok(n) = s.read(&mut buf).await {
                if n > 0 {
                    let _ = s.write_all(&buf[..n]).await;
                }
            }
        });
        (port, rx)
    }

    #[tokio::test]
    async fn connect_tunnel_forwards_via_socks5h_atyp_domain() {
        let (socks_port, rx) = spawn_mock_socks5_echo().await;
        let bridge = ProxyBridge::start(&format!("socks5://127.0.0.1:{socks_port}"))
            .await
            .unwrap();
        assert!(bridge.http_url().starts_with("http://127.0.0.1:"));
        assert!(bridge.upstream().starts_with("socks5h://"));

        let mut client = TcpStream::connect(bridge.addr()).await.unwrap();
        client
            .write_all(b"CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\r\n")
            .await
            .unwrap();
        let mut resp = [0u8; 64];
        let n = client.read(&mut resp).await.unwrap();
        assert!(
            std::str::from_utf8(&resp[..n])
                .unwrap()
                .starts_with("HTTP/1.1 200"),
            "unexpected CONNECT reply"
        );

        client.write_all(b"ping-through-bridge").await.unwrap();
        let mut echoed = [0u8; 64];
        let m = client.read(&mut echoed).await.unwrap();
        assert_eq!(&echoed[..m], b"ping-through-bridge");

        let (atyp, host, port) = rx.await.unwrap();
        assert_eq!(atyp, 3);
        assert_eq!(host, "example.test");
        assert_eq!(port, 443);

        bridge.shutdown();
    }

    #[tokio::test]
    async fn plain_http_request_forwards_via_socks5h() {
        let (socks_port, rx) = spawn_mock_socks5_echo().await;
        let bridge = ProxyBridge::start(&format!("socks5h://127.0.0.1:{socks_port}"))
            .await
            .unwrap();

        let mut client = TcpStream::connect(bridge.addr()).await.unwrap();
        client
            .write_all(
                b"GET http://example.test:8080/check?x=1 HTTP/1.1\r\nHost: example.test:8080\r\nProxy-Connection: keep-alive\r\n\r\n",
            )
            .await
            .unwrap();
        let mut echoed = [0u8; 128];
        let n = client.read(&mut echoed).await.unwrap();
        let text = std::str::from_utf8(&echoed[..n]).unwrap();
        assert!(text.starts_with("GET /check?x=1 HTTP/1.1\r\n"), "{text}");
        assert!(!text.contains("Proxy-Connection"), "{text}");

        let (atyp, host, port) = rx.await.unwrap();
        assert_eq!(atyp, 3);
        assert_eq!(host, "example.test");
        assert_eq!(port, 8080);

        bridge.shutdown();
    }

    #[tokio::test]
    async fn invalid_connect_target_returns_400() {
        let bridge = ProxyBridge::start("socks5h://127.0.0.1:9").await.unwrap();
        let mut client = TcpStream::connect(bridge.addr()).await.unwrap();
        client
            .write_all(b"CONNECT :badport HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        let mut resp = [0u8; 64];
        let n = client.read(&mut resp).await.unwrap();
        assert!(std::str::from_utf8(&resp[..n])
            .unwrap()
            .starts_with("HTTP/1.1 400"));
        bridge.shutdown();
    }
}
