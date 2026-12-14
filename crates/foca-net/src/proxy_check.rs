//! Explicit user-configured proxy health & exit-IP classification (`SOCKS5`/`HTTP`/`v2rayNG`/`Orbot`).
//!
//! Never discovers or scrapes public proxies (ADR-0012); only tests the local or user-supplied proxy
//! endpoint against `ip_echo` / `ip_geo` and classifies the exit ASN/organization type.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use foca_core::Scope;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::rustls::pki_types::ServerName;

use crate::client::{Access, NetClient, NetConfig, NetRequest};
use crate::dns::doh::{resolver as dns_resolver, DnsMode};
use crate::dns::{DnsConfig, RType};
use crate::proxy_bridge::ProxyBridge;
use crate::sink::{MemorySink, NullSink};
use crate::tcp::{tls_connector, TcpConnector};

/// Result of checking a user proxy (or direct exit).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyCheckResult {
    pub ok: bool,
    pub latency_ms: u64,
    pub out_ip: Option<String>,
    pub country: Option<String>,
    pub org: String,
    pub ip_kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Classifies an exit IP organization / Tor exit flag into `"tor"`, `"datacenter"`,
/// `"vpn"`, `"residential"`, or `"unknown"`.
pub fn classify_ip_kind(org: Option<&str>, is_tor: bool) -> &'static str {
    let low = org.unwrap_or("").trim().to_ascii_lowercase();
    if is_tor || low.contains("tor exit") || low.contains("the tor project") {
        return "tor";
    }
    if low.is_empty() {
        return "unknown";
    }
    const DATACENTER: &[&str] = &[
        "amazon",
        "aws",
        "google cloud",
        "microsoft",
        "azure",
        "digitalocean",
        "hetzner",
        "ovh",
        "linode",
        "akamai",
        "vultr",
        "choopa",
        "contabo",
        "oracle cloud",
        "leaseweb",
        "cloudflare",
        "m247",
        "datacamp",
        "scaleway",
        "upcloud",
        "fly.io",
        "alicloud",
        "alibaba",
        "tencent",
        "hostinger",
        "ionos",
        "serverius",
    ];
    if DATACENTER.iter().any(|k| low.contains(k)) {
        return "datacenter";
    }
    const VPN: &[&str] = &[
        "mullvad",
        "nordvpn",
        "proton",
        "expressvpn",
        "surfshark",
        "private internet access",
        "cyberghost",
        "windscribe",
        "ivpn",
        "wireguard",
    ];
    if VPN.iter().any(|k| low.contains(k)) {
        return "vpn";
    }
    const RESIDENTIAL: &[&str] = &[
        "telecom",
        "telekom",
        "comcast",
        "verizon",
        "at&t",
        "vodafone",
        "orange",
        "kyivstar",
        "ukrtelecom",
        "lifecell",
        "triolan",
        "volia",
        "deutsche telekom",
        "virgin media",
        "rogers",
        "telstra",
        "isp",
        "broadband",
        "mobile",
        "cable",
        "fiber",
    ];
    if RESIDENTIAL.iter().any(|k| low.contains(k)) {
        return "residential";
    }
    "unknown"
}

/// Checks connectivity, latency, exit IP, country, and organization kind through `proxy_url`.
/// When `proxy_url` is `None`, checks direct connectivity. Uses `retries: 0` so dead proxies
/// fail immediately without falling back to direct connections.
pub async fn check_proxy(
    proxy_url: Option<&str>,
    ip_echo: &str,
    ip_geo: &str,
    timeout: Duration,
) -> ProxyCheckResult {
    let proxy = proxy_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let cfg = NetConfig {
        proxy,
        connect_timeout: timeout,
        read_timeout: timeout,
        timeout: Some(timeout.saturating_mul(2)),
        retries: 0,
        global_rps: None,
        source_rps: Default::default(),
        ..Default::default()
    };
    let client = match NetClient::new(cfg, Scope::default(), Arc::new(NullSink)) {
        Ok(c) => c,
        Err(e) => {
            return ProxyCheckResult {
                ok: false,
                ip_kind: "unknown".into(),
                error: Some(e.to_string()),
                ..Default::default()
            };
        }
    };

    let t0 = Instant::now();
    let echo_req = match NetRequest::get(ip_echo, "proxy_check", Access::Passive) {
        Ok(r) => r,
        Err(e) => {
            return ProxyCheckResult {
                ok: false,
                ip_kind: "unknown".into(),
                error: Some(e.to_string()),
                ..Default::default()
            };
        }
    };
    let echo: Value = match client.get_json(echo_req).await {
        Ok(v) => v,
        Err(e) => {
            return ProxyCheckResult {
                ok: false,
                latency_ms: t0.elapsed().as_millis() as u64,
                ip_kind: "unknown".into(),
                error: Some(e.to_string()),
                ..Default::default()
            };
        }
    };
    let latency_ms = t0.elapsed().as_millis() as u64;
    let Some(ip_raw) = echo["ip"].as_str().map(str::trim).filter(|s| !s.is_empty()) else {
        return ProxyCheckResult {
            ok: false,
            latency_ms,
            ip_kind: "unknown".into(),
            error: Some("missing ip in response".into()),
            ..Default::default()
        };
    };
    let Ok(ip_addr) = ip_raw.parse::<std::net::IpAddr>() else {
        return ProxyCheckResult {
            ok: false,
            latency_ms,
            ip_kind: "unknown".into(),
            error: Some("invalid ip in response".into()),
            ..Default::default()
        };
    };
    let ip = ip_addr.to_string();

    let geo: Option<Value> = if !ip_geo.trim().is_empty() {
        let u = ip_geo.replace("{ip}", &ip);
        match NetRequest::get(&u, "proxy_check", Access::Passive) {
            Ok(req) => client.get_json(req).await.ok(),
            Err(_) => None,
        }
    } else {
        None
    };

    let country = geo.as_ref().and_then(|g| {
        g.get("country")
            .or_else(|| g.get("country_name"))
            .and_then(Value::as_str)
            .map(String::from)
    });
    let org = geo
        .as_ref()
        .and_then(|g| {
            g.get("org")
                .or_else(|| g.get("isp"))
                .or_else(|| g.get("asn_org"))
                .or_else(|| g.get("as"))
                .and_then(Value::as_str)
        })
        .unwrap_or("")
        .to_string();
    let is_tor = geo
        .as_ref()
        .and_then(|g| g.get("tor").and_then(Value::as_bool))
        .unwrap_or(false);
    let ip_kind = classify_ip_kind((!org.is_empty()).then_some(org.as_str()), is_tor).to_string();

    ProxyCheckResult {
        ok: true,
        latency_ms,
        out_ip: Some(ip),
        country,
        org,
        ip_kind,
        error: None,
    }
}

/// Diagnostic result for a single egress channel (HTTP, Raw TCP, DNS, or WebView).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelCheck {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_ip: Option<String>,
    pub latency_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// 4-channel Exit-IP and DNS-leak diagnostic report (ADR-0013).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeakDiagnostics {
    pub ok: bool,
    pub http: ChannelCheck,
    pub raw_tcp: ChannelCheck,
    pub dns: ChannelCheck,
    pub webview: ChannelCheck,
    pub route_mismatch: bool,
    pub dns_leak: bool,
    #[serde(default)]
    pub warnings: Vec<String>,
}

async fn raw_tcp_echo(proxy_url: Option<&str>, ip_echo: &str, timeout: Duration) -> ChannelCheck {
    let t0 = Instant::now();
    let Ok(parsed) = url::Url::parse(ip_echo) else {
        return ChannelCheck {
            error: Some("invalid ip_echo url".into()),
            ..Default::default()
        };
    };
    let Some(host) = parsed
        .host_str()
        .map(|h| h.trim_matches(['[', ']']).to_string())
    else {
        return ChannelCheck {
            error: Some("missing host in ip_echo".into()),
            ..Default::default()
        };
    };
    let is_tls = parsed.scheme().eq_ignore_ascii_case("https");
    let port = parsed
        .port_or_known_default()
        .unwrap_or(if is_tls { 443 } else { 80 });
    let mut path = parsed.path().to_string();
    if path.is_empty() {
        path.push('/');
    }
    if let Some(q) = parsed.query() {
        path.push('?');
        path.push_str(q);
    }

    let connector = match TcpConnector::from_proxy(proxy_url) {
        Ok(c) => c,
        Err(e) => {
            return ChannelCheck {
                error: Some(e.to_string()),
                ..Default::default()
            };
        }
    };

    let stream = if connector.has_proxy() {
        match connector.dial_proxy(&host, port, timeout).await {
            Ok(s) => s,
            Err(e) => {
                return ChannelCheck {
                    latency_ms: t0.elapsed().as_millis() as u64,
                    error: Some(e.to_string()),
                    ..Default::default()
                };
            }
        }
    } else {
        let ips: Vec<IpAddr> = match host.parse::<IpAddr>() {
            Ok(ip) => vec![ip],
            Err(_) => match tokio::net::lookup_host((host.as_str(), port)).await {
                Ok(addrs) => addrs.map(|a| a.ip()).collect(),
                Err(e) => {
                    return ChannelCheck {
                        latency_ms: t0.elapsed().as_millis() as u64,
                        error: Some(e.to_string()),
                        ..Default::default()
                    };
                }
            },
        };
        match connector.dial(&host, &ips, port, timeout).await {
            Ok((s, _)) => s,
            Err(e) => {
                return ChannelCheck {
                    latency_ms: t0.elapsed().as_millis() as u64,
                    error: Some(e.to_string()),
                    ..Default::default()
                };
            }
        }
    };

    let req_bytes = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    );
    let mut resp_buf = Vec::new();
    let io_res: Result<(), String> = async {
        if is_tls {
            let Some(tls) = tls_connector() else {
                return Err("tls connector unavailable".into());
            };
            let sni = match host.parse::<IpAddr>() {
                Ok(ip) => ServerName::IpAddress(ip.into()),
                Err(_) => ServerName::try_from(host.clone()).map_err(|e| e.to_string())?,
            };
            let mut tls_stream = tokio::time::timeout(timeout, tls.connect(sni, stream))
                .await
                .map_err(|_| "tls timeout".to_string())?
                .map_err(|e| e.to_string())?;
            tokio::time::timeout(timeout, tls_stream.write_all(req_bytes.as_bytes()))
                .await
                .map_err(|_| "write timeout".to_string())?
                .map_err(|e| e.to_string())?;
            let _ = tokio::time::timeout(timeout, tls_stream.read_to_end(&mut resp_buf)).await;
        } else {
            let mut stream = stream;
            tokio::time::timeout(timeout, stream.write_all(req_bytes.as_bytes()))
                .await
                .map_err(|_| "write timeout".to_string())?
                .map_err(|e| e.to_string())?;
            let _ = tokio::time::timeout(timeout, stream.read_to_end(&mut resp_buf)).await;
        }
        Ok(())
    }
    .await;

    let latency_ms = t0.elapsed().as_millis() as u64;
    if let Err(e) = io_res {
        return ChannelCheck {
            latency_ms,
            error: Some(e),
            ..Default::default()
        };
    }

    let body = resp_buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| &resp_buf[p + 4..])
        .unwrap_or(&resp_buf);
    let body_str = String::from_utf8_lossy(body);
    let json_start = body_str.find('{').unwrap_or(0);
    let json_end = body_str.rfind('}').map(|i| i + 1).unwrap_or(body_str.len());
    let parsed_ip = serde_json::from_str::<Value>(&body_str[json_start..json_end])
        .ok()
        .and_then(|v| v["ip"].as_str().map(str::trim).map(str::to_string))
        .and_then(|s| s.parse::<IpAddr>().ok())
        .map(|ip| ip.to_string());

    match parsed_ip {
        Some(ip) => ChannelCheck {
            ok: true,
            exit_ip: Some(ip),
            latency_ms,
            detail: Some(if connector.has_proxy() {
                "tcp_via_socks5h".into()
            } else {
                "tcp_direct".into()
            }),
            error: None,
        },
        None => ChannelCheck {
            ok: false,
            exit_ip: None,
            latency_ms,
            detail: None,
            error: Some("missing ip in raw tcp response".into()),
        },
    }
}

async fn dns_channel_check(
    proxy_url: Option<&str>,
    ip_echo: &str,
    timeout: Duration,
) -> (ChannelCheck, bool) {
    let t0 = Instant::now();
    let host = url::Url::parse(ip_echo)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.trim_matches(['[', ']']).to_string()))
        .unwrap_or_else(|| "cloudflare-dns.com".into());
    if host.parse::<IpAddr>().is_ok() {
        return (
            ChannelCheck {
                ok: true,
                exit_ip: Some(host),
                latency_ms: t0.elapsed().as_millis() as u64,
                detail: Some(if proxy_url.is_some() {
                    "literal_no_dns_leak".into()
                } else {
                    "literal".into()
                }),
                error: None,
            },
            false,
        );
    }
    let sink = Arc::new(MemorySink::new());
    let cfg = NetConfig {
        proxy: proxy_url.map(str::to_string),
        connect_timeout: timeout,
        read_timeout: timeout,
        timeout: Some(timeout),
        retries: 0,
        global_rps: None,
        source_rps: Default::default(),
        ..Default::default()
    };
    let Ok(client) = NetClient::new(cfg, Scope::default(), sink.clone()) else {
        return (
            ChannelCheck {
                error: Some("dns client init failed".into()),
                ..Default::default()
            },
            false,
        );
    };
    let use_doh = DnsMode::Auto.use_doh(&client);
    let dns_cfg = DnsConfig {
        timeout,
        ..Default::default()
    };
    let Ok(r) = dns_resolver(DnsMode::Auto, &dns_cfg, &client) else {
        return (
            ChannelCheck {
                error: Some("dns resolver init failed".into()),
                ..Default::default()
            },
            false,
        );
    };
    match r.lookup(&host, RType::A).await {
        Ok(ans) => {
            let ips = ans.values(RType::A);
            let recs = sink.records();
            let leaked = client.has_proxy() && recs.iter().any(|rec| rec.method == "DNS");
            (
                ChannelCheck {
                    ok: !ips.is_empty() && !leaked,
                    exit_ip: ips.into_iter().next(),
                    latency_ms: t0.elapsed().as_millis() as u64,
                    detail: Some(if use_doh {
                        "doh_via_proxy".into()
                    } else {
                        "system_dns".into()
                    }),
                    error: if leaked {
                        Some("local_dns_leak".into())
                    } else {
                        None
                    },
                },
                leaked,
            )
        }
        Err(e) => (
            ChannelCheck {
                ok: false,
                exit_ip: None,
                latency_ms: t0.elapsed().as_millis() as u64,
                detail: Some(if use_doh {
                    "doh_via_proxy".into()
                } else {
                    "system_dns".into()
                }),
                error: Some(e.to_string()),
            },
            false,
        ),
    }
}

async fn webview_channel_check(
    proxy_url: Option<&str>,
    ip_echo: &str,
    timeout: Duration,
) -> ChannelCheck {
    let Some(raw) = proxy_url.map(str::trim).filter(|s| !s.is_empty()) else {
        let direct = check_proxy(None, ip_echo, "", timeout).await;
        return ChannelCheck {
            ok: direct.ok,
            exit_ip: direct.out_ip,
            latency_ms: direct.latency_ms,
            detail: Some("webview_direct".into()),
            error: direct.error,
        };
    };
    let lower = raw.to_ascii_lowercase();
    if lower.starts_with("socks5://") || lower.starts_with("socks5h://") {
        let Ok(bridge) = ProxyBridge::start(raw).await else {
            return ChannelCheck {
                error: Some("proxy_bridge_start_failed".into()),
                ..Default::default()
            };
        };
        let bridge_url = bridge.http_url();
        let res = check_proxy(Some(&bridge_url), ip_echo, "", timeout).await;
        bridge.shutdown();
        ChannelCheck {
            ok: res.ok,
            exit_ip: res.out_ip,
            latency_ms: res.latency_ms,
            detail: Some("webview_http_bridge".into()),
            error: res.error,
        }
    } else {
        let res = check_proxy(Some(raw), ip_echo, "", timeout).await;
        ChannelCheck {
            ok: res.ok,
            exit_ip: res.out_ip,
            latency_ms: res.latency_ms,
            detail: Some("webview_http_proxy".into()),
            error: res.error,
        }
    }
}

/// Runs 4-channel Exit-IP and DNS-leak diagnostics across HTTP, Raw TCP (`TcpConnector`),
/// DNS (`DohDns` / `HickoryDns`), and WebView (`ProxyBridge` loopback HTTP→SOCKS5 bridge).
pub async fn check_leak_diagnostics(
    proxy_url: Option<&str>,
    ip_echo: &str,
    timeout: Duration,
    webview_override: Option<ChannelCheck>,
) -> LeakDiagnostics {
    let cleaned = proxy_url.map(str::trim).filter(|s| !s.is_empty());
    let http_res = check_proxy(cleaned, ip_echo, "", timeout).await;
    let http = ChannelCheck {
        ok: http_res.ok,
        exit_ip: http_res.out_ip,
        latency_ms: http_res.latency_ms,
        detail: Some(if cleaned.is_some() {
            "http_via_proxy".into()
        } else {
            "http_direct".into()
        }),
        error: http_res.error,
    };
    let raw_tcp = raw_tcp_echo(cleaned, ip_echo, timeout).await;
    let (dns, dns_leak) = dns_channel_check(cleaned, ip_echo, timeout).await;
    let webview = match webview_override {
        Some(ov) => ov,
        None => webview_channel_check(cleaned, ip_echo, timeout).await,
    };

    let mut observed: Vec<&str> = Vec::new();
    for ch in [&http, &raw_tcp, &webview] {
        if let Some(ip) = ch.exit_ip.as_deref() {
            if !observed.contains(&ip) {
                observed.push(ip);
            }
        }
    }
    let route_mismatch = observed.len() > 1;
    let mut warnings = Vec::new();
    if route_mismatch {
        warnings.push("route_mismatch".into());
    }
    if dns_leak {
        warnings.push("dns_leak".into());
    }
    let ok = http.ok && raw_tcp.ok && dns.ok && webview.ok && !route_mismatch && !dns_leak;
    LeakDiagnostics {
        ok,
        http,
        raw_tcp,
        dns,
        webview,
        route_mismatch,
        dns_leak,
        warnings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testserver::{TestResponse, TestServer};

    #[test]
    fn ip_kind_classification() {
        assert_eq!(classify_ip_kind(None, true), "tor");
        assert_eq!(classify_ip_kind(Some("Tor Exit Nodes LLC"), false), "tor");
        assert_eq!(
            classify_ip_kind(Some("AS24940 Hetzner Online GmbH"), false),
            "datacenter"
        );
        assert_eq!(
            classify_ip_kind(Some("Amazon.com, Inc."), false),
            "datacenter"
        );
        assert_eq!(classify_ip_kind(Some("Mullvad VPN AB"), false), "vpn");
        assert_eq!(
            classify_ip_kind(Some("Kyivstar PJSC Mobile"), false),
            "residential"
        );
        assert_eq!(classify_ip_kind(Some("Some Unknown ASN"), false), "unknown");
        assert_eq!(classify_ip_kind(None, false), "unknown");
    }

    #[tokio::test]
    async fn check_proxy_parses_echo_and_geo_and_fails_on_dead_proxy() {
        let srv = TestServer::start(|req| match req.path() {
            "/ip" => TestResponse::ok(br#"{"ip":"203.0.113.42"}"#.to_vec())
                .header("content-type", "application/json"),
            "/geo/203.0.113.42" => {
                TestResponse::ok(br#"{"country":"DE","org":"Hetzner Online GmbH"}"#.to_vec())
                    .header("content-type", "application/json")
            }
            _ => TestResponse::status(404),
        })
        .await;

        let echo = format!("{}/ip", srv.url());
        let geo = format!("{}/geo/{{ip}}", srv.url());
        let ok = check_proxy(None, &echo, &geo, Duration::from_secs(2)).await;
        assert!(ok.ok, "{ok:?}");
        assert_eq!(ok.out_ip.as_deref(), Some("203.0.113.42"));
        assert_eq!(ok.country.as_deref(), Some("DE"));
        assert_eq!(ok.org, "Hetzner Online GmbH");
        assert_eq!(ok.ip_kind, "datacenter");

        // Dead proxy port must error without bypassing to TestServer
        let dead = check_proxy(
            Some("socks5h://127.0.0.1:9"),
            &echo,
            &geo,
            Duration::from_millis(600),
        )
        .await;
        assert!(!dead.ok, "{dead:?}");
        assert!(dead.error.is_some());
        assert_eq!(srv.requests().len(), 2);
    }

    #[tokio::test]
    async fn leak_diagnostics_detects_matching_and_mismatched_routes() {
        let srv = TestServer::start(|req| match req.path() {
            "/ip" => TestResponse::ok(br#"{"ip":"198.51.100.10"}"#.to_vec())
                .header("content-type", "application/json"),
            _ => TestResponse::status(404),
        })
        .await;
        let echo = format!("{}/ip", srv.url());

        let clean = check_leak_diagnostics(None, &echo, Duration::from_secs(2), None).await;
        assert!(clean.ok, "{clean:?}");
        assert!(!clean.route_mismatch);
        assert!(!clean.dns_leak);
        assert_eq!(clean.http.exit_ip.as_deref(), Some("198.51.100.10"));
        assert_eq!(clean.raw_tcp.exit_ip.as_deref(), Some("198.51.100.10"));
        assert_eq!(clean.webview.exit_ip.as_deref(), Some("198.51.100.10"));

        // Mismatched WebView exit IP must trigger route_mismatch warning
        let mismatch = check_leak_diagnostics(
            None,
            &echo,
            Duration::from_secs(2),
            Some(ChannelCheck {
                ok: true,
                exit_ip: Some("203.0.113.99".into()),
                latency_ms: 12,
                detail: Some("webview_override".into()),
                error: None,
            }),
        )
        .await;
        assert!(!mismatch.ok);
        assert!(mismatch.route_mismatch);
        assert!(mismatch.warnings.iter().any(|w| w == "route_mismatch"));

        // Dead proxy fails closed across all channels
        let dead = check_leak_diagnostics(
            Some("socks5h://127.0.0.1:9"),
            &echo,
            Duration::from_millis(400),
            None,
        )
        .await;
        assert!(!dead.ok);
        assert!(!dead.http.ok);
        assert!(!dead.raw_tcp.ok);
        assert!(!dead.webview.ok);
    }
}
