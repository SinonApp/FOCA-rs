//! CDN, WAF and cloud IP classification, plus a ranking heuristic for origin IPs hidden behind a
//! CDN.
//!
//! The range table (`data/cloud_ranges.txt.gz`, regenerated only by
//! `crates/foca-analysis/signatures/tools/update_cdncheck.py`) holds the CDN, WAF and cloud
//! prefixes of ProjectDiscovery cdncheck at a pinned commit (Cloudflare, AWS, Azure, Google
//! Cloud, Fastly, Akamai and others) merged with the earlier curated Hetzner and DigitalOcean
//! ranges, collapsed per provider. It is decompressed once on first use (about 16k prefixes, a
//! few hundred KiB in memory).
//!
//! Everything here is offline: classification by IP, ASN, CNAME and response headers is pure, and
//! [`collect_dns_candidates`] only uses [`DnsLookup`] (DNS queries are passive with respect to the
//! target). Confirming a candidate (a request to the IP with the site's `Host`) is active and
//! belongs to the TLS/HTTP probes, not to this module.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::net::IpAddr;
use std::sync::OnceLock;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::client::{Access, NetClient, NetRequest};
use crate::dns::{norm_name, DnsLookup, RType};

static RANGES_GZ: &[u8] = include_bytes!("../../data/cloud_ranges.txt.gz");

/// Kind of network a prefix belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RangeKind {
    /// CDN or reverse-proxy edge (also WAF): the address is not the origin.
    Cdn,
    /// Public cloud compute and services.
    Cloud,
    /// VPS / dedicated hosting.
    Hosting,
}

impl RangeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            RangeKind::Cdn => "cdn",
            RangeKind::Cloud => "cloud",
            RangeKind::Hosting => "hosting",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "cdn" => Some(RangeKind::Cdn),
            "cloud" => Some(RangeKind::Cloud),
            "hosting" => Some(RangeKind::Hosting),
            _ => None,
        }
    }
}

/// Classification of an IP address against the built-in table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpClass {
    /// Provider id: `cloudflare`, `aws`, `azure`, `gcp`, `fastly`, `akamai`, `hetzner`,
    /// `digitalocean`.
    pub provider: String,
    pub kind: RangeKind,
    /// The matching table prefix (`104.16.0.0/13`).
    pub prefix: String,
}

/// Display names of provider ids (proper nouns, not localized).
pub fn provider_name(id: &str) -> &str {
    match id {
        "cloudflare" => "Cloudflare",
        "aws" => "Amazon Web Services",
        "azure" => "Microsoft Azure",
        "gcp" => "Google Cloud",
        "fastly" => "Fastly",
        "akamai" => "Akamai",
        "hetzner" => "Hetzner",
        "digitalocean" => "DigitalOcean",
        "imperva" => "Imperva (Incapsula)",
        "sucuri" => "Sucuri",
        "ddos-guard" => "DDoS-Guard",
        "stackpath" => "StackPath",
        "edgio" => "Edgio",
        "bunny" => "bunny.net",
        "gcore" => "Gcore",
        "vercel" => "Vercel",
        "netlify" => "Netlify",
        "github" => "GitHub Pages",
        "heroku" => "Heroku",
        other => other,
    }
}

struct Group {
    provider: String,
    kind: RangeKind,
    v4: Vec<(u32, u32, u8)>,
    v6: Vec<(u128, u128, u8)>,
}

fn parse_table(text: &str) -> Vec<Group> {
    let mut groups: BTreeMap<(RangeKind, String), Group> = BTreeMap::new();
    for line in text.lines() {
        let mut it = line.split('\t');
        let (Some(p), Some(k), Some(c)) = (it.next(), it.next(), it.next()) else {
            continue;
        };
        let Some(kind) = RangeKind::parse(k) else {
            continue;
        };
        let Some((addr, len)) = c.split_once('/') else {
            continue;
        };
        let (Ok(addr), Ok(len)) = (addr.parse::<IpAddr>(), len.parse::<u8>()) else {
            continue;
        };
        let provider = p.trim().to_ascii_lowercase();
        let g = groups
            .entry((kind, provider.clone()))
            .or_insert_with(|| Group {
                provider,
                kind,
                v4: Vec::new(),
                v6: Vec::new(),
            });
        match addr {
            IpAddr::V4(a) if len <= 32 => {
                let s = u32::from(a);
                let host = if len == 0 {
                    u32::MAX
                } else {
                    (1u32 << (32 - len)) - 1
                };
                g.v4.push((s & !host, s | host, len));
            }
            IpAddr::V6(a) if len <= 128 => {
                let s = u128::from(a);
                let host = if len == 0 {
                    u128::MAX
                } else {
                    (1u128 << (128 - len)) - 1
                };
                g.v6.push((s & !host, s | host, len));
            }
            _ => {}
        }
    }
    // BTreeMap order puts CDN groups first, so CloudFront wins over the enclosing AWS ranges.
    groups
        .into_values()
        .map(|mut g| {
            g.v4.sort_unstable();
            g.v6.sort_unstable();
            g
        })
        .collect()
}

fn table() -> &'static [Group] {
    static T: OnceLock<Vec<Group>> = OnceLock::new();
    T.get_or_init(|| {
        let mut s = String::new();
        let mut d = flate2::read::GzDecoder::new(RANGES_GZ);
        if d.read_to_string(&mut s).is_err() {
            tracing::warn!("cloud range table is corrupt");
            return Vec::new();
        }
        parse_table(&s)
    })
}

fn find<T: Ord + Copy>(v: &[(T, T, u8)], x: T) -> Option<(T, u8)> {
    let i = v.partition_point(|r| r.0 <= x);
    let r = v.get(i.checked_sub(1)?)?;
    (x <= r.1).then_some((r.0, r.2))
}

/// Classifies an IP against the built-in CDN/cloud/hosting table. CDN ranges take precedence
/// over the cloud ranges that enclose them (CloudFront inside AWS).
pub fn classify_ip(ip: IpAddr) -> Option<IpClass> {
    let ip = foca_core::target::normalize_ip(ip);
    for g in table() {
        let hit = match ip {
            IpAddr::V4(a) => find(&g.v4, u32::from(a))
                .map(|(s, l)| format!("{}/{l}", std::net::Ipv4Addr::from(s))),
            IpAddr::V6(a) => find(&g.v6, u128::from(a))
                .map(|(s, l)| format!("{}/{l}", std::net::Ipv6Addr::from(s))),
        };
        if let Some(prefix) = hit {
            return Some(IpClass {
                provider: g.provider.to_string(),
                kind: g.kind,
                prefix,
            });
        }
    }
    None
}

/// Number of prefixes in the built-in table (for diagnostics and the About screen).
pub fn table_len() -> usize {
    table().iter().map(|g| g.v4.len() + g.v6.len()).sum()
}

/// Provider and range kind for well-known ASNs (complements [`classify_ip`] when only the
/// RDAP/RIPEstat origin AS is known).
pub fn provider_by_asn(asn: u32) -> Option<(&'static str, RangeKind)> {
    Some(match asn {
        13335 | 209242 => ("cloudflare", RangeKind::Cdn),
        16509 | 14618 | 8987 => ("aws", RangeKind::Cloud),
        8075 | 8068 | 8069 => ("azure", RangeKind::Cloud),
        15169 | 396982 | 19527 => ("gcp", RangeKind::Cloud),
        54113 => ("fastly", RangeKind::Cdn),
        20940 | 16625 | 32787 | 21342 | 35994 => ("akamai", RangeKind::Cdn),
        24940 | 213230 => ("hetzner", RangeKind::Hosting),
        14061 => ("digitalocean", RangeKind::Hosting),
        19551 => ("imperva", RangeKind::Cdn),
        30148 => ("sucuri", RangeKind::Cdn),
        57724 | 262254 => ("ddos-guard", RangeKind::Cdn),
        199524 => ("gcore", RangeKind::Cdn),
        _ => return None,
    })
}

/// CNAME suffixes of CDN/WAF and PaaS edges: `(suffix, provider, kind)`.
const CNAME_EDGES: &[(&str, &str, RangeKind)] = &[
    ("cdn.cloudflare.net", "cloudflare", RangeKind::Cdn),
    ("cloudfront.net", "aws", RangeKind::Cdn),
    ("elb.amazonaws.com", "aws", RangeKind::Cloud),
    ("awsglobalaccelerator.com", "aws", RangeKind::Cloud),
    ("azureedge.net", "azure", RangeKind::Cdn),
    ("azurefd.net", "azure", RangeKind::Cdn),
    ("trafficmanager.net", "azure", RangeKind::Cloud),
    ("cloudapp.azure.com", "azure", RangeKind::Cloud),
    ("azurewebsites.net", "azure", RangeKind::Cloud),
    ("fastly.net", "fastly", RangeKind::Cdn),
    ("fastlylb.net", "fastly", RangeKind::Cdn),
    ("akamaiedge.net", "akamai", RangeKind::Cdn),
    ("akamai.net", "akamai", RangeKind::Cdn),
    ("edgekey.net", "akamai", RangeKind::Cdn),
    ("edgesuite.net", "akamai", RangeKind::Cdn),
    ("akamaized.net", "akamai", RangeKind::Cdn),
    ("incapdns.net", "imperva", RangeKind::Cdn),
    ("impervadns.net", "imperva", RangeKind::Cdn),
    ("sucuri.net", "sucuri", RangeKind::Cdn),
    ("ddos-guard.net", "ddos-guard", RangeKind::Cdn),
    ("stackpathdns.com", "stackpath", RangeKind::Cdn),
    ("edgecastcdn.net", "edgio", RangeKind::Cdn),
    ("b-cdn.net", "bunny", RangeKind::Cdn),
    ("gcdn.co", "gcore", RangeKind::Cdn),
    ("googlehosted.com", "gcp", RangeKind::Cloud),
    ("ghs.googlehosted.com", "gcp", RangeKind::Cloud),
    ("vercel-dns.com", "vercel", RangeKind::Cdn),
    ("netlify.app", "netlify", RangeKind::Cdn),
    ("github.io", "github", RangeKind::Cdn),
    ("herokudns.com", "heroku", RangeKind::Cloud),
    ("digitaloceanspaces.com", "digitalocean", RangeKind::Cloud),
];

/// Classifies a CNAME target by its suffix (`d111.cloudfront.net` → `aws`, CDN).
pub fn classify_cname(target: &str) -> Option<(&'static str, RangeKind)> {
    let t = norm_name(target);
    CNAME_EDGES
        .iter()
        .find(|(s, _, _)| t == *s || t.ends_with(&format!(".{s}")))
        .map(|(_, p, k)| (*p, *k))
}

/// An edge (CDN/WAF) recognized from HTTP response headers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeHit {
    pub provider: String,
    /// The header that matched, as `name: value` (value truncated to 80 characters).
    pub evidence: String,
}

/// Recognizes CDN/WAF edges from response headers (names are case-insensitive). One hit per
/// provider, in header order.
pub fn classify_headers(headers: &[(String, String)]) -> Vec<EdgeHit> {
    let mut out: Vec<EdgeHit> = Vec::new();
    for (k, v) in headers {
        let name = k.trim().to_ascii_lowercase();
        let val = v.trim().to_ascii_lowercase();
        let provider = match name.as_str() {
            "cf-ray" | "cf-cache-status" | "cf-mitigated" => Some("cloudflare"),
            "server" if val.starts_with("cloudflare") => Some("cloudflare"),
            "x-amz-cf-id" | "x-amz-cf-pop" => Some("aws"),
            "via" if val.contains("cloudfront") => Some("aws"),
            "server" if val == "cloudfront" || val.starts_with("awselb") => Some("aws"),
            "x-azure-ref" | "x-azure-fdid" | "x-msedge-ref" => Some("azure"),
            "x-fastly-request-id" | "fastly-debug-digest" => Some("fastly"),
            "x-served-by" if val.starts_with("cache-") => Some("fastly"),
            "server" if val.starts_with("akamaighost") || val == "akamainetstorage" => {
                Some("akamai")
            }
            n if n.starts_with("x-akamai-") => Some("akamai"),
            "x-iinfo" => Some("imperva"),
            "x-cdn" if val.contains("incapsula") || val.contains("imperva") => Some("imperva"),
            "set-cookie" if val.starts_with("incap_ses_") || val.starts_with("visid_incap_") => {
                Some("imperva")
            }
            "x-sucuri-id" | "x-sucuri-cache" => Some("sucuri"),
            "server" if val.starts_with("ddos-guard") => Some("ddos-guard"),
            "server" if val.starts_with("bunnycdn") => Some("bunny"),
            "x-vercel-id" => Some("vercel"),
            "x-nf-request-id" => Some("netlify"),
            "via" if val.contains("google") => Some("gcp"),
            _ => None,
        };
        if let Some(p) = provider {
            if !out.iter().any(|h| h.provider == p) {
                let shown: String = v.trim().chars().take(80).collect();
                out.push(EdgeHit {
                    provider: p.into(),
                    evidence: format!("{name}: {shown}"),
                });
            }
        }
    }
    out
}

/// Where an origin candidate IP came from.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", content = "detail", rename_all = "snake_case")]
pub enum OriginSource {
    /// Historical resolution of the site (passive DNS, Wayback/OTX, old CT/scan data).
    Historical(String),
    /// Address of an MX host of the domain.
    Mx(String),
    /// A single address from `ip4:`/`ip6:` of the domain's SPF record.
    SpfIp,
    /// A subdomain resolving outside the CDN.
    Subdomain(String),
    /// Anything else the caller knows (document metadata, certificates, ...).
    Other(String),
}

impl OriginSource {
    fn class(&self) -> u8 {
        match self {
            OriginSource::Historical(_) => 0,
            OriginSource::Mx(_) => 1,
            OriginSource::SpfIp => 2,
            OriginSource::Subdomain(_) => 3,
            OriginSource::Other(_) => 4,
        }
    }
}

/// An origin candidate supplied by the caller.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OriginCandidate {
    pub ip: IpAddr,
    pub source: OriginSource,
}

/// A ranked origin candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OriginVerdict {
    pub ip: IpAddr,
    /// 0-100: how likely the address serves the site directly.
    pub score: u8,
    pub sources: Vec<OriginSource>,
    pub class: Option<IpClass>,
    /// Reason keys that raised the score: `origin_label`, `subdomain`, `historical`, `mx`,
    /// `spf`, `multi_source`, `hosting_range`, `same_net`.
    pub reasons: Vec<String>,
}

/// Result of the origin heuristic.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OriginAnalysis {
    /// The CDN in front of the site (from the front IPs); `None` means the site is not behind a
    /// known CDN and the origin search is moot.
    pub cdn: Option<String>,
    /// Ranked candidates (best first), excluding front IPs, CDN edges and non-public addresses.
    pub candidates: Vec<OriginVerdict>,
    /// Candidates dropped with the reason key: `front`, `cdn`, `not_public`.
    pub dropped: Vec<(IpAddr, String)>,
}

/// Subdomain labels typical of hosts that bypass the CDN.
const ORIGIN_LABELS: &[&str] = &[
    "origin", "direct", "backend", "orig", "real", "server", "host", "cpanel", "whm", "plesk",
    "ftp", "sftp", "ssh", "webmail", "dev", "staging", "stage", "old", "legacy", "test",
];

/// Returns `true` for globally routable unicast addresses.
pub fn is_public_ip(ip: IpAddr) -> bool {
    match foca_core::target::normalize_ip(ip) {
        IpAddr::V4(a) => {
            let o = a.octets();
            !(a.is_private()
                || a.is_loopback()
                || a.is_link_local()
                || a.is_broadcast()
                || a.is_documentation()
                || a.is_unspecified()
                || a.is_multicast()
                || o[0] == 0
                || (o[0] == 100 && (64..128).contains(&o[1]))
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
                || o[0] >= 240)
        }
        IpAddr::V6(a) => {
            let s = a.segments();
            !(a.is_loopback()
                || a.is_unspecified()
                || a.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] == 0x2001 && s[1] == 0xdb8))
        }
    }
}

fn same_net(a: IpAddr, b: IpAddr) -> bool {
    match (a, b) {
        (IpAddr::V4(x), IpAddr::V4(y)) => x.octets()[..3] == y.octets()[..3],
        (IpAddr::V6(x), IpAddr::V6(y)) => x.segments()[..3] == y.segments()[..3],
        _ => false,
    }
}

/// Ranks origin candidates for a site whose current addresses are `front`.
///
/// Scoring (capped at 100): a subdomain with an origin-like label 45, any other subdomain 25,
/// historical resolution 35, MX 15, SPF 15; +15 for every further independent source kind;
/// +10 for cloud/hosting ranges; +5 when another candidate shares the /24 (IPv6: /48).
pub fn rank_origin_candidates(front: &[IpAddr], cands: &[OriginCandidate]) -> OriginAnalysis {
    let cdn = front
        .iter()
        .filter_map(|ip| classify_ip(*ip))
        .find(|c| c.kind == RangeKind::Cdn)
        .map(|c| c.provider);
    let front: BTreeSet<IpAddr> = front
        .iter()
        .map(|i| foca_core::target::normalize_ip(*i))
        .collect();
    let mut by_ip: BTreeMap<IpAddr, Vec<OriginSource>> = BTreeMap::new();
    let mut dropped: Vec<(IpAddr, String)> = Vec::new();
    for c in cands {
        let ip = foca_core::target::normalize_ip(c.ip);
        let reason = if front.contains(&ip) {
            Some("front")
        } else if !is_public_ip(ip) {
            Some("not_public")
        } else if classify_ip(ip).is_some_and(|k| k.kind == RangeKind::Cdn) {
            Some("cdn")
        } else {
            None
        };
        if let Some(r) = reason {
            if !dropped.iter().any(|(d, _)| *d == ip) {
                dropped.push((ip, r.to_string()));
            }
            continue;
        }
        let v = by_ip.entry(ip).or_default();
        if !v.contains(&c.source) {
            v.push(c.source.clone());
        }
    }
    let ips: Vec<IpAddr> = by_ip.keys().copied().collect();
    let mut out: Vec<OriginVerdict> = by_ip
        .into_iter()
        .map(|(ip, mut sources)| {
            sources.sort();
            let mut reasons: Vec<&'static str> = Vec::new();
            let mut best = 0u32;
            for s in &sources {
                let (pts, why) = match s {
                    OriginSource::Subdomain(name) => {
                        let first = name.split('.').next().unwrap_or("");
                        let labelled = ORIGIN_LABELS.iter().any(|l| {
                            first == *l
                                || first.starts_with(&format!("{l}-"))
                                || first.ends_with(&format!("-{l}"))
                                || first.strip_prefix(l).is_some_and(|r| {
                                    !r.is_empty() && r.bytes().all(|b| b.is_ascii_digit())
                                })
                        });
                        if labelled {
                            (45, "origin_label")
                        } else {
                            (25, "subdomain")
                        }
                    }
                    OriginSource::Historical(_) => (35, "historical"),
                    OriginSource::Mx(_) => (15, "mx"),
                    OriginSource::SpfIp => (15, "spf"),
                    OriginSource::Other(_) => (10, "other"),
                };
                best = best.max(pts);
                if !reasons.contains(&why) {
                    reasons.push(why);
                }
            }
            let kinds: BTreeSet<u8> = sources.iter().map(OriginSource::class).collect();
            let mut score = best + 15 * (kinds.len().saturating_sub(1) as u32);
            if kinds.len() > 1 {
                reasons.push("multi_source");
            }
            let class = classify_ip(ip);
            if class.is_some() {
                score += 10;
                reasons.push("hosting_range");
            }
            if ips.iter().any(|o| *o != ip && same_net(*o, ip)) {
                score += 5;
                reasons.push("same_net");
            }
            OriginVerdict {
                ip,
                score: score.min(100) as u8,
                sources,
                class,
                reasons: reasons.into_iter().map(String::from).collect(),
            }
        })
        .collect();
    out.sort_by(|a, b| b.score.cmp(&a.score).then(a.ip.cmp(&b.ip)));
    OriginAnalysis {
        cdn,
        candidates: out,
        dropped,
    }
}

/// Single addresses from the `ip4:`/`ip6:` mechanisms of an SPF record (`/32` and `/128` only;
/// networks are not expanded).
pub fn spf_single_ips(spf: &str) -> Vec<IpAddr> {
    spf.split_whitespace()
        .filter_map(|m| {
            let m = m
                .trim_start_matches(['+', '-', '~', '?'])
                .to_ascii_lowercase();
            let v = m.strip_prefix("ip4:").or_else(|| m.strip_prefix("ip6:"))?;
            let (addr, len) = match v.split_once('/') {
                Some((a, l)) => (a, Some(l)),
                None => (v, None),
            };
            let ip: IpAddr = addr.parse().ok()?;
            let single = match (ip, len) {
                (_, None) => true,
                (IpAddr::V4(_), Some(l)) => l == "32",
                (IpAddr::V6(_), Some(l)) => l == "128",
            };
            single.then_some(ip)
        })
        .collect()
}

async fn addrs(dns: &dyn DnsLookup, name: &str) -> Vec<IpAddr> {
    let mut v = Vec::new();
    for t in [RType::A, RType::AAAA] {
        if let Ok(a) = dns.lookup(name, t).await {
            v.extend(a.values(t).iter().filter_map(|x| x.parse::<IpAddr>().ok()));
        }
    }
    v
}

/// Gathers origin candidates from DNS only: MX host addresses, single SPF addresses and the
/// addresses of the given subdomains. Historical IPs come from the passive sources and are added
/// by the caller.
pub async fn collect_dns_candidates(
    dns: &dyn DnsLookup,
    domain: &str,
    subdomains: &[String],
) -> Vec<OriginCandidate> {
    let domain = norm_name(domain);
    let mut out = Vec::new();
    if let Ok(a) = dns.lookup(&domain, RType::MX).await {
        for mx in a.values(RType::MX) {
            let host = norm_name(mx.split_whitespace().last().unwrap_or(""));
            if host.is_empty() {
                continue;
            }
            for ip in addrs(dns, &host).await {
                out.push(OriginCandidate {
                    ip,
                    source: OriginSource::Mx(host.clone()),
                });
            }
        }
    }
    if let Ok(a) = dns.lookup(&domain, RType::TXT).await {
        for t in a.values(RType::TXT) {
            if t.trim_start().to_ascii_lowercase().starts_with("v=spf1") {
                out.extend(spf_single_ips(&t).into_iter().map(|ip| OriginCandidate {
                    ip,
                    source: OriginSource::SpfIp,
                }));
            }
        }
    }
    for s in subdomains {
        let s = norm_name(s);
        if s == domain {
            continue;
        }
        for ip in addrs(dns, &s).await {
            out.push(OriginCandidate {
                ip,
                source: OriginSource::Subdomain(s.clone()),
            });
        }
    }
    out
}

fn is_global_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_private()
                && !v4.is_loopback()
                && !v4.is_link_local()
                && !v4.is_broadcast()
                && !v4.is_documentation()
                && !v4.is_unspecified()
                && !v4.is_multicast()
        }
        IpAddr::V6(v6) => {
            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
                && !v6.is_unique_local()
                && !v6.is_unicast_link_local()
        }
    }
}

#[derive(Deserialize)]
struct OtxPassiveDnsResp {
    #[serde(default)]
    passive_dns: Vec<OtxPassiveDnsEntry>,
}

#[derive(Deserialize)]
struct OtxPassiveDnsEntry {
    #[serde(default)]
    address: String,
    #[serde(default)]
    hostname: String,
    #[serde(default)]
    record_type: String,
}

/// Extracts globally routable historical A/AAAA IP candidates for `domain` from an AlienVault OTX
/// `passive_dns` JSON response.
pub fn parse_otx_passive_dns_ips(body: &str, domain: &str) -> Vec<OriginCandidate> {
    let Ok(parsed) = serde_json::from_str::<OtxPassiveDnsResp>(body) else {
        return Vec::new();
    };
    let target = norm_name(domain);
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for entry in parsed.passive_dns {
        if !matches!(entry.record_type.as_str(), "A" | "AAAA") {
            continue;
        }
        if norm_name(&entry.hostname) != target {
            continue;
        }
        let Ok(ip) = entry.address.trim().parse::<IpAddr>() else {
            continue;
        };
        if !is_global_ip(ip) || !seen.insert(ip) {
            continue;
        }
        out.push(OriginCandidate {
            ip,
            source: OriginSource::Historical("otx".into()),
        });
        if out.len() >= 50 {
            break;
        }
    }
    out
}

/// Fetches historical A/AAAA IPs for `domain` from AlienVault OTX passive DNS (`Access::Passive`).
/// Never fails the caller: returns an empty list on network, HTTP or parse errors.
pub async fn collect_historical_candidates(
    net: &NetClient,
    domain: &str,
    otx_key: Option<&str>,
    base_url: Option<&str>,
) -> Vec<OriginCandidate> {
    let domain = norm_name(domain);
    if domain.is_empty() {
        return Vec::new();
    }
    let base = base_url
        .unwrap_or("https://otx.alienvault.com")
        .trim_end_matches('/');
    let url = format!("{base}/api/v1/indicators/domain/{domain}/passive_dns");
    let Ok(mut req) = NetRequest::get(&url, "cdn", Access::Passive) else {
        return Vec::new();
    };
    req = req
        .header("accept", "application/json")
        .timeout(Duration::from_secs(8))
        .retries(0);
    if let Some(key) = otx_key.map(str::trim).filter(|k| !k.is_empty()) {
        req = req.header("X-OTX-API-KEY", key);
    }
    let Ok(resp) = net.send(req).await else {
        return Vec::new();
    };
    if !resp.is_success() {
        return Vec::new();
    }
    let Ok(body) = resp.text_limited(4 * 1024 * 1024).await else {
        return Vec::new();
    };
    parse_otx_passive_dns_ips(&body, &domain)
}

#[derive(Deserialize)]
struct StHistoryResp {
    #[serde(default)]
    records: Vec<StHistoryRecord>,
}

#[derive(Deserialize)]
struct StHistoryRecord {
    #[serde(default)]
    values: Vec<StHistoryValue>,
}

#[derive(Deserialize)]
struct StHistoryValue {
    #[serde(default)]
    ip: String,
}

/// Extracts globally routable historical A IPs from a SecurityTrails `/v1/history/{domain}/dns/a`
/// JSON response.
pub fn parse_securitytrails_history_ips(body: &str) -> Vec<OriginCandidate> {
    let Ok(parsed) = serde_json::from_str::<StHistoryResp>(body) else {
        return Vec::new();
    };
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for rec in parsed.records {
        for val in rec.values {
            let Ok(ip) = val.ip.trim().parse::<IpAddr>() else {
                continue;
            };
            if !is_global_ip(ip) || !seen.insert(ip) {
                continue;
            }
            out.push(OriginCandidate {
                ip,
                source: OriginSource::Historical("securitytrails".into()),
            });
            if out.len() >= 50 {
                return out;
            }
        }
    }
    out
}

/// Fetches historical A-record IPs for `domain` from SecurityTrails (`Access::Passive`).
/// Returns an empty list if `api_key` is blank or on any network/HTTP/parse error.
pub async fn collect_securitytrails_historical(
    net: &NetClient,
    domain: &str,
    api_key: &str,
    base_url: Option<&str>,
) -> Vec<OriginCandidate> {
    let key = api_key.trim();
    let domain = norm_name(domain);
    if key.is_empty() || domain.is_empty() {
        return Vec::new();
    }
    let base = base_url
        .unwrap_or("https://api.securitytrails.com")
        .trim_end_matches('/');
    let url = format!("{base}/v1/history/{domain}/dns/a");
    let Ok(req) = NetRequest::get(&url, "cdn", Access::Passive) else {
        return Vec::new();
    };
    let req = req
        .header("accept", "application/json")
        .header("APIKEY", key)
        .timeout(Duration::from_secs(8))
        .retries(0);
    let Ok(resp) = net.send(req).await else {
        return Vec::new();
    };
    if !resp.is_success() {
        return Vec::new();
    }
    let Ok(body) = resp.text_limited(4 * 1024 * 1024).await else {
        return Vec::new();
    };
    parse_securitytrails_history_ips(&body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::StaticDns;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn table_loads_and_classifies() {
        assert!(table_len() > 5_000, "{}", table_len());
        let c = classify_ip(ip("104.16.1.1")).unwrap();
        assert_eq!(
            (c.provider.as_str(), c.kind),
            ("cloudflare", RangeKind::Cdn)
        );
        let c = classify_ip(ip("2606:4700::1")).unwrap();
        assert_eq!(c.provider, "cloudflare");
        assert_eq!(classify_ip(ip("151.101.1.1")).unwrap().provider, "fastly");
        assert_eq!(classify_ip(ip("5.9.1.1")).unwrap().kind, RangeKind::Hosting);
        // CloudFront wins over the enclosing AWS range
        let cf = classify_ip(ip("13.32.0.1")).unwrap();
        assert_eq!((cf.provider.as_str(), cf.kind), ("aws", RangeKind::Cdn));
        assert_eq!(classify_ip(ip("3.5.140.1")).unwrap().kind, RangeKind::Cloud);
        assert_eq!(classify_ip(ip("8.34.208.1")).unwrap().provider, "gcp");
        assert!(classify_ip(ip("192.0.2.1")).is_none());
        assert!(classify_ip(ip("::ffff:104.16.1.1")).is_some());
    }

    #[test]
    fn parse_table_lines() {
        let g = parse_table(
            "aws\tcloud\t10.0.0.0/8\naws\tcdn\t10.1.0.0/16\nbad line\nx\tzz\t1.0.0.0/8\n",
        );
        assert_eq!(g.len(), 2);
        assert_eq!(g[0].kind, RangeKind::Cdn);
        assert_eq!(
            find(&g[1].v4, u32::from(std::net::Ipv4Addr::new(10, 2, 0, 1))).map(|x| x.1),
            Some(8)
        );
        assert!(find(&g[0].v4, u32::from(std::net::Ipv4Addr::new(11, 0, 0, 0))).is_none());
    }

    #[test]
    fn asn_cname_headers() {
        assert_eq!(provider_by_asn(13335), Some(("cloudflare", RangeKind::Cdn)));
        assert_eq!(provider_by_asn(1), None);
        assert_eq!(
            classify_cname("d1234.cloudfront.net."),
            Some(("aws", RangeKind::Cdn))
        );
        assert_eq!(classify_cname("x.edgekey.net").unwrap().0, "akamai");
        assert!(classify_cname("notcloudfront.net").is_none());
        let h = |v: &[(&str, &str)]| {
            v.iter()
                .map(|(a, b)| (a.to_string(), b.to_string()))
                .collect::<Vec<_>>()
        };
        let hits = classify_headers(&h(&[
            ("Server", "cloudflare"),
            ("CF-RAY", "8a1-KBP"),
            ("X-Served-By", "cache-fra-1"),
            ("Set-Cookie", "incap_ses_1=abc"),
            ("Server", "nginx"),
        ]));
        let p: Vec<_> = hits.iter().map(|h| h.provider.as_str()).collect();
        assert_eq!(p, vec!["cloudflare", "fastly", "imperva"]);
        assert_eq!(hits[0].evidence, "server: cloudflare");
        assert!(classify_headers(&h(&[("X-Cdn", "Incapsula")]))[0].provider == "imperva");
        assert!(classify_headers(&h(&[("X-Cdn", "other")])).is_empty());
    }

    #[test]
    fn public_ips() {
        assert!(is_public_ip(ip("8.8.8.8")));
        for p in [
            "10.0.0.1",
            "127.0.0.1",
            "100.64.0.1",
            "198.18.0.1",
            "192.0.2.5",
            "fd00::1",
            "fe80::1",
            "::1",
        ] {
            assert!(!is_public_ip(ip(p)), "{p}");
        }
        assert!(is_public_ip(ip("2a01:4f8::1")));
    }

    #[test]
    fn spf_singles() {
        let v = spf_single_ips("v=spf1 ip4:203.0.113.7 +ip4:198.51.100.0/24 ip4:203.0.113.9/32 ip6:2001:db8::1 include:x -all");
        assert_eq!(
            v,
            vec![ip("203.0.113.7"), ip("203.0.113.9"), ip("2001:db8::1")]
        );
    }

    #[test]
    fn ranking() {
        let front = [ip("104.16.1.1")];
        let cands = vec![
            OriginCandidate {
                ip: ip("104.16.1.1"),
                source: OriginSource::Historical("2023".into()),
            },
            OriginCandidate {
                ip: ip("104.17.0.9"),
                source: OriginSource::Subdomain("www.ex.com".into()),
            },
            OriginCandidate {
                ip: ip("10.0.0.5"),
                source: OriginSource::Subdomain("intra.ex.com".into()),
            },
            OriginCandidate {
                ip: ip("5.9.10.10"),
                source: OriginSource::Subdomain("origin.ex.com".into()),
            },
            OriginCandidate {
                ip: ip("5.9.10.10"),
                source: OriginSource::Historical("otx".into()),
            },
            OriginCandidate {
                ip: ip("5.9.10.11"),
                source: OriginSource::Mx("mx.ex.com".into()),
            },
            OriginCandidate {
                ip: ip("81.2.69.50"),
                source: OriginSource::Subdomain("blog.ex.com".into()),
            },
        ];
        let r = rank_origin_candidates(&front, &cands);
        assert_eq!(r.cdn.as_deref(), Some("cloudflare"));
        let order: Vec<String> = r.candidates.iter().map(|c| c.ip.to_string()).collect();
        assert_eq!(order, vec!["5.9.10.10", "5.9.10.11", "81.2.69.50"]);
        let top = &r.candidates[0];
        // 45 + 15 (two kinds) + 10 (hosting) + 5 (same /24)
        assert_eq!(top.score, 75);
        assert!(top.reasons.iter().any(|r| r == "origin_label"));
        assert!(top.reasons.iter().any(|r| r == "multi_source"));
        assert_eq!(top.class.as_ref().unwrap().provider, "hetzner");
        let dropped: BTreeMap<String, &str> = r
            .dropped
            .iter()
            .map(|(i, w)| (i.to_string(), w.as_str()))
            .collect();
        assert_eq!(dropped["104.16.1.1"], "front");
        assert_eq!(dropped["104.17.0.9"], "cdn");
        assert_eq!(dropped["10.0.0.5"], "not_public");
        // not behind a CDN
        assert!(rank_origin_candidates(&[ip("5.9.1.1")], &[]).cdn.is_none());
    }

    #[tokio::test]
    async fn dns_candidates() {
        let z = StaticDns::new()
            .add("ex.com", RType::MX, &["10 mail.ex.com."])
            .add(
                "ex.com",
                RType::TXT,
                &["v=spf1 ip4:203.0.113.7 -all", "google-site-verification=x"],
            )
            .add("mail.ex.com", RType::A, &["203.0.113.7"])
            .add("dev.ex.com", RType::A, &["198.51.100.4"])
            .add("dev.ex.com", RType::AAAA, &["2001:db8::4"]);
        let c = collect_dns_candidates(
            &z,
            "EX.com",
            &["dev.ex.com".into(), "ex.com".into(), "gone.ex.com".into()],
        )
        .await;
        assert_eq!(
            c,
            vec![
                OriginCandidate {
                    ip: ip("203.0.113.7"),
                    source: OriginSource::Mx("mail.ex.com".into())
                },
                OriginCandidate {
                    ip: ip("203.0.113.7"),
                    source: OriginSource::SpfIp
                },
                OriginCandidate {
                    ip: ip("198.51.100.4"),
                    source: OriginSource::Subdomain("dev.ex.com".into())
                },
                OriginCandidate {
                    ip: ip("2001:db8::4"),
                    source: OriginSource::Subdomain("dev.ex.com".into())
                },
            ]
        );
    }

    #[test]
    fn otx_passive_dns_filters_and_ranks_historical_origin() {
        let body = r#"{
            "passive_dns": [
                {"address": "93.184.216.34", "hostname": "ex.com.", "record_type": "A"},
                {"address": "93.184.216.34", "hostname": "EX.COM", "record_type": "A"},
                {"address": "10.0.0.1", "hostname": "ex.com", "record_type": "A"},
                {"address": "192.0.2.99", "hostname": "other.ex.com", "record_type": "A"},
                {"address": "93.184.216.34", "hostname": "ex.com", "record_type": "CNAME"}
            ]
        }"#;
        let hist = parse_otx_passive_dns_ips(body, "ex.com");
        assert_eq!(
            hist,
            vec![OriginCandidate {
                ip: ip("93.184.216.34"),
                source: OriginSource::Historical("otx".into()),
            }]
        );
        let mut cands = hist;
        cands.push(OriginCandidate {
            ip: ip("93.184.216.34"),
            source: OriginSource::Mx("mail.ex.com".into()),
        });
        let front = [ip("104.16.1.1")];
        let an = rank_origin_candidates(&front, &cands);
        assert_eq!(an.candidates.len(), 1);
        assert!(an.candidates[0].reasons.contains(&"historical".to_string()));
        assert!(an.candidates[0]
            .reasons
            .contains(&"multi_source".to_string()));
        assert_eq!(an.candidates[0].score, 50);
    }

    #[test]
    fn securitytrails_history_filters_and_ranks_origin() {
        let body = r#"{
            "records": [
                {"values": [{"ip": "93.184.216.34"}, {"ip": "127.0.0.1"}]},
                {"values": [{"ip": "93.184.216.34"}, {"ip": "192.168.1.1"}]}
            ]
        }"#;
        let hist = parse_securitytrails_history_ips(body);
        assert_eq!(
            hist,
            vec![OriginCandidate {
                ip: ip("93.184.216.34"),
                source: OriginSource::Historical("securitytrails".into()),
            }]
        );
        let front = [ip("104.16.1.1")];
        let an = rank_origin_candidates(&front, &hist);
        assert_eq!(an.candidates.len(), 1);
        assert!(an.candidates[0].reasons.contains(&"historical".to_string()));
    }
}
