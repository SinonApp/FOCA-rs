//! Port of `FOCA_RULES` from `ui/js/sel.js`: the scope rule over `ScopeDto`, active stage
//! admission, risk, "has the analysis run", and report selection. Numbers and codes match the UI
//! and the demo backend. Scope coverage itself is the core scope (`foca_core::Target`: IPv6, CIDR
//! and range targets, IDN names), the same rule the network layer enforces.

use std::net::{IpAddr, Ipv4Addr};

use foca_core::api::{ScopeDto, ScopeTarget};
use foca_core::target::{normalize_ip, parse_ip_literal};
use foca_core::{normalize_domain, Scope, Target};
use serde_json::Value;

pub const NET: &[&str] = &["domain", "wild", "url", "ip", "cidr", "range", "host"];
pub const STAGE_IDS: &[&str] = &[
    "search", "download", "meta", "analysis", "network", "ports", "recon", "fuzz", "report",
];

fn low(s: &str) -> String {
    s.trim().to_lowercase()
}

pub fn ip4(s: &str) -> Option<u32> {
    let p: Vec<&str> = s.trim().split('.').collect();
    if p.len() != 4 {
        return None;
    }
    let mut v = 0u32;
    for x in p {
        if x.is_empty() || x.len() > 3 || !x.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let n: u32 = x.parse().ok()?;
        if n > 255 {
            return None;
        }
        v = (v << 8) | n;
    }
    Some(v)
}

/// Normalizes input to a host name: lowercase, without scheme, port, path or trailing dot; `[v6]` becomes v6.
pub fn norm_host(h: &str) -> String {
    let mut s = low(h);
    if let Some(i) = s.find("://") {
        if s[..i]
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "+.-".contains(c))
            && s.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
        {
            s = s[i + 3..].to_string();
        }
    }
    let s = s
        .split(|c: char| c == '/' || c == '?' || c == '#' || c.is_whitespace())
        .next()
        .unwrap_or("")
        .to_string();
    if let Some(rest) = s.strip_prefix('[') {
        return rest.split(']').next().unwrap_or("").to_string();
    }
    let mut s = s;
    // a bare IPv6 address has no port (`[v6]:port` is handled above)
    if s.matches(':').count() > 1 {
        return s;
    }
    if let Some(i) = s.rfind(':') {
        if !s[i + 1..].is_empty() && s[i + 1..].bytes().all(|b| b.is_ascii_digit()) {
            s.truncate(i);
        }
    }
    s.trim_end_matches('.').to_string()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry {
    Domain(String),
    Wild(String),
    Url(String),
    Ip(u32, u32),
    None,
}

impl Entry {
    pub fn kind(&self) -> &'static str {
        match self {
            Entry::Domain(_) => "domain",
            Entry::Wild(_) => "wild",
            Entry::Url(_) => "url",
            Entry::Ip(..) => "ip",
            Entry::None => "none",
        }
    }
}

fn split_range(s: &str) -> Option<(String, String)> {
    for sep in ['-', '\u{2013}', '\u{2014}'] {
        if let Some((a, b)) = s.split_once(sep) {
            let (a, b) = (a.trim(), b.trim());
            let ok = |x: &str| !x.is_empty() && x.chars().all(|c| c.is_ascii_digit() || c == '.');
            if ok(a) && ok(b) {
                return Some((a.into(), b.into()));
            }
        }
    }
    None
}

fn is_domain_like(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() >= 2
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.chars().all(|c| c.is_alphanumeric() || c == '-'))
}

/// Parses a scope entry (a typed target, or an untyped exclusion string).
pub fn entry(v: &str, ty: Option<&str>) -> Entry {
    let s = low(v);
    let t = match ty {
        Some(t) if !t.is_empty() => t.to_string(),
        _ => if s.starts_with("http://") || s.starts_with("https://") {
            "url"
        } else if s.starts_with("*.") {
            "wild"
        } else if s.rsplit_once('/').is_some_and(|(_, n)| {
            !n.is_empty() && n.len() <= 2 && n.bytes().all(|b| b.is_ascii_digit())
        }) {
            "cidr"
        } else if split_range(&s).is_some() {
            "range"
        } else if ip4(&s).is_some() {
            "ip"
        } else if is_domain_like(&s) {
            "domain"
        } else {
            "other"
        }
        .to_string(),
    };
    match t.as_str() {
        "domain" | "host" => Entry::Domain(norm_host(&s)),
        "wild" => Entry::Wild(norm_host(s.trim_start_matches("*."))),
        "url" => Entry::Url(norm_host(&s)),
        "ip" => match ip4(&s) {
            Some(a) => Entry::Ip(a, a),
            None => Entry::None,
        },
        "cidr" => {
            let Some((b, n)) = s.split_once('/') else {
                return Entry::None;
            };
            let (Some(a), Ok(n)) = (ip4(b), n.parse::<u32>()) else {
                return Entry::None;
            };
            if n > 32 {
                return Entry::None;
            }
            let mask = if n == 0 { 0 } else { u32::MAX << (32 - n) };
            let lo = a & mask;
            Entry::Ip(lo, lo | !mask)
        }
        "range" => {
            let Some((a, mut b)) = split_range(&s) else {
                return Entry::None;
            };
            if b.len() <= 3 && b.bytes().all(|x| x.is_ascii_digit()) {
                if let Some((pre, _)) = a.rsplit_once('.') {
                    b = format!("{pre}.{b}");
                }
            }
            match (ip4(&a), ip4(&b)) {
                (Some(lo), Some(hi)) => Entry::Ip(lo, hi),
                _ => Entry::None,
            }
        }
        _ => Entry::None,
    }
}

fn is_sub(h: &str, d: &str) -> bool {
    h.len() > d.len() + 1 && h.ends_with(&format!(".{d}"))
}

pub fn covers_name(e: &Entry, h: &str) -> bool {
    match e {
        Entry::Domain(d) => h == d || is_sub(h, d),
        Entry::Wild(d) => match d.strip_suffix(".*") {
            Some(brand) => foca_core::target::matches_brand_wildcard(h, brand),
            None => is_sub(h, d),
        },
        Entry::Url(u) => h == u,
        _ => false,
    }
}

pub fn covers_ip(e: &Entry, a: u32) -> bool {
    match e {
        Entry::Ip(lo, hi) => a >= *lo && a <= *hi,
        Entry::Url(u) => ip4(u) == Some(a),
        _ => false,
    }
}

/// A known project host (name and address), for the rule that a name exclusion also covers its IP.
#[derive(Debug, Clone, Default)]
pub struct KnownHost {
    pub name: String,
    pub ip: String,
}

fn host_ip(h: &KnownHost) -> Option<IpAddr> {
    parse_ip_literal(h.ip.split(' ').next().unwrap_or("")).map(normalize_ip)
}

/// A host name as the core scope compares it: lowercase ASCII, IDN in punycode.
fn core_name(h: &str) -> String {
    normalize_domain(h).map_or_else(|_| low(h), |(n, _)| n)
}

/// One scope entry. The core parser (`foca_core::Target`, the same one the network layer uses)
/// decides coverage, with IPv6, CIDR and ranges; entries it cannot read keep the UI rule.
enum Rule {
    Core(Target),
    Legacy(Entry),
}

impl Rule {
    fn target(t: &ScopeTarget) -> Rule {
        let dto = ScopeDto {
            targets: vec![t.clone()],
            ..Default::default()
        };
        match Scope::from(&dto).targets.pop() {
            Some(x) => Rule::Core(x),
            None => Rule::Legacy(entry(&t.v, Some(&t.kind))),
        }
    }

    fn exclusion(v: &str) -> Rule {
        let dto = ScopeDto {
            excl: vec![v.to_string()],
            ..Default::default()
        };
        match Scope::from(&dto).excludes.pop() {
            Some(x) => Rule::Core(x),
            None => Rule::Legacy(entry(v, None)),
        }
    }

    fn covers_name(&self, h: &str) -> bool {
        match self {
            Rule::Core(t) => t.covers_host(h),
            Rule::Legacy(e) => covers_name(e, h),
        }
    }

    fn covers_ip(&self, a: IpAddr) -> bool {
        match self {
            Rule::Core(t) => t.contains_ip(a),
            Rule::Legacy(e) => match a {
                IpAddr::V4(v4) => covers_ip(e, u32::from(v4)),
                IpAddr::V6(_) => false,
            },
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Check {
    pub ok: bool,
    pub net: bool,
    pub target: Option<String>,
    pub excluded: Option<String>,
    pub via: Option<String>,
    /// `""` | `no_host` | `excluded` | `out_of_scope` | `not_network`
    pub code: &'static str,
    pub reason: String,
}

/// Checks a host or IP (`FOCA_RULES.scope.check`). Coverage follows the core scope (CIDR and
/// range targets, IPv6, IDN names); on top of it a name exclusion also covers its known address,
/// and an address shared with an excluded name is excluded too.
pub fn check(sc: &ScopeDto, q: &str, hosts: &[KnownHost]) -> Check {
    if q.is_empty() || q == "-" {
        return Check {
            code: "no_host",
            reason: "нет хоста".into(),
            ..Default::default()
        };
    }
    let h = norm_host(q);
    let a = parse_ip_literal(&h).map(normalize_ip);
    let name = if a.is_none() {
        core_name(&h)
    } else {
        h.clone()
    };
    let known = if a.is_none() {
        hosts.iter().find(|x| core_name(&x.name) == name)
    } else {
        None
    };
    let ka = known.and_then(host_ip);
    let hit = |r: &Rule| match a {
        Some(a) => r.covers_ip(a),
        None => r.covers_name(&name) || ka.is_some_and(|ka| r.covers_ip(ka)),
    };
    let ex: Vec<(&String, Rule)> = sc.excl.iter().map(|v| (v, Rule::exclusion(v))).collect();
    let mut ex_hit = ex.iter().find(|(_, r)| hit(r)).map(|(v, _)| (*v).clone());
    let mut via = None;
    if ex_hit.is_none() {
        if let Some(ip) = a.or(ka) {
            for x in hosts {
                let n = core_name(&x.name);
                if host_ip(x) != Some(ip) || n == name {
                    continue;
                }
                if let Some((v, _)) = ex.iter().find(|(_, r)| r.covers_name(&n)) {
                    ex_hit = Some((*v).clone());
                    via = Some(x.name.clone());
                    break;
                }
            }
        }
    }
    if let Some(v) = ex_hit {
        return Check {
            excluded: Some(v),
            reason: match &via {
                Some(x) => format!("в исключениях (это адрес {x})"),
                None => "в исключениях".into(),
            },
            via,
            code: "excluded",
            ..Default::default()
        };
    }
    let Some(t) = sc.targets.iter().find(|t| hit(&Rule::target(t))) else {
        return Check {
            code: "out_of_scope",
            reason: "нет в скоупе".into(),
            ..Default::default()
        };
    };
    Check {
        ok: true,
        target: Some(t.v.clone()),
        code: "",
        ..Default::default()
    }
}

/// First and last address of an address block target.
fn block(t: &Target) -> Option<(IpAddr, IpAddr)> {
    match t {
        Target::Cidr { net } => Some((net.network(), net.broadcast())),
        Target::IpRange { start, end } => Some((*start, *end)),
        _ => None,
    }
}

/// Checks a whole scope target (`FOCA_RULES.scope.checkTarget`).
pub fn check_target(sc: &ScopeDto, v: &str, ty: &str, hosts: &[KnownHost]) -> Check {
    let with_net = |mut c: Check| {
        c.net = true;
        c
    };
    let not_network = || Check {
        code: "not_network",
        reason: "не сетевая цель: только внешние источники".into(),
        ..Default::default()
    };
    let rule = Rule::target(&ScopeTarget {
        v: v.to_string(),
        kind: ty.to_string(),
    });
    let (lo, hi) = match &rule {
        Rule::Core(t) => match t {
            Target::Domain { name, .. } => return with_net(check(sc, name, hosts)),
            Target::Url { host, .. } => return with_net(check(sc, host, hosts)),
            Target::Wildcard { base, .. } => {
                let probe = match base.strip_suffix(".*") {
                    Some(brand) => format!("x.{brand}.com"),
                    None => format!("x.{base}"),
                };
                return with_net(check(sc, &probe, hosts));
            }
            Target::Ip { addr } => return with_net(check(sc, &addr.to_string(), hosts)),
            t => match block(t) {
                Some(b) => b,
                None => return not_network(),
            },
        },
        Rule::Legacy(e) => match e {
            Entry::None => return not_network(),
            Entry::Domain(d) | Entry::Url(d) => return with_net(check(sc, d, hosts)),
            Entry::Wild(d) => {
                let probe = match d.strip_suffix(".*") {
                    Some(brand) => format!("x.{brand}.com"),
                    None => format!("x.{d}"),
                };
                return with_net(check(sc, &probe, hosts));
            }
            Entry::Ip(lo, hi) => (
                IpAddr::V4(Ipv4Addr::from(*lo)),
                IpAddr::V4(Ipv4Addr::from(*hi)),
            ),
        },
    };
    // an address block: excluded when one exclusion covers all of it, in scope when a target
    // covers all of it (the block itself or a wider one)
    let whole = |r: &Rule| r.covers_ip(lo) && r.covers_ip(hi);
    if let Some(f) = sc.excl.iter().find(|x| whole(&Rule::exclusion(x))) {
        return Check {
            net: true,
            excluded: Some(f.clone()),
            code: "excluded",
            reason: "сеть в исключениях".into(),
            ..Default::default()
        };
    }
    let Some(t) = sc
        .targets
        .iter()
        .find(|x| low(&x.v) == low(v) || whole(&Rule::target(x)))
    else {
        return Check {
            net: true,
            code: "out_of_scope",
            reason: "нет в скоупе".into(),
            ..Default::default()
        };
    };
    Check {
        ok: true,
        net: true,
        target: Some(t.v.clone()),
        code: "",
        ..Default::default()
    }
}

pub fn sev_weight(s: &str) -> f64 {
    match s {
        "crit" => 0.25,
        "high" => 0.12,
        "warn" => 0.05,
        "low" => 0.02,
        _ => 0.0,
    }
}

pub fn sev_rank(s: &str) -> u8 {
    match s {
        "crit" => 4,
        "high" => 3,
        "warn" => 2,
        "low" => 1,
        _ => 0,
    }
}

pub fn is_live_status(s: &str) -> bool {
    s != "false" && s != "fixed"
}

/// `FOCA_RULES.riskScore` over a list of findings (JSON `{sev, status, category, tags, confidence, surface}`),
/// matching `foca_analysis::findings::risk`.
pub fn risk_score<'a>(list: impl IntoIterator<Item = &'a Value>) -> u8 {
    use foca_core::{FindingConfidence, FindingSurface, Severity};
    let items: Vec<foca_analysis::findings::RiskItem> = list
        .into_iter()
        .filter(|f| is_live_status(f["status"].as_str().unwrap_or("new")))
        .filter_map(|f| {
            let tags: Vec<String> = f["tags"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|t| t.as_str().map(str::to_string))
                .collect();
            if tags
                .iter()
                .any(|t| t == foca_analysis::findings::OUT_OF_SCOPE_TAG)
            {
                return None;
            }
            let sev = match f["sev"].as_str().unwrap_or("info") {
                "crit" => Severity::Critical,
                "high" => Severity::High,
                "warn" => Severity::Medium,
                "low" => Severity::Low,
                _ => Severity::Info,
            };
            let confidence = match f["confidence"].as_str().unwrap_or("confirmed") {
                "likely" => FindingConfidence::Likely,
                "heuristic" => FindingConfidence::Heuristic,
                _ => FindingConfidence::Confirmed,
            };
            let surface = match f["surface"].as_str().unwrap_or("server") {
                "workstation" => FindingSurface::Workstation,
                "document" => FindingSurface::Document,
                "dns" => FindingSurface::Dns,
                "cloud" => FindingSurface::Cloud,
                _ => FindingSurface::Server,
            };
            let category = f["category"].as_str().unwrap_or("").to_string();
            Some(foca_analysis::findings::RiskItem {
                sev,
                exposure: foca_analysis::findings::is_exposure(&category, &tags),
                category,
                confidence,
                surface,
            })
        })
        .collect();
    foca_analysis::findings::risk_score_of(&items)
}

/// Returns the risk level using the UI rule: 90 or more with critical findings is critical, 70 or more high, 40 or more medium.
pub fn risk_level(score: Option<u8>, has_crit: bool) -> &'static str {
    match score {
        None => "none",
        Some(s) if s >= 90 && has_crit => "crit",
        Some(s) if s >= 70 => "high",
        Some(s) if s >= 40 => "mid",
        Some(_) => "low",
    }
}

/// Returns `true` if findings have been computed: there is a finished scan, or one stopped after the analysis stage.
pub fn analyzed_scans(scans: &[Value]) -> bool {
    let idx = |s: &str| STAGE_IDS.iter().position(|x| *x == s);
    scans.iter().any(|s| {
        s["status"] == "done"
            || idx(s["stage"].as_str().unwrap_or("")).is_some_and(|i| Some(i) > idx("analysis"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use foca_core::api::ScopeTarget;

    fn sc() -> ScopeDto {
        ScopeDto {
            targets: vec![
                ScopeTarget {
                    v: "contoso.ua".into(),
                    kind: "domain".into(),
                },
                ScopeTarget {
                    v: "203.0.113.0/24".into(),
                    kind: "cidr".into(),
                },
            ],
            excl: vec!["mail.contoso.ua".into(), "10.2.0.1-10.2.0.9".into()],
            ..Default::default()
        }
    }

    #[test]
    fn scope_rules_match_js() {
        let s = sc();
        assert!(check(&s, "a.b.contoso.ua", &[]).ok);
        assert!(check(&s, "Portal.Contoso.UA.", &[]).ok);
        assert!(!check(&s, "evilcontoso.ua", &[]).ok);
        assert_eq!(check(&s, "mail.contoso.ua", &[]).code, "excluded");
        let hosts = vec![KnownHost {
            name: "mail.contoso.ua".into(),
            ip: "203.0.113.20".into(),
        }];
        let c = check(&s, "203.0.113.20", &hosts);
        assert_eq!(c.code, "excluded");
        assert_eq!(c.via.as_deref(), Some("mail.contoso.ua"));
        assert!(check(&s, "203.0.113.21", &hosts).ok);
        assert_eq!(entry("10.2.0.1-9", None), Entry::Ip(0x0A020001, 0x0A020009));
        assert!(check(&s, "https://x.contoso.ua:8443/p", &[]).ok);
        let w = ScopeDto {
            targets: vec![ScopeTarget {
                v: "*.contoso.ua".into(),
                kind: "wild".into(),
            }],
            ..Default::default()
        };
        assert!(check(&w, "www.contoso.ua", &[]).ok);
        assert!(!check(&w, "contoso.ua", &[]).ok);
        assert!(check_target(&w, "*.contoso.ua", "wild", &[]).ok);
        assert!(!check_target(&s, "ТОВ", "org", &[]).net);
    }

    #[test]
    fn scope_check_follows_the_core_scope() {
        let t = |v: &str, kind: &str| ScopeTarget {
            v: v.into(),
            kind: kind.into(),
        };
        let s = ScopeDto {
            targets: vec![
                t("2001:db8::/64", "cidr"),
                t("198.51.100.0/24", "cidr"),
                t("пример.укр", "domain"),
            ],
            excl: vec!["2001:db8::5".into(), "shop.example.test".into()],
            ..Default::default()
        };
        // IPv6 hosts and literals
        assert!(check(&s, "2001:db8::1", &[]).ok);
        assert!(check(&s, "[2001:db8::2]:443", &[]).ok);
        assert_eq!(check(&s, "2001:db8::5", &[]).code, "excluded");
        assert_eq!(check(&s, "2001:db9::1", &[]).code, "out_of_scope");
        // IDN names compare in punycode
        assert!(check(&s, "www.xn--e1afmkfd.xn--j1amh", &[]).ok);
        assert!(check(&s, "www.пример.укр", &[]).ok);
        // a name in scope through its known address; a neighbour on the same address excluded
        let hosts = vec![
            KnownHost {
                name: "app.example.test".into(),
                ip: "198.51.100.7".into(),
            },
            KnownHost {
                name: "shop.example.test".into(),
                ip: "198.51.100.7".into(),
            },
        ];
        let c = check(&s, "198.51.100.7", &hosts);
        assert_eq!(c.code, "excluded");
        assert_eq!(c.via.as_deref(), Some("shop.example.test"));
        assert_eq!(check(&s, "app.example.test", &hosts).code, "excluded");
        assert!(check(&s, "198.51.100.8", &hosts).ok);
        // address blocks: inside a wider target, IPv6 target itself
        assert!(check_target(&s, "198.51.100.128/25", "cidr", &[]).ok);
        assert!(check_target(&s, "2001:db8::/64", "cidr", &[]).ok);
        assert!(check_target(&s, "2001:db8::1", "ip", &[]).ok);
        assert_eq!(
            check_target(&s, "203.0.113.0/24", "cidr", &[]).code,
            "out_of_scope"
        );
    }

    #[test]
    fn every_network_target_is_checked_in_active_phase() {
        // no switches or "active" marks: a target in scope and not excluded is checked
        let s = sc();
        assert!(check(&s, "contoso.ua", &[]).ok);
        assert!(check_target(&s, "203.0.113.0/24", "cidr", &[]).ok);
        assert_eq!(check(&s, "mail.contoso.ua", &[]).code, "excluded");
    }

    #[test]
    fn risk_rule() {
        let l = vec![
            serde_json::json!({"sev": "crit", "status": "new"}),
            serde_json::json!({"sev": "high", "status": "false"}),
        ];
        assert_eq!(risk_score(&l), 25);
        // Same numbers as `FOCA_RULES.riskScore` (qa/data-invariants.mjs).
        let docs: Vec<Value> = (0..3)
            .map(|_| serde_json::json!({"sev": "high", "status": "new", "category": "docs"}))
            .collect();
        // 1 − (1 − .12)(1 − .06)(1 − .04) = 20.6
        assert_eq!(risk_score(&docs), 21);
        let mut mixed = docs.clone();
        mixed.push(serde_json::json!({"sev": "high", "status": "new", "category": "web"}));
        mixed.push(serde_json::json!({"sev": "crit", "status": "new", "category": "web", "tags": ["out_of_scope"]}));
        assert_eq!(risk_score(&mixed), 30);
        assert_eq!(risk_level(Some(93), false), "high");
        assert_eq!(risk_level(Some(93), true), "crit");
        assert_eq!(risk_level(Some(40), true), "mid");
        assert_eq!(risk_level(None, true), "none");
    }

    /// The shared contract fixture: `qa/data-invariants.mjs` checks `FOCA_RULES.riskScore` on the
    /// same cases, so the UI and the core cannot drift apart.
    #[test]
    fn risk_contract_fixture() {
        let fx: Value =
            serde_json::from_str(include_str!("../../../../tests/fixtures/risk/mixed.json"))
                .unwrap();
        for c in fx["cases"].as_array().unwrap() {
            let list = c["findings"].as_array().unwrap();
            assert_eq!(
                u64::from(risk_score(list)),
                c["score"].as_u64().unwrap(),
                "{}",
                c["name"]
            );
        }
    }
}
