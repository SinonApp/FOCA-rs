//! Engine state stored in the project file (the project `settings` table): network facts (hosts
//! and DNS/SPF/DMARC/AXFR findings), the finding id map, extra scan record fields, out-of-scope
//! candidate decisions and cleaned copy details. Also re-analysis that merges them in.

use std::collections::{BTreeMap, BTreeSet};

use foca_analysis::Analysis;
use foca_core::api::{self, FindingProvenance, FindingRel};
use foca_core::{FindingStatus, Severity};
use foca_store::ProjectDb;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::CmdError;

pub const K_NET: &str = "engine.net";
pub const K_FIDS: &str = "engine.fids";
pub const K_OOS: &str = "engine.oos";
pub const K_CLEANED: &str = "engine.cleaned";
pub const K_ALERT_SNAP: &str = "engine.alert_snap";
pub const K_ALERT_FIRED: &str = "engine.alert_fired";
pub const K_ALERT_LOG: &str = "engine.alert_log";
pub const K_ALERT_CFG: &str = "engine.alert_cfg";
/// Earlier finding id -> the finding that took it over (PII groups, product merges).
pub const K_ALIASES: &str = "engine.finding_aliases";

/// Keeps the takeover links of an analysis across runs: chains resolve to the current finding,
/// and an id that stands on its own again stops being an alias.
pub fn record_aliases(db: &ProjectDb, a: &foca_analysis::Analysis) -> Result<(), CmdError> {
    let mut m: BTreeMap<u64, u64> = get(db, K_ALIASES);
    let before = m.clone();
    for (old, new) in &a.aliases {
        m.insert(*old, *new);
    }
    let links = m.clone();
    for target in m.values_mut() {
        for _ in 0..16 {
            match links.get(target) {
                Some(next) if next != target => *target = *next,
                _ => break,
            }
        }
    }
    let live: std::collections::BTreeSet<u64> = a.findings.iter().map(|f| f.id).collect();
    m.retain(|old, new| old != new && !live.contains(old));
    if m != before {
        put(db, K_ALIASES, &m)?;
    }
    Ok(())
}

pub fn scan_key(id: &str) -> String {
    format!("engine.scan.{id}")
}

pub fn get<T: for<'de> Deserialize<'de> + Default>(db: &ProjectDb, key: &str) -> T {
    db.setting(key)
        .ok()
        .flatten()
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default()
}

pub fn put<T: Serialize>(db: &ProjectDb, key: &str, v: &T) -> Result<(), CmdError> {
    db.set_setting(key, &serde_json::to_value(v)?)?;
    Ok(())
}

/// A host from the network stage.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct NetHost {
    pub name: String,
    pub ip: String,
    pub role: String,
    pub tech: String,
    pub cloud: String,
    pub source: String,
    pub services: Vec<(String, String, String)>,
    pub dns: Vec<(String, String, String)>,
    pub asn: Option<String>,
    pub tls: Option<Value>,
    pub first_scan: Option<String>,
    /// Dangling CNAME: the chain target.
    pub dangling: Option<String>,
    /// Result of the built-in port scan (`scan::ports::PortsScanInfo`, full profile only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ports_scan: Option<Value>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct NetFacts {
    pub hosts: BTreeMap<String, NetHost>,
    pub findings: BTreeMap<u64, api::Finding>,
    /// Subdomains from CT (crt.sh) and sources: candidates for the DNS stage and `oos`.
    pub ct_hosts: BTreeSet<String>,
}

impl NetFacts {
    pub fn host(&mut self, name: &str) -> &mut NetHost {
        self.hosts
            .entry(name.to_string())
            .or_insert_with(|| NetHost {
                name: name.to_string(),
                ip: "-".into(),
                tech: "-".into(),
                cloud: "-".into(),
                ..Default::default()
            })
    }
}

/// A network stage finding (the id is a stable hash of the rule and the object, as in the analysis).
#[allow(clippy::too_many_arguments)]
pub fn net_finding(
    rule: &str,
    key: &str,
    title: String,
    sev: Severity,
    host: &str,
    category: &str,
    source: &str,
    module: &str,
    active: bool,
    time: &str,
    scan: Option<&str>,
    description: String,
    recommendation: &str,
    evidence: String,
    url: Option<String>,
) -> api::Finding {
    api::Finding {
        id: foca_analysis::findings::finding_id(rule, key),
        title,
        sev,
        status: FindingStatus::New,
        host: host.to_string(),
        category: category.into(),
        confidence: foca_core::FindingConfidence::Confirmed,
        surface: foca_analysis::infra::surface_for_category(category),
        source: source.into(),
        module: module.into(),
        active,
        time: time.to_string(),
        first_scan: scan.map(str::to_string),
        fixed_scan: None,
        tags: vec![],
        cve: vec![],
        cvss: None,
        mitre: String::new(),
        description,
        recommendation: recommendation.into(),
        evidence,
        request: String::new(),
        url,
        doc: None,
        notes: vec![],
        photos: vec![],
        rel: FindingRel::default(),
        provenance: FindingProvenance {
            rule: rule.into(),
            fields: vec![],
            docs: vec![],
        },
    }
}

/// Map between hash finding ids and short numbers (screens and `f<id>:<k>` work with small numbers).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct FidMap {
    pub map: BTreeMap<u64, u64>,
    pub next: u64,
}

impl FidMap {
    pub fn seq(&mut self, hash: u64) -> u64 {
        if let Some(s) = self.map.get(&hash) {
            return *s;
        }
        self.next = self.next.max(self.map.values().copied().max().unwrap_or(0)) + 1;
        self.map.insert(hash, self.next);
        self.next
    }
    pub fn get(&self, hash: u64) -> u64 {
        self.map.get(&hash).copied().unwrap_or(hash)
    }
    /// Drops the numbers of deleted findings (`scan_delete`).
    pub fn forget(&mut self, gone: &[u64]) {
        self.map.retain(|h, _| !gone.contains(h));
    }
    pub fn hash_of(&self, seq: u64) -> Option<u64> {
        self.map.iter().find(|(_, s)| **s == seq).map(|(h, _)| *h)
    }
}

/// Assigns short numbers to all project findings (deterministically, by severity and title).
pub fn assign_fids(db: &ProjectDb) -> Result<FidMap, CmdError> {
    let mut m: FidMap = get(db, K_FIDS);
    let before = m.clone();
    let mut fl = db.findings()?;
    fl.sort_by(|a, b| {
        a.sev
            .cmp(&b.sev)
            .then(a.title.cmp(&b.title))
            .then(a.id.cmp(&b.id))
    });
    for f in &fl {
        m.seq(f.id);
    }
    if m != before {
        put(db, K_FIDS, &m)?;
    }
    Ok(m)
}

fn host_dns_ips(ip: &str, dns: &[(String, String, String)]) -> Vec<std::net::IpAddr> {
    let mut ips = Vec::new();
    for raw in ip.split([',', ' ']).chain(
        dns.iter()
            .filter(|(rt, _, _)| matches!(rt.as_str(), "A" | "AAAA"))
            .map(|(_, val, _)| val.as_str()),
    ) {
        if let Some(addr) = foca_analysis::util::parse_ip(raw) {
            if !ips.contains(&addr) {
                ips.push(addr);
            }
        }
    }
    ips
}

fn host_is_internal(name: &str, ip: &str, dns: &[(String, String, String)]) -> bool {
    foca_analysis::util::is_internal_fqdn(name)
        || host_dns_ips(ip, dns)
            .into_iter()
            .any(foca_analysis::util::is_private_ip)
}

pub(crate) fn merge_facts(
    a: &mut Analysis,
    f: &NetFacts,
    scan_id: Option<&str>,
    prev: &foca_analysis::PrevState,
) {
    let time_now = f
        .findings
        .values()
        .next()
        .map(|nf| nf.time.clone())
        .unwrap_or_default();
    for h in f.hosts.values() {
        let internal = host_is_internal(&h.name, &h.ip, &h.dns);
        let priv_dns: Vec<String> = host_dns_ips(&h.ip, &h.dns)
            .into_iter()
            .filter(|addr| foca_analysis::util::is_rfc_private_or_cgnat(*addr))
            .map(|addr| addr.to_string())
            .collect();
        if !priv_dns.is_empty() {
            let detail = priv_dns.join(", ");
            let nf = foca_analysis::infra::finding(foca_analysis::infra::InfraFinding {
                code: "dns_private_ip",
                sev: Severity::Low,
                host: &h.name,
                object: &h.name,
                detail: &detail,
                evidence: format!("{} -> {detail}", h.name),
                module: "dns",
                active: false,
                time: &time_now,
                scan: scan_id,
                url: Some(format!("dns://{}", h.name)),
                tags: vec!["internal".into()],
            });
            a.resolved.retain(|id| *id != nf.id);
            if !a.findings.iter().any(|x| x.id == nf.id) {
                a.findings.push(nf);
            }
        }
        if let Some(x) = a.hosts.iter_mut().find(|x| x.name == h.name) {
            if (x.ip.is_empty() || x.ip == "-") && !h.ip.is_empty() {
                x.ip = h.ip.clone();
            }
            if (x.tech.is_empty() || x.tech == "-") && !h.tech.is_empty() {
                x.tech = h.tech.clone();
            }
            if x.services.is_empty() {
                x.services = h.services.clone();
            }
            if !h.role.is_empty() && (x.role.is_empty() || x.role == "-") {
                x.role = h.role.clone();
            }
            x.internal |= internal;
            continue;
        }
        a.hosts.push(api::Host {
            name: h.name.clone(),
            ip: h.ip.clone(),
            role: if h.role.is_empty() {
                "-".into()
            } else {
                h.role.clone()
            },
            tech: h.tech.clone(),
            cloud: h.cloud.clone(),
            services: h.services.clone(),
            source: h.source.clone(),
            internal,
            sev: "ok".into(),
            first_scan: h.first_scan.clone().or(scan_id.map(str::to_string)),
            scope: String::new(),
        });
    }
    for nf in f.findings.values() {
        a.resolved.retain(|id| *id != nf.id);
        if !a.findings.iter().any(|x| x.id == nf.id) {
            a.findings.push(nf.clone());
        }
    }
    // TLS settings of CDN edges belong to the provider's dashboard; then one finding per rule
    // and host instead of one per port.
    let mut dropped =
        foca_analysis::infra::adjust_cdn_edges(&mut a.findings, &a.hosts, &prev.findings);
    dropped.extend(foca_analysis::portmerge::merge_ports(
        &mut a.findings,
        &prev.findings,
    ));
    let ids: std::collections::BTreeSet<u64> = a.findings.iter().map(|f| f.id).collect();
    a.resolved
        .retain(|id| !ids.contains(id) && !dropped.contains(id));
    for id in dropped {
        if !a.dropped.contains(&id) {
            a.dropped.push(id);
        }
    }
}

/// Merges public e-mail contacts collected by site recon and Email Intel (`engine.recon`) into
/// `a.emails`.
pub(crate) fn merge_recon_contacts(a: &mut Analysis, recon_json: &serde_json::Value) {
    let empty = serde_json::Map::new();
    let sites = recon_json
        .get("sites")
        .and_then(|v| v.as_object())
        .unwrap_or(&empty);
    let mut seen: std::collections::BTreeSet<String> = a
        .emails
        .iter()
        .map(|e| e.addr.to_ascii_lowercase())
        .collect();

    let mut push_email = |addr: &str, src: String| {
        let lower = addr.trim().to_ascii_lowercase();
        if lower.is_empty() || !lower.contains('@') || !seen.insert(lower.clone()) {
            return;
        }
        let role = foca_analysis::emails::is_role(&lower);
        a.emails.push(api::Email {
            addr: lower,
            login: None,
            name: None,
            found: true,
            src,
            role,
        });
    };

    for (host, site) in sites {
        let Some(report) = site.get("report") else {
            continue;
        };
        if let Some(arr) = report
            .get("contacts")
            .and_then(|c| c.get("emails"))
            .and_then(|v| v.as_array())
        {
            for addr in arr.iter().filter_map(|v| v.as_str()) {
                push_email(addr, format!("site:{host}"));
            }
        }
        if let Some(secs) = report
            .get("wellknown")
            .and_then(|w| w.get("security"))
            .and_then(|v| v.as_array())
        {
            for sec in secs {
                if let Some(arr) = sec.get("emails").and_then(|v| v.as_array()) {
                    for addr in arr.iter().filter_map(|v| v.as_str()) {
                        push_email(addr, format!("security.txt:{host}"));
                    }
                }
            }
        }
    }
    // Email Intel adds the addresses the site pages did not have (`intel:soa,dmarc`)
    let intel = recon_json["email_intel"]["emails"].as_array();
    for e in intel.into_iter().flatten() {
        let Some(addr) = e["addr"].as_str() else {
            continue;
        };
        let srcs: Vec<&str> = e["sources"]
            .as_array()
            .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
            .unwrap_or_default();
        push_email(addr, format!("intel:{}", srcs.join(",")));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finding_aliases_follow_chains_and_drop_revived_ids() {
        let dir = tempfile::tempdir().unwrap();
        let st = foca_store::Store::open(dir.path()).unwrap();
        let p = st
            .create_project(&foca_store::NewProject {
                name: "aliases.example".into(),
                ..Default::default()
            })
            .unwrap();
        let db = st.open_project(&p.id).unwrap();
        let a = Analysis {
            aliases: vec![(1, 2), (3, 2)],
            ..Default::default()
        };
        record_aliases(&db, &a).unwrap();
        // the group itself is joined into a later summary; 3 comes back on its own
        let b = Analysis {
            aliases: vec![(2, 9)],
            findings: vec![foca_core::api::Finding {
                id: 3,
                ..Default::default()
            }],
            ..Default::default()
        };
        record_aliases(&db, &b).unwrap();
        let m: BTreeMap<u64, u64> = get(&db, K_ALIASES);
        assert_eq!(m, BTreeMap::from([(1, 9), (2, 9)]));
    }

    #[test]
    fn email_intel_addresses_join_with_their_sources() {
        let mut a = Analysis::default();
        let recon = serde_json::json!({
            "sites": { "univ.edu.ua": { "report": { "contacts": { "emails": ["kanc@univ.edu.ua"] } } } },
            "email_intel": { "emails": [
                { "addr": "kanc@univ.edu.ua", "sources": ["mailto"] },
                { "addr": "hostmaster@univ.edu.ua", "sources": ["soa", "rdap"], "pgp": true }
            ] }
        });
        merge_recon_contacts(&mut a, &recon);
        let src: Vec<(&str, &str)> = a
            .emails
            .iter()
            .map(|e| (e.addr.as_str(), e.src.as_str()))
            .collect();
        assert_eq!(
            src,
            vec![
                ("kanc@univ.edu.ua", "site:univ.edu.ua"),
                ("hostmaster@univ.edu.ua", "intel:soa,rdap")
            ]
        );
    }

    #[test]
    fn recon_contacts_merge_dedups_and_sets_provenance() {
        let mut a = Analysis::default();
        a.emails.push(api::Email {
            addr: "existing@corp.test".into(),
            found: true,
            src: "doc.pdf".into(),
            ..Default::default()
        });
        let recon = serde_json::json!({
            "sites": {
                "www.corp.test": {
                    "report": {
                        "contacts": {
                            "emails": ["Existing@corp.test", "info@corp.test", "alice@corp.test"]
                        },
                        "wellknown": {
                            "security": [
                                { "emails": ["security@corp.test", "info@corp.test"] }
                            ]
                        }
                    }
                }
            }
        });
        merge_recon_contacts(&mut a, &recon);
        assert_eq!(a.emails.len(), 4);
        let info = a
            .emails
            .iter()
            .find(|e| e.addr == "info@corp.test")
            .unwrap();
        assert!(info.role);
        assert_eq!(info.src, "site:www.corp.test");
        let alice = a
            .emails
            .iter()
            .find(|e| e.addr == "alice@corp.test")
            .unwrap();
        assert!(!alice.role);
        assert_eq!(alice.src, "site:www.corp.test");
        let sec = a
            .emails
            .iter()
            .find(|e| e.addr == "security@corp.test")
            .unwrap();
        assert_eq!(sec.src, "security.txt:www.corp.test");
    }

    #[test]
    fn rfc1918_rfc4193_cgnat_sets_internal_and_emits_dns_private_ip() {
        let mut a = foca_analysis::Analysis::default();
        let mut nf = NetFacts::default();
        let rfc1918 = NetHost {
            name: "int-db.example.test".into(),
            ip: "172.17.12.6".into(),
            dns: vec![("A".into(), "172.17.12.6".into(), String::new())],
            ..Default::default()
        };
        nf.hosts.insert(rfc1918.name.clone(), rfc1918);

        let ula = NetHost {
            name: "ula.example.test".into(),
            ip: "fd12:3456:789a::1".into(),
            dns: vec![("AAAA".into(), "fd12:3456:789a::1".into(), String::new())],
            ..Default::default()
        };
        nf.hosts.insert(ula.name.clone(), ula);

        let cgnat = NetHost {
            name: "cgnat.example.test".into(),
            ip: "100.64.10.2".into(),
            dns: vec![("A".into(), "100.64.10.2".into(), String::new())],
            ..Default::default()
        };
        nf.hosts.insert(cgnat.name.clone(), cgnat);

        let pubh = NetHost {
            name: "www.example.test".into(),
            ip: "93.184.216.34".into(),
            ..Default::default()
        };
        nf.hosts.insert(pubh.name.clone(), pubh);

        merge_facts(
            &mut a,
            &nf,
            Some("s1"),
            &foca_analysis::PrevState::default(),
        );

        for name in [
            "int-db.example.test",
            "ula.example.test",
            "cgnat.example.test",
        ] {
            let host = a.hosts.iter().find(|h| h.name == name).unwrap();
            assert!(host.internal, "{name} should compute internal=true");
            assert!(
                a.findings
                    .iter()
                    .any(|f| f.host == name && f.provenance.rule == "infra.dns_private_ip"),
                "{name} must emit infra.dns_private_ip: {:?}",
                a.findings
            );
        }
        let pub_host = a
            .hosts
            .iter()
            .find(|h| h.name == "www.example.test")
            .unwrap();
        assert!(!pub_host.internal);
        assert!(a.findings.iter().all(|f| f.host != "www.example.test"
            && f.provenance.rule != "infra.dns_private_ip"
            || f.host != "www.example.test"));
    }
}
