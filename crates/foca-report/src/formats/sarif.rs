//! Pure-Rust SARIF 2.1.0 JSON generator (`ExportFormat::Sarif`).
//!
//! Produces a Static Analysis Results Interchange Format (SARIF) v2.1.0 log compatible with
//! GitHub Code Scanning, GitLab SAST, DefectDojo, and IDE SARIF viewers.

use std::collections::BTreeMap;

use foca_core::api::{Finding, Snapshot};
use foca_core::{FindingStatus, Severity};
use serde_json::{json, Value};

use crate::mask::{mask_snapshot, Redactor};
use crate::opts::{ExportOptions, SecretMode};

const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
const TOOL_URL: &str = "https://github.com/SinonApp/FOCA-rs";

fn sarif_level(sev: Severity) -> &'static str {
    match sev {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Info => "note",
    }
}

fn rule_id_of(f: &Finding) -> String {
    let r = f.provenance.rule.trim();
    if !r.is_empty() {
        r.to_string()
    } else {
        format!("foca.{}", f.category.to_lowercase().replace(' ', "_"))
    }
}

fn rule_tags(f: &Finding) -> Vec<String> {
    let mut tags = Vec::new();
    if !f.category.is_empty() {
        tags.push(f.category.clone());
    }
    if !f.mitre.trim().is_empty() && !tags.contains(&f.mitre) {
        tags.push(f.mitre.clone());
    }
    for c in &f.cve {
        if !c.is_empty() && !tags.contains(c) {
            tags.push(c.clone());
        }
    }
    tags
}

/// Builds a SARIF 2.1.0 JSON [`Value`] from `snap` using `opts` redaction/pretty settings.
pub fn build_sarif(snap: &Snapshot, opts: &ExportOptions) -> Value {
    let masked;
    let effective = if opts.redact_pii {
        masked = mask_snapshot(snap);
        &masked
    } else {
        snap
    };
    let mode = if opts.include_secrets {
        SecretMode::Full
    } else {
        SecretMode::Hide
    };
    let red = Redactor::new(effective, mode, opts.lang);

    let mut rules_map: BTreeMap<String, Value> = BTreeMap::new();
    let mut results: Vec<Value> = Vec::new();

    for f in &effective.findings {
        if f.status == FindingStatus::FalsePositive {
            continue;
        }
        let rid = rule_id_of(f);
        let title = red.text(&f.title);
        let desc = red.text(&f.description);
        let rec = red.text(&f.recommendation);
        let level = sarif_level(f.sev);

        rules_map.entry(rid.clone()).or_insert_with(|| {
            let mut props = serde_json::Map::new();
            let tags = rule_tags(f);
            if !tags.is_empty() {
                props.insert("tags".into(), json!(tags));
            }
            if let Some(cvss) = f.cvss {
                props.insert("security-severity".into(), json!(format!("{cvss:.1}")));
            }
            json!({
                "id": rid,
                "name": rid,
                "shortDescription": { "text": title },
                "fullDescription": { "text": if desc.is_empty() { &title } else { &desc } },
                "help": { "text": if rec.is_empty() { &desc } else { &rec } },
                "defaultConfiguration": { "level": level },
                "properties": Value::Object(props),
            })
        });

        let ev = red.text(&f.evidence);
        let msg = if ev.is_empty() {
            title.clone()
        } else {
            format!("{title}: {ev}")
        };
        let uri = f
            .url
            .as_deref()
            .filter(|u| !u.trim().is_empty())
            .map(|u| red.text(u))
            .filter(|u| !u.trim().is_empty())
            .unwrap_or_else(|| {
                if f.host.trim().is_empty() {
                    "project".to_string()
                } else {
                    f.host.clone()
                }
            });

        let mut res = json!({
            "ruleId": rid,
            "level": level,
            "message": { "text": msg },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": uri }
                }
            }],
            "partialFingerprints": {
                "focaFindingId": f.id.to_string()
            }
        });
        if f.status == FindingStatus::Fixed {
            res["suppressions"] = json!([{
                "kind": "inSource",
                "justification": "fixed"
            }]);
        }
        results.push(res);
    }

    let rules: Vec<Value> = rules_map.into_values().collect();
    json!({
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "FOCA-rs",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": TOOL_URL,
                    "rules": rules
                }
            },
            "results": results
        }]
    })
}

/// Serializes the SARIF 2.1.0 log and returns `(bytes, result_count)`.
pub fn export_sarif(snap: &Snapshot, opts: &ExportOptions) -> (Vec<u8>, usize) {
    let val = build_sarif(snap, opts);
    let count = val["runs"][0]["results"].as_array().map_or(0, Vec::len);
    let bytes = if opts.pretty {
        serde_json::to_vec_pretty(&val)
    } else {
        serde_json::to_vec(&val)
    }
    .unwrap_or_default();
    (bytes, count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use foca_core::api::{FindingProvenance, FindingRel};

    fn sample_finding(id: u64, sev: Severity, status: FindingStatus, rule: &str) -> Finding {
        Finding {
            id,
            title: "Exposed secret".into(),
            sev,
            status,
            host: "app.example.com".into(),
            category: "Secrets".into(),
            confidence: foca_core::FindingConfidence::Confirmed,
            surface: foca_core::FindingSurface::Server,
            source: "recon".into(),
            module: "recon".into(),
            active: false,
            time: String::new(),
            first_scan: None,
            fixed_scan: None,
            tags: vec![],
            cve: vec![],
            cvss: Some(8.2),
            mitre: "T1552".into(),
            description: "Token found".into(),
            recommendation: "Revoke key".into(),
            evidence: "key={{s:SuperSecret123}}".into(),
            request: String::new(),
            url: Some("https://app.example.com/config.js".into()),
            doc: None,
            notes: vec![],
            photos: vec![],
            rel: FindingRel::default(),
            provenance: FindingProvenance {
                rule: rule.into(),
                ..Default::default()
            },
        }
    }

    #[test]
    fn sarif_schema_rules_dedup_and_secret_redaction() {
        let snap = Snapshot {
            findings: vec![
                sample_finding(1, Severity::High, FindingStatus::New, "recon.js.secret"),
                sample_finding(2, Severity::Medium, FindingStatus::Fixed, "recon.js.secret"),
                sample_finding(3, Severity::Low, FindingStatus::FalsePositive, "fp.rule"),
            ],
            ..Default::default()
        };

        let opts = ExportOptions {
            include_secrets: false,
            ..Default::default()
        };
        let (bytes, count) = export_sarif(&snap, &opts);
        assert_eq!(count, 2, "false positives are excluded");
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["version"], "2.1.0");
        assert_eq!(
            v["runs"][0]["tool"]["driver"]["rules"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(v["runs"][0]["results"][0]["level"], "error");
        assert_eq!(v["runs"][0]["results"][1]["level"], "warning");
        assert_eq!(
            v["runs"][0]["results"][1]["suppressions"][0]["kind"],
            "inSource"
        );
        let txt = String::from_utf8(bytes).unwrap();
        assert!(!txt.contains("SuperSecret123"), "secret leaked: {txt}");
    }
}
