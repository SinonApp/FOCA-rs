//! Integration test for 1-tap `finding_bulk_triage` by rule (`false` / `accepted` / `fixed`).

use std::sync::Arc;

use foca_engine::{Engine, EngineConfig, MemoryEvents, MemoryKeys};
use serde_json::json;

#[tokio::test]
async fn findings_bulk_triage_updates_matching_rule_only() {
    let dir = tempfile::tempdir().unwrap();
    let eng = Engine::open(
        EngineConfig::new(dir.path()),
        Arc::new(MemoryKeys::new()),
        Arc::new(MemoryEvents::new()),
    )
    .unwrap();

    let demo = eng.invoke("demo_case_import", json!({})).await.unwrap();
    let pid = demo["project"].as_str().unwrap().to_string();
    let snap = eng
        .invoke("project_snapshot", json!({ "id": pid }))
        .await
        .unwrap();
    let findings = snap["findings"].as_array().unwrap();
    // Pick a rule present on at least 1 finding in the demo case and another different rule.
    let target_rule = findings
        .iter()
        .find_map(|f| f["provenance"]["rule"].as_str())
        .filter(|r| !r.is_empty())
        .expect("demo case has finding rules")
        .to_string();
    let matching_ids: Vec<u64> = findings
        .iter()
        .filter(|f| f["provenance"]["rule"].as_str() == Some(target_rule.as_str()))
        .filter_map(|f| f["id"].as_u64())
        .collect();
    assert!(!matching_ids.is_empty());

    let other_before: Vec<(u64, String)> = findings
        .iter()
        .filter(|f| f["provenance"]["rule"].as_str() != Some(target_rule.as_str()))
        .filter_map(|f| Some((f["id"].as_u64()?, f["status"].as_str()?.to_string())))
        .collect();

    for st in ["accepted", "false", "fixed"] {
        let res = eng
            .invoke(
                "finding_bulk_triage",
                json!({ "project": pid, "rule": target_rule, "status": st }),
            )
            .await
            .unwrap();
        assert_eq!(res["rule"], target_rule);
        assert_eq!(res["status"], st);
        assert_eq!(
            res["updated"].as_u64().unwrap() as usize,
            matching_ids.len()
        );

        let after = eng
            .invoke("project_snapshot", json!({ "id": pid }))
            .await
            .unwrap();
        let after_arr = after["findings"].as_array().unwrap();
        for f in after_arr {
            let id = f["id"].as_u64().unwrap();
            if matching_ids.contains(&id) {
                assert_eq!(f["status"].as_str(), Some(st), "finding {id} not updated");
            }
        }
        for (oid, ost) in &other_before {
            let cur = after_arr
                .iter()
                .find(|f| f["id"].as_u64() == Some(*oid))
                .unwrap();
            assert_eq!(
                cur["status"].as_str(),
                Some(ost.as_str()),
                "non-matching rule finding {oid} changed status"
            );
        }
    }
}

#[test]
fn findings_tls_audit_emits_canonical_ru_without_raw_en() {
    let issues = foca_net::tls::audit::handshake_issues(None, false, true, true);
    assert_eq!(issues.len(), 2);
    for iss in &issues {
        assert!(
            !iss.detail.contains("does not staple"),
            "raw EN: {}",
            iss.detail
        );
        assert!(!iss.detail.contains("no ALPN"), "raw EN: {}", iss.detail);
    }
}
