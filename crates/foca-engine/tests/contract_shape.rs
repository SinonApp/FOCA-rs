//! Checks the shape of `Engine::invoke` responses against the reference, the demo backend
//! (`ui/js/demo-backend.js`). Reference data: `tests/fixtures/demo_shapes.json`
//! (`node crates/foca-engine/tests/dump_demo_shapes.mjs`). Engine responses must contain every key
//! of the demo (extra keys are allowed) with compatible types. Known gaps (engine `null`s where the
//! demo has a value, empty engine arrays, holes of the reference and reviewed drifts) live in
//! `tests/fixtures/contract_gaps.json`; a new gap fails the test (see [`compare_gaps`]).

mod common;

use std::collections::BTreeSet;

use common::*;
use serde_json::{json, Value};

/// Fields of every `report_verify` answer (also the "missing" one).
const VERIFY_KEYS: &[&str] = &[
    "ok",
    "id",
    "name",
    "exists",
    "actual_sha256",
    "expected_sha256",
    "hash_match",
    "sidecar_present",
    "sig_present",
    "signature_alg",
    "signature_valid",
    "key_alias",
    "key_fingerprint",
    "signature_own_key",
    "custody",
    "status",
];
const VERIFY_STATUSES: &[&str] = &[
    "verified_signed",
    "verified_foreign",
    "verified_hash",
    "tampered",
    "unsigned",
    "missing",
];
/// `Doc.error_kind` values.
const DOC_ERROR_KINDS: &[&str] = &["parse", "download", "http"];

#[derive(Default)]
struct Report {
    errors: Vec<String>,
    empty: BTreeSet<String>,
    nulls: BTreeSet<String>,
}

fn types(s: &Value) -> Vec<String> {
    s["t"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

fn ty(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn check(shape: &Value, v: &Value, path: &str, r: &mut Report) {
    let t = types(shape);
    if v.is_null() {
        if !t.iter().any(|x| x == "null") {
            r.nulls.insert(path.to_string());
        }
        return;
    }
    let vt = ty(v);
    let ok = t.iter().any(|x| x == vt || (x == "map" && vt == "object"));
    if !ok {
        // the demo returns null (no data) and the engine a value: compatible if the demo only has null
        if t == ["null"] {
            return;
        }
        r.errors
            .push(format!("{path}: type {vt}, the demo has {t:?}"));
        return;
    }
    match vt {
        "object" if t.iter().any(|x| x == "map") => {
            if let Some(vs) = shape.get("values").filter(|x| !x.is_null()) {
                for (k, x) in v.as_object().unwrap() {
                    check(vs, x, &format!("{path}.{k}"), r);
                }
            }
        }
        "object" => {
            if let Some(keys) = shape.get("keys").and_then(Value::as_object) {
                let o = v.as_object().unwrap();
                // `demo: true` only marks answers of the demo backend.
                for (k, ks) in keys.iter().filter(|(k, _)| k.as_str() != "demo") {
                    match o.get(k) {
                        Some(x) => check(ks, x, &format!("{path}.{k}"), r),
                        None => r.errors.push(format!("{path}: missing key \"{k}\"")),
                    }
                }
            }
        }
        "array" => {
            let a = v.as_array().unwrap();
            if let Some(items) = shape.get("items").filter(|x| !x.is_null()) {
                if a.is_empty() {
                    r.empty.insert(path.to_string());
                }
                for x in a {
                    check(items, x, &format!("{path}[]"), r);
                }
            }
        }
        _ => {}
    }
}

#[test]
fn contract_shape_matches_demo_backend() {
    std::thread::Builder::new()
        .name("contract_shape".into())
        .stack_size(16 * 1024 * 1024)
        .spawn(|| {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(4)
                .thread_stack_size(16 * 1024 * 1024)
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(contract_shape_matches_demo_backend_inner());
        })
        .unwrap()
        .join()
        .unwrap();
}

async fn contract_shape_matches_demo_backend_inner() {
    let demo: Value = serde_json::from_str(
        &std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/demo_shapes.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let e = env(0).await;
    let mut got: Vec<(String, Value)> = Vec::new();
    macro_rules! c {
        ($name:expr, $cmd:expr, $args:expr) => {{
            let v = e.call($cmd, $args).await;
            got.push(($name.to_string(), v.clone()));
            v
        }};
    }
    c!("project_list", "project_list", json!({}));
    let id = e.project("example.test").await;
    // a corpus project: offline local import plus a passive scan against the local server
    let mut paths = Vec::new();
    for d in std::fs::read_dir(corpus_dir()).unwrap().flatten() {
        if !d.path().is_dir() {
            continue;
        }
        for f in std::fs::read_dir(d.path()).unwrap().flatten() {
            let p = f.path().to_string_lossy().into_owned();
            if !p.ends_with(".json") && !p.ends_with(".py") && !p.ends_with(".md") {
                paths.push(p);
            }
        }
    }
    let imp = e
        .call("doc_import", json!({ "project": id, "paths": paths }))
        .await;
    assert!(imp["imported"].as_u64().unwrap() > 20);
    // Offline import into a new project, search, rules, forensic details.
    c!(
        "import_offline",
        "import_offline",
        json!({ "name": "offline.test", "paths": [paths[0].clone()] })
    );
    c!("demo_case_import", "demo_case_import", json!({}));
    c!("import_cancel", "import_cancel", json!({}));
    c!(
        "docs_search",
        "docs_search",
        json!({ "project": id, "q": "budget" })
    );
    let s0 = e.snap(&id).await;
    let d0 = s0["docs"][0]["id"].clone();
    c!("doc_get", "doc_get", json!({ "project": id, "id": d0 }));
    c!("rules_get", "rules_get", json!({ "project": id }));
    c!(
        "rules_set",
        "rules_set",
        json!({ "project": id, "config": { "presets": ["credentials"], "rules": [{ "id": "r1", "title": "Проект", "pattern": "проект\\s+\\w+", "sev": "low", "enabled": true, "case_insensitive": true, "mask": false }] } })
    );
    c!(
        "rules_test",
        "rules_test",
        json!({ "pattern": "\\d{4}", "text": "код 1234 і 5678" })
    );
    e.passive_scan(&id).await;
    // triage, so that notes, photos and statuses exist
    let s = e.snap(&id).await;
    let fid = s["findings"][0]["id"].clone();
    let fid2 = s["findings"][1]["id"].clone();
    c!(
        "finding_set_status",
        "finding_set_status",
        json!({ "project": id, "id": fid, "status": "confirmed" })
    );
    let rule = s["findings"][0]["provenance"]["rule"]
        .as_str()
        .unwrap_or("secret")
        .to_string();
    c!(
        "finding_bulk_triage",
        "finding_bulk_triage",
        json!({ "project": id, "rule": rule, "status": "accepted" })
    );
    e.call(
        "finding_bulk_triage",
        json!({ "project": id, "rule": rule, "status": "new" }),
    )
    .await;
    c!(
        "finding_update",
        "finding_update",
        json!({ "project": id, "id": fid2, "patch": { "notes": [{ "text": "t", "who": "Вы", "time": "20.11" }] } })
    );
    c!(
        "finding_photo_add",
        "finding_photo_add",
        json!({ "project": id, "id": fid2, "name": "a.jpg" })
    );
    c!(
        "cve_list",
        "cve_list",
        json!({ "product": "microsoft:office", "version": "15.0.4420" })
    );
    c!(
        "finding_playbook",
        "finding_playbook",
        json!({ "project": id, "id": fid2, "lang": "uk" })
    );
    let docs: Vec<Value> = s["docs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["id"].clone())
        .collect();
    c!(
        "doc_delete",
        "doc_delete",
        json!({ "project": id, "ids": [docs[0]] })
    );
    c!(
        "doc_restore",
        "doc_restore",
        json!({ "project": id, "ids": [docs[0]] })
    );
    let enc_exp = c!(
        "project_export_encrypted",
        "project_export_encrypted",
        json!({ "project": id, "password": "ContractPassword!2026", "include_files": true })
    );
    let enc_imp = c!(
        "project_import_encrypted",
        "project_import_encrypted",
        json!({
            "path": enc_exp["path"],
            "password": "ContractPassword!2026",
            "new_name": "Imported Contract"
        })
    );
    e.call("project_delete", json!({ "id": enc_imp["project"]["id"] }))
        .await;
    let docx = s["docs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["ext"] == "docx")
        .unwrap()["id"]
        .clone();
    c!(
        "doc_clean",
        "doc_clean",
        json!({ "project": id, "ids": [docx, docs[1]] })
    );
    c!("hygiene_get", "hygiene_get", json!({ "project": id }));
    let shared = corpus_dir().join("forensics/signed.pdf");
    let shared = shared.to_string_lossy();
    c!(
        "hygiene_get_file",
        "hygiene_get",
        json!({ "path": shared, "name": "a.pdf" })
    );
    c!(
        "doc_clean_file",
        "doc_clean",
        json!({ "path": shared, "name": "a.pdf" })
    );
    let sec = s["secrets"][0]["id"].clone();
    c!(
        "secret_reveal",
        "secret_reveal",
        json!({ "project": id, "id": sec })
    );
    c!(
        "secret_hibp_check",
        "secret_hibp_check",
        json!({ "project": id, "id": sec })
    );
    let fref = s["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["evidence"].as_str().is_some_and(|e| e.contains("{{s:")))
        .map(|f| json!(format!("f{}:0", f["id"])))
        .unwrap();
    c!(
        "secret_reveal_ref",
        "secret_reveal",
        json!({ "project": id, "id": fref })
    );
    c!(
        "report_preview",
        "report_preview",
        json!({ "project": id, "opts": { "tpl": "Полный отчёт пентеста", "tpl_id": "full", "fmt": "html", "theme": "dark", "lang": "RU", "sections": { "summary": true, "findings": true } } })
    );
    c!(
        "report_preview",
        "report_preview",
        json!({ "project": id, "opts": { "tpl_id": "full", "fmt": "md", "lang": "EN" } })
    );
    c!(
        "report_preview",
        "report_preview",
        json!({ "project": id, "opts": { "tpl_id": "full", "fmt": "docx", "lang": "RU" } })
    );
    let rep = c!(
        "report_build",
        "report_build",
        json!({ "project": id, "opts": { "tpl": "Полный отчёт пентеста", "tpl_id": "full", "fmt": "html", "lang": "RU", "min_sev": "low", "confirmed": false, "sections": { "summary": true, "findings": true } } })
    );
    c!(
        "report_build",
        "report_build",
        json!({ "project": id, "opts": { "tpl_id": "brief", "fmt": "md", "lang": "UA" } })
    );
    c!(
        "report_build",
        "report_build",
        json!({ "project": id, "template": "compliance", "opts": { "fmt": "html", "lang": "UA" } })
    );
    c!(
        "report_templates",
        "report_templates",
        json!({ "lang": "UA" })
    );
    c!(
        "report_logo_set",
        "report_logo_set",
        json!({ "data": "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAgAAAAECAIAAAA8r+mnAAAAJUlEQVR42mNgCDghF3DCJuBEVMCJioAT0wJObAk4cSngBAP1JAAgOzAh+r1X4QAAAABJRU5ErkJggg==", "name": "logo.png" })
    );
    c!("report_logo_get", "report_logo_get", json!({}));
    c!("report_logo_clear", "report_logo_clear", json!({}));
    c!("report_list", "report_list", json!({ "project": id }));
    let rep_cust = c!(
        "report_build",
        "report_build",
        json!({ "project": id, "custody": true, "opts": { "tpl_id": "full", "fmt": "html", "lang": "UK" } })
    );
    let ver = c!(
        "report_verify",
        "report_verify",
        json!({ "project": id, "id": rep["id"] })
    );
    let ver_cust = c!(
        "report_verify",
        "report_verify",
        json!({ "project": id, "id": rep_cust["id"] })
    );
    // engine → demo direction for report_verify: every documented field is always present
    for v in [&ver, &ver_cust] {
        for k in VERIFY_KEYS {
            assert!(v.get(*k).is_some(), "report_verify lacks «{k}»: {v}");
        }
        let st = v["status"].as_str().unwrap_or("");
        assert!(VERIFY_STATUSES.contains(&st), "report_verify status {st}");
    }
    c!(
        "report_delete",
        "report_delete",
        json!({ "project": id, "id": rep["id"] })
    );
    c!(
        "export_build",
        "export_build",
        json!({ "project": id, "kind": "users", "fmt": "dict", "opts": { "dict": "users" } })
    );
    e.call(
        "export_build",
        json!({ "project": id, "kind": "users", "fmt": "dict", "opts": { "dict": "logins", "ad_domain": "CORP" } }),
    )
    .await;
    e.call(
        "export_build",
        json!({ "project": id, "kind": "all", "fmt": "dict", "opts": { "dict": "context" } }),
    )
    .await;
    c!(
        "wordlist_preview",
        "wordlist_preview",
        json!({ "project": id, "kind": "logins", "ad_domain": "CORP", "limit": 50 })
    );
    e.call(
        "wordlist_preview",
        json!({ "project": id, "kind": "context", "limit": 50 }),
    )
    .await;
    c!(
        "alert_rules_get",
        "alert_rules_get",
        json!({ "project": id })
    );
    c!(
        "alert_rules_set",
        "alert_rules_set",
        json!({ "project": id, "patch": { "enabled": false, "min_severity": "warn" } })
    );
    c!(
        "alert_test",
        "alert_test",
        json!({ "project": id, "channel": "webhook" })
    );
    c!("risk_trend_get", "risk_trend_get", json!({ "project": id }));
    c!("signatures_status", "signatures_status", json!({}));
    // the local server has no bundle: the check ends with `no_update` and fills `last_check`
    c!(
        "signatures_update",
        "signatures_update",
        json!({ "url": format!("{}/sig-feed/signatures.bundle", e.server.url()) })
    );
    c!("signatures_rollback", "signatures_rollback", json!({}));
    // the update check reaches the local server (404): outcome "error", same keys as the demo
    c!(
        "update_status",
        "update_status",
        json!({ "flavor": "foss" })
    );
    c!("update_check", "update_check", json!({ "flavor": "foss" }));
    c!(
        "update_status",
        "update_status",
        json!({ "flavor": "foss" })
    );
    c!("update_cancel", "update_cancel", json!({}));
    c!("plugins_list", "plugins_list", json!({}));
    c!(
        "plugin_install",
        "plugin_install",
        json!({ "manifest": { "id": "demo-check", "name": "Demo Check", "version": "1.0.0", "author": "QA", "kind": "analyzer", "runtime": "declarative", "permissions": ["meta:read"], "declarative": { "extract_kind": "meta_pattern", "pattern": "TEST-[0-9]+" } } })
    );
    c!(
        "plugin_toggle",
        "plugin_toggle",
        json!({ "id": "demo-check", "enabled": false })
    );
    c!(
        "plugin_run_test",
        "plugin_run_test",
        json!({ "id": "ua-gov-edrpou-enricher", "target": "example.ua", "passive": true, "sample_body": "EDRPOU 12345678" })
    );
    c!(
        "plugin_remove",
        "plugin_remove",
        json!({ "id": "demo-check" })
    );
    e.call(
        "settings_set",
        json!({ "patch": { "ai": { "provider": "deepseek", "model": "deepseek-chat" } } }),
    )
    .await;
    e.call(
        "key_set",
        json!({ "service": "ai", "value": "sk-test-0000000000" }),
    )
    .await;
    c!(
        "i18n_bundle",
        "i18n_bundle",
        json!({ "lang": "auto", "device_locale": "uk-UA", "include_help": false })
    );
    c!(
        "i18n_bundle",
        "i18n_bundle",
        json!({ "lang": "en", "include_help": true })
    );
    c!("licenses_get", "licenses_get", json!({}));
    c!(
        "ai_models_list",
        "ai_models_list",
        json!({ "provider": "openai" })
    );
    let ap = c!(
        "ai_preview",
        "ai_preview",
        json!({ "project": id, "opts": {} })
    );
    let sm = c!(
        "ai_summarize",
        "ai_summarize",
        json!({ "project": id, "preview_id": ap["id"], "opts": {} })
    );
    c!(
        "ai_summaries_list",
        "ai_summaries_list",
        json!({ "project": id })
    );
    c!(
        "ai_summary_use",
        "ai_summary_use",
        json!({ "project": id, "summary": sm["id"] })
    );
    c!("ai_cancel", "ai_cancel", json!({ "project": id }));
    c!(
        "ai_summary_delete",
        "ai_summary_delete",
        json!({ "project": id, "summary": sm["id"] })
    );
    c!(
        "reextract_status",
        "reextract_status",
        json!({ "project": id })
    );
    c!(
        "project_reextract",
        "project_reextract",
        json!({ "project": id, "mode": "stored_and_missing", "ids": [1, 2, 3, 5], "wait": true })
    );
    c!(
        "reextract_status",
        "reextract_status",
        json!({ "project": id })
    );
    c!(
        "reextract_cancel",
        "reextract_cancel",
        json!({ "project": id })
    );
    c!("project_snapshot", "project_snapshot", json!({ "id": id }));
    c!("project_open", "project_open", json!({ "id": id }));
    c!("project_list", "project_list", json!({}));
    c!("scope_get", "scope_get", json!({ "id": id }));
    let np = c!(
        "project_create",
        "project_create",
        json!({ "name": "shape.test", "client": "К", "targets": [{ "v": "shape.test", "type": "domain", "active": false }], "excludes": [] })
    );
    c!(
        "project_update",
        "project_update",
        json!({ "id": np["id"], "patch": { "notes": "n" } })
    );
    let dup = c!(
        "project_duplicate",
        "project_duplicate",
        json!({ "id": np["id"] })
    );
    c!(
        "project_delete",
        "project_delete",
        json!({ "id": dup["id"] })
    );
    c!(
        "scope_set",
        "scope_set",
        json!({ "id": id, "scope": { "contact": "x" } })
    );
    c!("infra_get", "infra_get", json!({ "project": id }));
    c!("insights_get", "insights_get", json!({ "project": id }));
    c!(
        "insights_get",
        "insights_get",
        json!({ "project": id, "layers": ["people", "docs"], "min_group": 2 })
    );
    c!(
        "chain_get",
        "chain_get",
        json!({ "project": id, "node": "doc:1" })
    );
    c!(
        "attack_paths_get",
        "attack_paths_get",
        json!({ "project": id })
    );
    let oos = c!("oos_list", "oos_list", json!({ "project": id }));
    if let Some(cand) = oos
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["blocked"].is_null())
    {
        c!(
            "oos_decide",
            "oos_decide",
            json!({ "project": id, "id": cand["id"], "decision": "ignored" })
        );
        e.call(
            "oos_decide",
            json!({ "project": id, "id": cand["id"], "decision": "new" }),
        )
        .await;
        c!(
            "oos_add_to_scope",
            "oos_add_to_scope",
            json!({ "project": id, "id": cand["id"] })
        );
    }
    c!(
        "scope_add_hosts",
        "scope_add_hosts",
        json!({ "project": id, "hosts": ["intranet.other.test", "example.test"], "dry_run": true })
    );
    c!("settings_get", "settings_get", json!({}));
    c!(
        "settings_set",
        "settings_set",
        json!({ "patch": { "net": { "rps": 5 } } })
    );
    c!(
        "key_set",
        "key_set",
        json!({ "service": "brave", "value": "BSAqxxxxxxab12" })
    );
    c!("key_delete", "key_delete", json!({ "service": "censys" }));
    c!("net_check", "net_check", json!({}));
    c!("mobile_usage", "mobile_usage", json!({}));
    // own SearXNG check against the local server (the test bench allows plain HTTP)
    let sx = e.server.url();
    c!(
        "key_check",
        "key_check",
        json!({ "service": "searx", "value": sx })
    );
    c!("dorks_pending", "dorks_pending", json!({ "project": id }));
    c!("dorks_retry", "dorks_retry", json!({ "project": id }));
    c!("scan_status_idle", "scan_status", json!({}));
    // scan: responses and events
    e.clear_events();
    *e.pause_at.lock().unwrap() = Some("download".into());
    c!(
        "scan_start",
        "scan_start",
        json!({ "project": id, "profile": "passive", "sources": ["crt", "wayback"] })
    );
    e.wait_paused("download").await;
    c!("scan_status", "scan_status", json!({}));
    c!("scan_pause", "scan_pause", json!({}));
    c!("scan_resume", "scan_resume", json!({}));
    *e.pause_at.lock().unwrap() = Some("meta".into());
    e.wait_paused("meta").await;
    c!("scan_stop", "scan_stop", json!({ "reason": "user" }));
    *e.pause_at.lock().unwrap() = None;
    let stp = e.snap(&id).await["scans"]
        .as_array()
        .unwrap()
        .last()
        .cloned()
        .unwrap();
    check_demo_sources(&stp);
    c!(
        "scan_start",
        "scan_start",
        json!({ "project": id, "profile": "passive", "resume_from": stp["id"], "sources": ["crt", "wayback"] })
    );
    e.wait().await;
    c!("project_snapshot", "project_snapshot", json!({ "id": id }));
    c!(
        "scan_control",
        "scan_control",
        json!({ "kind": "stage", "id": "network", "action": "pause" })
    );
    let events = e.events();
    // Quick tools (no project) and the scan queue (paused first, so nothing starts)
    let contract = corpus_dir().join("ooxml/contract.docx");
    c!(
        "tool_file",
        "tool_file",
        json!({ "path": contract.to_string_lossy() })
    );
    c!(
        "tool_secret",
        "tool_secret",
        json!({ "value": "Qwerty2024!", "hibp_opt_in": true })
    );
    c!(
        "tool_mail_domain",
        "tool_mail_domain",
        json!({ "domain": "example.test" })
    );
    let site = foca_net::testserver::TestServer::start(|r| match r.path() {
        "/" => foca_net::testserver::TestResponse::ok(
            b"<html><head><link rel=\"icon\" href=\"/i.png\"></head></html>".to_vec(),
        )
        .header("server", "nginx/1.18.0"),
        "/i.png" => foca_net::testserver::TestResponse::ok(vec![0x89, b'P', b'N', b'G', 1]),
        _ => foca_net::testserver::TestResponse::status(404),
    })
    .await;
    c!(
        "tool_host",
        "tool_host",
        json!({ "url": format!("{}/", site.url()) })
    );
    c!("tool_log", "tool_log", json!({}));
    c!("tool_log_clear", "tool_log_clear", json!({}));
    c!("queue_pause", "queue_pause", json!({}));
    let qa = c!(
        "queue_add",
        "queue_add",
        json!({ "projects": [id], "profile": "passive" })
    );
    c!("queue_list", "queue_list", json!({}));
    c!(
        "queue_remove",
        "queue_remove",
        json!({ "id": qa["items"][0]["id"] })
    );
    c!("queue_clear", "queue_clear", json!({}));
    c!("queue_resume", "queue_resume", json!({}));
    c!("pin_set", "pin_set", json!({ "pin": "2580" }));
    c!("pin_check", "pin_check", json!({ "pin": "0000" }));
    // a document that failed to parse carries a machine-readable error_kind (no HTTP status)
    let pe = e.project("broken.test").await;
    e.call(
        "import_offline",
        json!({ "project": pe, "files": [{ "name": "broken.docx",
            "data": foca_core::b64::encode(b"PK\x03\x04 broken") }] }),
    )
    .await;
    let se = e.snap(&pe).await;
    let errs: Vec<&Value> = se["docs"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|d| d["status"] == "error")
        .collect();
    assert!(!errs.is_empty(), "no error document: {}", se["docs"]);
    for d in errs {
        let k = d["error_kind"].as_str().unwrap_or("");
        assert!(DOC_ERROR_KINDS.contains(&k), "error_kind {k}: {d}");
        assert!(
            d.get("http_status").is_none() || k == "http",
            "http_status only for http errors: {d}"
        );
    }
    // clearing the request log: a count, then the deletion of rows older than 30 days
    c!(
        "request_log_clear",
        "request_log_clear",
        json!({ "project": id, "dry_run": true })
    );
    // Settings: debug, about, OCR/NER models and fuzz wordlists (local commands, no network).
    c!("app_info", "app_info", json!({}));
    c!("logs_get", "logs_get", json!({ "limit": 50 }));
    c!("logs_export", "logs_export", json!({}));
    c!("crash_list", "crash_list", json!({}));
    c!("search_journal", "search_journal", json!({}));
    c!(
        "request_log_get",
        "request_log_get",
        json!({ "project": id, "limit": 20 })
    );
    let terms = c!("terms_get", "terms_get", json!({}));
    c!(
        "terms_accept",
        "terms_accept",
        json!({ "version": terms["version"] })
    );
    c!("ocr_status", "ocr_status", json!({}));
    c!(
        "ocr_model_remove",
        "ocr_model_remove",
        json!({ "lang": "eng" })
    );
    c!("ner_status", "ner_status", json!({}));
    c!("ner_model_remove", "ner_model_remove", json!({}));
    c!("wordlists_list", "wordlists_list", json!({}));
    c!(
        "fuzz_estimate",
        "fuzz_estimate",
        json!({ "project": id, "modules": ["exposed"], "rate": 10 })
    );
    c!("doc_file", "doc_file", json!({ "project": id, "id": d0 }));
    c!("logs_clear", "logs_clear", json!({}));
    c!(
        "request_log_clear",
        "request_log_clear",
        json!({ "project": id, "days": 30 })
    );
    // deleting one scan: what it would remove, then the deletion (everything is wiped next)
    c!(
        "scan_delete",
        "scan_delete",
        json!({ "project": id, "scan_id": stp["id"], "dry_run": true })
    );
    c!(
        "scan_delete",
        "scan_delete",
        json!({ "project": id, "scan_id": stp["id"] })
    );
    c!("wipe_all", "wipe_all", json!({ "confirm": "WIPE" }));

    let mut r = Report::default();
    let mut seen = BTreeSet::new();
    for (name, v) in &got {
        let shape = &demo["commands"][name];
        assert!(!shape.is_null(), "no reference for {name}");
        seen.insert(name.clone());
        check(shape, v, name, &mut r);
    }
    let all: BTreeSet<String> = demo["commands"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    let missing: Vec<&String> = all.difference(&seen).collect();
    assert!(
        missing.is_empty(),
        "commands without a shape check: {missing:?}"
    );
    for (t, shape) in demo["events"].as_object().unwrap() {
        let evs: Vec<&Value> = events.iter().filter(|x| x["type"] == t.as_str()).collect();
        assert!(!evs.is_empty(), "the engine did not emit event {t}");
        for ev in evs {
            check(shape, ev, &format!("event:{t}"), &mut r);
        }
    }
    compare_gaps(&r, &demo);
}

/// Paths of the reference where the demo returned an empty array (`items: null`) or an empty
/// object (`keys: {}`): there the shape check cannot look inside.
fn holes(shape: &Value, path: &str, out: &mut BTreeSet<String>) {
    let t = types(shape);
    if t.iter().any(|x| x == "array") {
        match shape.get("items").filter(|x| !x.is_null()) {
            Some(items) => holes(items, &format!("{path}[]"), out),
            None => {
                out.insert(format!("{path}[]"));
            }
        }
    }
    if t.iter().any(|x| x == "object") {
        match shape.get("keys").and_then(Value::as_object) {
            Some(keys) if keys.is_empty() => {
                out.insert(format!("{path}{{}}"));
            }
            Some(keys) => {
                for (k, ks) in keys {
                    holes(ks, &format!("{path}.{k}"), out);
                }
            }
            None => {}
        }
    }
    if let Some(vs) = shape.get("values").filter(|x| !x.is_null()) {
        holes(vs, &format!("{path}.*"), out);
    }
}

/// Compares the gaps of this run with `tests/fixtures/contract_gaps.json`, the reviewed list of
/// known gaps: shape mismatches the demo or the engine still has to fix (`drift`), engine `null`s
/// where the demo has a value (`nulls`), empty engine arrays whose items went unchecked (`empty`)
/// and holes of the reference itself (`holes`). Any NEW gap fails. A drift or hole that
/// disappeared fails too, so the list only shrinks; an `empty`/`null` that disappeared is printed
/// (it can depend on scan timing). Rewrite the list after a review with
/// `UPDATE_CONTRACT_GAPS=1 cargo test -p foca-engine --test contract_shape`.
fn compare_gaps(r: &Report, demo: &Value) {
    let mut ref_holes = BTreeSet::new();
    for (name, shape) in demo["commands"].as_object().unwrap() {
        holes(shape, name, &mut ref_holes);
    }
    for (name, shape) in demo["events"].as_object().unwrap() {
        holes(shape, &format!("event:{name}"), &mut ref_holes);
    }
    let drift: BTreeSet<String> = r.errors.iter().cloned().collect();
    let now = json!({
        "drift": drift,
        "nulls": r.nulls,
        "empty": r.empty,
        "holes": ref_holes,
    });
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/contract_gaps.json");
    if std::env::var("UPDATE_CONTRACT_GAPS").is_ok_and(|v| v == "1") {
        std::fs::write(&path, serde_json::to_string_pretty(&now).unwrap() + "\n").unwrap();
    }
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "{} is missing ({e}); review the gaps and create it with UPDATE_CONTRACT_GAPS=1",
            path.display()
        )
    });
    let known: Value = serde_json::from_str(&text).unwrap();
    let mut problems = Vec::new();
    for (kind, strict) in [
        ("drift", true),
        ("holes", true),
        ("nulls", false),
        ("empty", false),
    ] {
        let set = |v: &Value| -> BTreeSet<String> {
            v[kind]
                .as_array()
                .unwrap_or(&Vec::new())
                .iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        };
        let (cur, old) = (set(&now), set(&known));
        for p in cur.difference(&old) {
            problems.push(format!("new {kind}: {p}"));
        }
        for p in old.difference(&cur) {
            if strict {
                problems.push(format!(
                    "{kind} fixed, remove it from contract_gaps.json: {p}"
                ));
            } else {
                eprintln!("contract_shape: {kind} no longer seen: {p}");
            }
        }
    }
    assert!(
        problems.is_empty(),
        "contract gaps changed:\n{}",
        problems.join("\n")
    );
}

/// Facade commands the shape test cannot exercise, each with the reason. Every other command that
/// `Engine::invoke` dispatches needs a reference shape in `demo_shapes.json` and a call above.
const NO_SHAPE: &[(&str, &str)] = &[
    (
        "crash_get",
        "needs a crash report; the test engine never panics",
    ),
    (
        "doc_import",
        "sets up the corpus project; the UI imports through the system picker",
    ),
    ("ner_model_download", "downloads a model from the internet"),
    ("ocr_model_download", "downloads models from the internet"),
    ("update_download", "downloads a release from the internet"),
    (
        "wordlists_download",
        "downloads a wordlist from the internet",
    ),
    ("wordlists_import", "needs a file picked on the device"),
    ("wordlists_delete", "needs an imported wordlist"),
    ("net_proxy_check", "connects to the configured proxy"),
    ("search_captcha_test", "queries live search engines"),
    (
        "search_fingerprint",
        "runs in the embedded browser (WebView)",
    ),
    (
        "search_fingerprint_page",
        "runs in the embedded browser (WebView)",
    ),
    ("scan_retest", "needs findings of a finished active scan"),
    ("scan_retry_failed", "needs a scan with failed sources"),
    ("scan_retry_source", "needs a running scan"),
    ("scan_skip_source", "needs a running scan"),
    (
        "signatures_import",
        "needs a bundle signed with the release key",
    ),
];

/// Command names of the `match cmd` arms in `Engine::dispatch` (src/facade.rs).
fn facade_commands() -> BTreeSet<String> {
    let src = repo_file("crates/foca-engine/src/facade.rs");
    let start = src
        .find("async fn dispatch(")
        .expect("Engine::dispatch in facade.rs");
    let body = &src[start..];
    let end = body.find("\n    }\n").expect("end of Engine::dispatch");
    let mut out = BTreeSet::new();
    for line in body[..end].lines() {
        let l = line.trim();
        let Some((arms, _)) = l.split_once("=>") else {
            continue;
        };
        if !arms.starts_with('"') {
            continue;
        }
        for a in arms.split('|') {
            out.insert(a.trim().trim_matches('"').to_string());
        }
    }
    out
}

#[test]
fn every_facade_command_has_a_shape_or_a_reason() {
    let demo: Value = serde_json::from_str(&repo_file(
        "crates/foca-engine/tests/fixtures/demo_shapes.json",
    ))
    .unwrap();
    let shapes = demo["commands"].as_object().unwrap();
    let cmds = facade_commands();
    assert!(
        cmds.len() > 100,
        "facade parse found {} commands",
        cmds.len()
    );
    let exempt: BTreeSet<&str> = NO_SHAPE.iter().map(|(c, _)| *c).collect();
    let uncovered: Vec<&String> = cmds
        .iter()
        .filter(|c| !shapes.contains_key(c.as_str()) && !exempt.contains(c.as_str()))
        .collect();
    assert!(
        uncovered.is_empty(),
        "facade commands without a reference shape (add them to dump_demo_shapes.mjs and the \
         shape test, or to NO_SHAPE with a reason): {uncovered:?}"
    );
    let stale: Vec<&&str> = exempt
        .iter()
        .filter(|c| !cmds.contains(**c) || shapes.contains_key(**c))
        .collect();
    assert!(
        stale.is_empty(),
        "NO_SHAPE entries that are no longer needed: {stale:?}"
    );
}

#[test]
fn checker_detects_missing_keys_and_types() {
    let shape = json!({ "t": ["object"], "keys": {
        "a": { "t": ["number"] },
        "b": { "t": ["array"], "items": { "t": ["object"], "keys": { "x": { "t": ["string"] } } } },
        "m": { "t": ["map"], "values": { "t": ["object"], "keys": { "status": { "t": ["string"] } } } } } });
    let mut r = Report::default();
    check(
        &shape,
        &json!({ "a": "1", "b": [{ "y": 1 }], "m": { "k": {} } }),
        "x",
        &mut r,
    );
    assert_eq!(r.errors.len(), 3, "{:?}", r.errors);
    let mut r = Report::default();
    check(
        &shape,
        &json!({ "a": null, "b": [], "m": {}, "extra": 1 }),
        "x",
        &mut r,
    );
    assert!(r.errors.is_empty());
    assert!(r.nulls.contains("x.a") && r.empty.contains("x.b"));
}

/// The demo signature screen shows the same numbers and standard families as the core status
/// (`DEMO_SIG_BUILTIN`, `DEMO_SIG_FRAMEWORKS` in demo-backend.js).
#[test]
fn demo_signature_numbers_match_core_status() {
    let src = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../ui/js/demo-backend.js"),
    )
    .unwrap();
    let start = src
        .find("const DEMO_SIG_BUILTIN = {")
        .expect("DEMO_SIG_BUILTIN");
    let body = &src[start..start + src[start..].find("};").unwrap()];
    let field = |k: &str| -> String {
        let at = body
            .find(&format!("{k}: "))
            .unwrap_or_else(|| panic!("{k}"))
            + k.len()
            + 2;
        let rest = &body[at..];
        rest[..rest.find(',').unwrap()]
            .trim_matches('"')
            .to_string()
    };
    let dir = tempfile::tempdir().unwrap();
    let st = foca_engine::sigbundle::status(dir.path(), time::macros::date!(2026 - 11 - 27));
    assert_eq!(field("version"), st.kev.catalog);
    assert_eq!(field("released"), st.kev.released);
    for (k, v) in [
        ("total", st.kev.total),
        ("used", st.kev.used),
        ("products", st.kev.products),
        ("software", st.software.software),
        ("os", st.software.os),
        ("secrets", st.counts.secrets),
        ("std_rules", st.std_map.rules),
        ("std_refs", st.std_map.refs),
    ] {
        assert_eq!(field(k), v.to_string(), "{k}");
    }
    // Ingested tables: `[id, records, version, license]` rows in the core order.
    let start = src
        .find("const DEMO_SIG_TABLES = [")
        .expect("DEMO_SIG_TABLES");
    let tb = &src[start..start + src[start..].find("];").unwrap()];
    let demo_tables: Vec<String> = tb
        .lines()
        .filter_map(|l| l.trim().strip_prefix('['))
        .map(|l| l.trim_end_matches(&[',', ']'][..]).replace('"', ""))
        .collect();
    let core_tables: Vec<String> = st
        .tables
        .iter()
        .map(|t| format!("{}, {}, {}, {}", t.id, t.records, t.version, t.license))
        .collect();
    assert_eq!(demo_tables, core_tables);
    let start = src
        .find("const DEMO_SIG_FRAMEWORKS = [")
        .expect("DEMO_SIG_FRAMEWORKS");
    let fw = &src[start..start + src[start..].find("];").unwrap()];
    let demo: Vec<String> = fw
        .lines()
        .skip(1)
        .filter_map(|l| l.trim().strip_prefix('['))
        .map(|l| l.split('"').nth(3).unwrap_or_default().to_string())
        .collect();
    let core: Vec<String> = st
        .std_map
        .frameworks
        .iter()
        .map(|f| f.label.clone())
        .collect();
    assert_eq!(demo, core);
    assert!(
        src.contains(foca_engine::sigbundle::DEFAULT_FEED_URL),
        "demo feed URL"
    );
    // Offline NVD CVE table numbers (`signatures_status.nvd`).
    let start = src.find("const DEMO_SIG_NVD = {").expect("DEMO_SIG_NVD");
    let nvd = &src[start..start + src[start..].find("};").unwrap()];
    let n = &st.nvd;
    for (k, v) in [
        ("snapshot", format!("\"{}\"", n.snapshot)),
        ("epss", format!("\"{}\"", n.epss)),
        ("cves", n.cves.to_string()),
        ("products", n.products.to_string()),
        ("ranges", n.ranges.to_string()),
        ("site", n.site.to_string()),
        ("plugin", n.plugin.to_string()),
        ("doc", n.doc.to_string()),
        ("os", n.os.to_string()),
    ] {
        assert!(nvd.contains(&format!("{k}: {v},")), "DEMO_SIG_NVD {k}: {v}");
    }
}

/// The demo backend keeps a copy of the standards of its finding rules (`DEMO_STANDARDS`); every
/// entry must match `signatures/standards.toml` of the core.
#[test]
fn demo_standards_match_core_mapping() {
    let src = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../ui/js/demo-backend.js"),
    )
    .unwrap();
    let start = src
        .find("const DEMO_STANDARDS = {")
        .expect("DEMO_STANDARDS");
    let body = &src[start..start + src[start..].find("};").unwrap()];
    let std = foca_analysis::standards::Standards::builtin();
    let mut n = 0;
    for line in body.lines().skip(1) {
        let line = line.trim().trim_end_matches(',');
        let Some((rule, enc)) = line.split_once(": ") else {
            continue;
        };
        let (rule, enc) = (rule.trim_matches('"'), enc.trim_matches('"'));
        let r = std
            .for_rule(rule)
            .unwrap_or_else(|| panic!("{rule}: not in standards.toml"));
        let want = [
            &r.mitre,
            &r.cwe,
            &r.owasp,
            &r.wstg,
            &r.iso27001,
            &r.nist,
            &r.privacy,
            &r.ndtzi,
            &r.kszi,
        ]
        .map(|v| v.join(" "))
        .join("|");
        assert_eq!(enc, want, "{rule}");
        n += 1;
    }
    assert!(n >= 20, "only {n} demo rules parsed");
    let top = &src[src.find("const CWE_TOP25 =").expect("CWE_TOP25")..];
    let top = &top[top.find('"').unwrap() + 1..];
    let top: Vec<String> = top[..top.find('"').unwrap()]
        .split(' ')
        .map(|n| format!("CWE-{n}"))
        .collect();
    assert_eq!(
        top,
        foca_analysis::standards::CWE_TOP25_2025,
        "demo CWE_TOP25"
    );
}

/// The demo `SOURCES` table mirrors the engine source list (passive ids must exist in the core scan
/// record; the plugin step is listed in both).
fn check_demo_sources(scan: &Value) {
    let src = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../ui/js/demo-backend.js"),
    )
    .unwrap();
    let start = src.find("const SOURCES = [").expect("demo SOURCES");
    let body = &src[start..start + src[start..].find("];").unwrap()];
    let core: Vec<&str> = scan["sources"]
        .as_array()
        .expect("scan sources")
        .iter()
        .filter_map(|s| s["id"].as_str())
        .collect();
    assert!(
        core.contains(&"plugins"),
        "core scan lists the plugins source"
    );
    let mut demo = Vec::new();
    for line in body.lines().filter(|l| l.contains("{ id: \"")) {
        let id = line.split('"').nth(1).unwrap();
        demo.push(id.to_string());
        if !line.contains("active: true") {
            assert!(
                core.contains(&id),
                "demo source {id} is unknown to the core"
            );
        }
    }
    assert!(
        demo.iter().any(|d| d == "plugins"),
        "demo lists the plugins source"
    );
}

fn repo_file(rel: &str) -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(rel),
    )
    .unwrap()
}

/// The demo backend and docs/API.md keep up with core fields the shape check cannot see (it only
/// checks demo keys ⊆ engine keys): report_verify fields/statuses, Doc.error_kind and the
/// settings keys read by the core.
#[test]
fn demo_and_api_doc_list_core_fields() {
    let demo = repo_file("ui/js/demo-backend.js");
    let start = demo.find("report_verify: (").expect("demo report_verify");
    let body = &demo[start..start + demo[start..].find("\n    },").unwrap()];
    for k in VERIFY_KEYS {
        assert!(
            body.contains(&format!("{k}:")) || body.contains(&format!("{k},")),
            "demo report_verify lacks «{k}»"
        );
    }
    let api = repo_file("docs/API.md");
    let row = api
        .lines()
        .find(|l| l.starts_with("| `report_verify`"))
        .expect("report_verify row");
    for k in VERIFY_KEYS {
        assert!(row.contains(k), "API.md report_verify lacks «{k}»");
    }
    for s in VERIFY_STATUSES {
        assert!(
            row.contains(&format!("\"{s}\"")),
            "API.md report_verify lacks status {s}"
        );
    }
    let doc = &api[api.find("Doc { id,").expect("Doc block")..];
    let doc = &doc[..doc.find("\nPerson").unwrap()];
    assert!(
        doc.contains("error_kind?: \"parse\"|\"download\"|\"http\""),
        "API.md Doc lacks error_kind"
    );
    let settings = &api[api.find("Settings { net:").expect("Settings block")..];
    let settings = &settings[..settings.find("\nReportDraft").unwrap()];
    for k in ["block_shots", "company?"] {
        assert!(settings.contains(k), "API.md Settings lacks «{k}»");
    }
}
