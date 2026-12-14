//! Analytics in the engine: `foca_analysis::insights` over the project documents and
//! the PKI hints, the findings derived from it (metadata anomalies, CISA KEV matches,
//! document lineage, org chart, internal network map), the org chart fields of people, the
//! `insights_get` / `chain_get` views and the report diagrams (`foca_report::Visuals`).
//!
//! Everything is recomputed from stored data (pure functions, milliseconds for hundreds of
//! documents), so nothing new is persisted and old projects need no migration.

use std::collections::{BTreeMap, BTreeSet};

use foca_analysis::attack_paths::{self, AttackPathReport};
use foca_analysis::chain::{self, ChainOpts};
use foca_analysis::findings::ru_n;
use foca_analysis::graphview::{self, Layer};
use foca_analysis::insights::{self, Insights};
use foca_analysis::netmap::{NetKind, PkiInput};
use foca_analysis::{analyze, Analysis, DocInput, PrevState};
use foca_core::api;
use foca_core::Severity;
use foca_store::ProjectDb;
use serde_json::{json, Value};
use time::OffsetDateTime;

use super::draft::{finding, restore_triage};
use crate::analysis::facts::{self, NetFacts};
use crate::CmdError;

/// Rule ids of the findings.
pub const RULE_ANOMALY: &str = "doc.anomaly";
pub use super::draft::RULE_KEV;
pub const RULE_LINEAGE: &str = "doc.lineage";
pub const RULE_ORG: &str = "org.structure";
pub const RULE_NETMAP: &str = "net.internal_map";
pub const RULE_CLUSTER: &str = "doc.author_cluster";

/// Minimum anomaly confidence that becomes a finding (weaker ones stay in `insights_get`).
const ANOMALY_MIN_CONFIDENCE: u8 = 50;

/// CDP/AIA hints collected by the TLS audit (`infra` records of kind `cert`).
pub fn pki_inputs(db: &ProjectDb) -> Vec<PkiInput> {
    let mut out: Vec<PkiInput> = Vec::new();
    for (_, rec) in db.infra_list("cert").unwrap_or_default() {
        for h in rec["pki"].as_array().into_iter().flatten() {
            if let Ok(p) = serde_json::from_value::<PkiInput>(h.clone()) {
                if !p.url.is_empty() && !out.contains(&p) {
                    out.push(p);
                }
            }
        }
    }
    out
}

/// Analysis of the stored documents with network facts merged, plus the insights.
pub struct Computed {
    pub analysis: Analysis,
    pub insights: Insights,
    /// CT history records (`infra` kind `ct`) for the chronology.
    pub ct: Vec<(String, Value)>,
    /// Precomputed attack paths report (shared by `insights_get` and `attack_paths_get`).
    pub attack_paths: AttackPathReport,
}

/// Merges secret rules from an installed signature bundle into `prev.rules`.
pub(crate) fn apply_bundle_rules(db: &ProjectDb, prev: &mut PrevState) {
    let Some(dir) = db.path().parent() else {
        return;
    };
    let Ok(cfg) = db.rules_config() else {
        return;
    };
    let merged = crate::services::sigbundle::merge_rules_with_bundle(dir, cfg);
    if !merged.rules.is_empty() || !merged.presets.is_empty() {
        if let Ok(rs) = foca_analysis::rules::RuleSet::compile(&merged) {
            if !rs.is_empty() {
                prev.rules = Some(rs);
            }
        }
    }
}

/// Runs insights, extending CISA KEV with any active signed bundle entries.
pub(crate) fn build_insights(
    db: &ProjectDb,
    inputs: &[DocInput],
    a: &Analysis,
    now: OffsetDateTime,
) -> Insights {
    let pki = pki_inputs(db);
    let mut ins = if let Some(cat) = db
        .path()
        .parent()
        .and_then(crate::services::sigbundle::active_kev_catalog)
    {
        insights::build_with_kev(inputs, a, &pki, now, &cat)
    } else {
        insights::build(inputs, a, &pki, now)
    };
    // Web technologies live in the recon facts, not in the analysis.
    ins.cve.extend(foca_analysis::cve::tech_matches(
        &super::cves::tech_inputs(db),
        &foca_analysis::cve::db(),
    ));
    ins
}

/// Recomputes the analysis and the insights from the project (read only).
/// Fast path: when persisted entities already exist in SQLite, omits `text_excerpt` blobs so
/// PII/secret/NER full-text regex scans are not repeated on every graph or analytics open.
pub fn compute(db: &ProjectDb, now: OffsetDateTime) -> Result<Computed, CmdError> {
    let stored_findings = db.findings().unwrap_or_default();
    let entity_list = |kind: &str| -> Option<Value> { db.entity(kind).ok() };
    let stored_people: Vec<api::Person> = entity_list("people")
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default();
    let stored_secrets: Vec<api::Secret> = entity_list("secrets")
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default();
    let stored_software: Vec<api::Software> = entity_list("software")
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default();
    let stored_os: Vec<api::Os> = entity_list("os")
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default();
    let stored_graph: Option<foca_analysis::relations::Graph> =
        entity_list("graph").and_then(|v| serde_json::from_value(v).ok());
    let has_persisted = !stored_findings.is_empty()
        || !stored_people.is_empty()
        || stored_graph.as_ref().is_some_and(|g| !g.nodes.is_empty());

    let docs = if has_persisted {
        db.analysis_documents_meta_only()?
    } else {
        db.analysis_documents()?
    };
    let mut prev = db.prev_state(None)?;
    if !has_persisted {
        apply_bundle_rules(db, &mut prev);
    }
    prev.now = prev.now.or(Some(now));
    let inputs = doc_inputs(&docs);
    let mut a = analyze(&inputs, &db.core_scope()?, &prev);
    let nf: NetFacts = facts::get(db, facts::K_NET);
    facts::merge_facts(&mut a, &nf, None, &prev);
    if has_persisted {
        if !stored_people.is_empty() {
            a.people = stored_people;
        }
        if !stored_secrets.is_empty() {
            a.secrets = stored_secrets;
        }
        if !stored_software.is_empty() {
            a.software = stored_software;
        }
        if !stored_os.is_empty() {
            a.os = stored_os;
        }
        if let Some(g) = stored_graph.filter(|g| !g.nodes.is_empty()) {
            a.graph = g;
        }
    }
    let ins = build_insights(db, &inputs, &a, now);
    let ap = build_attack_paths_merged(&a, &stored_findings);
    Ok(Computed {
        analysis: a,
        insights: ins,
        ct: db.infra_list("ct").unwrap_or_default(),
        attack_paths: ap,
    })
}

/// Analyzes the project documents, merges network facts and stores the result with triage
/// preserved. Returns the ids of findings that did not exist before (for `finding` events).
pub fn reanalyze(db: &ProjectDb, scan_id: Option<&str>) -> Result<Vec<u64>, CmdError> {
    let docs = db.analysis_documents()?;
    let mut prev = db.prev_state(scan_id)?;
    apply_bundle_rules(db, &mut prev);
    let known: BTreeSet<u64> = prev.findings.keys().copied().collect();
    let inputs = doc_inputs(&docs);
    let mut a: Analysis = analyze(&inputs, &db.core_scope()?, &prev);
    let nf: NetFacts = facts::get(db, facts::K_NET);
    facts::merge_facts(&mut a, &nf, scan_id, &prev);
    let rf: Value = facts::get(db, "engine.recon");
    facts::merge_recon_contacts(&mut a, &rf);
    // Analytics: lineage, org chart, anomalies, KEV, internal network map.
    let now = prev.now.unwrap_or_else(time::OffsetDateTime::now_utc);
    let ins = build_insights(db, &inputs, &a, now);
    let now_iso = crate::util::iso(now);
    apply(&mut a, &ins, &prev, &now_iso);
    db.apply_analysis(&a, scan_id)?;
    facts::record_aliases(db, &a)?;
    let oos_dec: BTreeMap<String, String> = facts::get(db, facts::K_OOS);
    sync_oos_noted_finding(db, &oos_dec, &now_iso)?;
    facts::assign_fids(db)?;
    Ok(a.findings
        .iter()
        .map(|f| f.id)
        .filter(|id| !known.contains(id))
        .collect())
}

/// Like [`reanalyze`], but releases the project DB lock during the CPU-heavy document analysis
/// phase (which may run ONNX NER) and checks `is_cancelled()` between documents, reporting
/// `(done, total)` via `on_progress`. Returns `Ok(None)` if cancelled.
pub fn reanalyze_cancellable(
    db: &foca_search::store::SharedDb,
    scan_id: Option<&str>,
    is_cancelled: &dyn Fn() -> bool,
    on_progress: &mut dyn FnMut(usize, usize),
) -> Result<Option<Vec<u64>>, CmdError> {
    let (docs, prev, scope, known) = {
        let g = db.lock().unwrap_or_else(|e| e.into_inner());
        let docs = g.analysis_documents()?;
        let mut prev = g.prev_state(scan_id)?;
        apply_bundle_rules(&g, &mut prev);
        let known: BTreeSet<u64> = prev.findings.keys().copied().collect();
        let scope = g.core_scope()?;
        (docs, prev, scope, known)
    };
    let inputs = doc_inputs(&docs);
    let Some(mut a) =
        foca_analysis::analyze_with_hooks(&inputs, &scope, &prev, is_cancelled, on_progress)
    else {
        return Ok(None);
    };
    if is_cancelled() {
        return Ok(None);
    }
    let g = db.lock().unwrap_or_else(|e| e.into_inner());
    let nf: NetFacts = facts::get(&g, facts::K_NET);
    facts::merge_facts(&mut a, &nf, scan_id, &prev);
    let rf: Value = facts::get(&g, "engine.recon");
    facts::merge_recon_contacts(&mut a, &rf);
    let now = prev.now.unwrap_or_else(time::OffsetDateTime::now_utc);
    let ins = build_insights(&g, &inputs, &a, now);
    let now_iso = crate::util::iso(now);
    apply(&mut a, &ins, &prev, &now_iso);
    g.apply_analysis(&a, scan_id)?;
    facts::record_aliases(&g, &a)?;
    let oos_dec: BTreeMap<String, String> = facts::get(&g, facts::K_OOS);
    sync_oos_noted_finding(&g, &oos_dec, &now_iso)?;
    facts::assign_fids(&g)?;
    Ok(Some(
        a.findings
            .iter()
            .map(|f| f.id)
            .filter(|id| !known.contains(id))
            .collect(),
    ))
}

/// Keeps a single `Info` context finding (`recon.oos_noted`) in sync with candidates the user
/// marked `"noted"` ("В отчёт") on the out-of-scope screen, without expanding active scope or
/// affecting the project's risk score.
pub(crate) fn sync_oos_noted_finding(
    db: &foca_store::ProjectDb,
    dec: &BTreeMap<String, String>,
    now: &str,
) -> Result<(), CmdError> {
    const RULE: &str = "recon.oos_noted";
    let fid = foca_analysis::findings::finding_id(RULE, "project|oos_noted");
    let hosts: Vec<&str> = dec
        .iter()
        .filter(|(_, d)| d.as_str() == "noted")
        .map(|(h, _)| h.as_str())
        .collect();
    if hosts.is_empty() {
        let _ = db.findings_delete(&[fid]);
        return Ok(());
    }
    let count = hosts.len();
    let host_label = if count == 1 {
        hosts[0].to_string()
    } else {
        format!("{} (+{})", hosts[0], count - 1)
    };
    let mut ev: Vec<String> = hosts.iter().take(50).map(|h| (*h).to_string()).collect();
    if count > 50 {
        ev.push(format!("… и ещё {}", count - 50));
    }
    let f = foca_core::api::Finding {
        id: fid,
        title: format!("Отмеченные хосты вне скоупа: {count}"),
        sev: foca_core::Severity::Info,
        status: foca_core::FindingStatus::New,
        host: host_label,
        category: "hosts".into(),
        confidence: foca_core::FindingConfidence::Confirmed,
        surface: foca_core::FindingSurface::Dns,
        source: "Вне скоупа".into(),
        module: "oos".into(),
        active: false,
        time: now.to_string(),
        first_scan: None,
        fixed_scan: None,
        tags: vec![
            foca_analysis::findings::OUT_OF_SCOPE_TAG.into(),
            crate::analysis::calibrate::CONTEXT_TAG.into(),
        ],
        cve: vec![],
        cvss: None,
        mitre: String::new(),
        description: "Хосты, обнаруженные пассивными источниками за пределами скоупа и отмеченные пользователем для включения в отчёт как разведданные (без добавления в активный скоуп и без влияния на оценку риска).".into(),
        recommendation: "Уточните принадлежность отмеченных хостов заказчику; при необходимости добавьте их (или wildcard-домен) в скоуп для отдельной проверки.".into(),
        evidence: ev.join("\n"),
        request: String::new(),
        url: None,
        doc: None,
        notes: vec![],
        photos: vec![],
        rel: Default::default(),
        provenance: foca_core::api::FindingProvenance {
            rule: RULE.into(),
            fields: vec![],
            docs: vec![],
        },
    };
    db.finding_upsert(&f, now)?;
    Ok(())
}

/// Analysis of documents outside a project (`foca analyze`): the same insight findings,
/// CVE merge and calibration as a project re-analysis, so counts and titles agree.
pub fn analyze_offline(
    inputs: &[DocInput],
    scope: &foca_core::Scope,
    prev: &PrevState,
    now: OffsetDateTime,
) -> Analysis {
    let mut a = analyze(inputs, scope, prev);
    let ins = insights::build(inputs, &a, &[], now);
    apply(&mut a, &ins, prev, &crate::util::iso(now));
    a
}

pub fn doc_inputs(docs: &[foca_store::project::StoredDoc]) -> Vec<DocInput<'_>> {
    docs.iter()
        .map(|d| DocInput {
            doc: &d.doc,
            text: d.text.as_deref(),
            first_scan: d.first_scan.as_deref(),
            deleted: d.deleted,
            thumb_diff: None,
        })
        .collect()
}

/// Adds the insight findings and the people's org chart fields to an analysis before it is
/// stored. Triage of earlier runs (status, severity override, notes, first scan) is kept.
pub fn apply(a: &mut Analysis, ins: &Insights, prev: &PrevState, now: &str) {
    for p in &mut a.people {
        p.dept = None;
        p.dept_conf = None;
        p.title = None;
        if let Some(o) = ins.org.people.iter().find(|o| o.login == p.login) {
            p.title = o.title.clone();
            if let Some(d) = o
                .department
                .as_ref()
                .and_then(|id| ins.org.departments.iter().find(|d| &d.id == id))
            {
                p.dept = Some(if d.key == "share" {
                    d.labels.first().cloned().unwrap_or_else(|| d.key.clone())
                } else {
                    d.key.clone()
                });
                p.dept_conf = Some(o.dept_confidence);
            }
        }
    }
    for mut f in findings(a, ins, now, prev.scan_id.as_deref()) {
        restore_triage(&mut f, prev);
        a.resolved.retain(|id| *id != f.id);
        if !a.findings.iter().any(|x| x.id == f.id) {
            a.findings.push(f);
        }
    }
    super::cves::apply(a, ins, prev, now);
    super::calibrate::apply(a, ins, prev, now);
}

/// Findings derived from the insights (Russian texts; the report translates them by rule).
pub fn findings(a: &Analysis, ins: &Insights, now: &str, scan: Option<&str>) -> Vec<api::Finding> {
    let facts: BTreeMap<u64, &foca_analysis::DocFacts> =
        a.facts.iter().map(|d| (d.id, d)).collect();
    let name = |id: u64| {
        facts
            .get(&id)
            .map(|d| d.name.clone())
            .unwrap_or_else(|| format!("#{id}"))
    };
    let doc_key = |id: u64| {
        facts
            .get(&id)
            .map(|d| d.key.clone())
            .unwrap_or_else(|| id.to_string())
    };
    let doc_host = |id: u64| {
        facts
            .get(&id)
            .map(|d| d.host.clone())
            .filter(|h| !h.is_empty())
    };
    let doc_url = |id: u64| facts.get(&id).and_then(|d| d.url.clone());
    let mut out = Vec::new();

    // Metadata anomalies: grouped by anomaly code when >= 2 documents share the same code.
    let grp = &foca_analysis::policy::SeverityPolicy::builtin().grouping;
    let mut by_code: BTreeMap<&str, Vec<&foca_analysis::anomalies::Anomaly>> = BTreeMap::new();
    for an in ins
        .anomalies
        .iter()
        .filter(|x| x.confidence >= ANOMALY_MIN_CONFIDENCE)
    {
        by_code.entry(an.code.as_str()).or_default().push(an);
    }
    for (code, list) in by_code {
        let rule = format!("{RULE_ANOMALY}.{code}");
        if grp.group_anomalies_by_code && list.len() >= 2 {
            let first = list[0];
            let mut doc_ids: Vec<u64> = list.iter().map(|x| x.doc).collect();
            doc_ids.sort_unstable();
            doc_ids.dedup();
            let n = doc_ids.len();
            let sev = list.iter().map(|x| x.sev).min().unwrap_or(first.sev);
            let max_conf = list
                .iter()
                .map(|x| x.confidence)
                .max()
                .unwrap_or(first.confidence);
            let mut fields: Vec<String> = Vec::new();
            for x in &list {
                for fld in &x.fields {
                    if !fields.contains(fld) {
                        fields.push(fld.clone());
                    }
                }
            }
            let mut ev_lines: Vec<String> = list
                .iter()
                .take(30)
                .map(|x| format!("{}: {}", name(x.doc), x.detail))
                .collect();
            if list.len() > 30 {
                ev_lines.push(format!("… и ещё {}", list.len() - 30));
            }
            let mut f = finding(
                &rule,
                &format!("project|{code}"),
                format!(
                    "{}: {}",
                    first.title,
                    ru_n(n, "документ", "документа", "документов")
                ),
                sev,
                "docs",
                "",
                format!(
                    "{} ({}). Проверьте происхождение документов: даты и история правок противоречат друг другу.",
                    first.title,
                    ru_n(n, "документ", "документа", "документов")
                ),
                "Проверить происхождение документа: даты и история правок противоречат друг другу. Сверить с оригиналом и журналами документооборота.",
                ev_lines.join("\n"),
                doc_ids,
                now,
                scan,
            );
            f.tags = vec!["forensics".into()];
            f.surface = foca_core::FindingSurface::Document;
            f.confidence = if max_conf >= 80 {
                foca_core::FindingConfidence::Confirmed
            } else {
                foca_core::FindingConfidence::Likely
            };
            f.provenance.fields = fields;
            out.push(f);
        } else {
            for an in list {
                let mut f = finding(
                    &rule,
                    &format!("{}|{}", doc_key(an.doc), an.code),
                    format!("{}: «{}»", an.title, name(an.doc)),
                    an.sev,
                    "docs",
                    "",
                    an.detail.clone(),
                    "Проверить происхождение документа: даты и история правок противоречат друг другу. Сверить с оригиналом и журналами документооборота.",
                    format!("Поля: {}\nУверенность: {}%", an.fields.join(", "), an.confidence),
                    vec![an.doc],
                    now,
                    scan,
                );
                f.tags = vec!["forensics".into()];
                f.surface = foca_core::FindingSurface::Document;
                f.confidence = if an.confidence >= 80 {
                    foca_core::FindingConfidence::Confirmed
                } else {
                    foca_core::FindingConfidence::Likely
                };
                f.provenance.fields = an.fields.clone();
                if let Some(h) = doc_host(an.doc) {
                    f.host = h;
                }
                f.url = doc_url(an.doc);
                out.push(f);
            }
        }
    }

    // CISA KEV: deduplicate by (product_key, version/probe, subject_kind) so different
    // technologies on the same host never collide while identical tech across multiple hosts
    // merges into one finding with attributed hosts.
    #[derive(Clone)]
    struct KevGroup<'a> {
        product_label: &'a str,
        probe: String,
        kind: foca_analysis::kev::SubjectKind,
        sev: Severity,
        confidence: String,
        total: u32,
        ransomware: u32,
        after_eol: u32,
        eol: bool,
        eol_date: Option<String>,
        hosts: BTreeSet<String>,
        docs: BTreeSet<u64>,
        cves: Vec<foca_analysis::kev::KevRef>,
    }
    let mut kev_groups: BTreeMap<(String, String, u8), KevGroup> = BTreeMap::new();
    let mut kev_order: Vec<(String, String, u8)> = Vec::new();
    let mut kev_subjects: BTreeMap<(String, String, u8), BTreeSet<String>> = BTreeMap::new();
    for k in &ins.kev {
        // Unified version-precision policy: KEV findings are emitted only when the subject
        // carries a patch-level version (`major.minor.patch` / `10.2p1`) or is confirmed EOL.
        let has_patch = foca_analysis::vercmp::has_patch_precision(&k.subject.ver)
            || foca_analysis::vercmp::extract_semver(&k.subject.name, &k.subject.ver)
                .as_deref()
                .is_some_and(foca_analysis::vercmp::has_patch_precision);
        if !k.subject.eol && !has_patch {
            continue;
        }
        let probe = if k.subject.ver.is_empty() {
            k.subject.name.clone()
        } else {
            format!("{} {}", k.subject.name, k.subject.ver)
        };
        let kind_ord = match k.subject.kind {
            foca_analysis::kev::SubjectKind::Tech => 1,
            _ => 0,
        };
        let gkey = (k.product_key.clone(), probe.to_ascii_lowercase(), kind_ord);
        kev_subjects
            .entry(gkey.clone())
            .or_default()
            .insert(k.subject.id.clone());
        let subj_docs: Vec<u64> = a
            .facts
            .iter()
            .filter(|f| {
                f.software.contains(&k.subject.id) || f.os.as_deref() == Some(&k.subject.id)
            })
            .map(|f| f.id)
            .take(50)
            .collect();
        let entry = kev_groups.entry(gkey.clone()).or_insert_with(|| {
            kev_order.push(gkey);
            KevGroup {
                product_label: &k.product_label,
                // shown without a repeated version (`Word 2007` + `2007`)
                probe: foca_analysis::findings::sw_label(&k.subject.name, &k.subject.ver),
                kind: k.subject.kind,
                sev: k.sev,
                confidence: k.confidence.clone(),
                total: k.total,
                ransomware: k.ransomware,
                after_eol: k.after_eol,
                eol: k.subject.eol,
                eol_date: k.subject.eol_date.clone(),
                hosts: BTreeSet::new(),
                docs: BTreeSet::new(),
                cves: k.cves.clone(),
            }
        });
        if k.sev.rank() > entry.sev.rank() {
            entry.sev = k.sev;
        }
        if k.confidence == "likely" {
            entry.confidence = "likely".into();
        }
        entry.total = entry.total.max(k.total);
        entry.ransomware = entry.ransomware.max(k.ransomware);
        entry.after_eol = entry.after_eol.max(k.after_eol);
        entry.eol |= k.subject.eol;
        if entry.eol_date.is_none() {
            entry.eol_date = k.subject.eol_date.clone();
        }
        if k.subject.kind == foca_analysis::kev::SubjectKind::Tech {
            let h = k.subject.id.trim();
            if !h.is_empty() && h != "-" {
                entry.hosts.insert(h.to_string());
            }
        } else if a
            .software
            .iter()
            .any(|s| s.id == k.subject.id && s.side == "server")
        {
            // Server-side generators: the hosts that served their documents. Workstation
            // software has no affected host (the document host is only where it was found).
            for did in &subj_docs {
                if let Some(h) =
                    doc_host(*did).filter(|h| !foca_analysis::util::is_storage_provider(h))
                {
                    entry.hosts.insert(h);
                }
            }
        }
        entry.docs.extend(subj_docs);
        for c in &k.cves {
            if !entry.cves.iter().any(|x| x.cve == c.cve) {
                entry.cves.push(c.clone());
            }
        }
    }

    for gkey in kev_order {
        let Some(g) = kev_groups.get(&gkey) else {
            continue;
        };
        let likely = g.confidence == "likely";
        let title = if likely {
            format!("Вероятно уязвимое ПО (CISA KEV): {}", g.probe)
        } else {
            format!(
                "Возможно уязвимое ПО (CISA KEV): {}, сверьте версию",
                g.probe
            )
        };
        let mut d = vec![
            match g.kind {
                foca_analysis::kev::SubjectKind::Tech => {
                    "Технология обнаружена на хосте организации.".to_string()
                }
                _ => "ПО найдено в метаданных документов: оно стоит на рабочих станциях авторов."
                    .to_string(),
            },
            format!(
                "Эксплуатируемых уязвимостей в каталоге CISA KEV для продукта «{}»: {}.",
                g.product_label, g.total
            ),
        ];
        if !g.hosts.is_empty() {
            let shown_hosts: Vec<String> = g.hosts.iter().take(20).cloned().collect();
            let extra_h = g.hosts.len().saturating_sub(shown_hosts.len());
            let suffix = if extra_h > 0 {
                format!(" … и ещё {extra_h}")
            } else {
                String::new()
            };
            d.push(format!(
                "Затронутые хосты ({}): {}{suffix}.",
                g.hosts.len(),
                shown_hosts.join(", ")
            ));
        }
        if g.ransomware > 0 {
            d.push(format!("Из них в кампаниях вымогателей: {}.", g.ransomware));
        }
        if g.eol {
            d.push(match &g.eol_date {
                Some(x) => {
                    format!("Версия снята с поддержки ({x}): исправления больше не выходят.")
                }
                None => "Версия снята с поддержки: исправления больше не выходят.".into(),
            });
            if g.after_eol > 0 {
                d.push(format!(
                    "Добавлено в KEV после окончания поддержки: {}.",
                    g.after_eol
                ));
            }
        }
        // FIRST EPSS and CISA Vulnrichment CVSS: the highest values among the matched CVEs.
        let max_of = |f: fn(&foca_analysis::kev::KevEnrich) -> Option<f32>| {
            g.cves
                .iter()
                .filter_map(|c| c.enrich.as_ref().and_then(f))
                .fold(None, |m: Option<f32>, v| Some(m.map_or(v, |m| m.max(v))))
        };
        if let Some(epss) = max_of(|e| e.epss) {
            let cvss = max_of(|e| e.cvss).map_or_else(|| "-".to_string(), |c| c.to_string());
            d.push(format!(
                "Приоритет по EPSS (FIRST): наибольшая вероятность эксплуатации {epss:.2}, CVSS до {cvss}."
            ));
        }
        d.push(format!(
            "Если патч-уровень ОС/дистрибутива не определён автоматически, сверьте версию {} с бюллетенями производителя.",
            g.probe
        ));
        let mut ev_lines: Vec<String> = g
            .cves
            .iter()
            .take(25)
            .map(|c| {
                let extra = c
                    .enrich
                    .as_ref()
                    .map(|e| e.label())
                    .filter(|l| !l.is_empty())
                    .map(|l| format!(" {l}"))
                    .unwrap_or_default();
                format!(
                    "{} ({}){}{extra}",
                    c.cve,
                    c.date_added,
                    if c.ransomware { " ransomware" } else { "" }
                )
            })
            .collect();
        let total_cves = (g.total as usize).max(g.cves.len());
        if total_cves > ev_lines.len() {
            ev_lines.push(format!("… и ещё {}", total_cves - ev_lines.len()));
        }
        let evidence = ev_lines.join("\n");
        let docs: Vec<u64> = g.docs.iter().copied().take(50).collect();
        let id_key = format!("{}|{}|{}", gkey.0, gkey.1, gkey.2);
        let tech_out_of_scope = g.kind == foca_analysis::kev::SubjectKind::Tech
            && !g.hosts.is_empty()
            && g.hosts.iter().all(|hn| {
                a.hosts.iter().any(|h| {
                    h.name.eq_ignore_ascii_case(hn)
                        && (h.scope == "out_of_scope" || h.scope == "excluded")
                })
            });
        if tech_out_of_scope {
            d.push(
                "Хост вне скоупа проекта: находка приведена как контекст окружения и не учитывается в оценке риска."
                    .into(),
            );
        }
        let mut f = finding(
            RULE_KEV,
            &id_key,
            title,
            g.sev,
            "sw",
            if g.kind == foca_analysis::kev::SubjectKind::Tech {
                "T1190"
            } else {
                "T1203"
            },
            d.join("\n"),
            "Сверить установленную версию с бюллетенями производителя; обновить или вывести ПО из эксплуатации. Каталог KEV не содержит диапазонов версий, поэтому совпадение: повод для проверки, а не подтверждённая уязвимость.",
            evidence,
            docs,
            now,
            scan,
        );
        if !g.hosts.is_empty() {
            let first = g.hosts.iter().next().unwrap();
            f.host = if g.hosts.len() == 1 {
                first.clone()
            } else {
                format!("{first} (+{})", g.hosts.len() - 1)
            };
        }
        f.cve = g.cves.iter().take(25).map(|c| c.cve.clone()).collect();
        f.tags = vec!["kev".into(), g.confidence.clone()];
        if g.eol {
            f.tags.push("eol".into());
        }
        if tech_out_of_scope {
            f.tags
                .push(foca_analysis::findings::OUT_OF_SCOPE_TAG.into());
        }
        f.confidence = match g.confidence.as_str() {
            "likely" => foca_core::FindingConfidence::Likely,
            "possible" => foca_core::FindingConfidence::Heuristic,
            _ => foca_core::FindingConfidence::Confirmed,
        };
        // Workstation software (document metadata) is reconnaissance: medium at most, also for
        // old KEV entries; server-side generators keep their severity.
        let server = a.software.iter().any(|s| {
            s.side == "server"
                && kev_subjects
                    .get(&gkey)
                    .is_some_and(|ids| ids.contains(&s.id))
        });
        if g.kind != foca_analysis::kev::SubjectKind::Tech && !server {
            if f.sev.rank() > Severity::Medium.rank() {
                f.sev = Severity::Medium;
            }
            f.tags.push("workstation".into());
            f.surface = foca_core::FindingSurface::Workstation;
        } else {
            f.surface = foca_core::FindingSurface::Server;
        }
        out.push(f);
    }

    // Document lineage: copies and versions of one document (grouped when >= 2 lineages).
    let lineages: Vec<_> = ins
        .correlation
        .lineages
        .iter()
        .filter(|l| l.docs.len() >= 2)
        .collect();
    if grp.group_lineages && lineages.len() >= 2 {
        let mut any_many = false;
        let mut all_docs: BTreeSet<u64> = BTreeSet::new();
        let mut lines: Vec<String> = Vec::new();
        let mut max_conf: u8 = 0;
        for l in &lineages {
            max_conf = max_conf.max(l.confidence);
            all_docs.extend(l.docs.iter().copied());
            let authors: BTreeSet<String> = l
                .docs
                .iter()
                .filter_map(|d| facts.get(d).and_then(|x| x.author.clone()))
                .map(|s| s.to_lowercase())
                .collect();
            if authors.len() > 1 {
                any_many = true;
            }
            if lines.len() < 30 {
                lines.push(format!(
                    "«{}» ({}): {}",
                    name(l.root),
                    ru_n(l.docs.len(), "файл", "файла", "файлов"),
                    l.docs
                        .iter()
                        .take(5)
                        .map(|d| name(*d))
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
        }
        if lineages.len() > 30 {
            lines.push(format!("… и ещё {}", lineages.len() - 30));
        }
        let mut f = finding(
            RULE_LINEAGE,
            "project|lineages",
            format!(
                "Копии документов: {}",
                ru_n(lineages.len(), "группа", "группы", "групп")
            ),
            if any_many {
                Severity::Low
            } else {
                Severity::Info
            },
            "docs",
            "",
            format!(
                "Документы связаны общими идентификаторами (XMP DocumentID/DerivedFrom, RSID): {} ({}).",
                ru_n(lineages.len(), "группа", "группы", "групп"),
                ru_n(all_docs.len(), "документ", "документа", "документов")
            ),
            "Сверить версии документа: устаревшие копии могут содержать данные, удалённые из актуальной версии.",
            lines.join("\n"),
            all_docs.into_iter().take(50).collect(),
            now,
            scan,
        );
        f.tags = vec!["forensics".into()];
        f.surface = foca_core::FindingSurface::Document;
        f.confidence = if max_conf >= 80 {
            foca_core::FindingConfidence::Confirmed
        } else {
            foca_core::FindingConfidence::Likely
        };
        out.push(f);
    } else {
        for l in lineages {
            let authors: BTreeSet<String> = l
                .docs
                .iter()
                .filter_map(|d| facts.get(d).and_then(|x| x.author.clone()))
                .map(|s| s.to_lowercase())
                .collect();
            let many = authors.len() > 1;
            let mut desc = format!(
                "Документы связаны общими идентификаторами (XMP DocumentID/DerivedFrom, RSID): {}.",
                ru_n(l.docs.len(), "версия", "версии", "версий")
            );
            if many {
                desc.push_str(&format!(
                    "\nАвторы копий различаются ({}): документ пересылали и правили разные люди или организации.",
                    authors.len()
                ));
            }
            let mut f = finding(
                RULE_LINEAGE,
                &l.id,
                format!(
                    "Копии одного документа: {} («{}»)",
                    ru_n(l.docs.len(), "файл", "файла", "файлов"),
                    name(l.root)
                ),
                if many { Severity::Low } else { Severity::Info },
                "docs",
                "",
                desc,
                "Сверить версии документа: устаревшие копии могут содержать данные, удалённые из актуальной версии.",
                format!(
                    "Основание: {}\nУверенность: {}%\nДокументы: {}",
                    l.basis.join(", "),
                    l.confidence,
                    l.docs.iter().map(|d| name(*d)).collect::<Vec<_>>().join(", ")
                ),
                l.docs.clone(),
                now,
                scan,
            );
            f.tags = vec!["forensics".into()];
            f.surface = foca_core::FindingSurface::Document;
            f.confidence = if l.confidence >= 80 {
                foca_core::FindingConfidence::Confirmed
            } else {
                foca_core::FindingConfidence::Likely
            };
            out.push(f);
        }
    }

    // Same-author and same-machine clusters.
    if !ins.clusters.is_empty() {
        let kind_ru = |k: &str| match k {
            "template" => "шаблон",
            "build_folder" => "папка сборки",
            "printer_author" => "принтер и автор",
            "camera_serial" => "серийный номер камеры",
            _ => "след",
        };
        let docs: Vec<u64> = ins
            .clusters
            .iter()
            .flat_map(|c| c.docs.iter().copied())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .take(50)
            .collect();
        let evidence = ins
            .clusters
            .iter()
            .take(20)
            .map(|c| {
                format!(
                    "{}: {} ({})",
                    kind_ru(&c.kind),
                    c.value,
                    c.docs
                        .iter()
                        .take(8)
                        .map(|d| name(*d))
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        let mut f = finding(
            RULE_CLUSTER,
            "clusters",
            format!(
                "Документы одного автора или компьютера: {}",
                ru_n(ins.clusters.len(), "группа", "группы", "групп")
            ),
            Severity::Info,
            "people",
            "T1589.003",
            "Общий шаблон с полным путём, папка сборки программы, пара принтер и автор или серийный номер камеры связывают документы с одним человеком или рабочим местом.".into(),
            "Удалять пути шаблонов, папки сборки и серийные номера устройств из публикуемых файлов (очистка метаданных, сборка без отладочных путей).",
            evidence,
            docs,
            now,
            scan,
        );
        f.tags = vec!["forensics".into()];
        f.surface = foca_core::FindingSurface::Document;
        f.confidence = foca_core::FindingConfidence::Likely;
        out.push(f);
    }

    // Org chart (social engineering, MITRE T1591.004).
    let depts = ins
        .org
        .departments
        .iter()
        .filter(|d| !d.members.is_empty())
        .count();
    let staff = ins
        .org
        .people
        .iter()
        .filter(|p| p.department.is_some())
        .count();
    if depts > 0 && staff > 0 {
        let docs: Vec<u64> = ins
            .org
            .departments
            .iter()
            .flat_map(|d| d.docs.iter().copied())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .take(50)
            .collect();
        let list = ins
            .org
            .departments
            .iter()
            .filter(|d| !d.members.is_empty())
            .map(|d| {
                format!(
                    "{}: {}",
                    if d.key == "share" {
                        d.labels.first().cloned().unwrap_or_default()
                    } else {
                        d.key.clone()
                    },
                    d.members.len()
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        out.push(finding(
            RULE_ORG,
            "org",
            format!(
                "Из документов восстановлена оргструктура: {}, {}",
                ru_n(depts, "отдел", "отдела", "отделов"),
                ru_n(staff, "сотрудник", "сотрудника", "сотрудников")
            ),
            Severity::Info,
            "people",
            "T1591.004",
            "Пути к сетевым папкам, принтеры и поля сертификатов связывают сотрудников с отделами. Такая структура помогает подготовить целевой фишинг и социальную инженерию.".into(),
            "Удалять пути, имена принтеров и внутренние поля из публикуемых документов (очистка метаданных перед публикацией).",
            list,
            docs,
            now,
            scan,
        ));
    }

    // Internal network map.
    let servers = ins.netmap.of_kind(NetKind::Server).count();
    let domain = ins
        .netmap
        .of_kind(NetKind::Domain)
        .find(|d| d.id != "domain:unknown")
        .map(|d| d.label.clone());
    if servers > 0 || domain.is_some() {
        let docs: Vec<u64> = ins
            .netmap
            .nodes
            .iter()
            .flat_map(|n| n.docs.iter().copied())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .take(50)
            .collect();
        let title = match &domain {
            Some(d) => format!(
                "Раскрыта внутренняя инфраструктура: {}, домен {d}",
                ru_n(servers, "сервер", "сервера", "серверов")
            ),
            None => format!(
                "Раскрыта внутренняя инфраструктура: {}",
                ru_n(servers, "сервер", "сервера", "серверов")
            ),
        };
        let ws = ins.netmap.of_kind(NetKind::Workstation).count();
        let evidence = ins
            .netmap
            .of_kind(NetKind::Server)
            .take(30)
            .map(|n| {
                if n.roles.is_empty() {
                    n.label.clone()
                } else {
                    format!("{} [{}]", n.label, n.roles.join(","))
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        out.push(finding(
            RULE_NETMAP,
            "netmap",
            title,
            if servers > 0 && domain.is_some() {
                Severity::Low
            } else {
                Severity::Info
            },
            "hosts",
            "T1590",
            format!(
                "Пути UNC, принтеры, ярлыки, заголовки писем и адреса CDP/AIA сертификатов раскрывают внутреннюю сеть (серверов: {servers}, рабочих станций: {ws})."
            ),
            "Удалять внутренние пути и имена серверов из публикуемых документов; не публиковать внутренние адреса CDP/AIA в публичных сертификатах.",
            evidence,
            docs,
            now,
            scan,
        ));
    }
    out
}

// ---------------------------------------------------------------- views

fn parse_layers(a: &Value) -> Vec<Layer> {
    match a.get("layers").and_then(Value::as_array) {
        Some(v) => v
            .iter()
            .filter_map(|x| serde_json::from_value::<Layer>(x.clone()).ok())
            .collect(),
        None => Layer::ALL
            .iter()
            .copied()
            .filter(|l| *l != Layer::Software)
            .collect(),
    }
}

/// `insights_get` view.
pub fn view(c: &Computed, args: &Value) -> Value {
    let layers = parse_layers(args);
    let min_group = args
        .get("min_group")
        .and_then(Value::as_u64)
        .map_or(graphview::MIN_GROUP, |n| n.clamp(2, 1000) as usize);
    let g = graphview::view(&c.insights.graph, &layers, min_group);
    let ins = &c.insights;
    let timeline: Vec<Value> = timeline_events(c)
        .into_iter()
        .map(|(lane, year, label)| json!({ "lane": lane, "year": year, "label": label }))
        .collect();
    json!({
        "org": ins.org,
        "correlation": ins.correlation,
        "clusters": ins.clusters,
        "anomalies": ins.anomalies,
        "kev": ins.kev,
        "netmap": ins.netmap,
        "graph": g,
        "layers": layers.iter().map(|l| l.as_str()).collect::<Vec<_>>(),
        "timeline": timeline,
        "activity": c.analysis.activity,
        "attack_paths": &c.attack_paths,
        "counts": {
            "departments": ins.org.departments.len(),
            "people": ins.org.people.len(),
            "lineages": ins.correlation.lineages.len(),
            "links": ins.correlation.links.len(),
            "clusters": ins.clusters.len(),
            "anomalies": ins.anomalies.len(),
            "kev": ins.kev.len(),
            "net_nodes": ins.netmap.nodes.len(),
            "graph_nodes": ins.graph.nodes.len(),
        },
    })
}

fn build_attack_paths_merged(a: &Analysis, stored_findings: &[api::Finding]) -> AttackPathReport {
    if stored_findings.is_empty() {
        attack_paths::build_attack_paths(a)
    } else {
        let mut combined = stored_findings.to_vec();
        let existing: BTreeSet<u64> = combined.iter().map(|f| f.id).collect();
        for f in &a.findings {
            if !existing.contains(&f.id) {
                combined.push(f.clone());
            }
        }
        attack_paths::build_attack_paths_from_parts(
            &combined, &a.docs, &a.hosts, &a.people, &a.emails, &a.secrets, &a.paths,
        )
    }
}

/// `chain_get`: shortest readable paths from a start node to infrastructure.
pub fn chains(c: &Computed, start: &str, limit: usize) -> Value {
    let g = &c.insights.graph;
    let start = g
        .nodes
        .iter()
        .find(|n| n.id.eq_ignore_ascii_case(start))
        .map(|n| n.id.clone())
        .unwrap_or_else(|| start.to_string());
    let list = chain::all(g, &start, &ChainOpts::default(), limit.clamp(1, 10));
    json!({ "start": start, "found": g.nodes.iter().any(|n| n.id == start), "chains": list })
}

// ---------------------------------------------------------------- report diagrams

fn year_of(s: &str) -> Option<i32> {
    s.get(..4).and_then(|y| y.parse().ok())
}

/// Chronology events by year: `(lane, year, label)` with lanes `documents` (labelled by
/// format), `software` (last save in the program) and `certificates` (first CT appearance).
pub fn timeline_events(c: &Computed) -> Vec<(&'static str, i32, String)> {
    let a = &c.analysis;
    let mut out = Vec::new();
    let sw: BTreeMap<&str, &str> = a
        .software
        .iter()
        .map(|s| (s.id.as_str(), s.name.as_str()))
        .collect();
    for d in a.facts.iter().filter(|d| d.analyzed) {
        if let Some(y) = d.created.as_deref().and_then(year_of) {
            let ext = d
                .name
                .rsplit_once('.')
                .map(|(_, e)| e.to_uppercase())
                .unwrap_or_else(|| "?".into());
            out.push(("documents", y, ext));
        }
        if let Some(y) = d
            .modified
            .as_deref()
            .or(d.created.as_deref())
            .and_then(year_of)
        {
            for s in &d.software {
                if let Some(n) = sw.get(s.as_str()) {
                    out.push(("software", y, n.to_string()));
                }
            }
        }
    }
    for (_, rec) in &c.ct {
        for h in rec["timeline"].as_array().into_iter().flatten() {
            let (Some(ts), Some(host)) = (h["first_seen"].as_i64(), h["host"].as_str()) else {
                continue;
            };
            if let Ok(t) = OffsetDateTime::from_unix_timestamp(ts) {
                out.push(("certificates", t.year(), host.to_string()));
            }
        }
    }
    out
}

/// Converts the analysis and insights into the report diagrams. `crit` lists findings whose
/// documents and hosts are highlighted.
#[cfg(feature = "report")]
pub fn visuals(c: &Computed, crit: &[api::Finding]) -> foca_report::Visuals {
    use foca_report::svg::NetKind as RK;
    use foca_report::svg::{
        Graph, GraphEdge, GraphNode, Heatmap, Lane, NetMap, NetNode, NodeKind, ServerRole,
        Timeline, TimelineEvent,
    };
    let a = &c.analysis;
    let ins = &c.insights;
    let mut hot: BTreeSet<String> = BTreeSet::new();
    for f in crit
        .iter()
        .filter(|f| matches!(f.sev, Severity::Critical | Severity::High))
    {
        for d in &f.rel.docs {
            hot.insert(format!("doc:{d}"));
        }
        if !f.host.is_empty() && f.host != "-" {
            hot.insert(format!("host:{}", f.host.to_lowercase()));
        }
    }
    // Graph.
    let mut graph = Graph::default();
    for n in &ins.graph.nodes {
        let kind = match n.kind.as_str() {
            "person" => NodeKind::Person,
            "doc" => NodeKind::Document,
            "pc" => NodeKind::Workstation,
            "printer" => NodeKind::Printer,
            "share" => NodeKind::Share,
            "host" => NodeKind::Server,
            "domain" | "forest" => NodeKind::Domain,
            "pki" | "ca" => NodeKind::Pki,
            _ => continue,
        };
        graph.nodes.push(GraphNode {
            id: n.id.clone(),
            kind,
            label: n.label.clone(),
            critical: hot.contains(&n.id) || hot.contains(&n.id.to_lowercase()),
        });
    }
    let ids: BTreeSet<&str> = graph.nodes.iter().map(|n| n.id.as_str()).collect();
    for e in &ins.graph.edges {
        if ids.contains(e.from.as_str()) && ids.contains(e.to.as_str()) {
            graph.edges.push(GraphEdge {
                from: e.from.clone(),
                to: e.to.clone(),
            });
        }
    }
    // Network map.
    let mut netmap = NetMap::default();
    for n in &ins.netmap.nodes {
        let kind = match n.kind {
            NetKind::Forest | NetKind::Domain => RK::Domain,
            NetKind::Server => RK::Server,
            NetKind::Workstation => RK::Workstation,
            NetKind::User => RK::User,
        };
        let role = (kind == RK::Server).then(|| {
            n.roles
                .iter()
                .find_map(|r| match r.as_str() {
                    "dc" => Some(ServerRole::Dc),
                    "pki" => Some(ServerRole::Pki),
                    "file" => Some(ServerRole::File),
                    "mail" => Some(ServerRole::Mail),
                    "print" => Some(ServerRole::Print),
                    "web" => Some(ServerRole::Web),
                    "db" => Some(ServerRole::Db),
                    _ => None,
                })
                .unwrap_or(ServerRole::Other)
        });
        netmap.nodes.push(NetNode {
            id: n.id.clone(),
            parent: n.parent.clone(),
            kind,
            label: n.label.clone(),
            role,
            critical: hot.contains(&n.id.to_lowercase()),
        });
        for s in &n.shares {
            netmap.nodes.push(NetNode {
                id: format!("{}/share:{s}", n.id),
                parent: Some(n.id.clone()),
                kind: RK::Share,
                label: s.clone(),
                role: None,
                critical: false,
            });
        }
        for p in &n.printers {
            netmap.nodes.push(NetNode {
                id: format!("{}/printer:{p}", n.id),
                parent: Some(n.id.clone()),
                kind: RK::Printer,
                label: p.clone(),
                role: None,
                critical: false,
            });
        }
    }
    let timeline = Timeline {
        events: timeline_events(c)
            .into_iter()
            .map(|(lane, year, label)| TimelineEvent {
                lane: match lane {
                    "software" => Lane::Software,
                    "certificates" => Lane::Certificates,
                    "wayback" => Lane::Wayback,
                    _ => Lane::Documents,
                },
                year,
                label,
            })
            .collect(),
    };
    // Activity heat map (true 7×24 grid).
    let act = &a.activity;
    let activity = if act.total == 0 {
        Heatmap::default()
    } else {
        Heatmap {
            matrix: act.matrix.clone(),
            hours: act.hours.clone(),
            weekdays: act.weekdays.clone(),
            out_of_hours: Some(act.out_of_hours),
            tz: act.tz.clone(),
            ..Default::default()
        }
    };
    foca_report::Visuals {
        graph,
        netmap,
        timeline,
        activity,
    }
}

#[cfg(test)]
mod kev_group_tests {
    use super::*;
    use foca_analysis::kev::{KevEntry, KevSubject, SubjectKind};

    #[test]
    fn product_without_any_version_gives_no_kev_finding() {
        let subj = |name: &str, ver: &str, eol: Option<&str>| KevSubject {
            kind: SubjectKind::Os,
            id: "os1".into(),
            name: name.into(),
            ver: ver.into(),
            eol: eol.is_some(),
            eol_date: eol.map(str::to_string),
            docs: 1,
            context: String::new(),
        };
        let mk = |name: &str, ver: &str, eol: Option<&str>| foca_analysis::kev::KevMatch {
            product_key: "windows".into(),
            product_label: "Windows".into(),
            subject: subj(name, ver, eol),
            total: 25,
            ransomware: 0,
            after_eol: 0,
            cves: vec![],
            confidence: "possible".into(),
            score: 40,
            sev: Severity::High,
            title: String::new(),
            reason: String::new(),
        };
        let a = Analysis::default();
        let ins = Insights {
            kev: vec![mk("Windows", "", None), mk("Windows 10/11", "10.0", None)],
            ..Default::default()
        };
        assert!(findings(&a, &ins, "2026-11-28T00:00:00Z", None)
            .iter()
            .all(|f| f.provenance.rule != RULE_KEV));
        let ins = Insights {
            kev: vec![mk("Windows 7", "6.1", Some("2020-01-14"))],
            ..Default::default()
        };
        let f = findings(&a, &ins, "2026-11-28T00:00:00Z", None);
        let k = f.iter().find(|f| f.provenance.rule == RULE_KEV).unwrap();
        assert!(!k.title.contains("Windows 7 Windows 7"), "{}", k.title);
    }

    #[test]
    fn multiple_techs_on_one_host_do_not_collide_and_same_tech_across_hosts_dedupes() {
        let a = Analysis::default();
        let ins = Insights {
            kev: vec![
                foca_analysis::kev::KevMatch {
                    product_key: "apache_httpd".into(),
                    product_label: "Apache HTTP Server".into(),
                    subject: KevSubject {
                        kind: SubjectKind::Tech,
                        id: "erphealth.example.test".into(),
                        name: "Apache HTTP Server 2.4.58".into(),
                        ver: String::new(),
                        eol: false,
                        eol_date: None,
                        docs: 0,
                        context: String::new(),
                    },
                    total: 1,
                    ransomware: 0,
                    after_eol: 0,
                    cves: vec![],
                    confidence: "likely".into(),
                    score: 85,
                    sev: Severity::High,
                    title: String::new(),
                    reason: String::new(),
                },
                foca_analysis::kev::KevMatch {
                    product_key: "php".into(),
                    product_label: "PHP".into(),
                    subject: KevSubject {
                        kind: SubjectKind::Tech,
                        id: "erphealth.example.test".into(),
                        name: "PHP 7.2.0".into(),
                        ver: String::new(),
                        eol: false,
                        eol_date: None,
                        docs: 0,
                        context: String::new(),
                    },
                    total: 1,
                    ransomware: 0,
                    after_eol: 0,
                    cves: vec![],
                    confidence: "likely".into(),
                    score: 85,
                    sev: Severity::High,
                    title: String::new(),
                    reason: String::new(),
                },
                foca_analysis::kev::KevMatch {
                    product_key: "apache_httpd".into(),
                    product_label: "Apache HTTP Server".into(),
                    subject: KevSubject {
                        kind: SubjectKind::Tech,
                        id: "portal.example.test".into(),
                        name: "Apache HTTP Server 2.4.58".into(),
                        ver: String::new(),
                        eol: false,
                        eol_date: None,
                        docs: 0,
                        context: String::new(),
                    },
                    total: 30,
                    ransomware: 0,
                    after_eol: 0,
                    cves: vec![],
                    confidence: "likely".into(),
                    score: 85,
                    sev: Severity::High,
                    title: String::new(),
                    reason: String::new(),
                },
            ],
            ..Default::default()
        };
        let _ = std::any::type_name::<KevEntry>();
        let fs = findings(&a, &ins, "2026-11-25T00:00:00", None);
        assert_eq!(
            fs.len(),
            2,
            "expected 2 grouped KEV findings (apache + php)"
        );
        let ap = fs
            .iter()
            .find(|f| f.title.contains("Apache HTTP Server"))
            .unwrap();
        assert_eq!(ap.host, "erphealth.example.test (+1)");
        assert!(ap.description.contains("portal.example.test"));
        assert!(ap.evidence.contains("… и ещё 30"));
        let php = fs.iter().find(|f| f.title.contains("PHP")).unwrap();
        assert_eq!(php.host, "erphealth.example.test");
    }
}
