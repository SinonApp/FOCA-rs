//! Severity calibration once every analysis finding exists (beta.4.1 owner decisions):
//!
//! * Microsoft Office from document metadata: one "outdated office software" finding that lists
//!   the versions with document counts and last-seen dates, the CVE summary per edition (no
//!   double counting across Word, Excel, ...) and KEV, capped at medium;
//! * other document software and OS: one finding per product, KEV, end of life and CVE data
//!   merged, capped at medium (reconnaissance about workstations, not a site vulnerability);
//! * server-side generators: high only when their documents came from hosts in the scope;
//! * out-of-scope context: info, tagged `context`;
//! * a finding with CVE data keeps the real maximum CVSS of its CVEs even when its severity is
//!   capped; only findings without CVE data carry a CVSS that follows the severity band;
//! * a manual severity override wins over every cap; the project risk is recomputed.

use std::collections::BTreeSet;

use foca_analysis::cve::{self, CveMatch, CveQuery};
use foca_analysis::findings::{band_cvss, cvss_band, finding_id, OUT_OF_SCOPE_TAG};
use foca_analysis::insights::Insights;
use foca_analysis::kev::{KevMatch, SubjectKind};
use foca_analysis::{Analysis, PrevState};
use foca_core::api;
use foca_core::Severity;

use super::draft::{eol_id_of, finding, restore_triage, software_entry, RULE_CVE, RULE_KEV};

/// One finding for every outdated Microsoft Office version seen in documents.
pub const RULE_OFFICE: &str = "sw.office_outdated";
/// Tag of findings shown as environment context (outside the scope).
pub const CONTEXT_TAG: &str = "context";

fn kind_ord(k: SubjectKind) -> u8 {
    match k {
        SubjectKind::Tech => 1,
        _ => 0,
    }
}

/// Id of the KEV finding of a match (same key as `insights::findings`).
pub(crate) fn kev_id(k: &KevMatch) -> u64 {
    let probe = if k.subject.ver.is_empty() {
        k.subject.name.clone()
    } else {
        format!("{} {}", k.subject.name, k.subject.ver)
    };
    finding_id(
        RULE_KEV,
        &format!(
            "{}|{}|{}",
            k.product_key,
            probe.to_ascii_lowercase(),
            kind_ord(k.subject.kind)
        ),
    )
}

/// Id of the stand-alone CVE finding of a match (same key as `cves::new_finding`).
pub(crate) fn cve_id(m: &CveMatch) -> u64 {
    let s = &m.summary;
    finding_id(
        RULE_CVE,
        &format!(
            "{}|{}|{}",
            s.product,
            s.version.to_ascii_lowercase(),
            kind_ord(m.kind)
        ),
    )
}

/// Records that `into` took over the earlier finding `old` (links to `old` redirect to it).
fn alias(a: &mut Analysis, old: u64, into: u64) {
    if old != into && !a.aliases.iter().any(|(o, _)| *o == old) {
        a.aliases.push((old, into));
    }
}

/// Removes a finding that another one absorbed: the store deletes its row instead of marking
/// it fixed.
fn take(a: &mut Analysis, prev: &PrevState, id: u64) -> Option<api::Finding> {
    let i = a.findings.iter().position(|f| f.id == id)?;
    let f = a.findings.remove(i);
    a.resolved.retain(|x| *x != id);
    if prev.findings.contains_key(&id) && !a.dropped.contains(&id) {
        a.dropped.push(id);
    }
    Some(f)
}

fn push_lines(into: &mut String, from: &str) {
    for l in from.lines().filter(|l| !l.trim().is_empty()) {
        if !into.lines().any(|x| x == l) {
            if !into.is_empty() {
                into.push('\n');
            }
            into.push_str(l);
        }
    }
}

fn absorb(into: &mut api::Finding, from: &api::Finding) {
    if from.sev.rank() > into.sev.rank() {
        into.sev = from.sev;
    }
    let filtered_desc: Vec<&str> = from
        .description
        .lines()
        .filter(|line| {
            let l = line.to_ascii_lowercase();
            let contradicts = (into.surface == foca_core::FindingSurface::Server
                && l.contains("рабочих станц"))
                || (into.surface == foca_core::FindingSurface::Workstation
                    && l.contains("серверн"));
            !contradicts
        })
        .collect();
    push_lines(&mut into.description, &filtered_desc.join("\n"));
    push_lines(&mut into.evidence, &from.evidence);
    for d in &from.rel.docs {
        if !into.rel.docs.contains(d) && into.rel.docs.len() < 50 {
            into.rel.docs.push(*d);
        }
    }
    for d in &from.provenance.docs {
        if !into.provenance.docs.contains(d) && into.provenance.docs.len() < 50 {
            into.provenance.docs.push(*d);
        }
    }
    // Provenance of the absorbed part (its CVE list query, matched fields) stays reachable.
    for x in &from.provenance.fields {
        if !into.provenance.fields.contains(x) {
            into.provenance.fields.push(x.clone());
        }
    }
    for c in &from.cve {
        if !into.cve.contains(c) && into.cve.len() < 25 {
            into.cve.push(c.clone());
        }
    }
    into.cvss = match (into.cvss, from.cvss) {
        (Some(x), Some(y)) => Some(x.max(y)),
        (x, y) => x.or(y),
    };
    for t in &from.tags {
        if !into.tags.contains(t) {
            into.tags.push(t.clone());
        }
    }
}

fn cap(f: &mut api::Finding, max: Severity) {
    if f.sev.rank() > max.rank() {
        f.sev = max;
    }
}

fn year(d: Option<&str>) -> Option<u16> {
    d.and_then(|d| d.get(..4)).and_then(|y| y.parse().ok())
}

/// Office software ids from document metadata.
fn office_ids(a: &Analysis) -> BTreeSet<String> {
    a.software
        .iter()
        .filter(|s| s.kind == "office" && s.cpe.iter().any(|c| c == "microsoft:office"))
        .map(|s| s.id.clone())
        .collect()
}

fn merge_office(a: &mut Analysis, ins: &Insights, prev: &PrevState, now: &str) {
    let ids = office_ids(a);
    if ids.is_empty() {
        return;
    }
    let mut comp: Vec<u64> = Vec::new();
    let mut listed: BTreeSet<String> = BTreeSet::new();
    let sw = a.software.clone();
    let mut add = |id: Option<u64>, sid: &str, comp: &mut Vec<u64>| {
        if let Some(id) = id {
            if a.findings.iter().any(|f| f.id == id) {
                if !comp.contains(&id) {
                    comp.push(id);
                }
                listed.insert(sid.to_string());
            }
        }
    };
    for s in a.software.iter().filter(|s| ids.contains(&s.id)) {
        add(
            eol_id_of(&sw, SubjectKind::Software, &s.id, &s.name, &s.ver),
            &s.id,
            &mut comp,
        );
    }
    for k in ins
        .kev
        .iter()
        .filter(|k| k.subject.kind == SubjectKind::Software && ids.contains(&k.subject.id))
    {
        add(Some(kev_id(k)), &k.subject.id, &mut comp);
    }
    for m in ins
        .cve
        .iter()
        .filter(|m| m.kind == SubjectKind::Software && ids.contains(&m.id))
    {
        add(Some(cve_id(m)), &m.id, &mut comp);
    }
    if comp.is_empty() {
        return;
    }
    let parts: Vec<api::Finding> = comp.iter().filter_map(|id| take(a, prev, *id)).collect();
    let mut versions: Vec<&api::Software> = a
        .software
        .iter()
        .filter(|s| listed.contains(&s.id))
        .collect();
    versions.sort_by(|x, y| y.last_doc.cmp(&x.last_doc).then(x.name.cmp(&y.name)));
    versions.dedup_by(|x, y| x.id == y.id && x.ver == y.ver);
    let mut d = vec![
        "Документы организации созданы в версиях Microsoft Office без поддержки или с известными уязвимостями: это разведданные о рабочих станциях авторов (фишинг с вредоносными вложениями), а не уязвимость сайта.".to_string(),
    ];
    let mut ev: Vec<String> = Vec::new();
    let mut docs: Vec<u64> = Vec::new();
    for s in &versions {
        let mut l = format!(
            "{}: документов {}, последний {}",
            s.name,
            s.docs,
            s.last_doc.as_deref().unwrap_or("-")
        );
        if s.eol {
            match &s.eol_date {
                Some(e) => l.push_str(&format!(", поддержка завершена {e}")),
                None => l.push_str(", снято с поддержки"),
            }
        }
        l.push('.');
        ev.push(l.clone());
        d.push(l);
        for f in a.facts.iter().filter(|f| f.software.contains(&s.id)) {
            if docs.len() < 50 && !docs.contains(&f.id) {
                docs.push(f.id);
            }
        }
    }
    // NVD CVEs only for Office entries with patch-level build precision (unified policy);
    // coarse marketing editions (2007/2010/2013/2016/2019/2021) carry EOL + KEV-after-EOL only.
    let mut editions: Vec<(String, Vec<String>, Option<u16>)> = Vec::new();
    for s in &versions {
        if !foca_analysis::vercmp::has_patch_precision(&s.ver) {
            continue;
        }
        let Some(ed) = cve::office_editions(&s.ver).into_iter().next() else {
            continue;
        };
        let y = year(s.last_doc.as_deref());
        match editions.iter_mut().find(|e| e.0 == ed) {
            Some(e) => {
                for c in &s.cpe {
                    if !e.1.contains(c) {
                        e.1.push(c.clone());
                    }
                }
                e.2 = e.2.max(y);
            }
            None => editions.push((ed, s.cpe.clone(), y)),
        }
    }
    let db = cve::db();
    let mut cves: Vec<String> = Vec::new();
    for (ed, keys, y) in &editions {
        let Some(sum) = db.lookup(&CveQuery {
            keys: keys.clone(),
            version: Some(ed.clone()),
            source: "meta".into(),
            until_year: *y,
            ..Default::default()
        }) else {
            continue;
        };
        if sum.matched == 0 {
            continue;
        }
        d.push(format!(
            "Microsoft Office {ed}: известных CVE для этой версии в NVD: {} (критических: {}, высоких: {}), из них в CISA KEV: {}.",
            sum.matched, sum.critical, sum.high, sum.kev
        ));
        for c in sum.cves.iter().take(10) {
            let mut l = c.id.clone();
            if let Some(v) = c.cvss {
                l.push_str(&format!(" CVSS {v}"));
            }
            if c.kev {
                l.push_str(" KEV");
            }
            if !cves.contains(&c.id) {
                cves.push(c.id.clone());
                ev.push(format!("Office {ed}: {l}"));
            }
        }
    }
    let kev_parts: Vec<&api::Finding> = parts
        .iter()
        .filter(|f| f.tags.iter().any(|t| t == "kev"))
        .collect();
    if !kev_parts.is_empty() {
        // Only catalog entries count: a KEV part may already carry NVD CVEs merged into it.
        let n: BTreeSet<&String> = kev_parts
            .iter()
            .flat_map(|f| f.cve.iter())
            .filter(|c| foca_analysis::kev::is_kev(c))
            .collect();
        d.push(format!(
            "Каталог CISA KEV называет эксплуатируемые уязвимости этих продуктов: {}.",
            n.len()
        ));
        for c in n {
            if !cves.contains(c) {
                cves.push(c.clone());
            }
        }
    }
    let sev = parts
        .iter()
        .map(|f| f.sev)
        .max_by_key(|s| s.rank())
        .unwrap_or(Severity::Medium);
    docs.sort_unstable();
    let mut f = finding(
        RULE_OFFICE,
        "office",
        format!(
            "Устаревший Microsoft Office на рабочих станциях: версий {}",
            versions.len()
        ),
        sev,
        "sw",
        "T1203",
        d.join("\n"),
        "Обновить Microsoft Office до поддерживаемой версии и включить централизованное обновление; учитывать при оценке фишинговых рисков.",
        ev.join("\n"),
        docs,
        now,
        prev.scan_id.as_deref(),
    );
    cap(&mut f, Severity::Medium);
    f.source = "ПО → EOL".into();
    f.cve = cves.into_iter().take(25).collect();
    f.tags = vec!["outdated".into(), "workstation".into(), "nvd".into()];
    f.surface = foca_core::FindingSurface::Workstation;
    f.confidence = foca_core::FindingConfidence::Likely;
    if !kev_parts.is_empty() {
        f.tags.push("kev".into());
    }
    restore_triage(&mut f, prev);
    for id in &comp {
        alias(a, *id, f.id);
    }
    a.resolved.retain(|x| *x != f.id);
    a.findings.retain(|x| x.id != f.id);
    a.findings.push(f);
}

/// A detected product version: subject id, display name and version.
type Subject = (String, String, String);

fn major_branch(a: &Analysis, kind: SubjectKind, sub: &Subject) -> String {
    if kind != SubjectKind::Software {
        return String::new();
    }
    let Some(s) = software_entry(&a.software, &sub.0, &sub.1, &sub.2) else {
        return String::new();
    };
    // The version may only be part of the name (`Skia m142`).
    let full =
        foca_analysis::vercmp::extract_semver(&s.name, &s.ver).unwrap_or_else(|| s.ver.clone());
    let ver = full.trim().trim_start_matches(['m', 'M', 'v', 'V']);
    if let Some(maj) = ver
        .split('.')
        .next()
        .filter(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
    {
        return maj.to_string();
    }
    s.id.clone()
}

/// Document software (not Office) and OS: one finding per product branch (distinct major
/// release branches like Distiller 5.0 vs 11.0 stay separated), capped at medium for workstation.
fn merge_products(a: &mut Analysis, ins: &Insights, prev: &PrevState) {
    let office = office_ids(a);
    // (kind, family eol id or subject id, major branch) -> subjects (id, name, version)
    let mut groups: Vec<(SubjectKind, String, String, Vec<Subject>)> = Vec::new();
    for (kind, sub) in ins
        .kev
        .iter()
        .map(|k| {
            (
                k.subject.kind,
                (
                    k.subject.id.clone(),
                    k.subject.name.clone(),
                    k.subject.ver.clone(),
                ),
            )
        })
        .chain(
            ins.cve
                .iter()
                .map(|m| (m.kind, (m.id.clone(), m.name.clone(), m.ver.clone()))),
        )
    {
        if kind == SubjectKind::Tech || office.contains(&sub.0) {
            continue;
        }
        let fam = eol_id_of(&a.software, kind, &sub.0, &sub.1, &sub.2)
            .map(|x| x.to_string())
            .unwrap_or_else(|| sub.0.clone());
        let branch = major_branch(a, kind, &sub);
        match groups
            .iter_mut()
            .find(|g| g.0 == kind && g.1 == fam && g.2 == branch)
        {
            Some(g) => {
                if !g.3.contains(&sub) {
                    g.3.push(sub);
                }
            }
            None => groups.push((kind, fam, branch, vec![sub])),
        }
    }
    let fam_counts: Vec<(SubjectKind, String)> = groups
        .iter()
        .map(|(k, fam, _, _)| (*k, fam.clone()))
        .collect();
    for (kind, fam, _, members) in groups {
        let multi_branch = fam_counts
            .iter()
            .filter(|(k, f)| *k == kind && f == &fam)
            .count()
            > 1;
        let server = kind == SubjectKind::Software
            && members.iter().any(|m| {
                software_entry(&a.software, &m.0, &m.1, &m.2).is_some_and(|s| s.side == "server")
            });
        // KEV first (the head keeps its id and triage, as before families), then the family
        // end-of-life finding (only when a single branch exists), then CVE findings.
        let mut ids: Vec<u64> = Vec::new();
        for (id, name, ver) in &members {
            ids.extend(
                ins.kev
                    .iter()
                    .filter(|k| {
                        k.subject.kind == kind
                            && &k.subject.id == id
                            && &k.subject.name == name
                            && &k.subject.ver == ver
                    })
                    .map(kev_id),
            );
        }
        if !multi_branch {
            for (id, name, ver) in &members {
                ids.extend(eol_id_of(&a.software, kind, id, name, ver));
            }
        }
        for (id, name, ver) in &members {
            ids.extend(
                ins.cve
                    .iter()
                    .filter(|m| m.kind == kind && &m.id == id && &m.name == name && &m.ver == ver)
                    .map(cve_id),
            );
        }
        let present: Vec<u64> = ids
            .into_iter()
            .filter(|i| a.findings.iter().any(|f| f.id == *i))
            .fold(Vec::new(), |mut v, i| {
                if !v.contains(&i) {
                    v.push(i);
                }
                v
            });
        let Some((&head, rest)) = present.split_first() else {
            continue;
        };
        let absorbed: Vec<api::Finding> = rest.iter().filter_map(|i| take(a, prev, *i)).collect();
        for x in &absorbed {
            alias(a, x.id, head);
        }
        if let Some(f) = a.findings.iter_mut().find(|f| f.id == head) {
            for x in &absorbed {
                absorb(f, x);
            }
            if !server {
                cap(f, Severity::Medium);
                if !f.tags.iter().any(|t| t == "workstation") {
                    f.tags.push("workstation".into());
                }
                f.surface = foca_core::FindingSurface::Workstation;
            } else {
                f.surface = foca_core::FindingSurface::Server;
            }
        }
    }
    // Deduplicate OS KEV findings already covered by a Software KEV finding for the same
    // product_key and version (e.g. `macOS 26.0` vs `macOS Quartz PDFContext 26.0`).
    let sw_kevs: Vec<(String, String, u64)> = ins
        .kev
        .iter()
        .filter(|k| k.subject.kind == SubjectKind::Software && !k.subject.ver.is_empty())
        .map(|k| {
            (
                k.product_key.clone(),
                k.subject.ver.trim().to_ascii_lowercase(),
                kev_id(k),
            )
        })
        .filter(|(_, _, id)| a.findings.iter().any(|f| f.id == *id))
        .collect();
    for k in ins
        .kev
        .iter()
        .filter(|k| k.subject.kind == SubjectKind::Os && !k.subject.ver.is_empty())
    {
        let ver_l = k.subject.ver.trim().to_ascii_lowercase();
        let os_fid = kev_id(k);
        if let Some((_, _, sw_fid)) = sw_kevs
            .iter()
            .find(|(pk, v, _)| pk == &k.product_key && v == &ver_l)
        {
            if os_fid != *sw_fid && a.findings.iter().any(|f| f.id == os_fid) {
                if let Some(os_f) = take(a, prev, os_fid) {
                    alias(a, os_fid, *sw_fid);
                    if let Some(sw_f) = a.findings.iter_mut().find(|f| f.id == *sw_fid) {
                        absorb(sw_f, &os_f);
                    }
                }
            }
        }
    }
}

/// Server-side generators: high only for documents served by hosts in the scope.
fn calibrate_servers(a: &mut Analysis, ins: &Insights) {
    for m in ins
        .cve
        .iter()
        .filter(|m| m.side == "server" && m.kind == SubjectKind::Software)
    {
        let mut hosts: Vec<String> = Vec::new();
        let mut elsewhere: Vec<String> = Vec::new();
        for d in a.facts.iter().filter(|f| m.docs.contains(&f.id)) {
            let uh = d
                .url
                .as_deref()
                .and_then(|u| url::Url::parse(u).ok())
                .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
                .unwrap_or_default();
            let served = !uh.is_empty()
                && uh == d.host.to_ascii_lowercase()
                && !foca_analysis::util::is_storage_provider(&uh)
                && !uh.ends_with("archive.org");
            let list = if served { &mut hosts } else { &mut elsewhere };
            let h = if uh.is_empty() { d.host.clone() } else { uh };
            if !h.is_empty() && !list.contains(&h) {
                list.push(h);
            }
        }
        let mut ids = vec![cve_id(m)];
        ids.extend(eol_id_of(&a.software, m.kind, &m.id, &m.name, &m.ver));
        ids.extend(
            ins.kev
                .iter()
                .filter(|k| k.subject.kind == m.kind && k.subject.id == m.id)
                .map(kev_id),
        );
        for f in a.findings.iter_mut().filter(|f| ids.contains(&f.id)) {
            let line = if hosts.is_empty() {
                cap(f, Severity::Medium);
                format!(
                    "Документы с этой версией получены не с хостов в скоупе ({}): генератор может принадлежать не организации.",
                    elsewhere.join(", ")
                )
            } else {
                format!("Документы отданы хостами в скоупе: {}.", hosts.join(", "))
            };
            if !f.description.contains(&line) {
                f.description.push('\n');
                f.description.push_str(&line);
            }
        }
    }
}

/// Filters live hosts out of passive `infra.ct_abandoned_subdomain` findings, caps severity to
/// `Low` / `Heuristic` (no DNS takeover proof), and collapses 2+ entries into a single summary.
fn group_ct_abandoned(a: &mut Analysis, prev: &PrevState, now: &str) {
    const RULE: &str = "infra.ct_abandoned_subdomain";
    let live_hosts: BTreeSet<String> = a
        .hosts
        .iter()
        .filter(|h| !h.ip.is_empty())
        .map(|h| h.name.to_ascii_lowercase())
        .collect();
    let mut kept: Vec<api::Finding> = Vec::new();
    let mut remaining: Vec<api::Finding> = Vec::with_capacity(a.findings.len());
    for mut f in a.findings.drain(..) {
        if f.provenance.rule != RULE {
            remaining.push(f);
            continue;
        }
        if !f.host.is_empty() && live_hosts.contains(&f.host.to_ascii_lowercase()) {
            if prev.findings.contains_key(&f.id) && !a.dropped.contains(&f.id) {
                a.dropped.push(f.id);
            }
            a.resolved.retain(|x| *x != f.id);
            continue;
        }
        if f.sev.rank() > Severity::Low.rank() {
            f.sev = Severity::Low;
        }
        f.confidence = foca_core::FindingConfidence::Heuristic;
        kept.push(f);
    }
    a.findings = remaining;
    if kept.len() <= 1 {
        a.findings.extend(kept);
        return;
    }
    let count = kept.len();
    let first_host = kept[0].host.clone();
    let host_label = if count == 1 {
        first_host
    } else {
        format!("{first_host} (+{})", count - 1)
    };
    let mut ev_lines: Vec<String> = kept
        .iter()
        .take(25)
        .map(|f| {
            let detail = f
                .description
                .split_once(": ")
                .map(|(_, d)| d.trim())
                .filter(|d| !d.is_empty())
                .unwrap_or(&f.evidence);
            if detail.is_empty() {
                f.host.clone()
            } else {
                format!("{} — {detail}", f.host)
            }
        })
        .collect();
    if count > 25 {
        ev_lines.push(format!("… и ещё {}", count - 25));
    }
    let mut tags: Vec<String> = Vec::new();
    let mut legacy: Vec<u64> = Vec::new();
    for f in &kept {
        for t in &f.tags {
            if !tags.contains(t) {
                tags.push(t.clone());
            }
        }
        legacy.push(f.id);
        if prev.findings.contains_key(&f.id) && !a.dropped.contains(&f.id) {
            a.dropped.push(f.id);
        }
        a.resolved.retain(|x| *x != f.id);
    }
    let first_scan = kept.iter().find_map(|f| f.first_scan.as_deref());
    let mut summary = finding(
        RULE,
        "project|ct_abandoned",
        format!("Истёкшие сертификаты поддоменов в CT: {count}"),
        Severity::Low,
        "dns",
        "",
        "В логах Certificate Transparency (crt.sh) найдены поддомены, чьи последние отдельные сертификаты истекли. Это пассивная эвристика без проверки DNS: поддомен мог перейти на wildcard-сертификат или CDN. Проверьте DNS на висячие CNAME (takeover).".into(),
        "Удалить DNS-записи неиспользуемых поддоменов и проверить возможность захвата (takeover).",
        ev_lines.join("\n"),
        vec![],
        now,
        first_scan,
    );
    summary.host = host_label;
    summary.source = "CT (crt.sh)".into();
    summary.module = "crt".into();
    summary.confidence = foca_core::FindingConfidence::Heuristic;
    summary.surface = foca_core::FindingSurface::Dns;
    summary.tags = tags;
    restore_triage(&mut summary, prev);
    for id in &legacy {
        alias(a, *id, summary.id);
    }
    if !prev.findings.contains_key(&summary.id) {
        if let Some(old) = legacy.iter().find_map(|id| prev.findings.get(id)) {
            if old.status != foca_core::FindingStatus::New {
                summary.status = old.status;
            }
            if summary.notes.is_empty() {
                summary.notes = old.notes.clone();
            }
        }
    }
    a.findings.push(summary);
}

/// Runs every calibration step and recomputes the risk (see the module docs).
pub fn apply(a: &mut Analysis, ins: &Insights, prev: &PrevState, now: &str) {
    merge_office(a, ins, prev, now);
    merge_products(a, ins, prev);
    for id in foca_analysis::merge_docx_pdf_findings(&mut a.findings, &a.facts, &prev.findings) {
        if !a.dropped.contains(&id) {
            a.dropped.push(id);
        }
    }
    group_ct_abandoned(a, prev, now);
    calibrate_servers(a, ins);
    for f in &mut a.findings {
        if f.tags.iter().any(|t| t == OUT_OF_SCOPE_TAG) {
            f.sev = Severity::Info;
            if !f.tags.iter().any(|t| t == CONTEXT_TAG) {
                f.tags.push(CONTEXT_TAG.into());
            }
        }
        let overridden = prev.findings.get(&f.id).and_then(|p| p.sev);
        if f.cve.is_empty() {
            // No CVE data: the score is the rule's estimate and follows the calibrated band (never
            // a band derived from a manual override).
            if let Some(c) = f.cvss {
                if overridden.is_none() && cvss_band(c).rank() > f.sev.rank() {
                    f.cvss = (f.sev != Severity::Info).then(|| band_cvss(f.sev));
                }
            }
        } else if let Some((real, _)) = foca_analysis::cve::max_cvss(&f.cve) {
            f.cvss = Some(f.cvss.map_or(real, |c| c.max(real)));
        }
        // The analyst's decision wins over caps, merges and the out-of-scope downgrade.
        if let Some(s) = overridden {
            f.sev = s;
        }
    }
    let has_data = a.risk.score.is_some();
    a.risk = foca_analysis::findings::risk(&a.findings, has_data);
}

#[cfg(test)]
#[allow(clippy::field_reassign_with_default)]
mod tests {
    use super::*;
    use foca_analysis::DocFacts;
    use foca_core::api::{CveRef, CveSummary, Software};

    const NOW: &str = "2026-11-27T00:00:00Z";

    fn sum(version: &str, max: f32, kev: u32) -> CveSummary {
        CveSummary {
            product: "vendor_x:product_x".into(),
            version: version.into(),
            version_known: true,
            source: "meta".into(),
            known: 12,
            matched: 2,
            critical: u32::from(max >= 9.0),
            high: u32::from((7.0..9.0).contains(&max)),
            max_cvss: Some(max),
            kev,
            cves: vec![CveRef {
                id: "CVE-2099-0001".into(),
                cvss: Some(max),
                kev: kev > 0,
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    fn m(id: &str, name: &str, ver: &str, side: &str, s: CveSummary) -> CveMatch {
        CveMatch {
            kind: SubjectKind::Software,
            id: id.into(),
            probe: format!("{name} {ver}"),
            name: name.into(),
            ver: ver.into(),
            side: side.into(),
            last_doc: Some("2024-05-01".into()),
            docs: vec![7],
            hosts: vec![],
            plugin_of: None,
            summary: s,
        }
    }

    fn office(id: &str, app: &str, ver: &str, eol: Option<&str>, docs: u32) -> Software {
        Software {
            id: id.into(),
            name: format!("Microsoft Office {app} {ver}"),
            ver: ver.into(),
            kind: "office".into(),
            eol: eol.is_some(),
            eol_date: eol.map(str::to_string),
            docs,
            cpe: vec![
                "microsoft:office".into(),
                format!("microsoft:{}", app.to_lowercase()),
            ],
            side: "workstation".into(),
            last_doc: Some("2024-05-01".into()),
            ..Default::default()
        }
    }

    fn doc(id: u64, sw: &str, url: &str, host: &str) -> DocFacts {
        DocFacts {
            id,
            key: format!("k{id}"),
            name: format!("d{id}.pdf"),
            url: Some(url.into()),
            host: host.into(),
            analyzed: true,
            software: vec![sw.into()],
            modified: Some("2024-05-01T10:00:00Z".into()),
            ..Default::default()
        }
    }

    /// End-of-life finding of a software entry, keyed by its product family as in production.
    fn eol_finding(sw: &[Software], id: &str, sev: Severity) -> api::Finding {
        let mut f = finding(
            "eol-software",
            id,
            format!("{id} (EOL)"),
            sev,
            "sw",
            "",
            "EOL".into(),
            "",
            "".into(),
            vec![7],
            NOW,
            None,
        );
        let key = sw
            .iter()
            .find(|s| s.id == id)
            .map(foca_analysis::findings::eol_software_key)
            .unwrap_or_else(|| id.to_string());
        f.id = finding_id("eol-software", &key);
        f
    }

    fn run(a: &mut Analysis, ins: &Insights) {
        super::super::cves::apply(a, ins, &PrevState::default(), NOW);
        apply(a, ins, &PrevState::default(), NOW);
    }

    #[test]
    fn office_versions_become_one_finding_capped_at_medium() {
        let mut a = Analysis::default();
        a.software = vec![
            office("word2010", "Word", "2010", Some("2020-10-13"), 3),
            office("excel2016", "Excel", "16.0", None, 2),
        ];
        a.facts = vec![
            doc(
                7,
                "word2010",
                "https://www.example.com/a.docx",
                "www.example.com",
            ),
            doc(
                8,
                "excel2016",
                "https://www.example.com/b.xlsx",
                "www.example.com",
            ),
        ];
        a.findings
            .push(eol_finding(&a.software, "word2010", Severity::Medium));
        let ins = Insights {
            cve: vec![
                m(
                    "word2010",
                    "Microsoft Office Word",
                    "2010",
                    "workstation",
                    sum("2010", 9.8, 1),
                ),
                m(
                    "excel2016",
                    "Microsoft Office Excel",
                    "16.0",
                    "workstation",
                    sum("16.0", 8.8, 0),
                ),
            ],
            ..Default::default()
        };
        run(&mut a, &ins);
        let rules: Vec<&str> = a
            .findings
            .iter()
            .map(|f| f.provenance.rule.as_str())
            .collect();
        assert_eq!(rules, vec![RULE_OFFICE], "{rules:?}");
        let f = &a.findings[0];
        assert_eq!(f.sev, Severity::Medium);
        assert!(f.title.ends_with("версий 2"), "{}", f.title);
        assert!(f.description.contains(
            "Microsoft Office Word 2010: документов 3, последний 2024-05-01, поддержка завершена 2020-10-13."
        ));
        assert!(
            !f.description
                .contains("Microsoft Office 2010: известных CVE"),
            "coarse marketing editions must not run NVD CVE matching: {}",
            f.description
        );
        assert!(f.cvss.is_none_or(|c| cvss_band(c) == Severity::Medium));
        assert_eq!(f.rel.docs, vec![7, 8]);
    }

    #[test]
    fn document_product_findings_merge_and_server_generators_need_scope() {
        // LibreOffice: EOL and CVE findings of one product become one (EOL absorbs CVE in
        // cves::apply), capped at medium.
        let mut a = Analysis::default();
        a.software = vec![
            Software {
                id: "lo6".into(),
                name: "LibreOffice 6".into(),
                side: "workstation".into(),
                eol: true,
                ..Default::default()
            },
            Software {
                id: "tcpdf".into(),
                name: "TCPDF".into(),
                side: "server".into(),
                ..Default::default()
            },
        ];
        a.facts = vec![doc(
            7,
            "tcpdf",
            "https://drive.google.com/file/d/x/view",
            "www.example.com",
        )];
        a.findings
            .push(eol_finding(&a.software, "lo6", Severity::Medium));
        let ins = Insights {
            cve: vec![
                m(
                    "lo6",
                    "LibreOffice",
                    "6.0",
                    "workstation",
                    sum("6.0", 9.8, 1),
                ),
                m("tcpdf", "TCPDF", "6.2.13", "server", sum("6.2.13", 9.8, 0)),
            ],
            ..Default::default()
        };
        run(&mut a, &ins);
        let lo = a
            .findings
            .iter()
            .find(|f| f.id == eol_id_of(&a.software, SubjectKind::Software, "lo6", "", "").unwrap())
            .unwrap();
        assert_eq!(lo.sev, Severity::Medium);
        assert!(lo.tags.contains(&"workstation".to_string()));
        let srv = a
            .findings
            .iter()
            .find(|f| f.title.contains("TCPDF"))
            .unwrap();
        assert_eq!(
            srv.sev,
            Severity::Medium,
            "documents not from in-scope hosts"
        );
        assert!(srv
            .description
            .contains("получены не с хостов в скоупе (drive.google.com)"));
        // Capped by the scope rule, yet the CVE data keeps its real score.
        assert_eq!(srv.cvss, Some(9.8));

        // The same generator on the organisation's own host keeps its severity.
        let mut b = Analysis::default();
        b.software = a.software.clone();
        b.facts = vec![doc(
            7,
            "tcpdf",
            "https://www.example.com/r.pdf",
            "www.example.com",
        )];
        run(&mut b, &ins);
        let srv = b
            .findings
            .iter()
            .find(|f| f.title.contains("TCPDF"))
            .unwrap();
        assert_eq!(srv.sev, Severity::Critical);
        assert!(srv
            .description
            .contains("Документы отданы хостами в скоупе: www.example.com."));
    }

    #[test]
    fn out_of_scope_findings_are_context() {
        let mut a = Analysis::default();
        let mut f = eol_finding(&[], "x", Severity::High);
        f.cvss = Some(8.1);
        f.tags.push(OUT_OF_SCOPE_TAG.into());
        a.findings.push(f);
        a.risk.score = Some(0);
        apply(&mut a, &Insights::default(), &PrevState::default(), NOW);
        assert_eq!(a.findings[0].sev, Severity::Info);
        assert!(a.findings[0].tags.contains(&CONTEXT_TAG.to_string()));
        assert_eq!(a.findings[0].cvss, None);
        assert_eq!(a.risk.score, Some(0));
    }

    #[test]
    fn distiller_branches_stay_separated_without_contradictory_paragraphs() {
        let mut a = Analysis::default();
        a.software = vec![
            Software {
                id: "distiller5".into(),
                name: "Acrobat Distiller".into(),
                ver: "5.0".into(),
                cpe: vec!["adobe:acrobat".into()],
                side: "workstation".into(),
                eol: true,
                ..Default::default()
            },
            Software {
                id: "distiller11".into(),
                name: "Acrobat Distiller".into(),
                ver: "11.0".into(),
                cpe: vec!["adobe:acrobat".into()],
                side: "workstation".into(),
                eol: true,
                ..Default::default()
            },
        ];
        a.facts = vec![
            doc(
                1,
                "distiller5",
                "https://www.example.com/a.pdf",
                "www.example.com",
            ),
            doc(
                2,
                "distiller11",
                "https://www.example.com/b.pdf",
                "www.example.com",
            ),
        ];
        let ins = Insights {
            cve: vec![
                m(
                    "distiller5",
                    "Acrobat Distiller",
                    "5.0",
                    "workstation",
                    sum("5.0", 7.8, 0),
                ),
                m(
                    "distiller11",
                    "Acrobat Distiller",
                    "11.0",
                    "workstation",
                    sum("11.0", 8.8, 1),
                ),
            ],
            ..Default::default()
        };
        run(&mut a, &ins);
        let distiller_findings: Vec<&api::Finding> = a
            .findings
            .iter()
            .filter(|f| f.title.contains("Distiller"))
            .collect();
        assert_eq!(
            distiller_findings.len(),
            2,
            "Distiller 5.0 and 11.0 branches must remain separate findings, got {distiller_findings:?}"
        );
    }

    #[test]
    fn ct_abandoned_drops_live_hosts_caps_low_and_groups() {
        let mut a = Analysis::default();
        a.hosts.push(api::Host {
            name: "mail.example.com".into(),
            ip: "198.51.100.10".into(),
            scope: "in_scope".into(),
            ..Default::default()
        });
        let mk_ct = |host: &str, sev: Severity, days: i64| {
            foca_analysis::infra::finding(foca_analysis::infra::InfraFinding {
                code: "ct_abandoned_subdomain",
                sev,
                host,
                object: host,
                detail: &format!("последний сертификат истёк {days} дн. назад (сертификатов: 2)"),
                evidence: "Let's Encrypt".into(),
                module: "crt",
                active: false,
                time: NOW,
                scan: None,
                url: None,
                tags: vec![],
            })
        };
        a.findings = vec![
            mk_ct("mail.example.com", Severity::Low, 120),
            mk_ct("admin.beta.example.com", Severity::Medium, 300),
            mk_ct("api.beta.example.com", Severity::Medium, 310),
        ];
        apply(&mut a, &Insights::default(), &PrevState::default(), NOW);
        let ct: Vec<&api::Finding> = a
            .findings
            .iter()
            .filter(|f| f.provenance.rule == "infra.ct_abandoned_subdomain")
            .collect();
        assert_eq!(
            ct.len(),
            1,
            "live host must be dropped and remaining CT entries grouped into 1 finding: {ct:#?}"
        );
        assert_eq!(ct[0].sev, Severity::Low);
        assert_eq!(ct[0].confidence, foca_core::FindingConfidence::Heuristic);
        assert!(!ct[0].evidence.contains("mail.example.com"));
        assert!(ct[0].evidence.contains("admin.beta.example.com"));
        assert!(ct[0].evidence.contains("api.beta.example.com"));
    }

    #[test]
    fn kev_tech_on_out_of_scope_host_becomes_info_context() {
        let mut a = Analysis::default();
        a.hosts.push(api::Host {
            name: "lg.example.com".into(),
            ip: "198.51.100.20".into(),
            scope: "out_of_scope".into(),
            ..Default::default()
        });
        let ins = Insights {
            kev: vec![foca_analysis::kev::KevMatch {
                subject: foca_analysis::kev::KevSubject {
                    kind: SubjectKind::Tech,
                    id: "lg.example.com".into(),
                    name: "Apache HTTP Server".into(),
                    ver: "2.4.37".into(),
                    eol: false,
                    eol_date: None,
                    docs: 0,
                    context: String::new(),
                },
                product_key: "apache:http_server".into(),
                product_label: "Apache HTTP Server".into(),
                sev: Severity::High,
                confidence: "likely".into(),
                score: 80,
                title: String::new(),
                reason: String::new(),
                total: 1,
                ransomware: 0,
                after_eol: 0,
                cves: vec![foca_analysis::kev::KevRef {
                    cve: "CVE-2021-40438".into(),
                    name: "Apache SSRF".into(),
                    date_added: "2021-12-01".into(),
                    ransomware: false,
                    enrich: None,
                }],
            }],
            ..Default::default()
        };
        let mut produced = crate::analysis::insights::findings(&a, &ins, NOW, None);
        a.findings.append(&mut produced);
        apply(&mut a, &ins, &PrevState::default(), NOW);
        let kev = a
            .findings
            .iter()
            .find(|f| f.provenance.rule == RULE_KEV)
            .expect("KEV finding kept as out-of-scope context");
        assert_eq!(kev.sev, Severity::Info);
        assert!(kev.tags.iter().any(|t| t == OUT_OF_SCOPE_TAG));
        assert!(kev.tags.iter().any(|t| t == CONTEXT_TAG));
        assert_eq!(a.risk.score.unwrap_or(0), 0);

        // DNS-resolved in-scope hosts have empty `scope` in DB before DTO rendering: must NOT
        // be falsely downgraded as out-of-scope.
        let mut a_in = Analysis::default();
        a_in.hosts.push(api::Host {
            name: "lg.example.com".into(),
            ip: "198.51.100.20".into(),
            scope: String::new(),
            ..Default::default()
        });
        let mut produced_in = crate::analysis::insights::findings(&a_in, &ins, NOW, None);
        a_in.findings.append(&mut produced_in);
        apply(&mut a_in, &ins, &PrevState::default(), NOW);
        let kev_in = a_in
            .findings
            .iter()
            .find(|f| f.provenance.rule == RULE_KEV)
            .expect("in-scope KEV finding present");
        assert!(!kev_in.tags.iter().any(|t| t == OUT_OF_SCOPE_TAG));
        assert_eq!(kev_in.sev, Severity::High);
    }

    fn kev_match(
        kind: SubjectKind,
        id: &str,
        name: &str,
        ver: &str,
        key: &str,
        cve: &str,
    ) -> KevMatch {
        KevMatch {
            subject: foca_analysis::kev::KevSubject {
                kind,
                id: id.into(),
                name: name.into(),
                ver: ver.into(),
                eol: false,
                eol_date: None,
                docs: 0,
                context: String::new(),
            },
            product_key: key.into(),
            product_label: name.into(),
            sev: Severity::High,
            confidence: "likely".into(),
            score: 80,
            title: String::new(),
            reason: String::new(),
            total: 1,
            ransomware: 0,
            after_eol: 0,
            cves: vec![foca_analysis::kev::KevRef {
                cve: cve.into(),
                name: name.into(),
                date_added: "2021-12-01".into(),
                ransomware: false,
                enrich: None,
            }],
        }
    }

    #[test]
    fn capped_findings_keep_the_real_cvss_and_manual_overrides_win() {
        let mut a = Analysis::default();
        let mut kev = eol_finding(&[], "kev-like", Severity::Medium);
        kev.cve = vec!["CVE-2021-44228".into(), "CVE-2099-0001".into()];
        kev.cvss = Some(band_cvss(Severity::Medium));
        let mut est = eol_finding(&[], "estimate", Severity::Medium);
        est.cvss = Some(9.8);
        let mut est_manual = eol_finding(&[], "estimate-manual", Severity::Medium);
        est_manual.cvss = Some(9.8);
        let ids = (kev.id, est.id, est_manual.id);
        a.findings = vec![kev, est, est_manual];
        let mut prev = PrevState::default();
        for (id, sev) in [(ids.0, Severity::Critical), (ids.2, Severity::High)] {
            prev.findings.insert(
                id,
                foca_analysis::PrevFinding {
                    status: foca_core::FindingStatus::New,
                    sev: Some(sev),
                    notes: vec![],
                    tags: vec![],
                    photos: vec![],
                    first_scan: None,
                    fixed_scan: None,
                    time: None,
                },
            );
        }
        apply(&mut a, &Insights::default(), &prev, NOW);
        let get = |id: u64| a.findings.iter().find(|f| f.id == id).unwrap();
        assert_eq!(get(ids.0).cvss, Some(10.0), "real maximum of the CVE data");
        assert_eq!(get(ids.0).sev, Severity::Critical, "override wins");
        assert_eq!(get(ids.1).cvss, Some(band_cvss(Severity::Medium)));
        assert_eq!(
            get(ids.2).cvss,
            Some(9.8),
            "no band from an overridden severity"
        );
        assert_eq!(get(ids.2).sev, Severity::High);
    }

    #[test]
    fn versions_sharing_a_software_id_stay_separate() {
        let mut a = Analysis::default();
        let skia = |name: &str| Software {
            id: "skia".into(),
            name: name.into(),
            side: "workstation".into(),
            ..Default::default()
        };
        a.software = vec![skia("Skia m142"), skia("Skia m152")];
        let with_cve = |ver: &str, cve: &str| {
            let mut s = sum(ver, 8.8, 0);
            s.cves[0].id = cve.into();
            s
        };
        let ins = Insights {
            cve: vec![
                m(
                    "skia",
                    "Skia m142",
                    "",
                    "workstation",
                    with_cve("142.0", "CVE-2099-1420"),
                ),
                m(
                    "skia",
                    "Skia m152",
                    "",
                    "workstation",
                    with_cve("152.0", "CVE-2099-1520"),
                ),
            ],
            ..Default::default()
        };
        run(&mut a, &ins);
        let cve: Vec<&api::Finding> = a
            .findings
            .iter()
            .filter(|f| f.provenance.rule == RULE_CVE)
            .collect();
        assert_eq!(cve.len(), 2, "{cve:#?}");
        for f in cve {
            assert_eq!(f.cve.len(), 1, "{:?}", f.cve);
        }
    }

    #[test]
    fn office_kev_count_ignores_merged_nvd_cves() {
        let mut a = Analysis::default();
        a.software = vec![office("word2010", "Word", "2010", Some("2020-10-13"), 3)];
        a.facts = vec![doc(
            7,
            "word2010",
            "https://www.example.com/a.docx",
            "www.example.com",
        )];
        let k = kev_match(
            SubjectKind::Software,
            "word2010",
            "Microsoft Office Word 2010",
            "2010",
            "microsoft:office",
            "CVE-2021-44228",
        );
        let mut f = eol_finding(&a.software, "word2010", Severity::High);
        f.id = kev_id(&k);
        let kev_fid = f.id;
        f.tags.push("kev".into());
        f.cve = vec![
            "CVE-2021-44228".into(),
            "CVE-2099-0001".into(),
            "CVE-2099-0002".into(),
        ];
        a.findings.push(f);
        let ins = Insights {
            kev: vec![k],
            ..Default::default()
        };
        run(&mut a, &ins);
        let office = a
            .findings
            .iter()
            .find(|f| f.provenance.rule == RULE_OFFICE)
            .unwrap();
        assert!(
            office
                .description
                .contains("эксплуатируемые уязвимости этих продуктов: 1."),
            "{}",
            office.description
        );
        assert!(
            a.aliases.contains(&(kev_fid, office.id)),
            "links to the absorbed KEV finding redirect to the summary: {:?}",
            a.aliases
        );
    }

    #[test]
    fn site_cves_join_the_kev_finding_of_the_same_product_under_another_name() {
        let mut a = Analysis::default();
        a.hosts.push(api::Host {
            name: "www.example.com".into(),
            scope: "in_scope".into(),
            ..Default::default()
        });
        let k = kev_match(
            SubjectKind::Tech,
            "www.example.com",
            "Http server 2.4.41",
            "",
            "apache_httpd",
            "CVE-2021-40438",
        );
        let mut s = sum("2.4.41", 9.8, 1);
        s.product = "apache:http_server".into();
        s.cves[0].id = "CVE-2021-41773".into();
        let mut cm = m("www.example.com", "Apache HTTP Server", "2.4.41", "site", s);
        cm.kind = SubjectKind::Tech;
        cm.hosts = vec!["www.example.com".into()];
        let ins = Insights {
            kev: vec![k],
            cve: vec![cm],
            ..Default::default()
        };
        let mut produced = crate::analysis::insights::findings(&a, &ins, NOW, None);
        a.findings.append(&mut produced);
        run(&mut a, &ins);
        let rules: Vec<&str> = a
            .findings
            .iter()
            .map(|f| f.provenance.rule.as_str())
            .collect();
        assert!(!rules.contains(&RULE_CVE), "{rules:?}");
        let kev = a
            .findings
            .iter()
            .find(|f| f.provenance.rule == RULE_KEV)
            .unwrap();
        assert!(
            kev.cve.iter().any(|c| c == "CVE-2021-41773"),
            "{:?}",
            kev.cve
        );
    }
}
