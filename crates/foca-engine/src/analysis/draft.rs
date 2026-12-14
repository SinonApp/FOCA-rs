//! Shared builders of the analysis findings: the finding skeleton, triage restore and the rule
//! ids that several producers refer to.

use foca_analysis::findings::finding_id;
use foca_analysis::PrevState;
use foca_core::api::{self, FindingProvenance, FindingRel};
use foca_core::{FindingStatus, Severity};

pub const RULE_KEV: &str = "sw.kev";
/// Known CVEs of a detected product version (offline NVD table, [`super::cves`]).
pub const RULE_CVE: &str = "sw.cve";

/// The software entry of a detected product version. Signature ids are shared by every version
/// of a product (`skia` for m142 and m152), so the display name and version pick the entry; the
/// first entry with the id is the fallback for callers that only know the id.
pub(crate) fn software_entry<'a>(
    software: &'a [api::Software],
    id: &str,
    name: &str,
    ver: &str,
) -> Option<&'a api::Software> {
    let same = |s: &&api::Software| s.id == id;
    software
        .iter()
        .filter(same)
        .find(|s| !name.is_empty() && s.name == name && s.ver == ver)
        .or_else(|| {
            software
                .iter()
                .filter(same)
                .find(|s| !ver.is_empty() && s.ver == ver)
        })
        .or_else(|| software.iter().find(same))
}

/// Id of the end-of-life finding of a document software or OS subject: software shares one
/// finding per product family ([`foca_analysis::findings::eol_software_key`]).
///
/// Only returns an EOL finding id when the software entry itself is end-of-life (`s.eol`),
/// so non-EOL versions of the same family (e.g. Excel 2016 / Word 2019 alongside Word 2010)
/// keep their own CVE finding instead of merging into the EOL finding.
/// The version is picked by name and version (see [`software_entry`]).
pub(crate) fn eol_id_of(
    software: &[api::Software],
    kind: foca_analysis::kev::SubjectKind,
    id: &str,
    name: &str,
    ver: &str,
) -> Option<u64> {
    use foca_analysis::kev::SubjectKind;
    match kind {
        SubjectKind::Software => {
            let key = match software_entry(software, id, name, ver) {
                Some(sw) if !sw.eol => return None,
                Some(sw) => foca_analysis::findings::eol_software_key(sw),
                None => id.to_string(),
            };
            Some(finding_id("eol-software", &key))
        }
        SubjectKind::Os => Some(finding_id("eol-os", id)),
        SubjectKind::Tech => None,
    }
}

/// Keeps the triage of an earlier run (status, severity override, notes, photos, tags, first
/// scan, time) on a regenerated finding.
pub(crate) fn restore_triage(f: &mut api::Finding, prev: &PrevState) {
    if let Some(p) = prev.findings.get(&f.id) {
        f.status = match p.status {
            FindingStatus::Fixed => FindingStatus::New,
            s => s,
        };
        if let Some(s) = p.sev {
            f.sev = s;
        }
        f.notes = p.notes.clone();
        f.photos = p.photos.clone();
        for t in &p.tags {
            if !f.tags.contains(t) {
                f.tags.push(t.clone());
            }
        }
        if p.first_scan.is_some() {
            f.first_scan = p.first_scan.clone();
        }
        if let Some(t) = &p.time {
            f.time = t.clone();
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn finding(
    rule: &str,
    key: &str,
    title: String,
    sev: Severity,
    category: &str,
    mitre: &str,
    description: String,
    recommendation: &str,
    evidence: String,
    docs: Vec<u64>,
    now: &str,
    scan: Option<&str>,
) -> api::Finding {
    api::Finding {
        id: finding_id(rule, key),
        title,
        sev,
        status: FindingStatus::New,
        host: "-".into(),
        category: category.into(),
        confidence: foca_core::FindingConfidence::Confirmed,
        surface: match category {
            "dns" => foca_core::FindingSurface::Dns,
            "cloud" => foca_core::FindingSurface::Cloud,
            "docs" | "people" => foca_core::FindingSurface::Document,
            "sw" => foca_core::FindingSurface::Workstation,
            _ => foca_core::FindingSurface::Server,
        },
        source: "Аналитика".into(),
        module: "analysis".into(),
        active: false,
        time: now.to_string(),
        first_scan: scan.map(str::to_string),
        fixed_scan: None,
        tags: vec![],
        cve: vec![],
        cvss: None,
        mitre: mitre.into(),
        description,
        recommendation: recommendation.into(),
        evidence,
        request: String::new(),
        url: None,
        doc: docs.first().copied(),
        notes: vec![],
        photos: vec![],
        rel: FindingRel {
            people: vec![],
            pcs: vec![],
            docs: docs.clone(),
        },
        provenance: FindingProvenance {
            rule: rule.into(),
            fields: vec![],
            docs,
        },
    }
}
