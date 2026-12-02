//! Offline CISA KEV catalog: "this product has known exploited CVEs".
//!
//! The CISA Known Exploited Vulnerabilities catalog (public domain) is embedded as a filtered,
//! gzip-compressed TSV snapshot (`signatures/kev.tsv.gz`, refreshed by
//! `signatures/update_kev.py`). Only vendors/products comparable with what FOCA-rs detects are
//! kept; the mapping lives in `signatures/kev_products.toml` and is shared with the script.
//!
//! KEV carries no affected version ranges, so a match never claims a vulnerability: it says
//! "N exploited CVEs exist for product X, check the version". The signal is stronger for a
//! version out of vendor support (EOL): CVEs added to KEV after the EOL date will not get a fix
//! for that version.

use std::io::Read;
use std::sync::OnceLock;

use foca_core::Severity;
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::Analysis;

/// Embedded snapshot.
pub const KEV_GZ: &[u8] = include_bytes!("../../signatures/kev.tsv.gz");
/// Product mapping shared with the update script.
pub const PRODUCTS_TOML: &str = include_str!("../../signatures/kev_products.toml");
/// FIRST EPSS scores and CISA Vulnrichment CVSS/CWE/SSVC for the snapshot CVEs
/// (`signatures/tools/update_kev_enrich.py`).
pub const ENRICH_GZ: &[u8] = include_bytes!("../../signatures/kev_enrich.tsv.gz");

/// Prioritization data of one CVE: EPSS (FIRST) and CVSS/CWE/SSVC (CISA Vulnrichment).
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct KevEnrich {
    /// Probability of exploitation activity in the next 30 days, 0..1.
    pub epss: Option<f32>,
    /// EPSS percentile, 0..1.
    pub epss_pct: Option<f32>,
    /// CVSS base score and version (`3.1`).
    pub cvss: Option<f32>,
    pub cvss_ver: Option<String>,
    pub cwe: Vec<String>,
    /// CISA SSVC `exploitation/automatable/technical impact`.
    pub ssvc: Option<String>,
}

impl KevEnrich {
    /// Short language-neutral label for evidence lines: `EPSS 0.97 (p99) CVSS 10 CWE-502`.
    pub fn label(&self) -> String {
        let mut parts = Vec::new();
        if let Some(e) = self.epss {
            let pct = self
                .epss_pct
                .map(|p| format!(" (p{})", (p * 100.0).floor() as u32))
                .unwrap_or_default();
            parts.push(format!("EPSS {e:.2}{pct}"));
        }
        if let Some(c) = self.cvss {
            parts.push(format!("CVSS {c}"));
        }
        if !self.cwe.is_empty() {
            parts.push(self.cwe.join(","));
        }
        parts.join(" ")
    }
}

/// Parses `kev_enrich.tsv.gz`: CVE -> enrichment, plus the header fields (`epss=` date).
fn parse_enrich(
    gz: &[u8],
) -> Result<(std::collections::HashMap<String, KevEnrich>, String), KevError> {
    let mut text = String::new();
    flate2::read::GzDecoder::new(gz)
        .read_to_string(&mut text)
        .map_err(|e| KevError(format!("kev enrich: {e}")))?;
    let mut map = std::collections::HashMap::new();
    let mut epss_date = String::new();
    for line in text.lines() {
        if let Some(h) = line.strip_prefix('#') {
            for kv in h.split_whitespace() {
                if let Some(("epss", v)) = kv.split_once('=') {
                    epss_date = v.into();
                }
            }
            continue;
        }
        let f: Vec<&str> = line.split('\t').collect();
        if f.len() < 7 {
            continue;
        }
        let num = |s: &str| s.parse::<f32>().ok();
        let opt = |s: &str| (!s.is_empty()).then(|| s.to_string());
        map.insert(
            f[0].to_string(),
            KevEnrich {
                epss: num(f[1]),
                epss_pct: num(f[2]),
                cvss: num(f[3]),
                cvss_ver: opt(f[4]),
                cwe: f[5]
                    .split(',')
                    .filter(|c| !c.is_empty())
                    .map(String::from)
                    .collect(),
                ssvc: opt(f[6]),
            },
        );
    }
    Ok((map, epss_date))
}

/// One KEV record of the snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KevEntry {
    pub cve: String,
    /// Product keys of `kev_products.toml`.
    pub keys: Vec<String>,
    pub vendor: String,
    pub product: String,
    /// Date the CVE was added to KEV (`YYYY-MM-DD`).
    pub date_added: String,
    /// Known use in ransomware campaigns.
    pub ransomware: bool,
    pub name: String,
}

#[derive(Debug, Deserialize)]
struct ProductDef {
    key: String,
    label: String,
    kind: String,
    #[serde(rename = "match")]
    re: String,
}

#[derive(Debug, Deserialize)]
struct ProductFile {
    product: Vec<ProductDef>,
}

/// A product group of the mapping.
#[derive(Debug, Clone)]
pub struct KevProduct {
    pub key: String,
    pub label: String,
    pub kind: String,
    re: Regex,
}

impl KevProduct {
    /// Whether a detected software/technology name belongs to the product.
    pub fn matches(&self, name: &str) -> bool {
        self.re.is_match(name)
    }
}

/// The parsed catalog.
#[derive(Debug, Clone)]
pub struct KevCatalog {
    /// `catalogVersion` of the snapshot (`2026.11.20`).
    pub version: String,
    /// `dateReleased` of the snapshot (`YYYY-MM-DD`).
    pub released: String,
    /// Records in the full CISA catalog at the snapshot date.
    pub total: usize,
    pub entries: Vec<KevEntry>,
    products: Vec<KevProduct>,
    /// EPSS/CVSS/CWE by CVE.
    enrich: std::collections::HashMap<String, KevEnrich>,
    /// EPSS score date of `enrich` (`YYYY-MM-DD`), empty without enrichment.
    pub epss_date: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KevError(pub String);

impl std::fmt::Display for KevError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl KevCatalog {
    /// Number of product (CPE) mappings that link software names to catalog entries.
    pub fn product_count(&self) -> usize {
        self.products.len()
    }

    /// Parses a gzip TSV snapshot and the product mapping.
    pub fn parse(gz: &[u8], products_toml: &str) -> Result<KevCatalog, KevError> {
        let mut text = String::new();
        flate2::read::GzDecoder::new(gz)
            .read_to_string(&mut text)
            .map_err(|e| KevError(format!("kev snapshot: {e}")))?;
        let pf: ProductFile =
            toml::from_str(products_toml).map_err(|e| KevError(format!("kev products: {e}")))?;
        let mut products = Vec::with_capacity(pf.product.len());
        for p in pf.product {
            let re = Regex::new(&format!("(?i){}", p.re))
                .map_err(|e| KevError(format!("kev product {}: {e}", p.key)))?;
            products.push(KevProduct {
                key: p.key,
                label: p.label,
                kind: p.kind,
                re,
            });
        }
        let mut cat = KevCatalog {
            version: String::new(),
            released: String::new(),
            total: 0,
            entries: Vec::new(),
            products,
            enrich: Default::default(),
            epss_date: String::new(),
        };
        for line in text.lines() {
            if let Some(h) = line.strip_prefix('#') {
                for kv in h.split_whitespace() {
                    match kv.split_once('=') {
                        Some(("catalog", v)) => cat.version = v.into(),
                        Some(("released", v)) => cat.released = v.into(),
                        Some(("total", v)) => cat.total = v.parse().unwrap_or(0),
                        _ => {}
                    }
                }
                continue;
            }
            let f: Vec<&str> = line.split('\t').collect();
            if f.len() != 7 {
                continue;
            }
            cat.entries.push(KevEntry {
                cve: f[0].into(),
                keys: f[1].split(',').map(str::to_string).collect(),
                vendor: f[2].into(),
                product: f[3].into(),
                date_added: f[4].into(),
                ransomware: f[5] == "R",
                name: f[6].into(),
            });
        }
        Ok(cat)
    }

    /// The embedded snapshot.
    pub fn builtin() -> &'static KevCatalog {
        static CAT: OnceLock<KevCatalog> = OnceLock::new();
        CAT.get_or_init(|| {
            let cat =
                KevCatalog::parse(KEV_GZ, PRODUCTS_TOML).expect("embedded KEV snapshot is valid");
            cat.with_enrichment(ENRICH_GZ).unwrap_or_else(|_| {
                KevCatalog::parse(KEV_GZ, PRODUCTS_TOML).expect("embedded KEV snapshot is valid")
            })
        })
    }

    /// EPSS/CVSS/CWE of a CVE, if the enrichment table has it.
    pub fn enrichment(&self, cve: &str) -> Option<&KevEnrich> {
        self.enrich.get(cve)
    }

    /// Number of CVEs with EPSS/CVSS/CWE data.
    pub fn enriched(&self) -> usize {
        self.enrich.len()
    }

    /// The catalog with EPSS/CVSS/CWE data from an enrichment table (replaces the current one).
    pub fn with_enrichment(mut self, gz: &[u8]) -> Result<KevCatalog, KevError> {
        let (map, date) = parse_enrich(gz)?;
        self.enrich = map;
        self.epss_date = date;
        Ok(self)
    }

    /// Number of records used for matching (the kept part of the CISA catalog plus additions).
    pub fn used(&self) -> usize {
        self.entries.len()
    }

    /// Every record once per product key it maps to (`(record, key)`), for exporting the snapshot.
    pub fn keyed_entries(&self) -> impl Iterator<Item = (&KevEntry, &str)> + '_ {
        self.entries
            .iter()
            .flat_map(|e| e.keys.iter().map(move |k| (e, k.as_str())))
    }

    /// Records of a product key.
    pub fn for_key<'a>(&'a self, key: &'a str) -> impl Iterator<Item = &'a KevEntry> + 'a {
        self.entries
            .iter()
            .filter(move |e| e.keys.iter().any(|k| k == key))
    }

    /// Returns a cloned catalog extended with additional KEV entries (deduplicated by CVE+key).
    pub fn with_additions(&self, extra: Vec<KevEntry>) -> KevCatalog {
        if extra.is_empty() {
            return self.clone();
        }
        let mut cat = self.clone();
        for e in extra {
            if let Some(existing) = cat.entries.iter_mut().find(|x| x.cve == e.cve) {
                for k in e.keys {
                    if !existing.keys.contains(&k) {
                        existing.keys.push(k);
                    }
                }
                existing.ransomware |= e.ransomware;
            } else {
                cat.entries.push(e);
                cat.total += 1;
            }
        }
        cat
    }

    /// Product groups a detected name belongs to.
    pub fn products_for(&self, name: &str) -> Vec<&KevProduct> {
        self.products.iter().filter(|p| p.matches(name)).collect()
    }
}

/// Where a matched subject comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SubjectKind {
    /// Document software (`Analysis.software`): installed on the authors' workstations.
    Software,
    /// Operating system from document metadata (`Analysis.os`).
    Os,
    /// Web technology or server banner of a host.
    Tech,
}

/// A detected product to look up.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KevSubject {
    pub kind: SubjectKind,
    /// Software id, OS id or host name.
    pub id: String,
    /// Display name (`Microsoft Office Word 2010`, `Apache HTTP Server 2.4.49`).
    pub name: String,
    pub ver: String,
    /// Vendor support has ended.
    pub eol: bool,
    pub eol_date: Option<String>,
    /// Number of documents (software/OS) or 0 for hosts.
    pub docs: u32,
    /// Optional host/banner context (e.g. other technologies on the same host) for OS checks.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub context: String,
}

/// A short KEV reference.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct KevRef {
    pub cve: String,
    pub date_added: String,
    pub ransomware: bool,
    pub name: String,
    /// EPSS/CVSS/CWE when the enrichment table has the CVE.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrich: Option<KevEnrich>,
}

/// Lookup result for one subject and product group.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct KevMatch {
    pub product_key: String,
    pub product_label: String,
    pub subject: KevSubject,
    /// All exploited CVEs of the product group, newest first (capped at 25 in `cves`).
    pub total: u32,
    pub ransomware: u32,
    /// CVEs added to KEV after the subject's EOL date (only for EOL subjects with a date).
    pub after_eol: u32,
    pub cves: Vec<KevRef>,
    /// `possible` (product matches, version unknown against KEV) or `likely` (EOL version and
    /// exploited CVEs published after support ended).
    pub confidence: String,
    /// 0-100.
    pub score: u8,
    pub sev: Severity,
    /// Russian title and explanation (the core language).
    pub title: String,
    pub reason: String,
}

/// Subjects from an analysis: document software, operating systems and host technologies
/// (`Host.tech`, comma-separated).
pub fn subjects_from(a: &Analysis) -> Vec<KevSubject> {
    let mut out: Vec<KevSubject> = a
        .software
        .iter()
        .filter(|s| !matches!(s.kind.as_str(), "camera" | "scanner"))
        .map(|s| KevSubject {
            kind: SubjectKind::Software,
            id: s.id.clone(),
            name: s.name.clone(),
            ver: s.ver.clone(),
            eol: s.eol,
            eol_date: s.eol_date.clone(),
            docs: s.docs,
            context: String::new(),
        })
        .collect();
    out.extend(a.os.iter().map(|o| KevSubject {
        kind: SubjectKind::Os,
        id: o.id.clone(),
        name: o.name.clone(),
        ver: o.ver.clone(),
        eol: o.eol,
        eol_date: o.eol_date.clone(),
        docs: o.docs,
        context: String::new(),
    }));
    for h in &a.hosts {
        for t in h
            .tech
            .split([',', ';'])
            .map(str::trim)
            .filter(|t| !t.is_empty())
        {
            out.push(KevSubject {
                kind: SubjectKind::Tech,
                id: h.name.clone(),
                name: t.to_string(),
                ver: String::new(),
                eol: false,
                eol_date: None,
                docs: 0,
                context: h.tech.clone(),
            });
        }
    }
    out
}

fn kev_product_cpes(product_key: &str) -> &'static [&'static str] {
    match product_key {
        "ms_office" => &[
            "microsoft:office",
            "microsoft:word",
            "microsoft:excel",
            "microsoft:powerpoint",
            "microsoft:outlook",
        ],
        "ms_windows" => &[
            "microsoft:windows_10",
            "microsoft:windows_11",
            "microsoft:windows_7",
            "microsoft:windows_server_2008",
            "microsoft:windows_server_2012",
            "microsoft:windows_server_2016",
            "microsoft:windows_server_2019",
            "microsoft:windows_server_2022",
        ],
        "ms_ie" => &["microsoft:internet_explorer", "microsoft:edge"],
        "ms_exchange" => &["microsoft:exchange_server"],
        "ms_sharepoint" => &["microsoft:sharepoint_server"],
        "ms_iis" => &["microsoft:internet_information_services", "microsoft:iis"],
        "ms_sql" => &["microsoft:sql_server"],
        "ms_adfs" => &["microsoft:active_directory_federation_services"],
        "ms_dotnet" => &["microsoft:.net_framework"],
        "adobe_acrobat" => &[
            "adobe:acrobat",
            "adobe:acrobat_dc",
            "adobe:acrobat_reader_dc",
        ],
        "adobe_coldfusion" => &["adobe:coldfusion"],
        "adobe_flash" => &["adobe:flash_player"],
        "adobe_magento" => &["adobe:magento", "magento:magento"],
        "apache_httpd" => &["apache:http_server"],
        "apache_tomcat" => &["apache:tomcat"],
        "apache_struts" => &["apache:struts"],
        "apache_log4j" => &["apache:log4j"],
        "oracle_java" => &["oracle:jdk", "oracle:jre"],
        "php" => &["php:php"],
        "openssl" => &["openssl:openssl"],
        "exim" => &["exim:exim"],
        "wordpress" => &["wordpress:wordpress"],
        "joomla" => &["joomla:joomla\\!"],
        "drupal" => &["drupal:drupal"],
        "roundcube" => &["roundcube:webmail"],
        "gitlab" => &["gitlab:gitlab"],
        "owncloud" => &["owncloud:owncloud", "nextcloud:nextcloud_server"],
        "ghostscript" => &["artifex:ghostscript"],
        "nginx" => &["f5:nginx"],
        "winrar" => &["rarlab:winrar"],
        _ => &[],
    }
}

fn kev_priority_tier(cat: &KevCatalog, e: &KevEntry) -> u8 {
    let enr = cat.enrichment(&e.cve);
    let epss = enr.and_then(|x| x.epss).unwrap_or(0.0);
    let cvss = enr.and_then(|x| x.cvss).unwrap_or(0.0);
    if e.ransomware || epss >= super::cve::DEFAULT_EPSS_THRESHOLD {
        0
    } else if cvss >= 7.0 {
        1
    } else {
        2
    }
}

/// Matches subjects against the catalog using built-in OpenVEX rules. One result per
/// `(subject, product group)`; a subject may belong to several groups.
pub fn lookup(cat: &KevCatalog, subjects: &[KevSubject]) -> Vec<KevMatch> {
    lookup_with_vex(cat, subjects, &crate::vex::VexRuleSet::builtin())
}

/// Matches subjects against the KEV catalog with explicit NVD `cpeMatch` range checks and OpenVEX
/// suppression rules.
pub fn lookup_with_vex(
    cat: &KevCatalog,
    subjects: &[KevSubject],
    vex: &crate::vex::VexRuleSet,
) -> Vec<KevMatch> {
    let cve_db = super::cve::db();
    let mut out = Vec::new();
    for s in subjects {
        let probe = if s.ver.is_empty() || s.name.contains(&s.ver) {
            s.name.clone()
        } else {
            format!("{} {}", s.name, s.ver)
        };
        let parsed_ver = crate::vercmp::extract_semver(&s.name, &s.ver);
        for p in cat.products_for(&probe) {
            // Coarse Windows OS labels without build numbers (`Windows 10/11`, `Windows 10`)
            // must not dump 242 unverified Windows KEV entries.
            if p.key == "ms_windows" && s.kind == SubjectKind::Os && parsed_ver.is_none() && !s.eol
            {
                continue;
            }
            let ver_eval = crate::vercmp::eval_product_version_with_context(
                &p.key, &s.name, &s.ver, &s.context,
            );
            if matches!(ver_eval, crate::vercmp::VersionEval::Patched { .. }) {
                // Exact version is strictly newer than or equal to the highest known fix threshold
                // for this product group -> suppress false-positive KEV match.
                continue;
            }
            let mut refs: Vec<&KevEntry> = cat.for_key(&p.key).collect();
            if refs.is_empty() {
                continue;
            }
            let cpes: Vec<String> = kev_product_cpes(&p.key)
                .iter()
                .map(|k| (*k).to_string())
                .collect();
            let cpe_refs: Vec<&str> = cpes.iter().map(String::as_str).collect();
            let mut version_confirmed = false;
            let mut nvd_confirmed: Vec<String> = Vec::new();

            if let Some(ref v) = parsed_ver {
                let mut filtered_refs = Vec::with_capacity(refs.len());
                for e in &refs {
                    if vex.is_suppressed(&e.cve, &cpe_refs, v) {
                        continue;
                    }
                    // Skip CVEs explicitly outside curated ranges when ver_eval confirmed subset.
                    let in_curated_ranges = crate::vercmp::KNOWN_CVE_RANGES
                        .iter()
                        .any(|r| r.product_key == p.key && r.cve == e.cve);
                    if in_curated_ranges {
                        if let crate::vercmp::VersionEval::Confirmed { ref cves, .. } = ver_eval {
                            if !cves.contains(&e.cve.as_str()) {
                                continue;
                            }
                        } else {
                            continue;
                        }
                    }
                    match cve_db.check_cve_version(&e.cve, &cpes, v) {
                        super::cve::CveRangeVerdict::NotAffected { .. } => continue,
                        super::cve::CveRangeVerdict::Vulnerable { .. } => {
                            nvd_confirmed.push(e.cve.clone());
                        }
                        super::cve::CveRangeVerdict::Unknown => {}
                    }
                    filtered_refs.push(*e);
                }
                refs = filtered_refs;
            }
            if refs.is_empty() {
                continue;
            }

            if let crate::vercmp::VersionEval::Confirmed { ref cves, .. } = ver_eval {
                // Restrict to CVEs confirmed by version range when present in KEV so unrelated
                // legacy CVEs (e.g. CVE-2021-41773 on 2.4.58) do not pollute the finding.
                let filtered: Vec<&KevEntry> = refs
                    .iter()
                    .copied()
                    .filter(|e| cves.contains(&e.cve.as_str()) || nvd_confirmed.contains(&e.cve))
                    .collect();
                if !filtered.is_empty() {
                    refs = filtered;
                    version_confirmed = true;
                }
            } else if !nvd_confirmed.is_empty() {
                let filtered: Vec<&KevEntry> = refs
                    .iter()
                    .copied()
                    .filter(|e| nvd_confirmed.contains(&e.cve))
                    .collect();
                if !filtered.is_empty() {
                    refs = filtered;
                    version_confirmed = true;
                }
            }

            refs.sort_by(|a, b| {
                kev_priority_tier(cat, a)
                    .cmp(&kev_priority_tier(cat, b))
                    .then_with(|| {
                        let ea = cat.enrichment(&a.cve).and_then(|x| x.epss).unwrap_or(-1.0);
                        let eb = cat.enrichment(&b.cve).and_then(|x| x.epss).unwrap_or(-1.0);
                        eb.partial_cmp(&ea).unwrap_or(std::cmp::Ordering::Equal)
                    })
                    .then(b.date_added.cmp(&a.date_added))
                    .then(a.cve.cmp(&b.cve))
            });
            let ransomware = refs.iter().filter(|e| e.ransomware).count() as u32;
            let after: Vec<&&KevEntry> = match (&s.eol_date, s.eol) {
                (Some(d), true) => refs
                    .iter()
                    .filter(|e| e.date_added.as_str() > d.as_str())
                    .collect(),
                _ => vec![],
            };
            let after_ransom = after.iter().any(|e| e.ransomware);
            let (confidence, score, sev) = match &ver_eval {
                crate::vercmp::VersionEval::Confirmed {
                    distro_backport: false,
                    ..
                } if version_confirmed => ("likely", 85u8, Severity::High),
                crate::vercmp::VersionEval::Confirmed {
                    distro_backport: true,
                    ..
                } if version_confirmed => ("possible", 45u8, Severity::Medium),
                _ if !nvd_confirmed.is_empty() && version_confirmed => {
                    ("likely", 85u8, Severity::High)
                }
                _ if s.eol && !after.is_empty() => {
                    let sev = if after_ransom {
                        Severity::High
                    } else {
                        Severity::Medium
                    };
                    ("likely", 60u8, sev)
                }
                _ if s.eol => ("possible", 45, Severity::Medium),
                _ => ("possible", 30, Severity::Low),
            };
            let side = match s.kind {
                SubjectKind::Software | SubjectKind::Os => {
                    "ПО найдено в метаданных документов: оно стоит на рабочих станциях авторов (риск фишинга и вредоносных вложений)"
                }
                SubjectKind::Tech => "Технология обнаружена на хосте организации",
            };
            let mut reason = format!(
                "{side}. В каталоге CISA KEV для продукта «{}» {} эксплуатируемых уязвимостей{}.",
                p.label,
                refs.len(),
                if ransomware > 0 {
                    format!(", из них {ransomware}: в кампаниях вымогателей")
                } else {
                    String::new()
                },
            );
            match &ver_eval {
                crate::vercmp::VersionEval::Confirmed {
                    ver,
                    cves,
                    fixed_in,
                    distro_backport: false,
                } if version_confirmed => {
                    reason.push_str(&format!(
                        " Семантическая проверка CPE/CVE: версия {ver} попадает в уязвимый диапазон < {fixed_in} ({}).",
                        cves.join(", ")
                    ));
                }
                crate::vercmp::VersionEval::Confirmed {
                    ver,
                    cves,
                    fixed_in,
                    distro_backport: true,
                } if version_confirmed => {
                    reason.push_str(&format!(
                        " Базовая версия {ver} (< {fixed_in}: {}), однако выявлен дистрибутивный пакет (возможны бэкпорты исправлений): сверьте патч-уровень {probe} в ОС.",
                        cves.join(", ")
                    ));
                }
                _ if !nvd_confirmed.is_empty() && version_confirmed => {
                    let ver_s = parsed_ver.as_deref().unwrap_or(&s.ver);
                    reason.push_str(&format!(
                        " Семантическая проверка CPE/CVE: версия {ver_s} попадает в уязвимый диапазон ({}).",
                        nvd_confirmed.join(", ")
                    ));
                }
                _ => {
                    reason.push_str(&format!(
                        " KEV не указывает уязвимые версии: сверьте версию {probe} с бюллетенями производителя."
                    ));
                }
            }
            if s.eol {
                reason.push_str(&format!(
                    " Версия снята с поддержки{}: исправления для неё больше не выходят",
                    s.eol_date
                        .as_deref()
                        .map(|d| format!(" ({d})"))
                        .unwrap_or_default()
                ));
                if !after.is_empty() {
                    reason.push_str(&format!(
                        "; {} CVE добавлены в KEV уже после окончания поддержки.",
                        after.len()
                    ));
                } else {
                    reason.push('.');
                }
            }
            out.push(KevMatch {
                product_key: p.key.clone(),
                product_label: p.label.clone(),
                subject: s.clone(),
                total: refs.len() as u32,
                ransomware,
                after_eol: after.len() as u32,
                cves: refs
                    .iter()
                    .take(25)
                    .map(|e| KevRef {
                        cve: e.cve.clone(),
                        date_added: e.date_added.clone(),
                        ransomware: e.ransomware,
                        name: e.name.clone(),
                        enrich: cat.enrichment(&e.cve).cloned(),
                    })
                    .collect(),
                confidence: confidence.into(),
                score,
                sev,
                title: format!("Эксплуатируемые CVE (KEV) для {}: {}", probe, refs.len()),
                reason,
            });
        }
    }
    out.sort_by(|a, b| {
        b.sev
            .rank()
            .cmp(&a.sev.rank())
            .then(b.total.cmp(&a.total))
            .then(a.subject.id.cmp(&b.subject.id))
            .then(a.product_key.cmp(&b.product_key))
    });
    out
}

/// Convenience: [`lookup`] over [`subjects_from`] with the embedded catalog.
pub fn match_analysis(a: &Analysis) -> Vec<KevMatch> {
    lookup(KevCatalog::builtin(), &subjects_from(a))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enrichment_adds_epss_cvss_and_cwe() {
        let cat = KevCatalog::builtin();
        // The EPSS snapshot moves with every data refresh: compare with the pinned one.
        let lock: serde_json::Value =
            serde_json::from_str(include_str!("../../signatures/sources.lock.json")).unwrap();
        assert_eq!(
            cat.epss_date,
            lock["sources"]["epss"]["version"].as_str().unwrap()
        );
        assert_eq!(cat.enrich.len(), cat.used());
        let log4j = &cat.enrich["CVE-2021-44228"];
        assert!(log4j.epss.unwrap() > 0.9, "{log4j:?}");
        assert_eq!(log4j.cvss, Some(10.0));
        assert!(log4j.cwe.contains(&"CWE-502".to_string()));
        assert_eq!(log4j.ssvc.as_deref(), Some("active/yes/total"));
        // EPSS scores change daily; log4j stays near the top.
        let label = log4j.label();
        assert!(
            label.starts_with("EPSS ") && label.contains("CVSS 10 CWE-502"),
            "{label}"
        );
        let m = lookup(
            cat,
            &[subj(
                SubjectKind::Software,
                "Microsoft Office Word 2010",
                None,
            )],
        );
        assert!(m[0].cves.iter().all(|c| c.enrich.is_some()));
    }

    fn subj(kind: SubjectKind, name: &str, eol: Option<&str>) -> KevSubject {
        KevSubject {
            kind,
            id: name.to_lowercase(),
            name: name.into(),
            ver: String::new(),
            eol: eol.is_some(),
            eol_date: eol.map(str::to_string),
            docs: 1,
            context: String::new(),
        }
    }

    #[test]
    fn builtin_snapshot_is_small_and_consistent() {
        assert!(KEV_GZ.len() < 200 * 1024);
        let c = KevCatalog::builtin();
        assert!(!c.version.is_empty() && c.released.len() == 10);
        assert!(c.entries.len() > 100 && c.entries.len() <= c.total);
        let keys: std::collections::BTreeSet<&str> =
            c.products.iter().map(|p| p.key.as_str()).collect();
        for e in &c.entries {
            assert!(e.cve.starts_with("CVE-"), "{}", e.cve);
            assert_eq!(e.date_added.len(), 10);
            for k in &e.keys {
                assert!(keys.contains(k.as_str()), "unknown key {k}");
            }
        }
        // Every product group has records (stale mappings are removed from the TOML).
        for k in &keys {
            assert!(c.for_key(k).next().is_some(), "no KEV records for {k}");
        }
    }

    #[test]
    fn product_names_map_to_groups() {
        let c = KevCatalog::builtin();
        let keys =
            |n: &str| -> Vec<String> { c.products_for(n).iter().map(|p| p.key.clone()).collect() };
        assert_eq!(keys("Microsoft Office Word 2007"), vec!["ms_office"]);
        assert_eq!(keys("Microsoft Excel для Microsoft 365"), vec!["ms_office"]);
        assert_eq!(keys("Windows 7"), vec!["ms_windows"]);
        assert_eq!(keys("Acrobat Distiller 9.0"), vec!["adobe_acrobat"]);
        assert_eq!(keys("Apache HTTP Server"), vec!["apache_httpd"]);
        assert_eq!(keys("Apache Tomcat"), vec!["apache_tomcat"]);
        assert_eq!(keys("Microsoft IIS"), vec!["ms_iis"]);
        assert_eq!(keys("Outlook Web App"), vec!["ms_exchange"]);
        assert!(keys("LibreOffice 7.2").is_empty());
        assert!(keys("Nginx").is_empty());
        assert!(keys("Adobe Photoshop CC").is_empty());
    }

    #[test]
    fn eol_strengthens_but_never_claims() {
        let c = KevCatalog::builtin();
        let m = lookup(
            c,
            &[
                subj(
                    SubjectKind::Software,
                    "Microsoft Office Word 2010",
                    Some("2020-10-13"),
                ),
                subj(SubjectKind::Tech, "WordPress", None),
            ],
        );
        let word = m.iter().find(|x| x.product_key == "ms_office").unwrap();
        assert_eq!(word.confidence, "likely");
        assert!(matches!(word.sev, Severity::High | Severity::Medium));
        assert!(word.after_eol > 0 && word.total >= word.after_eol);
        assert!(word.reason.contains("сверьте версию"));
        let wp = m.iter().find(|x| x.product_key == "wordpress").unwrap();
        assert_eq!(
            (wp.confidence.as_str(), wp.sev),
            ("possible", Severity::Low)
        );
        assert!(wp.cves.len() as u32 == wp.total.min(25));
    }

    #[test]
    fn semver_range_confirms_vulnerable_and_suppresses_patched_versions() {
        let c = KevCatalog::builtin();
        let m = lookup(
            c,
            &[
                subj(SubjectKind::Tech, "Apache HTTP Server 2.4.49", None),
                subj(SubjectKind::Tech, "Apache HTTP Server 2.4.62", None),
                subj(SubjectKind::Tech, "Apache Tomcat 9.0.30", None),
                subj(SubjectKind::Tech, "Apache Tomcat 10.1.35", None),
            ],
        );
        // Patched 2.4.62 and 10.1.35 must produce zero false-positive KEV matches.
        assert_eq!(m.len(), 2);
        let httpd = m.iter().find(|x| x.product_key == "apache_httpd").unwrap();
        assert_eq!(httpd.subject.name, "Apache HTTP Server 2.4.49");
        assert_eq!(httpd.confidence, "likely");
        assert_eq!(httpd.sev, Severity::High);
        assert!(httpd.reason.contains("CVE-2021-41773"));

        let tomcat = m.iter().find(|x| x.product_key == "apache_tomcat").unwrap();
        assert_eq!(tomcat.subject.name, "Apache Tomcat 9.0.30");
        assert_eq!(tomcat.confidence, "likely");
        assert_eq!(tomcat.sev, Severity::High);
        assert!(tomcat.reason.contains("CVE-2020-1938"));
    }

    #[test]
    fn ubuntu_linux_php_and_apache2458_accuracy() {
        let c = KevCatalog::builtin();
        // Ubuntu Linux must not match linux_kernel.
        assert!(c.products_for("Ubuntu Linux").is_empty());
        // Apache 2.4.58 must only list CVE-2024-38475, never CVE-2021-41773 (2.4.49-2.4.50).
        let m_ap = lookup(
            c,
            &[subj(SubjectKind::Tech, "Apache HTTP Server 2.4.58", None)],
        );
        assert_eq!(m_ap.len(), 1);
        assert!(m_ap[0].cves.iter().all(|r| r.cve != "CVE-2021-41773"));
        assert!(!m_ap[0].reason.contains("KEV не указывает уязвимые версии"));

        // PHP 8.1.2 on Ubuntu host must not be flagged High for Windows-only CVE-2024-4577.
        let mut php_ub = subj(SubjectKind::Tech, "PHP 8.1.2", None);
        php_ub.context = "Apache HTTP Server 2.4.52, Ubuntu Linux, PHP 8.1.2".into();
        let m_php = lookup(c, &[php_ub]);
        assert!(m_php.is_empty(), "{m_php:?}");

        // with_additions appends bundle KEV items.
        let c2 = c.with_additions(vec![KevEntry {
            cve: "CVE-2099-99999".into(),
            keys: vec!["nginx".into()],
            vendor: "F5".into(),
            product: "NGINX".into(),
            date_added: "2099-01-01".into(),
            ransomware: true,
            name: "Synthetic Test KEV".into(),
        }]);
        assert!(c2.for_key("nginx").any(|e| e.cve == "CVE-2099-99999"));
    }

    #[test]
    fn ghostscript_10_04_0_and_coarse_windows_do_not_false_positive() {
        let c = KevCatalog::builtin();
        let gs = KevSubject {
            kind: SubjectKind::Software,
            id: "gs".into(),
            name: "Ghostscript".into(),
            ver: "10.04.0".into(),
            eol: false,
            eol_date: None,
            docs: 1,
            context: "GPL Ghostscript 10.04.0".into(),
        };
        let m_gs = lookup(c, &[gs]);
        let has_2017_8291 = m_gs
            .iter()
            .any(|m| m.cves.iter().any(|r| r.cve == "CVE-2017-8291"));
        assert!(
            !has_2017_8291,
            "Ghostscript 10.04.0 must not attach patched CVE-2017-8291: {m_gs:?}"
        );
        assert!(
            m_gs.iter().all(|m| m.sev != Severity::Critical),
            "Ghostscript 10.04.0 must not trigger Critical: {m_gs:?}"
        );

        let win10 = KevSubject {
            kind: SubjectKind::Os,
            id: "win10".into(),
            name: "Windows 10/11".into(),
            ver: String::new(),
            eol: false,
            eol_date: None,
            docs: 5,
            context: String::new(),
        };
        let m_win = lookup(c, &[win10]);
        assert!(
            m_win.is_empty() || m_win.iter().all(|m| m.total < 50),
            "coarse Windows 10/11 without build must not dump 242 KEV entries: {m_win:?}"
        );
    }
}
