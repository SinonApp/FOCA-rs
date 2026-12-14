//! Table exports: plain list, `.txt` wordlist, CSV, JSON, Maltego CSV, GraphML and Markdown
//! (a single file or an Obsidian ZIP vault). Secrets are hidden by default; PII redaction is
//! optional.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::{Cursor, Write as _};

use foca_core::api::Snapshot;
use serde_json::{json, Map, Value};

use crate::data::{sev_id, status_id, RequestEntry};
use crate::mask::{Pii, Redactor};
use crate::opts::{DictKind, ExportFormat, ExportKind, ExportOptions, Lang, MdLayout, SecretMode};
use crate::safe;

/// A finished export file (`export_build` → `{ name, size, count, secrets, pii_redacted }`).
#[derive(Debug, Clone, PartialEq)]
pub struct Artifact {
    pub bytes: Vec<u8>,
    pub file_name: String,
    pub mime: &'static str,
    /// Number of records (table rows, wordlist entries, graph links).
    pub count: usize,
    /// Secrets were exported in clear text.
    pub secrets: bool,
    pub pii_redacted: bool,
}

/// A table of one kind: column keys and rows (already masked).
#[derive(Debug, Clone, Default)]
pub struct Table {
    pub kind: &'static str,
    pub columns: Vec<&'static str>,
    pub rows: Vec<Vec<String>>,
}

/// Returns the default columns of a kind (keys for `ExportOptions.columns`).
pub fn columns(kind: ExportKind) -> &'static [&'static str] {
    match kind {
        ExportKind::Findings => &[
            "id",
            "severity",
            "status",
            "title",
            "host",
            "category",
            "mitre",
            "cve",
            "cvss",
            "description",
            "evidence",
            "recommendation",
            "url",
            "rule",
            "first_scan",
            "fixed_scan",
            "source",
        ],
        ExportKind::Users => &[
            "login", "name", "role", "pc", "emails", "aliases", "docs", "service", "source",
        ],
        ExportKind::Emails => &["addr", "name", "login", "found", "role", "source", "leaks"],
        ExportKind::Paths => &["path", "user", "host", "docs"],
        ExportKind::Software => &["name", "version", "kind", "eol", "eol_date", "cve", "docs"],
        ExportKind::Hosts => &[
            "name", "ip", "role", "tech", "cloud", "internal", "scope", "source", "services",
            "risk",
        ],
        ExportKind::Docs => &[
            "id",
            "name",
            "ext",
            "url",
            "title",
            "author",
            "last_modified_by",
            "software",
            "created",
            "modified",
            "size",
            "status",
            "flags",
            "sha256",
        ],
        ExportKind::Log => &[
            "time", "scan_id", "module", "method", "url", "host", "status", "bytes", "active",
            "blocked", "error",
        ],
        ExportKind::All => &[],
    }
}

/// Columns of a kind that the export sheet ticks by default (evidence stays off): the fallback
/// when a caller sends an empty or unrecognized column list.
pub fn default_columns(kind: ExportKind) -> &'static [&'static str] {
    match kind {
        ExportKind::Findings => &[
            "title",
            "severity",
            "status",
            "host",
            "cve",
            "cvss",
            "source",
            "description",
            "recommendation",
        ],
        ExportKind::Users => &["login", "name", "role", "pc", "docs"],
        ExportKind::Emails => &["addr", "name", "source", "leaks"],
        ExportKind::Paths => &["path", "host", "docs"],
        ExportKind::Software => &["name", "version", "docs", "eol", "cve"],
        ExportKind::Hosts => &["name", "ip", "role", "tech", "cloud", "risk"],
        ExportKind::Docs => &[
            "name", "url", "author", "software", "created", "size", "sha256",
        ],
        ExportKind::Log => &["time", "method", "url", "status", "module", "host"],
        ExportKind::All => &[],
    }
}

/// Columns that carry evidence (secrets in clear text, raw proof); dropped when the export is
/// built without evidence.
const EVIDENCE_COLUMNS: &[&str] = &["evidence"];

/// Breaches of an address from the project leak table, as one cell.
fn leak_cell(v: Option<&Value>) -> String {
    let name = |x: &Value| -> Option<String> {
        match x {
            Value::String(s) => Some(s.clone()),
            Value::Object(o) => ["Name", "name", "Title", "title"]
                .iter()
                .find_map(|k| o.get(*k).and_then(Value::as_str))
                .map(String::from),
            _ => None,
        }
    };
    match v {
        Some(Value::Array(a)) => a.iter().filter_map(name).collect::<Vec<_>>().join("; "),
        Some(Value::Object(o)) => match o.get("breaches").or_else(|| o.get("items")) {
            Some(inner @ Value::Array(_)) => leak_cell(Some(inner)),
            _ => o
                .get("count")
                .or_else(|| o.get("n"))
                .map(|n| n.to_string())
                .unwrap_or_default(),
        },
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::String(s)) => s.clone(),
        _ => String::new(),
    }
}

const SECRET_COLUMNS: &[&str] = &[
    "id", "type", "doc", "location", "severity", "value", "rule", "finding",
];

/// Kinds included in `all`.
const ALL_KINDS: [ExportKind; 8] = [
    ExportKind::Findings,
    ExportKind::Users,
    ExportKind::Emails,
    ExportKind::Paths,
    ExportKind::Software,
    ExportKind::Hosts,
    ExportKind::Docs,
    ExportKind::Log,
];

fn b(v: bool) -> String {
    if v { "true" } else { "false" }.into()
}

fn opt(v: &Option<String>) -> String {
    v.clone().unwrap_or_default()
}

struct Clean {
    red: Redactor,
    pii: Option<Pii>,
}

impl Clean {
    fn s(&self, v: &str) -> String {
        let v = self.red.text(v);
        match &self.pii {
            Some(p) => {
                let (r, _) = foca_analysis::pii::redact(&v);
                p.text(&self.red.text(&r))
            }
            None => v,
        }
    }
}

fn raw_rows(
    snap: &Snapshot,
    log: &[RequestEntry],
    kind: ExportKind,
    o: &ExportOptions,
) -> Vec<Vec<String>> {
    let want = |id: u64| o.ids.as_ref().is_none_or(|ids| ids.contains(&id));
    let want_item = |key: &str| {
        o.items
            .as_ref()
            .is_none_or(|items| items.iter().any(|x| x.eq_ignore_ascii_case(key)))
    };
    match kind {
        ExportKind::Findings => {
            let mut v: Vec<_> = snap.findings.iter().filter(|f| want(f.id)).collect();
            v.sort_by(|a, b| b.sev.rank().cmp(&a.sev.rank()).then(a.id.cmp(&b.id)));
            v.into_iter()
                .map(|f| {
                    vec![
                        format!("F-{}", f.id),
                        sev_id(f.sev).into(),
                        status_id(f.status).into(),
                        f.title.clone(),
                        f.host.clone(),
                        f.category.clone(),
                        f.mitre.clone(),
                        f.cve.join(" "),
                        f.cvss.map(|c| format!("{c:.1}")).unwrap_or_default(),
                        f.description.clone(),
                        f.evidence.clone(),
                        f.recommendation.clone(),
                        opt(&f.url),
                        f.provenance.rule.clone(),
                        opt(&f.first_scan),
                        opt(&f.fixed_scan),
                        f.source.clone(),
                    ]
                })
                .collect()
        }
        ExportKind::Users => snap
            .people
            .iter()
            .filter(|p| want_item(&p.login) || want_item(&p.name))
            .map(|p| {
                vec![
                    p.login.clone(),
                    p.name.clone(),
                    p.role.clone(),
                    opt(&p.pc),
                    p.emails.join("; "),
                    p.aliases.join("; "),
                    p.docs.to_string(),
                    b(p.service),
                    p.src.clone(),
                ]
            })
            .collect(),
        ExportKind::Emails => snap
            .emails
            .iter()
            .filter(|e| want_item(&e.addr))
            .map(|e| {
                vec![
                    e.addr.clone(),
                    opt(&e.name),
                    opt(&e.login),
                    b(e.found),
                    b(e.role),
                    e.src.clone(),
                    leak_cell(
                        snap.leaks
                            .get(&e.addr)
                            .or_else(|| snap.leaks.get(&e.addr.to_lowercase())),
                    ),
                ]
            })
            .collect(),
        ExportKind::Paths => snap
            .paths
            .iter()
            .filter(|p| want_item(&p.path))
            .map(|p| {
                vec![
                    p.path.clone(),
                    opt(&p.user),
                    opt(&p.host),
                    p.docs.to_string(),
                ]
            })
            .collect(),
        ExportKind::Software => snap
            .software
            .iter()
            .filter(|s| want_item(&s.name) || want_item(&format!("{} {}", s.name, s.ver)))
            .map(|s| {
                vec![
                    s.name.clone(),
                    s.ver.clone(),
                    s.kind.clone(),
                    b(s.eol),
                    opt(&s.eol_date),
                    s.cve.to_string(),
                    s.docs.to_string(),
                ]
            })
            .collect(),
        ExportKind::Hosts => snap
            .hosts
            .iter()
            .filter(|h| want_item(&h.name) || want_item(&h.ip))
            .map(|h| {
                vec![
                    h.name.clone(),
                    h.ip.clone(),
                    h.role.clone(),
                    h.tech.clone(),
                    h.cloud.clone(),
                    b(h.internal),
                    h.scope.clone(),
                    h.source.clone(),
                    h.services
                        .iter()
                        .map(|(a, b, c)| {
                            [a.as_str(), b.as_str(), c.as_str()]
                                .iter()
                                .filter(|x| !x.is_empty())
                                .copied()
                                .collect::<Vec<_>>()
                                .join(" ")
                        })
                        .collect::<Vec<_>>()
                        .join("; "),
                    h.sev.clone(),
                ]
            })
            .collect(),
        ExportKind::Docs => snap
            .docs
            .iter()
            .filter(|d| !d.deleted && want(d.id))
            .map(|d| {
                vec![
                    d.id.to_string(),
                    d.name.clone(),
                    d.ext.clone(),
                    d.url.clone(),
                    d.title.clone(),
                    opt(&d.author),
                    opt(&d.last_modified_by),
                    opt(&d.software),
                    opt(&d.created_at),
                    opt(&d.modified_at),
                    d.size.to_string(),
                    d.status.clone(),
                    d.flags.join("; "),
                    o.doc_sha256.get(&d.id).cloned().unwrap_or_default(),
                ]
            })
            .collect(),
        ExportKind::Log => log
            .iter()
            .map(|r| {
                vec![
                    r.time.clone(),
                    opt(&r.scan_id),
                    r.module.clone(),
                    r.method.clone(),
                    r.url.clone(),
                    r.host.clone(),
                    r.status.map(|s| s.to_string()).unwrap_or_default(),
                    r.bytes.to_string(),
                    b(r.active),
                    b(r.blocked),
                    crate::ftext::log_error(r.error.as_deref(), o.lang),
                ]
            })
            .collect(),
        ExportKind::All => Vec::new(),
    }
}

fn secrets_table(snap: &Snapshot, c: &Clean) -> Table {
    let doc_name = |id: u64| {
        snap.docs
            .iter()
            .find(|d| d.id == id)
            .map(|d| d.name.clone())
            .unwrap_or_else(|| format!("#{id}"))
    };
    Table {
        kind: "secrets",
        columns: SECRET_COLUMNS.to_vec(),
        rows: snap
            .secrets
            .iter()
            .map(|s| {
                vec![
                    s.id.to_string(),
                    s.kind.clone(),
                    c.s(&doc_name(s.doc)),
                    c.s(&s.location),
                    sev_id(s.sev).into(),
                    if s.kind == "host" {
                        c.s(s.value.expose())
                    } else {
                        c.red.mask(s.value.expose())
                    },
                    s.rule.clone(),
                    s.finding.map(|f| format!("F-{f}")).unwrap_or_default(),
                ]
            })
            .collect(),
    }
}

/// Builds the table of a kind with the selected columns, masked secrets and optionally
/// redacted PII.
fn table(
    snap: &Snapshot,
    log: &[RequestEntry],
    kind: ExportKind,
    o: &ExportOptions,
    c: &Clean,
) -> Table {
    let all = columns(kind);
    let pick = |want: &mut dyn Iterator<Item = &str>| -> Vec<usize> {
        let mut v: Vec<usize> = Vec::new();
        for w in want {
            if let Some(i) = all.iter().position(|c| *c == w) {
                if !v.contains(&i) {
                    v.push(i);
                }
            }
        }
        v
    };
    let mut idx: Vec<usize> = match &o.columns {
        Some(want) => {
            let v = pick(&mut want.iter().map(String::as_str));
            // An empty or unrecognized list never widens to every column with evidence.
            if v.is_empty() {
                pick(&mut default_columns(kind).iter().copied())
            } else {
                v
            }
        }
        None => (0..all.len()).collect(),
    };
    if !o.evidence {
        idx.retain(|i| !EVIDENCE_COLUMNS.contains(&all[*i]));
    }
    let rows = raw_rows(snap, log, kind, o)
        .into_iter()
        .map(|r| idx.iter().map(|i| c.s(&r[*i])).collect())
        .collect();
    Table {
        kind: kind.slug(),
        columns: idx.iter().map(|i| all[*i]).collect(),
        rows,
    }
}

fn tables(
    snap: &Snapshot,
    log: &[RequestEntry],
    kind: ExportKind,
    o: &ExportOptions,
    c: &Clean,
) -> Vec<Table> {
    if kind == ExportKind::All {
        let mut v: Vec<Table> = ALL_KINDS
            .iter()
            .filter(|k| match &o.columns {
                Some(want) if !want.is_empty() => {
                    want.iter().any(|w| ExportKind::parse(w) == Some(**k))
                }
                _ => true,
            })
            .map(|k| {
                let mut per = o.clone();
                per.columns = None;
                table(snap, log, *k, &per, c)
            })
            .collect();
        if o.evidence
            && o.columns.as_ref().is_none_or(|w| {
                w.is_empty()
                    || w.iter()
                        .any(|x| ExportKind::parse(x) == Some(ExportKind::Findings))
            })
        {
            v.push(secrets_table(snap, c));
        }
        v
    } else {
        vec![table(snap, log, kind, o, c)]
    }
}

/// Returns login variants: `ivan.petrov → ivanpetrov, petrov.ivan, petrov, ipetrov,
/// petrov.i, ivan`.
pub fn login_variants(l: &str) -> Vec<String> {
    let mut out = vec![l.to_string()];
    let parts: Vec<&str> = l.split(['.', '_']).filter(|s| !s.is_empty()).collect();
    if let [a, b] = parts.as_slice() {
        let a0: String = a.chars().take(1).collect();
        out.push(format!("{a}{b}"));
        out.push(format!("{b}.{a}"));
        out.push(b.to_string());
        if a.chars().count() > 1 {
            out.push(format!("{a0}{b}"));
            out.push(format!("{b}.{a0}"));
        }
    }
    out
}

/// Returns the directory of a document URL (for the paths wordlist):
/// `https://x/a/b/c.pdf` → `/a/b/`.
fn url_dir(u: &str) -> Option<String> {
    let u = u
        .strip_prefix("https://web.archive.org/web/")
        .and_then(|r| r.split_once('/').map(|(_, rest)| rest))
        .unwrap_or(u);
    let rest = u.split_once("://")?.1;
    let path = &rest[rest.find('/')?..];
    let path = path.split(['?', '#']).next().unwrap_or("");
    let dir = &path[..path.rfind('/')? + 1];
    (dir.len() > 1).then(|| dir.to_string())
}

fn dict_values(
    snap: &Snapshot,
    log: &[RequestEntry],
    kind: ExportKind,
    o: &ExportOptions,
    c: &Clean,
) -> (DictKind, Vec<String>) {
    let dk = o.dict.unwrap_or(match kind {
        ExportKind::Users => DictKind::Users,
        ExportKind::Emails => DictKind::Emails,
        ExportKind::Paths => DictKind::Paths,
        ExportKind::Software => DictKind::Software,
        _ => DictKind::Custom,
    });
    let mut raw: Vec<String> = match dk {
        DictKind::Users => {
            let base: Vec<String> = match (&o.items, kind) {
                (Some(items), ExportKind::Users) => items.clone(),
                _ => snap.people.iter().map(|p| p.login.clone()).collect(),
            };
            base.iter()
                .flat_map(|l| {
                    if o.login_variants {
                        login_variants(l)
                    } else {
                        vec![l.clone()]
                    }
                })
                .collect()
        }
        DictKind::Logins => {
            let wopts = foca_analysis::wordlist::WordlistOptions {
                ad_domain: o.ad_domain.clone(),
                lowercase: o.lowercase,
                ..Default::default()
            };
            foca_analysis::wordlist::generate_logins(snap, &wopts).2
        }
        DictKind::Context => {
            let wopts = foca_analysis::wordlist::WordlistOptions {
                ad_domain: o.ad_domain.clone(),
                lowercase: o.lowercase,
                ..Default::default()
            };
            foca_analysis::wordlist::generate_context(snap, &wopts)
        }
        DictKind::Emails => {
            // Role mailboxes (info@, hr@) are not people: the dictionary matches the address
            // count and the copy action of the E-mail screen, which leave them out too.
            let role: BTreeSet<String> = snap
                .emails
                .iter()
                .filter(|e| e.role)
                .map(|e| e.addr.to_lowercase())
                .collect();
            snap.emails
                .iter()
                .filter(|e| !e.role)
                .map(|e| e.addr.clone())
                .chain(snap.people.iter().flat_map(|p| p.emails.iter().cloned()))
                .filter(|a| !role.contains(&a.to_lowercase()))
                .collect()
        }
        DictKind::Paths => snap
            .paths
            .iter()
            .map(|p| p.path.clone())
            .chain(
                snap.docs
                    .iter()
                    .filter(|d| !d.deleted)
                    .filter_map(|d| url_dir(&d.url)),
            )
            .collect(),
        DictKind::Software => snap
            .software
            .iter()
            .map(|s| {
                if s.ver.is_empty() || s.name.contains(&s.ver) {
                    s.name.clone()
                } else {
                    format!("{} {}", s.name, s.ver)
                }
            })
            .collect(),
        DictKind::Custom => match &o.items {
            Some(items) => items.clone(),
            // First column of the kind's tables (of all tables for `all`).
            None => tables(snap, log, kind, o, c)
                .into_iter()
                .flat_map(|t| t.rows)
                .filter_map(|r| r.into_iter().next())
                .collect(),
        },
    };
    raw = raw.iter().map(|x| c.s(x)).collect();
    let cleaned = raw
        .into_iter()
        // One wordlist line is one value: no line breaks or control characters.
        .map(|x| {
            x.chars()
                .filter(|ch| !ch.is_control())
                .collect::<String>()
                .trim()
                .to_string()
        })
        .map(|x| if o.lowercase { x.to_lowercase() } else { x })
        .filter(|x| !x.is_empty());
    let out: Vec<String> = if o.unique {
        cleaned.collect::<BTreeSet<String>>().into_iter().collect()
    } else {
        cleaned.collect()
    };
    (dk, out)
}

/// Entity graph for Maltego/GraphML: nodes `(Maltego type, value)` and links.
struct Graph {
    nodes: Vec<(&'static str, String)>,
    index: BTreeMap<(&'static str, String), usize>,
    edges: Vec<(usize, usize, &'static str)>,
}

impl Graph {
    fn node(&mut self, t: &'static str, v: &str) -> Option<usize> {
        let v = v.trim();
        if v.is_empty() {
            return None;
        }
        let key = (t, v.to_string());
        if let Some(i) = self.index.get(&key) {
            return Some(*i);
        }
        let i = self.nodes.len();
        self.nodes.push(key.clone());
        self.index.insert(key, i);
        Some(i)
    }
    fn edge(&mut self, a: Option<usize>, b: Option<usize>, label: &'static str) {
        if let (Some(a), Some(b)) = (a, b) {
            if a != b && !self.edges.contains(&(a, b, label)) {
                self.edges.push((a, b, label));
            }
        }
    }
}

const M_DOMAIN: &str = "maltego.Domain";
const M_DNS: &str = "maltego.DNSName";
const M_IP: &str = "maltego.IPv4Address";
const M_PERSON: &str = "maltego.Person";
const M_EMAIL: &str = "maltego.EmailAddress";
const M_DOC: &str = "maltego.Document";
const M_PHRASE: &str = "maltego.Phrase";
const M_DEVICE: &str = "maltego.Device";
const M_FILE: &str = "maltego.File";

/// Whether kind `k` is part of an `all` export: the column list of `all` names kinds, an empty
/// or absent list keeps every kind.
fn all_includes(o: &ExportOptions, k: ExportKind) -> bool {
    match &o.columns {
        Some(want) if want.iter().any(|w| ExportKind::parse(w).is_some()) => {
            want.iter().any(|w| ExportKind::parse(w) == Some(k))
        }
        _ => true,
    }
}

fn graph(
    snap: &Snapshot,
    log: &[RequestEntry],
    kind: ExportKind,
    o: &ExportOptions,
    c: &Clean,
) -> Graph {
    let mut g = Graph {
        nodes: Vec::new(),
        index: BTreeMap::new(),
        edges: Vec::new(),
    };
    let all = kind == ExportKind::All;
    let is = |k: ExportKind| (all && all_includes(o, k)) || kind == k;
    let domain = if snap.project.domain.is_empty() {
        snap.project.name.clone()
    } else {
        snap.project.domain.clone()
    };
    let dom = g.node(M_DOMAIN, &c.s(&domain));
    // Person by login, name or alias.
    let mut person_of: BTreeMap<String, String> = BTreeMap::new();
    for p in &snap.people {
        let label = if p.name.is_empty() { &p.login } else { &p.name };
        for k in std::iter::once(&p.login)
            .chain(std::iter::once(&p.name))
            .chain(p.aliases.iter())
        {
            if !k.is_empty() {
                person_of.insert(k.to_lowercase(), c.s(label));
            }
        }
    }
    if is(ExportKind::Hosts) {
        for h in &snap.hosts {
            let is_ip = h.name.parse::<std::net::IpAddr>().is_ok();
            let n = g.node(if is_ip { M_IP } else { M_DNS }, &c.s(&h.name));
            if !h.internal {
                g.edge(dom, n, "host");
            }
            if !is_ip && !h.ip.is_empty() {
                let ip = g.node(M_IP, &c.s(&h.ip));
                g.edge(n, ip, "resolves to");
            }
        }
    }
    if is(ExportKind::Users) || is(ExportKind::Emails) {
        for p in &snap.people {
            let label = if p.name.is_empty() { &p.login } else { &p.name };
            let pn = g.node(M_PERSON, &c.s(label));
            for e in &p.emails {
                let en = g.node(M_EMAIL, &c.s(e));
                g.edge(pn, en, "email");
            }
            if is(ExportKind::Users) {
                if let Some(pc) = &p.pc {
                    let d = g.node(M_DEVICE, &c.s(pc));
                    g.edge(pn, d, "uses");
                }
            }
        }
        for e in &snap.emails {
            let en = g.node(M_EMAIL, &c.s(&e.addr));
            if let Some(dn) = e.addr.rsplit_once('@').map(|x| x.1) {
                let d = g.node(M_DOMAIN, &c.s(dn));
                g.edge(en, d, "domain");
            }
        }
    }
    if is(ExportKind::Docs) || is(ExportKind::Users) || is(ExportKind::Software) {
        for d in snap.docs.iter().filter(|d| !d.deleted) {
            let dn = g.node(M_DOC, &c.s(if d.url.is_empty() { &d.name } else { &d.url }));
            if is(ExportKind::Docs) && !d.host.is_empty() {
                let h = g.node(M_DNS, &c.s(&d.host));
                g.edge(h, dn, "hosts document");
            }
            for who in [&d.author, &d.last_modified_by].into_iter().flatten() {
                if let Some(label) = person_of.get(&who.to_lowercase()).cloned() {
                    let pn = g.node(M_PERSON, &label);
                    g.edge(pn, dn, "author");
                }
            }
            if is(ExportKind::Software) {
                if let Some(sw) = &d.software {
                    let s = g.node(M_PHRASE, &c.s(sw));
                    g.edge(dn, s, "software");
                }
            }
        }
    }
    if is(ExportKind::Paths) {
        for p in &snap.paths {
            let f = g.node(M_FILE, &c.s(&p.path));
            if let Some(h) = &p.host {
                let hn = g.node(M_DEVICE, &c.s(h));
                g.edge(hn, f, "share");
            }
            if let Some(u) = &p.user {
                if let Some(label) = person_of.get(&u.to_lowercase()).cloned() {
                    let pn = g.node(M_PERSON, &label);
                    g.edge(pn, f, "path");
                }
            }
        }
    }
    if is(ExportKind::Findings) {
        for f in &snap.findings {
            let fnode = g.node(M_PHRASE, &c.s(&format!("F-{} {}", f.id, f.title)));
            let mut linked = false;
            if !f.host.is_empty() && f.host != "-" {
                let h = g.node(M_DNS, &c.s(&f.host));
                g.edge(h, fnode, "finding");
                linked = true;
            }
            // The source is a document (local analysis without a host).
            if let Some(d) = f.doc.and_then(|id| snap.docs.iter().find(|d| d.id == id)) {
                let dn = g.node(M_DOC, &c.s(if d.url.is_empty() { &d.name } else { &d.url }));
                g.edge(dn, fnode, "evidence");
                linked = true;
            }
            // Without a host or document, attach to the project domain so the finding is not lost from
            // the graph.
            if !linked {
                g.edge(dom, fnode, "finding");
            }
        }
    }
    if kind == ExportKind::Log {
        for r in log {
            let h = g.node(M_DNS, &c.s(&r.host));
            g.edge(
                dom,
                h,
                if r.active {
                    "active request"
                } else {
                    "request"
                },
            );
        }
    }
    g
}

fn maltego_csv(g: &Graph, delim: char, bom: bool) -> String {
    let mut s = String::new();
    if bom {
        s.push('\u{feff}');
    }
    s.push_str(&safe::csv_row(
        &[
            "source_type",
            "source_value",
            "link",
            "target_type",
            "target_value",
        ],
        delim,
    ));
    for (a, b, l) in &g.edges {
        let (ta, va) = &g.nodes[*a];
        let (tb, vb) = &g.nodes[*b];
        s.push_str(&safe::csv_row(
            &[*ta, va.as_str(), *l, *tb, vb.as_str()],
            delim,
        ));
    }
    s
}

fn graphml(g: &Graph) -> String {
    let mut s = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <graphml xmlns=\"http://graphml.graphdrawing.org/xmlns\">\n\
         <key id=\"type\" for=\"node\" attr.name=\"type\" attr.type=\"string\"/>\n\
         <key id=\"label\" for=\"node\" attr.name=\"label\" attr.type=\"string\"/>\n\
         <key id=\"rel\" for=\"edge\" attr.name=\"label\" attr.type=\"string\"/>\n\
         <graph id=\"foca\" edgedefault=\"directed\">\n",
    );
    for (i, (t, v)) in g.nodes.iter().enumerate() {
        let _ = writeln!(
            s,
            "<node id=\"n{i}\"><data key=\"type\">{}</data><data key=\"label\">{}</data></node>",
            safe::xml(t),
            safe::xml(v)
        );
    }
    for (i, (a, b, l)) in g.edges.iter().enumerate() {
        let _ = writeln!(
            s,
            "<edge id=\"e{i}\" source=\"n{a}\" target=\"n{b}\"><data key=\"rel\">{}</data></edge>",
            safe::xml(l)
        );
    }
    s.push_str("</graph>\n</graphml>\n");
    s
}

fn csv(t: &Table, delim: char, bom: bool) -> String {
    let mut s = String::new();
    if bom {
        s.push('\u{feff}');
    }
    s.push_str(&safe::csv_row(&t.columns, delim));
    for r in &t.rows {
        s.push_str(&safe::csv_row(r, delim));
    }
    s
}

fn items_json(t: &Table) -> Vec<Value> {
    t.rows
        .iter()
        .map(|r| {
            let mut m = Map::new();
            for (k, v) in t.columns.iter().zip(r) {
                m.insert((*k).to_string(), Value::String(v.clone()));
            }
            Value::Object(m)
        })
        .collect()
}

fn md_table(out: &mut String, t: &Table) {
    out.push('|');
    for c in &t.columns {
        let _ = write!(out, " {} |", safe::md(c));
    }
    out.push_str("\n|");
    for _ in &t.columns {
        out.push_str(" --- |");
    }
    out.push('\n');
    for r in &t.rows {
        out.push('|');
        for c in r {
            let _ = write!(out, " {} |", safe::md(c));
        }
        out.push('\n');
    }
    out.push('\n');
}

fn zip(files: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let opts = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .last_modified_time(zip::DateTime::default());
    let mut used = BTreeSet::new();
    for (name, data) in files {
        // Names inside the archive are sanitized too (no `..`, absolute paths or duplicates).
        let mut parts: Vec<String> = name.split('/').map(safe::file_name).collect();
        let mut n = parts.join("/");
        let mut k = 2;
        while used.contains(&n) {
            let last = parts.pop().unwrap_or_default();
            let (stem, ext) = last.rsplit_once('.').unwrap_or((&last, ""));
            parts.push(format!("{stem}_{k}.{ext}"));
            n = parts.join("/");
            parts.pop();
            parts.push(last);
            k += 1;
        }
        used.insert(n.clone());
        if w.start_file(n, opts).is_ok() {
            let _ = w.write_all(data);
        }
    }
    w.finish().map(|c| c.into_inner()).unwrap_or_default()
}

fn md_note(t: &Table, row: &[String], project: &str, yaml: bool, links: bool) -> String {
    let mut s = String::new();
    if yaml {
        s.push_str("---\n");
        for (k, v) in t.columns.iter().zip(row) {
            let _ = writeln!(s, "{k}: {}", safe::yaml_str(v));
        }
        let _ = writeln!(s, "tags: [foca, {}]\n---\n", t.kind);
    }
    let _ = writeln!(
        s,
        "# {}\n",
        safe::md(row.first().map(String::as_str).unwrap_or(""))
    );
    for (k, v) in t.columns.iter().zip(row).skip(1) {
        if !v.is_empty() {
            let _ = writeln!(s, "- **{}:** {}", safe::md(k), safe::md(v));
        }
    }
    if links {
        let _ = writeln!(s, "\n[[{}]]", safe::md(project));
    }
    s
}

/// Returns the file name stem: the project without its TLD (`contoso.example` →
/// `contoso`).
fn project_stem(snap: &Snapshot) -> String {
    let n = if snap.project.name.is_empty() {
        "foca"
    } else {
        snap.project.name.as_str()
    };
    n.split('.').next().unwrap_or(n).to_string()
}

fn today() -> String {
    let d = time::OffsetDateTime::now_utc().date();
    format!("{:04}-{:02}-{:02}", d.year(), u8::from(d.month()), d.day())
}

/// Exports without a request log (the `log` kind will be empty).
pub fn export(snap: &Snapshot, kind: ExportKind, fmt: ExportFormat, o: &ExportOptions) -> Artifact {
    export_with_log(snap, &[], kind, fmt, o)
}

/// Exports including the outgoing request log.
pub fn export_with_log(
    snap: &Snapshot,
    log: &[RequestEntry],
    kind: ExportKind,
    fmt: ExportFormat,
    o: &ExportOptions,
) -> Artifact {
    let raw_snap = snap;
    let raw_pii = o.redact_pii.then(|| Pii::new(raw_snap));
    // `ids` narrow every format that works on whole records (graphs, target lists, STIX, SARIF).
    let raw_subset = id_subset(raw_snap, kind, o);
    let masked;
    let snap = if o.redact_pii {
        masked = crate::mask::mask_snapshot(raw_subset.as_ref().unwrap_or(raw_snap));
        &masked
    } else {
        raw_subset.as_ref().unwrap_or(raw_snap)
    };
    let mode = if o.include_secrets {
        SecretMode::Full
    } else {
        SecretMode::Hide
    };
    let c = Clean {
        red: Redactor::new(snap, mode, o.lang),
        pii: raw_pii,
    };
    let date = if o.date.is_empty() {
        today()
    } else {
        o.date.clone()
    };
    let stem = project_stem(snap);
    let mut slug = kind.slug().to_string();
    let (bytes, ext, mime, count): (Vec<u8>, &str, &'static str, usize) = match fmt {
        ExportFormat::List => {
            let ts = tables(snap, log, kind, o, &c);
            let vals: Vec<String> = ts
                .iter()
                .flat_map(|t| t.rows.iter().filter_map(|r| r.first().cloned()))
                .map(|v| v.replace(['\r', '\n'], " "))
                .collect();
            let mut s = vals.join("\n");
            s.push('\n');
            (
                s.into_bytes(),
                "txt",
                "text/plain; charset=utf-8",
                vals.len(),
            )
        }
        ExportFormat::Dict => {
            let (dk, vals) = dict_values(snap, log, kind, o, &c);
            slug = format!("dict-{}", dk.id());
            let mut s = vals.join("\n");
            if !s.is_empty() {
                s.push('\n');
            }
            (
                s.into_bytes(),
                "txt",
                "text/plain; charset=utf-8",
                vals.len(),
            )
        }
        ExportFormat::Csv => {
            let ts = tables(snap, log, kind, o, &c);
            let count = ts.iter().map(|t| t.rows.len()).sum();
            if kind == ExportKind::All {
                let files: Vec<(String, Vec<u8>)> = ts
                    .iter()
                    .map(|t| {
                        (
                            format!("{}.csv", t.kind),
                            csv(t, o.delimiter, o.bom).into_bytes(),
                        )
                    })
                    .collect();
                (zip(&files), "zip", "application/zip", count)
            } else {
                (
                    csv(&ts[0], o.delimiter, o.bom).into_bytes(),
                    "csv",
                    "text/csv; charset=utf-8",
                    count,
                )
            }
        }
        ExportFormat::Json => {
            let ts = tables(snap, log, kind, o, &c);
            let count = ts.iter().map(|t| t.rows.len()).sum();
            let items = if kind == ExportKind::All {
                Value::Object(
                    ts.iter()
                        .map(|t| (t.kind.to_string(), Value::Array(items_json(t))))
                        .collect(),
                )
            } else {
                Value::Array(items_json(&ts[0]))
            };
            let v = json!({
                "schema_version": crate::SCHEMA_VERSION,
                "schema": "foca-export/v1",
                "generator": crate::GENERATOR,
                "kind": kind.slug(),
                "project": c.s(&snap.project.name),
                "date": date,
                "count": count,
                "secrets": o.include_secrets,
                "pii_redacted": o.redact_pii,
                "items": items,
            });
            let mut s = if o.pretty {
                serde_json::to_string_pretty(&v)
            } else {
                serde_json::to_string(&v)
            }
            .unwrap_or_default();
            s.push('\n');
            (s.into_bytes(), "json", "application/json", count)
        }
        ExportFormat::MaltegoCsv => {
            let g = graph(snap, log, kind, o, &c);
            (
                maltego_csv(&g, o.delimiter, o.bom).into_bytes(),
                "csv",
                "text/csv; charset=utf-8",
                g.edges.len(),
            )
        }
        ExportFormat::Graphml => {
            let g = graph(snap, log, kind, o, &c);
            (
                graphml(&g).into_bytes(),
                "graphml",
                "application/graphml+xml",
                g.edges.len(),
            )
        }
        ExportFormat::Md => {
            let ts = tables(snap, log, kind, o, &c);
            let count = ts.iter().map(|t| t.rows.len()).sum();
            let project = c.s(&snap.project.name);
            match o.md_layout {
                MdLayout::One => {
                    let mut s = String::new();
                    if o.md_yaml {
                        let _ = write!(
                            s,
                            "---\nproject: {}\nkind: {}\ndate: {}\ncount: {count}\ntags: [foca, export]\n---\n\n",
                            safe::yaml_str(&project),
                            kind.slug(),
                            safe::yaml_str(&date),
                        );
                    }
                    let _ = write!(s, "# {}: {}\n\n", safe::md(&project), kind.slug());
                    for t in &ts {
                        if ts.len() > 1 {
                            let _ = writeln!(s, "## {}\n", t.kind);
                        }
                        md_table(&mut s, t);
                    }
                    (s.into_bytes(), "md", "text/markdown; charset=utf-8", count)
                }
                MdLayout::Many => {
                    let mut files = Vec::new();
                    let mut index = format!("# {}\n\n", safe::md(&project));
                    for t in &ts {
                        let _ = writeln!(index, "## {}\n", t.kind);
                        for r in &t.rows {
                            let title = r.first().cloned().unwrap_or_default();
                            let fname = safe::file_name(&title);
                            let name = format!("{}/{}.md", t.kind, fname);
                            if o.md_links {
                                let _ = writeln!(index, "- [[{}]]", safe::md(&fname));
                            } else {
                                let _ = writeln!(index, "- {}", safe::md(&fname));
                            }
                            files.push((
                                name,
                                md_note(t, r, &project, o.md_yaml, o.md_links).into_bytes(),
                            ));
                        }
                        index.push('\n');
                    }
                    files.insert(
                        0,
                        (
                            format!("{}.md", safe::file_name(&project)),
                            index.into_bytes(),
                        ),
                    );
                    (zip(&files), "zip", "application/zip", count)
                }
            }
        }
        ExportFormat::Httpx => {
            slug = "httpx".into();
            let list = httpx_targets(snap, &c);
            let count = list.len();
            let txt = if list.is_empty() {
                String::new()
            } else {
                format!("{}\n", list.join("\n"))
            };
            (txt.into_bytes(), "txt", "text/plain; charset=utf-8", count)
        }
        ExportFormat::Nuclei => {
            slug = "nuclei".into();
            let list = nuclei_targets(snap, &c);
            let count = list.len();
            let txt = if list.is_empty() {
                String::new()
            } else {
                format!("{}\n", list.join("\n"))
            };
            (txt.into_bytes(), "txt", "text/plain; charset=utf-8", count)
        }
        ExportFormat::Stix => {
            slug = "stix".into();
            let scoped = ioc_snapshot(raw_subset.as_ref().unwrap_or(raw_snap));
            let (bytes, count) = crate::formats::stix::export_bundle(&scoped, o.pretty);
            (bytes, "json", "application/json", count)
        }
        ExportFormat::Sarif => {
            slug = "sarif".into();
            let (bytes, count) =
                crate::formats::sarif::export_sarif(raw_subset.as_ref().unwrap_or(raw_snap), o);
            (bytes, "sarif.json", "application/sarif+json", count)
        }
    };
    Artifact {
        bytes,
        file_name: safe::file_name_ext(&format!("{stem}_{slug}_{date}"), ext),
        mime,
        count,
        secrets: if fmt == ExportFormat::Stix {
            false
        } else {
            o.include_secrets
        },
        pii_redacted: if fmt == ExportFormat::Stix {
            true
        } else {
            o.redact_pii
        },
    }
}

/// The snapshot limited to the `ids` subset: finding ids for the findings kind, document ids for
/// the documents kind. `None` when there is no subset to apply.
fn id_subset(snap: &Snapshot, kind: ExportKind, o: &ExportOptions) -> Option<Snapshot> {
    let ids = o.ids.as_ref()?;
    let mut s = snap.clone();
    match kind {
        ExportKind::Findings => s.findings.retain(|f| ids.contains(&f.id)),
        ExportKind::Docs => s.docs.retain(|d| ids.contains(&d.id)),
        _ => return None,
    }
    Some(s)
}

/// The snapshot as an indicator feed sees it: only live findings (no false positives, fixed or
/// out-of-scope context) and only documents, findings and hosts the project scope allows.
pub(crate) fn ioc_snapshot(snap: &Snapshot) -> Snapshot {
    let filter = TargetScopeFilter::new(snap);
    let mut s = snap.clone();
    s.findings.retain(|f| {
        !matches!(
            f.status,
            foca_core::FindingStatus::FalsePositive | foca_core::FindingStatus::Fixed
        ) && !f.tags.iter().any(|t| is_oos_scope(t))
            && f.url.as_deref().is_none_or(|u| filter.allows_url(u))
    });
    s.docs
        .retain(|d| !d.deleted && (d.url.is_empty() || filter.allows_url(&d.url)));
    s.hosts
        .retain(|h| h.internal || filter.allows_host(&h.name));
    s
}

fn clean_web_url(raw: &str, red: &Redactor) -> Option<String> {
    let masked = red.text(raw.trim());
    let u = safe::safe_href(&masked)?;
    if let Some((scheme, rest)) = u.split_once("://") {
        let rest = match rest.split_once('@') {
            Some((user, host_path)) if !user.contains('/') && !user.contains('?') => host_path,
            _ => rest,
        };
        let no_frag = rest.split('#').next().unwrap_or(rest);
        if no_frag.is_empty() {
            None
        } else {
            Some(format!("{scheme}://{no_frag}"))
        }
    } else {
        None
    }
}

fn clean_target_host(raw: &str) -> Option<String> {
    let h = raw
        .trim()
        .trim_start_matches("*.")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if h.is_empty() || h.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    Some(h)
}

fn url_host(u: &str) -> Option<&str> {
    let rest = u.split_once("://")?.1;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = if let Some(after) = authority.strip_prefix('[') {
        after.split(']').next()?
    } else {
        authority.split(':').next()?
    };
    (!host.is_empty()).then_some(host)
}

fn is_oos_scope(scope: &str) -> bool {
    matches!(scope, "excluded" | "out" | "out_of_scope")
}

/// `host` is `name` or one of its subdomains.
fn same_or_sub(host: &str, name: &str) -> bool {
    host == name
        || host
            .strip_suffix(name)
            .is_some_and(|rest| rest.ends_with('.'))
}

pub(crate) struct TargetScopeFilter {
    scope: foca_core::Scope,
    has_targets: bool,
    blocked_hosts: BTreeSet<String>,
    /// Explicitly excluded names: their subdomains are excluded too.
    excluded_trees: BTreeSet<String>,
    /// Hosts the scan marked in scope: the allow list of a project without scope targets.
    known_in_scope: BTreeSet<String>,
}

impl TargetScopeFilter {
    fn new(snap: &Snapshot) -> Self {
        let scope = foca_core::Scope::from(&snap.scope);
        let has_targets = !scope.targets.is_empty();
        let blocked_hosts = snap
            .hosts
            .iter()
            .filter(|h| h.internal || is_oos_scope(&h.scope))
            .filter_map(|h| clean_target_host(&h.name))
            .collect();
        let excluded_trees = snap
            .hosts
            .iter()
            .filter(|h| h.scope == "excluded")
            .map(|h| h.name.as_str())
            .chain(snap.scope.excl.iter().map(String::as_str))
            .filter_map(clean_target_host)
            .filter(|h| h.contains('.'))
            .collect();
        let known_in_scope = snap
            .hosts
            .iter()
            .filter(|h| !h.internal && h.scope == "in_scope")
            .filter_map(|h| clean_target_host(&h.name))
            .collect();
        Self {
            scope,
            has_targets,
            blocked_hosts,
            excluded_trees,
            known_in_scope,
        }
    }

    pub(crate) fn allows_host(&self, host: &str) -> bool {
        let Some(clean) = clean_target_host(host) else {
            return false;
        };
        if self.blocked_hosts.contains(&clean)
            || self.excluded_trees.iter().any(|b| same_or_sub(&clean, b))
        {
            return false;
        }
        if self.has_targets {
            self.scope.allows_host(&clean)
        } else {
            // No targets is not "everything": only hosts the scan itself placed in scope.
            self.known_in_scope.contains(&clean)
        }
    }

    pub(crate) fn allows_url(&self, u: &str) -> bool {
        url_host(u).is_some_and(|h| self.allows_host(h))
    }
}

fn httpx_targets(snap: &Snapshot, _c: &Clean) -> Vec<String> {
    let mut set = BTreeSet::new();
    let red_hide = Redactor::new(snap, SecretMode::Hide, Lang::Ru);
    let filter = TargetScopeFilter::new(snap);
    for h in &snap.hosts {
        if h.internal || is_oos_scope(&h.scope) {
            continue;
        }
        if let Some(host) = clean_target_host(&h.name) {
            if filter.allows_host(&host) {
                set.insert(host);
            }
        }
    }
    for t in &snap.scope.targets {
        if matches!(t.kind.as_str(), "domain" | "wildcard" | "url") {
            if let Some(u) = clean_web_url(&t.v, &red_hide) {
                if filter.allows_url(&u) {
                    set.insert(u);
                }
            } else if let Some(host) = clean_target_host(&t.v) {
                if filter.allows_host(&host) {
                    set.insert(host);
                }
            }
        }
    }
    for f in &snap.findings {
        if f.host.is_empty() || f.tags.iter().any(|t| is_oos_scope(t)) {
            continue;
        }
        if let Some(u) = f.url.as_deref().and_then(|u| clean_web_url(u, &red_hide)) {
            if !filter.allows_url(&u) {
                continue;
            }
            if let Some((_, rest)) = u.split_once("://") {
                if let Some(authority) = rest.split('/').next().filter(|a| !a.is_empty()) {
                    let scheme = if u.starts_with("http://") {
                        "http"
                    } else {
                        "https"
                    };
                    set.insert(format!("{scheme}://{authority}"));
                }
            }
        }
    }
    set.into_iter().collect()
}

fn nuclei_targets(snap: &Snapshot, _c: &Clean) -> Vec<String> {
    let mut set = BTreeSet::new();
    let red_hide = Redactor::new(snap, SecretMode::Hide, Lang::Ru);
    let filter = TargetScopeFilter::new(snap);
    for d in snap.docs.iter().filter(|d| !d.deleted) {
        if let Some(u) = clean_web_url(&d.url, &red_hide) {
            if filter.allows_url(&u) {
                set.insert(u);
            }
        }
    }
    for f in &snap.findings {
        if f.tags.iter().any(|t| is_oos_scope(t)) {
            continue;
        }
        if let Some(u) = f.url.as_deref().and_then(|u| clean_web_url(u, &red_hide)) {
            if filter.allows_url(&u) {
                set.insert(u);
            }
        }
    }
    for h in &snap.hosts {
        if h.internal || is_oos_scope(&h.scope) {
            continue;
        }
        if let Some(host) = clean_target_host(&h.name) {
            if filter.allows_host(&host) {
                set.insert(format!("https://{host}"));
            }
        }
    }
    set.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn variants_and_dirs() {
        let v = login_variants("ivan.petrov");
        for x in [
            "ivan.petrov",
            "ivanpetrov",
            "petrov.ivan",
            "petrov",
            "ipetrov",
            "petrov.i",
        ] {
            assert!(v.contains(&x.to_string()), "{x}: {v:?}");
        }
        assert_eq!(login_variants("admin"), vec!["admin"]);
        assert_eq!(
            url_dir("https://x.ua/a/b/c.pdf?x=1").as_deref(),
            Some("/a/b/")
        );
        assert_eq!(
            url_dir("https://web.archive.org/web/2020/https://x.ua/docs/f.doc").as_deref(),
            Some("/docs/")
        );
        assert_eq!(url_dir("https://x.ua/f.pdf"), None);
    }

    #[test]
    fn zip_names_safe_and_unique() {
        let z = zip(&[
            ("../../evil.md".into(), b"a".to_vec()),
            ("users/a.md".into(), b"b".to_vec()),
            ("users/a.md".into(), b"c".to_vec()),
        ]);
        let mut ar = zip::ZipArchive::new(Cursor::new(z)).unwrap();
        let names: Vec<String> = (0..ar.len())
            .map(|i| ar.by_index(i).unwrap().name().unwrap().to_string())
            .collect();
        assert!(
            names
                .iter()
                .all(|n| !n.contains("..") && !n.starts_with('/')),
            "{names:?}"
        );
        assert_eq!(names.len(), 3);
        assert_ne!(names[1], names[2]);
    }

    #[test]
    fn dict_logins_and_context_export_cleanly() {
        let mut snap = Snapshot::default();
        snap.project.name = "contoso.ua".into();
        snap.project.domain = "contoso.ua".into();
        snap.scope.client = "Contoso".into();
        snap.people.push(foca_core::api::Person {
            login: "CORP\\i.petrov".into(),
            name: "Ігор Петров".into(),
            ..Default::default()
        });
        snap.secrets.push(foca_core::api::Secret {
            id: 1,
            kind: "pass".into(),
            value: foca_core::api::SecretValue::new("UltraSecret#2026"),
            doc: 1,
            location: "body".into(),
            sev: foca_core::Severity::Critical,
            host: None,
            finding: None,
            rule: "pass".into(),
        });

        let logins = export(
            &snap,
            ExportKind::Users,
            ExportFormat::Dict,
            &ExportOptions {
                dict: Some(DictKind::Logins),
                ..Default::default()
            },
        );
        let logins_txt = String::from_utf8(logins.bytes).unwrap();
        assert!(logins.file_name.contains("dict-logins"));
        assert!(logins_txt.contains("i.petrov\n"));
        assert!(logins_txt.contains("corp\\ipetrov\n"));
        assert!(!logins_txt.contains("UltraSecret"));

        let ctx = export(
            &snap,
            ExportKind::All,
            ExportFormat::Dict,
            &ExportOptions {
                dict: Some(DictKind::Context),
                ..Default::default()
            },
        );
        let ctx_txt = String::from_utf8(ctx.bytes).unwrap();
        assert!(ctx.file_name.contains("dict-context"));
        assert!(ctx_txt.contains("contoso2025\n"));
        assert!(!ctx_txt.to_lowercase().contains("ultrasecret"));
    }

    fn test_finding(
        id: u64,
        host: &str,
        url: Option<&str>,
        title: &str,
        evidence: &str,
    ) -> foca_core::api::Finding {
        foca_core::api::Finding {
            id,
            title: title.into(),
            sev: foca_core::Severity::High,
            status: foca_core::FindingStatus::New,
            host: host.into(),
            category: "web".into(),
            confidence: Default::default(),
            surface: Default::default(),
            source: "test".into(),
            module: "test".into(),
            active: false,
            time: String::new(),
            first_scan: None,
            fixed_scan: None,
            tags: Vec::new(),
            cve: Vec::new(),
            cvss: None,
            mitre: String::new(),
            description: String::new(),
            recommendation: String::new(),
            evidence: evidence.into(),
            request: String::new(),
            url: url.map(String::from),
            doc: None,
            notes: Vec::new(),
            photos: Vec::new(),
            rel: Default::default(),
            provenance: Default::default(),
        }
    }

    #[test]
    fn httpx_and_nuclei_exclude_out_of_scope_hosts_findings_and_docs() {
        let mut snap = Snapshot::default();
        snap.scope.targets.push(foca_core::api::ScopeTarget {
            v: "*.contoso.example".into(),
            kind: "wildcard".into(),
        });
        snap.scope.excl.push("payments.contoso.example".into());
        snap.hosts.push(foca_core::api::Host {
            name: "app.contoso.example".into(),
            scope: "in_scope".into(),
            ..Default::default()
        });
        snap.hosts.push(foca_core::api::Host {
            name: "thirdparty.example".into(),
            scope: "out_of_scope".into(),
            ..Default::default()
        });
        snap.hosts.push(foca_core::api::Host {
            name: "payments.contoso.example".into(),
            scope: "excluded".into(),
            ..Default::default()
        });
        snap.docs.push(foca_core::api::Doc {
            id: 1,
            url: "https://app.contoso.example/report.pdf".into(),
            ..Default::default()
        });
        snap.docs.push(foca_core::api::Doc {
            id: 2,
            url: "https://thirdparty.example/leak.pdf".into(),
            ..Default::default()
        });
        snap.docs.push(foca_core::api::Doc {
            id: 3,
            url: "https://payments.contoso.example/invoice.pdf".into(),
            ..Default::default()
        });
        snap.findings.push(test_finding(
            1,
            "app.contoso.example",
            Some("https://app.contoso.example/admin"),
            "In-scope",
            "",
        ));
        snap.findings.push(test_finding(
            2,
            "thirdparty.example",
            Some("https://thirdparty.example/secret"),
            "OOS",
            "",
        ));
        snap.findings.push(test_finding(
            3,
            "payments.contoso.example",
            Some("https://payments.contoso.example/debug"),
            "Excluded",
            "",
        ));

        let httpx = String::from_utf8(
            export(
                &snap,
                ExportKind::All,
                ExportFormat::Httpx,
                &ExportOptions::default(),
            )
            .bytes,
        )
        .unwrap();
        assert!(httpx.contains("app.contoso.example"));
        assert!(!httpx.contains("thirdparty.example"));
        assert!(!httpx.contains("payments.contoso.example"));

        let nuclei = String::from_utf8(
            export(
                &snap,
                ExportKind::All,
                ExportFormat::Nuclei,
                &ExportOptions::default(),
            )
            .bytes,
        )
        .unwrap();
        assert!(nuclei.contains("https://app.contoso.example/report.pdf"));
        assert!(nuclei.contains("https://app.contoso.example/admin"));
        assert!(!nuclei.contains("thirdparty.example"));
        assert!(!nuclei.contains("payments.contoso.example"));
    }

    #[test]
    fn export_respects_columns_md_flags_and_dict_unique() {
        let mut snap = Snapshot::default();
        snap.project.name = "contoso.example".into();
        snap.findings.push(test_finding(
            1,
            "app.contoso.example",
            None,
            "Exposed key",
            "SECRET_EVIDENCE_123",
        ));

        let opts = ExportOptions::from_ui(&serde_json::json!({
            "columns": ["title", "host"],
            "md": "one",
            "md_yaml": false,
            "md_links": false,
            "uniq": false,
            "lower": false,
            "items": ["Alpha", "Alpha", "Beta"]
        }));
        let csv =
            String::from_utf8(export(&snap, ExportKind::Findings, ExportFormat::Csv, &opts).bytes)
                .unwrap();
        assert!(!csv.contains("evidence"));
        assert!(!csv.contains("SECRET_EVIDENCE_123"));
        assert!(csv.contains("Exposed key"));

        let md =
            String::from_utf8(export(&snap, ExportKind::Findings, ExportFormat::Md, &opts).bytes)
                .unwrap();
        assert!(!md.starts_with("---\n"));

        let dict_out = String::from_utf8(
            export(
                &snap,
                ExportKind::All,
                ExportFormat::Dict,
                &ExportOptions {
                    dict: Some(DictKind::Custom),
                    ..opts
                },
            )
            .bytes,
        )
        .unwrap();
        assert_eq!(dict_out, "Alpha\nAlpha\nBeta\n");
    }

    fn scoped_snapshot() -> Snapshot {
        let mut snap = Snapshot::default();
        snap.project.name = "contoso.example".into();
        snap.scope.targets.push(foca_core::api::ScopeTarget {
            v: "contoso.example".into(),
            kind: "domain".into(),
        });
        snap.secrets.push(foca_core::api::Secret {
            id: 1,
            kind: "pass".into(),
            value: foca_core::api::SecretValue::new("UltraSecret#2026"),
            doc: 1,
            ..Default::default()
        });
        snap.docs.push(foca_core::api::Doc {
            id: 1,
            name: "a.pdf".into(),
            url: "https://www.contoso.example/a.pdf".into(),
            ..Default::default()
        });
        snap.docs.push(foca_core::api::Doc {
            id: 2,
            name: "b.pdf".into(),
            url: "https://other.example/b.pdf".into(),
            ..Default::default()
        });
        snap.findings.push(test_finding(
            1,
            "www.contoso.example",
            Some("https://www.contoso.example/live"),
            "Live",
            "{{s:UltraSecret#2026}}",
        ));
        let mut fp = test_finding(
            2,
            "www.contoso.example",
            Some("https://www.contoso.example/false-positive"),
            "Noise",
            "",
        );
        fp.status = foca_core::FindingStatus::FalsePositive;
        snap.findings.push(fp);
        let mut fixed = test_finding(
            3,
            "www.contoso.example",
            Some("https://www.contoso.example/fixed"),
            "Fixed",
            "",
        );
        fixed.status = foca_core::FindingStatus::Fixed;
        snap.findings.push(fixed);
        snap.findings.push(test_finding(
            4,
            "other.example",
            Some("https://other.example/oos"),
            "Elsewhere",
            "",
        ));
        snap
    }

    fn zip_names(bytes: Vec<u8>) -> Vec<String> {
        let mut ar = zip::ZipArchive::new(Cursor::new(bytes)).unwrap();
        (0..ar.len())
            .map(|i| ar.by_index(i).unwrap().name().unwrap().to_string())
            .collect()
    }

    #[test]
    fn all_export_accepts_short_kind_aliases_and_honours_evidence_off() {
        let snap = scoped_snapshot();
        let o = ExportOptions::from_ui(&json!({
            "columns": ["findings", "docs", "log"],
            "evidence": false
        }));
        let a = export(&snap, ExportKind::All, ExportFormat::Csv, &o);
        let names = zip_names(a.bytes.clone());
        assert!(names.iter().any(|n| n.contains("documents")), "{names:?}");
        assert!(
            names.iter().any(|n| n.contains("requests-log")),
            "{names:?}"
        );
        assert!(!names.iter().any(|n| n.contains("secrets")), "{names:?}");
        let json = String::from_utf8(export(&snap, ExportKind::All, ExportFormat::Json, &o).bytes)
            .unwrap();
        assert!(!json.contains("UltraSecret#2026"));
        assert!(!json.contains("\"evidence\""));
        let with_ev = ExportOptions::from_ui(&json!({ "columns": ["findings"] }));
        let names = zip_names(export(&snap, ExportKind::All, ExportFormat::Csv, &with_ev).bytes);
        assert!(names.iter().any(|n| n.contains("secrets")), "{names:?}");
    }

    #[test]
    fn unknown_or_empty_columns_fall_back_to_visible_defaults() {
        let snap = scoped_snapshot();
        for cols in [json!([]), json!(["nope", "Название"])] {
            let o = ExportOptions::from_ui(&json!({ "columns": cols }));
            let csv =
                String::from_utf8(export(&snap, ExportKind::Findings, ExportFormat::Csv, &o).bytes)
                    .unwrap();
            let head = csv
                .trim_start_matches('\u{feff}')
                .lines()
                .next()
                .unwrap()
                .to_string();
            assert_eq!(
                head,
                default_columns(ExportKind::Findings).join(","),
                "{cols}"
            );
            assert!(!csv.contains("UltraSecret#2026"));
        }
        for kind in ALL_KINDS {
            for c in default_columns(kind) {
                assert!(columns(kind).contains(c), "{kind:?}: {c}");
            }
        }
    }

    #[test]
    fn userinfo_is_masked_with_masking_and_never_reaches_indicators() {
        let mut snap = scoped_snapshot();
        snap.findings[0].description =
            "Backup at https://admin:Pa55w0rd@www.contoso.example/db.zip".into();
        snap.findings[0].url = Some("https://admin:Pa55w0rd@www.contoso.example/db".into());
        let masked = ExportOptions::from_ui(&json!({ "mask": true, "columns": ["description"] }));
        let csv = String::from_utf8(
            export(&snap, ExportKind::Findings, ExportFormat::Csv, &masked).bytes,
        )
        .unwrap();
        assert!(
            !csv.contains("Pa55w0rd") && !csv.contains("admin:"),
            "{csv}"
        );
        assert!(csv.contains("@www.contoso.example/db.zip"));
        let plain = ExportOptions::from_ui(&json!({ "columns": ["description"] }));
        let csv =
            String::from_utf8(export(&snap, ExportKind::Findings, ExportFormat::Csv, &plain).bytes)
                .unwrap();
        assert!(csv.contains("admin:Pa55w0rd@"), "no masking by default");
        let stix =
            String::from_utf8(export(&snap, ExportKind::All, ExportFormat::Stix, &plain).bytes)
                .unwrap();
        assert!(!stix.contains("Pa55w0rd"));
        assert_eq!(
            crate::safe::replace_userinfo("see http://u:p@h.example/x and ftp://h2/", None),
            "see http://h.example/x and ftp://h2/"
        );
    }

    #[test]
    fn stix_keeps_only_live_in_scope_items_and_honours_ids() {
        let snap = scoped_snapshot();
        let stix = String::from_utf8(
            export(
                &snap,
                ExportKind::All,
                ExportFormat::Stix,
                &ExportOptions::default(),
            )
            .bytes,
        )
        .unwrap();
        assert!(stix.contains("https://www.contoso.example/live"));
        assert!(stix.contains("https://www.contoso.example/a.pdf"));
        for gone in ["false-positive", "/fixed", "other.example"] {
            assert!(!stix.contains(gone), "{gone} in STIX");
        }
        let o = ExportOptions {
            ids: Some(vec![4]),
            ..Default::default()
        };
        let sub =
            String::from_utf8(export(&snap, ExportKind::Findings, ExportFormat::Stix, &o).bytes)
                .unwrap();
        assert!(!sub.contains("https://www.contoso.example/live"));
        let sarif: Value = serde_json::from_slice(
            &export(&snap, ExportKind::Findings, ExportFormat::Sarif, &o).bytes,
        )
        .unwrap();
        let results = sarif["runs"][0]["results"].as_array().unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(
            results[0]["partialFingerprints"]["focaFindingId"],
            json!("4")
        );
    }

    #[test]
    fn target_lists_block_subdomains_and_need_a_scope() {
        let mut snap = scoped_snapshot();
        snap.scope.excl.push("vpn.contoso.example".into());
        snap.hosts.push(foca_core::api::Host {
            name: "vpn.contoso.example.".into(),
            scope: "excluded".into(),
            ..Default::default()
        });
        snap.docs.push(foca_core::api::Doc {
            id: 9,
            url: "https://a.vpn.contoso.example/x.pdf".into(),
            ..Default::default()
        });
        let nuclei = String::from_utf8(
            export(
                &snap,
                ExportKind::All,
                ExportFormat::Nuclei,
                &ExportOptions::default(),
            )
            .bytes,
        )
        .unwrap();
        assert!(!nuclei.contains("vpn.contoso.example"), "{nuclei}");
        assert!(nuclei.contains("https://www.contoso.example/a.pdf"));
        // No targets: only hosts the scan placed in scope, never every document host.
        snap.scope.targets.clear();
        snap.hosts.push(foca_core::api::Host {
            name: "www.contoso.example".into(),
            scope: "in_scope".into(),
            ..Default::default()
        });
        let nuclei = String::from_utf8(
            export(
                &snap,
                ExportKind::All,
                ExportFormat::Nuclei,
                &ExportOptions::default(),
            )
            .bytes,
        )
        .unwrap();
        assert!(nuclei.contains("https://www.contoso.example/a.pdf"));
        assert!(!nuclei.contains("other.example"), "{nuclei}");
    }

    #[test]
    fn graph_follows_the_kind_list_and_ids() {
        let mut snap = scoped_snapshot();
        snap.people.push(foca_core::api::Person {
            login: "i.petrov".into(),
            name: "Ivan Petrov".into(),
            ..Default::default()
        });
        let o = ExportOptions::from_ui(&json!({ "columns": ["findings"] }));
        let g = String::from_utf8(export(&snap, ExportKind::All, ExportFormat::Graphml, &o).bytes)
            .unwrap();
        assert!(!g.contains("Ivan Petrov"));
        assert!(g.contains("F-1 Live"));
        let o = ExportOptions {
            ids: Some(vec![1]),
            ..Default::default()
        };
        let g = String::from_utf8(
            export(&snap, ExportKind::Findings, ExportFormat::MaltegoCsv, &o).bytes,
        )
        .unwrap();
        assert!(g.contains("F-1 Live") && !g.contains("F-4"), "{g}");
    }

    #[test]
    fn email_dictionary_leaves_role_mailboxes_out() {
        let mut snap = Snapshot::default();
        for (addr, role) in [
            ("info@contoso.example", true),
            ("i.petrov@contoso.example", false),
        ] {
            snap.emails.push(foca_core::api::Email {
                addr: addr.into(),
                role,
                ..Default::default()
            });
        }
        snap.people.push(foca_core::api::Person {
            login: "info".into(),
            emails: vec![
                "INFO@contoso.example".into(),
                "o.ivanova@contoso.example".into(),
            ],
            ..Default::default()
        });
        let o = ExportOptions {
            dict: Some(DictKind::Emails),
            ..Default::default()
        };
        let txt =
            String::from_utf8(export(&snap, ExportKind::Emails, ExportFormat::Dict, &o).bytes)
                .unwrap();
        assert_eq!(txt, "i.petrov@contoso.example\no.ivanova@contoso.example\n");
    }
}
