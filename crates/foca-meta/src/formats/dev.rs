//! Developer artefacts in JSON: JavaScript source maps (`.map`) and Jupyter notebooks
//! (`.ipynb`). Source maps list original source files, often with absolute build paths that
//! name the developer; notebooks keep kernel/language versions and cell outputs with local
//! paths, user names and e-mail addresses in tracebacks.

use foca_core::{DocFormat, Metadata, PersonRole};
use serde_json::Value;

use crate::util::{clean_str, truncate};
use crate::MetaError;

const MAX_SOURCES: usize = 5000;
const MAX_TEXT: usize = 4 << 20;

/// Strips the `)]}'` anti-XSSI prefix some servers put before source maps.
fn json_body(b: &[u8]) -> &[u8] {
    let b = b.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(b);
    if b.starts_with(b")]}'") {
        let nl = b.iter().position(|&c| c == b'\n').unwrap_or(b.len());
        &b[nl.min(b.len())..]
    } else {
        b
    }
}

pub(crate) fn looks_like_sourcemap(head: &str) -> bool {
    let t = head.trim_start_matches(")]}'").trim_start();
    t.starts_with('{') && t.contains("\"mappings\"") && t.contains("\"sources\"")
}

pub(crate) fn looks_like_notebook(head: &str) -> bool {
    let t = head.trim_start();
    t.starts_with('{') && t.contains("\"cells\"") && t.contains("\"nbformat")
        || (t.starts_with('{') && t.contains("\"nbformat\"") && t.contains("\"metadata\""))
}

fn parse(b: &[u8], what: &'static str) -> Result<Value, MetaError> {
    serde_json::from_slice(json_body(b)).map_err(|e| MetaError::malformed(what, e))
}

pub fn extract_sourcemap(b: &[u8]) -> Result<Metadata, MetaError> {
    let v = parse(b, "source map")?;
    let mut meta = Metadata::new(DocFormat::SourceMap);
    if let Some(f) = v.get("file").and_then(Value::as_str).and_then(clean_str) {
        meta.title = Some(truncate(&f, 512));
    }
    let root = v
        .get("sourceRoot")
        .and_then(Value::as_str)
        .and_then(clean_str);
    if let Some(r) = &root {
        meta.fields
            .insert("sourcemap:sourceRoot".into(), truncate(r, 1024));
        add_source_path(&mut meta, r);
    }
    let sources: Vec<String> = v
        .get("sources")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .take(MAX_SOURCES)
                .filter_map(|s| s.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let mut packages: Vec<String> = Vec::new();
    for s in &sources {
        add_source_path(&mut meta, s);
        if let Some(p) = npm_package(s) {
            if !packages.contains(&p) && packages.len() < 200 {
                packages.push(p);
            }
        }
        if let Some(rest) = s.strip_prefix("webpack://") {
            let ns = rest.trim_start_matches('/').split('/').next().unwrap_or("");
            if !ns.is_empty() && ns != "." && !ns.starts_with('(') {
                meta.fields
                    .entry("sourcemap:webpack_namespace".into())
                    .or_insert_with(|| truncate(ns, 128));
            }
            Metadata::add_unique(&mut meta.software, "webpack");
        } else if s.contains("/@vite/") || s.starts_with("vite/") {
            Metadata::add_unique(&mut meta.software, "Vite");
        }
    }
    meta.stats.insert("sources".into(), sources.len() as u64);
    if !packages.is_empty() {
        meta.stats
            .insert("npm_packages".into(), packages.len() as u64);
        meta.fields
            .insert("sourcemap:packages".into(), packages.join(", "));
    }
    let content = v
        .get("sourcesContent")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter(|x| x.is_string()).count())
        .unwrap_or(0);
    if content > 0 {
        meta.stats.insert("sources_content".into(), content as u64);
        meta.fields.insert(
            "sourcemap:sourcesContent".into(),
            format!("{content} embedded source files"),
        );
    }
    Ok(meta)
}

/// Source text embedded in the map, for secret scanning.
pub fn sourcemap_text(b: &[u8]) -> Result<String, MetaError> {
    let v = parse(b, "source map")?;
    let mut out = String::new();
    for s in v
        .get("sourcesContent")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(s) = s.as_str() {
            if out.len() + s.len() > MAX_TEXT {
                break;
            }
            out.push_str(s);
            out.push('\n');
        }
    }
    Ok(out)
}

/// Adds the absolute path behind a source entry (`file:///home/u/x`, `webpack:///C:/Users/..`).
fn add_source_path(meta: &mut Metadata, s: &str) {
    let mut p = s;
    for pre in ["webpack://", "file://"] {
        if let Some(r) = p.strip_prefix(pre) {
            p = r;
        }
    }
    let p = p.trim_start_matches('/');
    let cand = if p.len() > 2 && p.as_bytes()[1] == b':' {
        p.replace('/', "\\")
    } else {
        format!("/{p}")
    };
    let raw = if s.starts_with('/') || s.starts_with("\\\\") || s.get(1..2) == Some(":") {
        s.to_string()
    } else {
        cand
    };
    let lower = raw.to_ascii_lowercase();
    if lower.contains("/users/")
        || lower.contains("\\users\\")
        || lower.starts_with("/home/")
        || lower.starts_with("\\\\")
        || lower.contains("/builds/")
        || lower.starts_with("/var/")
        || lower.starts_with("/opt/")
        || lower.starts_with("/srv/")
    {
        crate::paths::add_path(meta, &raw, "sourcemap:sources");
    }
}

/// `webpack:///./node_modules/@scope/pkg/x.js` -> `@scope/pkg`.
fn npm_package(s: &str) -> Option<String> {
    let i = s.rfind("node_modules/")? + "node_modules/".len();
    let rest = &s[i..];
    let mut parts = rest.split('/');
    let first = parts.next()?;
    let name = if first.starts_with('@') {
        format!("{first}/{}", parts.next()?)
    } else {
        first.to_string()
    };
    (!name.is_empty() && name.len() < 128).then_some(name)
}

pub fn extract_notebook(b: &[u8]) -> Result<Metadata, MetaError> {
    let v = parse(b, "ipynb")?;
    let mut meta = Metadata::new(DocFormat::Ipynb);
    let md = v.get("metadata").cloned().unwrap_or(Value::Null);
    let s = |p: &[&str]| -> Option<String> {
        let mut cur = &md;
        for k in p {
            cur = cur.get(*k)?;
        }
        cur.as_str().and_then(clean_str).map(|x| truncate(&x, 256))
    };
    if let Some(k) = s(&["kernelspec", "display_name"]) {
        meta.fields.insert("ipynb:kernel".into(), k.clone());
        meta.application = Some(k);
    }
    if let Some(k) = s(&["kernelspec", "name"]) {
        meta.fields.insert("ipynb:kernel_name".into(), k);
    }
    if let (Some(l), ver) = (
        s(&["language_info", "name"]),
        s(&["language_info", "version"]),
    ) {
        let sw = match &ver {
            Some(v) => format!("{l} {v}"),
            None => l.clone(),
        };
        Metadata::add_unique(&mut meta.software, &sw);
        meta.fields.insert("ipynb:language".into(), sw);
    }
    if md.get("colab").is_some() {
        Metadata::add_unique(&mut meta.software, "Google Colab");
    }
    if let Some(t) = s(&["title"]) {
        meta.title = Some(t);
    }
    if let Some(a) = md.get("authors").and_then(Value::as_array) {
        for a in a.iter().take(20) {
            if let Some(n) = a.get("name").and_then(Value::as_str) {
                meta.add_person(n, PersonRole::Author, "ipynb:metadata.authors");
            }
        }
    }
    if let (Some(maj), Some(min)) = (
        v.get("nbformat").and_then(Value::as_u64),
        v.get("nbformat_minor").and_then(Value::as_u64),
    ) {
        meta.fields
            .insert("ipynb:nbformat".into(), format!("{maj}.{min}"));
    }
    let cells = v
        .get("cells")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    meta.stats.insert("cells".into(), cells.len() as u64);
    let mut times: Vec<String> = Vec::new();
    let mut outputs = 0u64;
    let mut budget = MAX_TEXT;
    for c in cells.iter().take(10_000) {
        if let Some(t) = c
            .pointer("/metadata/execution/iopub.execute_input")
            .and_then(Value::as_str)
        {
            if times.len() < 10_000 {
                times.push(truncate(t, 64));
            }
        }
        let src = join_text(c.get("source"));
        scan_text(&mut meta, &src, "ipynb:source", &mut budget);
        for o in c
            .get("outputs")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .take(200)
        {
            outputs += 1;
            let mut t = join_text(o.get("text"));
            t.push_str(&join_text(o.get("traceback")));
            t.push_str(&join_text(o.pointer("/data/text~1plain")));
            scan_text(&mut meta, &strip_ansi(&t), "ipynb:output", &mut budget);
        }
    }
    meta.stats.insert("outputs".into(), outputs);
    times.sort();
    meta.created = times.first().cloned();
    meta.modified = times.last().cloned();
    Ok(meta)
}

/// Cell sources and outputs, for secret scanning.
pub fn notebook_text(b: &[u8]) -> Result<String, MetaError> {
    let v = parse(b, "ipynb")?;
    let mut out = String::new();
    for c in v
        .get("cells")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let t = join_text(c.get("source"));
        if out.len() + t.len() > MAX_TEXT {
            break;
        }
        out.push_str(&t);
        out.push('\n');
    }
    Ok(out)
}

fn join_text(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(a)) => {
            let mut out = String::new();
            for x in a.iter().take(10_000) {
                if let Some(s) = x.as_str() {
                    out.push_str(s);
                    if !s.ends_with('\n') {
                        out.push('\n');
                    }
                }
            }
            out
        }
        _ => String::new(),
    }
}

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\u{1b}' {
            if it.peek() == Some(&'[') {
                it.next();
                for d in it.by_ref() {
                    if d.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
            continue;
        }
        out.push(c);
    }
    out
}

fn scan_text(meta: &mut Metadata, t: &str, source: &str, budget: &mut usize) {
    if t.is_empty() || *budget == 0 {
        return;
    }
    let t = &t[..crate::util::floor_char_boundary(t, t.len().min(*budget))];
    *budget -= t.len();
    for p in crate::paths::find_paths(t).into_iter().take(200) {
        crate::paths::add_path(meta, &p, source);
    }
    for e in crate::paths::find_emails(t).into_iter().take(100) {
        Metadata::add_unique(&mut meta.emails, &e);
    }
}

// ------------------------------------------------------------------ HAR (HTTP Archive)

pub(crate) fn looks_like_har(head: &str) -> bool {
    let t = head.trim_start_matches('\u{feff}').trim_start();
    t.starts_with('{')
        && t.contains("\"log\"")
        && (t.contains("\"entries\"") || t.contains("\"creator\""))
}

const MAX_HAR_BYTES: usize = 16 << 20;

/// Extracts metadata from an HTTP Archive (`.har`) JSON capture.
pub fn extract_har(b: &[u8]) -> Result<Metadata, MetaError> {
    if b.len() > MAX_HAR_BYTES {
        return Err(MetaError::TooLarge {
            size: b.len() as u64,
            limit: MAX_HAR_BYTES as u64,
        });
    }
    let root = parse(b, "har")?;
    let log = root
        .get("log")
        .and_then(Value::as_object)
        .ok_or_else(|| MetaError::malformed("har", "нет объекта log"))?;
    let mut meta = Metadata::new(DocFormat::Har);
    if let Some(v) = log
        .get("version")
        .and_then(Value::as_str)
        .and_then(clean_str)
    {
        meta.fields.insert("har:version".into(), truncate(&v, 32));
    }
    for (key, is_app) in [("creator", true), ("browser", false)] {
        if let Some(obj) = log.get(key).and_then(Value::as_object) {
            let name = obj.get("name").and_then(Value::as_str).and_then(clean_str);
            let ver = obj
                .get("version")
                .and_then(Value::as_str)
                .and_then(clean_str);
            if let Some(n) = name {
                let full = match ver {
                    Some(v) => format!("{n} {v}"),
                    None => n,
                };
                let full = truncate(&full, 256);
                Metadata::add_unique(&mut meta.software, &full);
                if is_app {
                    meta.application.get_or_insert(full);
                }
            }
        }
    }
    let entries = log
        .get("entries")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    meta.stats.insert("entries".into(), entries.len() as u64);
    let mut times: Vec<String> = Vec::new();
    let mut auth_headers = 0u64;
    for e in entries.iter().take(5000) {
        if let Some(ts) = e.get("startedDateTime").and_then(Value::as_str) {
            if times.len() < 5000 {
                times.push(truncate(ts, 64));
            }
        }
        if let Some(url) = e.pointer("/request/url").and_then(Value::as_str) {
            if meta.links.len() < 500 {
                Metadata::add_unique(&mut meta.links, &truncate(url, 2048));
            }
            if let Some(auth) = url
                .split("://")
                .nth(1)
                .and_then(|r| r.split(['/', '?', '#']).next())
            {
                let host_port = auth.rsplit('@').next().unwrap_or(auth);
                let host = host_port.split(':').next().unwrap_or(host_port);
                if host.contains('.') && meta.servers.len() < 200 {
                    meta.add_server(host, "har:request");
                }
            }
        }
        if let Some(hdrs) = e.pointer("/request/headers").and_then(Value::as_array) {
            for h in hdrs.iter().take(128) {
                if let Some(n) = h.get("name").and_then(Value::as_str) {
                    if n.eq_ignore_ascii_case("authorization")
                        || n.eq_ignore_ascii_case("cookie")
                        || n.eq_ignore_ascii_case("x-api-key")
                    {
                        auth_headers += 1;
                    }
                }
            }
        }
    }
    if auth_headers > 0 {
        meta.stats.insert("auth_headers".into(), auth_headers);
        meta.warnings.push(format!(
            "HAR содержит {auth_headers} заголовков авторизации/Cookie"
        ));
    }
    times.sort();
    meta.created = times.first().cloned();
    meta.modified = times.last().cloned();
    Ok(meta)
}

/// Text from HAR request URLs and headers (for secret scanning).
pub fn har_text(b: &[u8]) -> Result<String, MetaError> {
    if b.len() > MAX_HAR_BYTES {
        return Err(MetaError::TooLarge {
            size: b.len() as u64,
            limit: MAX_HAR_BYTES as u64,
        });
    }
    let root = parse(b, "har")?;
    let mut out = String::new();
    for e in root
        .pointer("/log/entries")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .take(5000)
    {
        if out.len() >= MAX_TEXT {
            break;
        }
        if let Some(u) = e.pointer("/request/url").and_then(Value::as_str) {
            out.push_str(u);
            out.push('\n');
        }
        for h in e
            .pointer("/request/headers")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .take(64)
        {
            if let (Some(n), Some(v)) = (
                h.get("name").and_then(Value::as_str),
                h.get("value").and_then(Value::as_str),
            ) {
                if out.len() + n.len() + v.len() + 4 > MAX_TEXT {
                    break;
                }
                out.push_str(n);
                out.push_str(": ");
                out.push_str(v);
                out.push('\n');
            }
        }
    }
    Ok(out)
}

// ------------------------------------------------------------------ SQLite 3

pub(crate) const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";

pub(crate) fn is_sqlite(b: &[u8]) -> bool {
    b.len() >= 100 && b.starts_with(SQLITE_MAGIC)
}

/// Extracts header metadata and table names from a SQLite 3 database file.
pub fn extract_sqlite(b: &[u8]) -> Result<Metadata, MetaError> {
    if !is_sqlite(b) {
        return Err(MetaError::malformed(
            "sqlite",
            "нет заголовка SQLite format 3",
        ));
    }
    let mut meta = Metadata::new(DocFormat::Sqlite);
    let raw_ps = u16::from_be_bytes([b[16], b[17]]);
    let page_size: u64 = if raw_ps == 1 {
        65536
    } else {
        u64::from(raw_ps)
    };
    meta.stats.insert("page_size".into(), page_size);
    let pages = u32::from_be_bytes([b[28], b[29], b[30], b[31]]);
    if pages > 0 {
        meta.stats.insert("pages".into(), u64::from(pages));
    }
    let enc = match u32::from_be_bytes([b[56], b[57], b[58], b[59]]) {
        1 => "UTF-8",
        2 => "UTF-16LE",
        3 => "UTF-16BE",
        _ => "",
    };
    if !enc.is_empty() {
        meta.fields.insert("sqlite:encoding".into(), enc.into());
    }
    let ver_num = u32::from_be_bytes([b[96], b[97], b[98], b[99]]);
    if ver_num >= 3_000_000 {
        let maj = ver_num / 1_000_000;
        let min = (ver_num / 1_000) % 1_000;
        let pat = ver_num % 1_000;
        let sw = format!("SQLite {maj}.{min}.{pat}");
        meta.application = Some(sw.clone());
        Metadata::add_unique(&mut meta.software, &sw);
    }
    // Scan the first 256 KiB for `CREATE TABLE <name>` declarations in sqlite_master (case-insensitive).
    let head = String::from_utf8_lossy(&b[..b.len().min(256 * 1024)]);
    let head_low = head.to_ascii_lowercase();
    let mut tables: Vec<String> = Vec::new();
    let mut offset = 0usize;
    while tables.len() < 128 && offset < head_low.len() {
        let Some(pos) = head_low[offset..].find("create table") else {
            break;
        };
        offset += pos + 12;
        let rest_orig = head[offset..].trim_start();
        let rest_low = head_low[offset..].trim_start();
        let trimmed = if rest_low.starts_with("if not exists") {
            rest_orig[13..].trim_start()
        } else {
            rest_orig
        };
        let name: String = trimmed
            .trim_start_matches(['"', '`', '[', '\''])
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
            .collect();
        if !name.is_empty() && !tables.contains(&name) {
            tables.push(name);
        }
    }
    if !tables.is_empty() {
        meta.stats.insert("tables".into(), tables.len() as u64);
        meta.fields
            .insert("sqlite:tables".into(), truncate(&tables.join(", "), 2048));
    }
    Ok(meta)
}

// ------------------------------------------------------------------ MS Access (.mdb / .accdb)

const ACCESS_JET_MAGIC: &[u8; 20] = b"\x00\x01\x00\x00Standard Jet DB\x00";
const ACCESS_ACE_MAGIC: &[u8; 20] = b"\x00\x01\x00\x00Standard ACE DB\x00";
/// Maximum bytes scanned for table names and paths in an Access database.
const MAX_ACCESS_SCAN: usize = 512 * 1024;
/// Jet 3.x / 4.x XOR mask for the database password field at offset `0x42`.
const JET3_XOR_MASK: [u8; 14] = [
    0x86, 0xFB, 0xEC, 0x37, 0x5D, 0x44, 0x9C, 0xFA, 0xC6, 0x5E, 0x28, 0xE6, 0x13, 0xB6,
];

pub(crate) fn is_access(b: &[u8]) -> bool {
    b.len() >= 24 && (b.starts_with(ACCESS_JET_MAGIC) || b.starts_with(ACCESS_ACE_MAGIC))
}

/// Pure-Rust metadata parser for Microsoft Access Jet (`.mdb`) and ACE (`.accdb`) files.
pub fn extract_access(b: &[u8]) -> Result<Metadata, MetaError> {
    if !is_access(b) {
        return Err(MetaError::malformed("access", "нет заголовка Jet/ACE"));
    }
    let mut meta = Metadata::new(DocFormat::Access);
    let is_ace = b.starts_with(ACCESS_ACE_MAGIC);
    let ver_byte = b[20];
    let (engine, sw, page_size): (&str, &str, u32) = match (is_ace, ver_byte) {
        (false, 0x00) => ("Jet 3.x", "Microsoft Access 97 (Jet 3.x)", 2048),
        (false, 0x01) => ("Jet 4.0", "Microsoft Access 2000-2003 (Jet 4.0)", 4096),
        (true, 0x02) => ("ACE 12", "Microsoft Access 2007 (ACE 12)", 4096),
        (true, 0x03) => ("ACE 14", "Microsoft Access 2010 (ACE 14)", 4096),
        (true, 0x04) => ("ACE 15", "Microsoft Access 2013 (ACE 15)", 4096),
        (true, 0x05) => ("ACE 16", "Microsoft Access 2016+ (ACE 16)", 4096),
        (true, _) => ("ACE", "Microsoft Access (ACE)", 4096),
        (false, _) => ("Jet", "Microsoft Access (Jet)", 4096),
    };
    meta.fields.insert("access:engine".into(), engine.into());
    meta.stats.insert("page_size".into(), u64::from(page_size));
    meta.application = Some(sw.into());
    Metadata::add_unique(&mut meta.software, sw);
    meta.os = Some("Microsoft Windows".into());

    // Code page at 0x3C (u16 LE) on Jet 3/4.
    if b.len() >= 0x3E {
        let cp = u16::from_le_bytes([b[0x3C], b[0x3D]]);
        if matches!(
            cp,
            850 | 852 | 866 | 932 | 936 | 949 | 950 | 1250..=1258 | 65001
        ) {
            let label = crate::formats::office::office_info::codepage_name(cp)
                .map_or_else(|| cp.to_string(), |n| format!("{cp} ({n})"));
            meta.fields.insert("access:codepage".into(), label);
        }
    }

    // Password / encryption check.
    if !is_ace && b.len() >= 0x42 + JET3_XOR_MASK.len() {
        let slice = &b[0x42..0x42 + JET3_XOR_MASK.len()];
        let all_zero = slice.iter().all(|&x| x == 0);
        let matches_mask = slice == JET3_XOR_MASK;
        if !all_zero && !matches_mask {
            let unmasked: Vec<u8> = slice
                .iter()
                .zip(JET3_XOR_MASK.iter())
                .map(|(a, m)| a ^ m)
                .collect();
            if unmasked
                .iter()
                .take(4)
                .any(|&c| c.is_ascii_graphic() && c != 0)
            {
                meta.encrypted = true;
                meta.fields.insert("access:encrypted".into(), "true".into());
            }
        }
    } else if is_ace && b.len() >= 0x2F0 {
        // ACE encrypted databases carry a non-zero crypto info header flag / salt block around 0x298..0x2B0.
        let crypto_hdr = &b[0x298..0x2A8];
        if crypto_hdr.iter().any(|&x| x != 0)
            && b[..b.len().min(4096)]
                .windows(22)
                .any(|w| w.eq_ignore_ascii_case(b"Microsoft Enhanced RSA") || w == b"AES")
        {
            meta.encrypted = true;
            meta.fields.insert("access:encrypted".into(), "true".into());
        }
    }

    // Bounded scan of the first 512 KiB for catalog table names and embedded file/UNC paths.
    let scan = &b[..b.len().min(MAX_ACCESS_SCAN)];
    let mut tables: Vec<String> = Vec::new();
    let push_table = |tables: &mut Vec<String>, s: &str| {
        if tables.len() >= 128 || s.len() < 3 || s.len() > 64 {
            return;
        }
        if s.starts_with("MSys")
            || s.starts_with("USys")
            || s.starts_with("f_")
            || s.starts_with("~TMP")
            || matches!(
                s,
                "Tables"
                    | "Forms"
                    | "Reports"
                    | "Modules"
                    | "Scripts"
                    | "Relationships"
                    | "Databases"
            )
        {
            return;
        }
        if s.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
            && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            && !tables.iter().any(|t| t == s)
        {
            tables.push(s.to_string());
        }
    };

    // Scan UTF-16LE identifiers (Jet 4 / ACE store MSysObjects names in UTF-16LE) and paths.
    let mut i = 0usize;
    while i + 6 <= scan.len() {
        if scan[i].is_ascii_graphic() && scan[i + 1] == 0 {
            let mut s = String::new();
            let mut j = i;
            while j + 1 < scan.len()
                && scan[j + 1] == 0
                && (0x20..=0x7E).contains(&scan[j])
                && s.len() < 256
            {
                s.push(scan[j] as char);
                j += 2;
            }
            if s.len() >= 4 {
                if s.starts_with("\\\\")
                    || (s.len() >= 4 && s.as_bytes()[1] == b':' && s.as_bytes()[2] == b'\\')
                {
                    crate::paths::add_path(&mut meta, &s, "access:catalog");
                } else if s.starts_with("tbl") || s.starts_with("TBL") || s.contains('_') {
                    push_table(&mut tables, &s);
                }
            }
            i = j + 2;
        } else {
            i += 1;
        }
    }
    if !tables.is_empty() {
        meta.stats.insert("tables".into(), tables.len() as u64);
        meta.fields
            .insert("access:tables".into(), truncate(&tables.join(", "), 2048));
    }
    Ok(meta)
}

// ------------------------------------------------------------------ BitTorrent (.torrent)

pub(crate) fn is_torrent(b: &[u8]) -> bool {
    if b.len() < 16 || b[0] != b'd' {
        return false;
    }
    let head = &b[..b.len().min(512)];
    head.windows(10).any(|w| w == b"8:announce") || head.windows(6).any(|w| w == b"4:info")
}

#[derive(Debug)]
enum BVal<'a> {
    Int(i64),
    Bytes(&'a [u8]),
    List(Vec<BVal<'a>>),
    Dict(Vec<(&'a [u8], BVal<'a>)>),
}

fn parse_bencode<'a>(
    b: &'a [u8],
    pos: &mut usize,
    depth: usize,
    nodes: &mut usize,
) -> Option<BVal<'a>> {
    if depth > 12 || *nodes > 20_000 || *pos >= b.len() {
        return None;
    }
    *nodes += 1;
    match b[*pos] {
        b'i' => {
            *pos += 1;
            let end = b[*pos..].iter().position(|&c| c == b'e')? + *pos;
            let n = std::str::from_utf8(&b[*pos..end])
                .ok()?
                .parse::<i64>()
                .ok()?;
            *pos = end + 1;
            Some(BVal::Int(n))
        }
        b'l' => {
            *pos += 1;
            let mut v = Vec::new();
            while *pos < b.len() && b[*pos] != b'e' {
                v.push(parse_bencode(b, pos, depth + 1, nodes)?);
            }
            if *pos >= b.len() {
                return None;
            }
            *pos += 1;
            Some(BVal::List(v))
        }
        b'd' => {
            *pos += 1;
            let mut v = Vec::new();
            while *pos < b.len() && b[*pos] != b'e' {
                let BVal::Bytes(k) = parse_bencode(b, pos, depth + 1, nodes)? else {
                    return None;
                };
                let val = parse_bencode(b, pos, depth + 1, nodes)?;
                v.push((k, val));
            }
            if *pos >= b.len() {
                return None;
            }
            *pos += 1;
            Some(BVal::Dict(v))
        }
        b'0'..=b'9' => {
            let colon = b[*pos..].iter().position(|&c| c == b':')? + *pos;
            let len: usize = std::str::from_utf8(&b[*pos..colon]).ok()?.parse().ok()?;
            let start = colon + 1;
            let end = start.checked_add(len)?;
            if end > b.len() {
                return None;
            }
            *pos = end;
            Some(BVal::Bytes(&b[start..end]))
        }
        _ => None,
    }
}

/// Extracts metadata from a BitTorrent (`.torrent`) bencoded file.
pub fn extract_torrent(b: &[u8]) -> Result<Metadata, MetaError> {
    if !is_torrent(b) {
        return Err(MetaError::malformed("torrent", "неверный формат bencode"));
    }
    let mut pos = 0;
    let mut nodes = 0;
    let BVal::Dict(root) = parse_bencode(b, &mut pos, 0, &mut nodes)
        .ok_or_else(|| MetaError::malformed("torrent", "повреждённый bencode"))?
    else {
        return Err(MetaError::malformed("torrent", "корень не словарь"));
    };
    let get_str = |d: &[(&[u8], BVal)], k: &[u8]| -> Option<String> {
        d.iter()
            .find(|(dk, _)| *dk == k)
            .and_then(|(_, v)| match v {
                BVal::Bytes(bs) => clean_str(&String::from_utf8_lossy(bs)),
                _ => None,
            })
    };
    let mut meta = Metadata::new(DocFormat::Torrent);
    if let Some(cb) = get_str(&root, b"created by") {
        let cb = truncate(&cb, 256);
        meta.application = Some(cb.clone());
        Metadata::add_unique(&mut meta.software, &cb);
    }
    if let Some(cm) = get_str(&root, b"comment") {
        meta.description = Some(truncate(&cm, 2048));
    }
    if let Some((_, BVal::Int(ts))) = root.iter().find(|(k, _)| *k == b"creation date") {
        if let Some(iso) = crate::util::unix_to_iso(*ts) {
            meta.created = Some(iso);
        }
    }
    if let Some(ann) = get_str(&root, b"announce") {
        Metadata::add_unique(&mut meta.links, &truncate(&ann, 2048));
        if let Some(host) = ann
            .split("://")
            .nth(1)
            .and_then(|r| r.split(['/', ':', '?']).next())
        {
            if host.contains('.') {
                meta.add_server(host, "torrent:announce");
            }
        }
    }
    if let Some((_, BVal::Dict(info))) = root.iter().find(|(k, _)| *k == b"info") {
        if let Some(name) = get_str(info, b"name") {
            meta.title = Some(truncate(&name, 512));
        }
        if let Some((_, BVal::List(files))) = info.iter().find(|(k, _)| *k == b"files") {
            meta.stats.insert("files".into(), files.len() as u64);
            for f in files.iter().take(500) {
                let BVal::Dict(fd) = f else { continue };
                let size = fd
                    .iter()
                    .find(|(k, _)| *k == b"length")
                    .and_then(|(_, v)| match v {
                        BVal::Int(n) if *n >= 0 => Some(*n as u64),
                        _ => None,
                    });
                if let Some((_, BVal::List(parts))) = fd.iter().find(|(k, _)| *k == b"path") {
                    let joined: Vec<String> = parts
                        .iter()
                        .filter_map(|p| match p {
                            BVal::Bytes(bs) => Some(String::from_utf8_lossy(bs).into_owned()),
                            _ => None,
                        })
                        .collect();
                    if !joined.is_empty() {
                        meta.attachments.push(foca_core::Attachment {
                            name: truncate(&joined.join("/"), 512),
                            size,
                            mime: None,
                        });
                    }
                }
            }
        }
    }
    Ok(meta)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Limits;

    #[test]
    fn har_sqlite_and_torrent_extract_metadata() {
        // HAR
        let har = br#"{"log":{"version":"1.2","creator":{"name":"WebInspector","version":"537.36"},"browser":{"name":"Chrome","version":"130.0"},"entries":[{"startedDateTime":"2025-02-01T10:00:00Z","request":{"url":"https://api.corp.example/v1/users","headers":[{"name":"Authorization","value":"Bearer tok123"}]}}]}}"#;
        let mh = crate::extract(har, None, &Limits::default()).unwrap();
        assert_eq!(mh.format, DocFormat::Har);
        assert_eq!(mh.application.as_deref(), Some("WebInspector 537.36"));
        assert!(mh.servers.iter().any(|s| s.name == "api.corp.example"));
        assert_eq!(mh.stats.get("auth_headers").copied(), Some(1));

        // SQLite 3
        let mut sq = vec![0u8; 256];
        sq[..16].copy_from_slice(SQLITE_MAGIC);
        sq[16..18].copy_from_slice(&4096u16.to_be_bytes());
        sq[56..60].copy_from_slice(&1u32.to_be_bytes());
        sq[96..100].copy_from_slice(&3_045_001u32.to_be_bytes());
        sq[120..153].copy_from_slice(b"CREATE TABLE users (id INT, name)");
        let ms = crate::extract(&sq, None, &Limits::default()).unwrap();
        assert_eq!(ms.format, DocFormat::Sqlite);
        assert_eq!(ms.application.as_deref(), Some("SQLite 3.45.1"));
        assert_eq!(
            ms.fields.get("sqlite:tables").map(String::as_str),
            Some("users")
        );

        // BitTorrent
        let tor = b"d8:announce31:http://tracker.corp.example/ann10:created by16:qBittorrent 4.6.13:creation datei1700000000e4:infod4:name10:backup.tar12:piece lengthi16384eee";
        let mt = crate::extract(tor, None, &Limits::default()).unwrap();
        assert_eq!(mt.format, DocFormat::Torrent);
        assert_eq!(mt.application.as_deref(), Some("qBittorrent 4.6."));
        assert_eq!(mt.title.as_deref(), Some("backup.tar"));
        assert!(mt.servers.iter().any(|s| s.name == "tracker.corp.example"));
    }

    #[test]
    fn har_strips_userinfo_and_enforces_size_limit() {
        let har = br#"{"log":{"version":"1.2","entries":[{"request":{"url":"https://alice:s3cr3t@db.internal.corp:8443/v1"}}]}}"#;
        let m = crate::extract(har, None, &Limits::default()).unwrap();
        assert!(
            m.servers.iter().any(|s| s.name == "db.internal.corp"),
            "expected stripped host, got {:?}",
            m.servers
        );
        assert!(!m.servers.iter().any(|s| s.name.contains("alice")));

        let huge = vec![b' '; MAX_HAR_BYTES + 1];
        assert!(matches!(
            extract_har(&huge),
            Err(MetaError::TooLarge { .. })
        ));
        assert!(matches!(har_text(&huge), Err(MetaError::TooLarge { .. })));
    }

    #[test]
    fn sqlite_create_table_is_case_insensitive() {
        let mut sq = vec![0u8; 256];
        sq[..16].copy_from_slice(SQLITE_MAGIC);
        sq[16..18].copy_from_slice(&4096u16.to_be_bytes());
        sq[56..60].copy_from_slice(&1u32.to_be_bytes());
        sq[96..100].copy_from_slice(&3_045_001u32.to_be_bytes());
        let ddl = b"create table if not exists audit_log (id int)";
        sq[120..120 + ddl.len()].copy_from_slice(ddl);
        let m = crate::extract(&sq, None, &Limits::default()).unwrap();
        assert_eq!(
            m.fields.get("sqlite:tables").map(String::as_str),
            Some("audit_log")
        );
    }

    #[test]
    fn access_mdb_and_accdb_extract_version_codepage_tables_and_paths() {
        // Jet 4.0 (.mdb) with cp1251, UTF-16LE table name and UNC path
        let mut mdb = vec![0u8; 4096];
        mdb[..20].copy_from_slice(ACCESS_JET_MAGIC);
        mdb[20] = 0x01; // Jet 4.0
        mdb[0x3C..0x3E].copy_from_slice(&1251u16.to_le_bytes());
        let tbl: Vec<u8> = "tbl_employees"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        mdb[256..256 + tbl.len()].copy_from_slice(&tbl);
        let unc: Vec<u8> = "\\\\filesrv\\finance\\payroll.mdb"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        mdb[512..512 + unc.len()].copy_from_slice(&unc);

        let m = crate::extract(&mdb, None, &Limits::default()).unwrap();
        assert_eq!(m.format, DocFormat::Access);
        assert_eq!(
            m.fields.get("access:engine").map(String::as_str),
            Some("Jet 4.0")
        );
        assert!(m
            .fields
            .get("access:codepage")
            .is_some_and(|v| v.starts_with("1251")));
        assert_eq!(
            m.fields.get("access:tables").map(String::as_str),
            Some("tbl_employees")
        );
        assert!(m.paths.iter().any(|p| p.path.contains("payroll.mdb")));
        assert!(!m.encrypted);

        // ACE 16 (.accdb)
        let mut accdb = vec![0u8; 4096];
        accdb[..20].copy_from_slice(ACCESS_ACE_MAGIC);
        accdb[20] = 0x05; // ACE 16
        let ma = crate::extract(&accdb, None, &Limits::default()).unwrap();
        assert_eq!(ma.format, DocFormat::Access);
        assert_eq!(
            ma.fields.get("access:engine").map(String::as_str),
            Some("ACE 16")
        );
        assert_eq!(
            ma.application.as_deref(),
            Some("Microsoft Access 2016+ (ACE 16)")
        );
    }

    #[test]
    fn npm_names() {
        assert_eq!(
            npm_package("webpack:///./node_modules/@scope/pkg/x.js").as_deref(),
            Some("@scope/pkg")
        );
        assert_eq!(
            npm_package("webpack:///node_modules/lodash/lodash.js").as_deref(),
            Some("lodash")
        );
        assert_eq!(npm_package("src/app.js"), None);
    }

    #[test]
    fn ansi() {
        assert_eq!(strip_ansi("\u{1b}[0;31mError\u{1b}[0m x"), "Error x");
    }
}
