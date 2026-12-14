//! Secret masking (`{{s:…}}` and `secrets[]` values) and PII redaction.

use foca_core::api::Snapshot;

use crate::i18n;
use crate::opts::{Lang, SecretMode};

const S0: &str = "{{s:";
const S1: &str = "}}";

/// Returns the secret values from evidence (`{{s:…}}`).
pub fn secrets_in(evidence: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = evidence;
    while let Some(i) = rest.find(S0) {
        let after = &rest[i + S0.len()..];
        match foca_core::api::find_secret_marker_end(after) {
            Some(j) => {
                out.push(foca_core::api::unescape_secret_marker(&after[..j]));
                rest = &after[j + S1.len()..];
            }
            None => break,
        }
    }
    out
}

/// Secret masker for one report or export. Every user string goes through
/// [`Redactor::text`]: `{{s:…}}` markers are replaced according to the mode, and in `hide`
/// and `partial` modes so is any occurrence of a known secret value (passwords, tokens,
/// connection strings).
#[derive(Debug, Clone)]
pub struct Redactor {
    mode: SecretMode,
    hidden: &'static str,
    /// Values for the global sweep (longest first).
    values: Vec<String>,
}

impl Redactor {
    pub fn new(snap: &Snapshot, mode: SecretMode, lang: Lang) -> Self {
        let mut values: Vec<String> = snap
            .secrets
            .iter()
            // Host addresses (`type: host`) stay in the infrastructure tables.
            .filter(|s| s.kind != "host")
            .map(|s| s.value.expose().to_string())
            .chain(
                snap.findings
                    .iter()
                    .filter(|f| f.category != "dns" && f.category != "web")
                    .flat_map(|f| secrets_in(&f.evidence))
                    .filter(|v| !looks_like_host(v)),
            )
            .filter(|v| v.chars().count() >= 4)
            .collect();
        values.sort_by(|a, b| b.len().cmp(&a.len()).then(a.cmp(b)));
        values.dedup();
        Redactor {
            mode,
            hidden: i18n::strings(lang).hidden,
            values,
        }
    }

    pub fn mode(&self) -> SecretMode {
        self.mode
    }

    /// Renders a secret value in the display mode (like `maskAs` in `ui/screens/reports.js`).
    pub fn mask(&self, v: &str) -> String {
        match self.mode {
            SecretMode::Full => v.to_string(),
            SecretMode::Hide => self.hidden.to_string(),
            SecretMode::Partial => {
                let c: Vec<char> = v.chars().collect();
                if c.len() > 6 {
                    let head: String = c[..2].iter().collect();
                    let tail: String = c[c.len() - 3..].iter().collect();
                    format!("{head}••••••{tail}")
                } else {
                    "••••••".into()
                }
            }
        }
    }

    /// Returns the text with markers and known secret values rendered according to the mode.
    pub fn text(&self, s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        let mut rest = s;
        while let Some(i) = rest.find(S0) {
            out.push_str(&rest[..i]);
            let after = &rest[i + S0.len()..];
            match foca_core::api::find_secret_marker_end(after) {
                Some(j) => {
                    let raw = foca_core::api::unescape_secret_marker(&after[..j]);
                    out.push_str(&self.mask(&raw));
                    rest = &after[j + S1.len()..];
                }
                None => {
                    // An unterminated marker: treat everything after it as secret.
                    out.push_str(&self.mask(&foca_core::api::unescape_secret_marker(after)));
                    rest = "";
                }
            }
        }
        out.push_str(rest);
        if self.mode == SecretMode::Full {
            return out;
        }
        // Credentials embedded in links (`https://user:pass@host/`) are secrets too.
        if out.contains("://") {
            let mark = match self.mode {
                SecretMode::Hide => self.hidden.to_string(),
                _ => "••••••".to_string(),
            };
            out = crate::safe::replace_userinfo(&out, Some(&mark));
        }
        for v in &self.values {
            if out.contains(v.as_str()) {
                out = out.replace(v.as_str(), &self.mask(v));
            }
        }
        out
    }
}

fn looks_like_host(v: &str) -> bool {
    let v = v.trim();
    !v.is_empty()
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'))
        && (v.chars().filter(|c| *c == '.').count() >= 2 || v.parse::<std::net::IpAddr>().is_ok())
}

/// PII redaction (the "redact PII" export option): `Olena Kovalenko → O. K*******`,
/// `o.kovalenko@x.ua → o.k***@x.ua`, logins → `o.k***`.
#[derive(Debug, Clone, Default)]
pub struct Pii {
    /// (original, replacement) pairs, longest first.
    map: Vec<(String, String)>,
}

/// Redacts a full name to initials with asterisks.
pub fn redact_name(name: &str) -> String {
    let parts: Vec<&str> = name.split_whitespace().collect();
    match parts.as_slice() {
        [] => String::new(),
        [one] => {
            let mut c = one.chars();
            let first = c.next().map(String::from).unwrap_or_default();
            format!("{first}{}", "*".repeat(c.count()))
        }
        [first, .., last] => {
            let f = first.chars().next().map(String::from).unwrap_or_default();
            let mut lc = last.chars();
            let l = lc.next().map(String::from).unwrap_or_default();
            format!("{f}. {l}{}", "*".repeat(lc.count()))
        }
    }
}

/// Redacts a login to its first 3 characters + `***` (the first character for short ones).
pub fn redact_login(login: &str) -> String {
    let c: Vec<char> = login.chars().collect();
    let keep = if c.len() > 4 { 3 } else { 1 };
    let head: String = c.iter().take(keep).collect();
    format!("{head}***")
}

/// Redacts an e-mail address: the local part is masked, the domain is kept.
pub fn redact_email(addr: &str) -> String {
    match addr.rsplit_once('@') {
        Some((local, domain)) => format!("{}@{domain}", redact_login(local)),
        None => redact_login(addr),
    }
}

impl Pii {
    pub fn new(snap: &Snapshot) -> Pii {
        let mut map: Vec<(String, String)> = Vec::new();
        let mut add = |from: &str, to: String| {
            let from = from.trim();
            if from.chars().count() >= 3 && !map.iter().any(|(f, _)| f == from) {
                map.push((from.to_string(), to));
            }
        };
        for p in &snap.people {
            for e in &p.emails {
                add(e, redact_email(e));
            }
            add(&p.name, redact_name(&p.name));
            for a in &p.aliases {
                if a.contains(char::is_whitespace) {
                    add(a, redact_name(a));
                } else {
                    add(a, redact_login(a));
                }
            }
            add(&p.login, redact_login(&p.login));
        }
        for e in &snap.emails {
            add(&e.addr, redact_email(&e.addr));
            if let Some(n) = &e.name {
                add(n, redact_name(n));
            }
            if let Some(l) = &e.login {
                add(l, redact_login(l));
            }
        }
        if !snap.scope.phone.is_empty() {
            add(&snap.scope.phone, "+** *** *** ** **".into());
        }
        if !snap.scope.contact.is_empty() {
            add(&snap.scope.contact, redact_name(&snap.scope.contact));
        }
        map.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then(a.0.cmp(&b.0)));
        Pii { map }
    }

    /// Redacts all known names, logins and addresses in the text at word boundaries.
    pub fn text(&self, s: &str) -> String {
        let mut out = s.to_string();
        for (from, to) in &self.map {
            out = replace_word(&out, from, to);
        }
        out
    }
}

/// Replaces occurrences of `from` (Unicode case-insensitively) not surrounded by letters or
/// digits (so `admin` does not touch `administrator`).
fn replace_word(s: &str, from: &str, to: &str) -> String {
    let from_lower = from.to_lowercase();
    if from_lower.is_empty() || s.is_empty() {
        return s.to_string();
    }
    let mut s_lower = String::with_capacity(s.len());
    let mut bounds: Vec<(usize, usize)> = Vec::with_capacity(s.len());
    for (orig_start, ch) in s.char_indices() {
        let orig_end = orig_start + ch.len_utf8();
        for lc in ch.to_lowercase() {
            let n = lc.len_utf8();
            s_lower.push(lc);
            for _ in 0..n {
                bounds.push((orig_start, orig_end));
            }
        }
    }
    if !s_lower.contains(&from_lower) {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    let mut last_orig = 0;
    while let Some(pos) = s_lower[i..].find(&from_lower) {
        let l_start = i + pos;
        let l_end = l_start + from_lower.len();
        let before_ok = s_lower[..l_start]
            .chars()
            .next_back()
            .is_none_or(|c| !c.is_alphanumeric());
        let after_ok = s_lower[l_end..]
            .chars()
            .next()
            .is_none_or(|c| !c.is_alphanumeric());
        let orig_start = bounds[l_start].0;
        let orig_end = bounds[l_end - 1].1;
        if orig_start >= last_orig {
            out.push_str(&s[last_orig..orig_start]);
            if before_ok && after_ok {
                out.push_str(to);
            } else {
                out.push_str(&s[orig_start..orig_end]);
            }
            last_orig = orig_end;
        }
        i = l_end;
    }
    out.push_str(&s[last_orig..]);
    out
}

/// Keys whose string values are codes, ids or dates, never personal text.
const CODE_KEYS: &[&str] = &[
    "id",
    "sha256",
    "sha1",
    "md5",
    "hash",
    "sev",
    "status",
    "category",
    "kind",
    "type",
    "fmt",
    "format",
    "lang",
    "rule",
    "module",
    "thumbnail",
    "tags",
    "created_at",
    "updated_at",
    "started_at",
    "finished_at",
    "at",
    "date",
    "ver",
    "cve",
    "mitre",
    "cpe",
    "host",
    "ip",
    "url",
    "ext",
    "slug",
    "plugin_of",
];

fn mask_values(v: &mut serde_json::Value, parent: &str, key: &str, f: &dyn Fn(&str) -> String) {
    let skip = CODE_KEYS.contains(&key)
        || (key == "name" && matches!(parent, "hosts" | "software" | "os" | "domains"));
    match v {
        serde_json::Value::String(s) if !skip => {
            let m = f(s);
            if m != *s {
                *s = m;
            }
        }
        serde_json::Value::Array(a) => a.iter_mut().for_each(|x| mask_values(x, key, key, f)),
        serde_json::Value::Object(o) => {
            o.iter_mut().for_each(|(k, x)| mask_values(x, parent, k, f))
        }
        _ => {}
    }
}

/// The "mask personal data and secrets" report and export option: a copy of the snapshot with
/// personal values (phones, IBAN, tax numbers, cards, passports) masked by
/// [`foca_analysis::pii::redact`] and names, logins and e-mail addresses redacted by [`Pii`]
/// in every text field. Secrets are masked by the [`Redactor`] in [`SecretMode::Partial`].
pub fn mask_snapshot(snap: &Snapshot) -> Snapshot {
    let pii = Pii::new(snap);
    let Ok(mut v) = serde_json::to_value(snap) else {
        return snap.clone();
    };
    mask_values(&mut v, "", "", &|s| {
        pii.text(&foca_analysis::pii::redact(s).0)
    });
    serde_json::from_value(v).unwrap_or_else(|_| {
        // Never fall back to the full values: blank every text field instead.
        let mut v = serde_json::to_value(snap).unwrap_or_default();
        mask_values(&mut v, "", "", &|_| String::new());
        serde_json::from_value(v).unwrap_or_default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use foca_core::api::{Person, Secret, SecretValue};

    fn snap() -> Snapshot {
        Snapshot {
            secrets: vec![
                Secret {
                    kind: "pass".into(),
                    value: SecretValue::new("Buh2023!"),
                    ..Default::default()
                },
                Secret {
                    kind: "host".into(),
                    value: SecretValue::new("10.10.1.5"),
                    ..Default::default()
                },
            ],
            people: vec![Person {
                login: "o.kovalenko".into(),
                name: "Олена Коваленко".into(),
                emails: vec!["o.kovalenko@contoso.example".into()],
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    #[test]
    fn secret_modes() {
        let s = snap();
        let h = Redactor::new(&s, SecretMode::Hide, Lang::Ru);
        assert_eq!(
            h.text("pwd: {{s:Buh2023!}}; again Buh2023!"),
            "pwd: [скрыто]; again [скрыто]"
        );
        assert_eq!(h.text("host 10.10.1.5"), "host 10.10.1.5");
        let p = Redactor::new(&s, SecretMode::Partial, Lang::En);
        assert_eq!(p.text("{{s:Buh2023!}}"), "Bu••••••23!");
        assert_eq!(p.text("{{s:abc}}"), "••••••");
        let f = Redactor::new(&s, SecretMode::Full, Lang::Uk);
        assert_eq!(f.text("x {{s:Buh2023!}}"), "x Buh2023!");
        assert_eq!(h.text("unterminated {{s:Buh2023"), "unterminated [скрыто]");
        assert_eq!(secrets_in("a {{s:1}} b {{s:22}}"), vec!["1", "22"]);

        let esc = foca_core::api::escape_secret_marker("p@ss}}word");
        let marked = format!("tok={{{{s:{esc}}}}} ok");
        assert_eq!(secrets_in(&marked), vec!["p@ss}}word"]);
        assert_eq!(h.text(&marked), "tok=[скрыто] ok");
        assert_eq!(f.text(&marked), "tok=p@ss}}word ok");
    }

    #[test]
    fn pii() {
        assert_eq!(redact_name("Олена Коваленко"), "О. К********");
        assert_eq!(
            redact_email("o.kovalenko@contoso.example"),
            "o.k***@contoso.example"
        );
        let p = Pii::new(&snap());
        let t = p.text(r"Автор: Олена Коваленко, C:\Users\o.kovalenko\Desktop, o.kovalenko@contoso.example, xo.kovalenkox");
        assert!(
            !t.contains("Коваленко")
                && !t.contains(r"\o.kovalenko\")
                && !t.contains("o.kovalenko@"),
            "{t}"
        );
        assert!(t.contains("xo.kovalenkox"));

        // Unicode case-insensitive replacement.
        let upper = p.text("АВТОР: ОЛЕНА КОВАЛЕНКО (O.KOVALENKO@CONTOSO.EXAMPLE)");
        assert!(
            !upper.contains("КОВАЛЕНКО") && !upper.contains("O.KOVALENKO@"),
            "{upper}"
        );
    }

    #[test]
    fn mask_snapshot_preserves_code_keys_and_masks_stix_visuals_log() {
        use foca_core::api::{Email, Finding, Host, Software};
        let mut s = snap();
        s.hosts.push(Host {
            name: "o.kovalenko.corp.example".into(),
            ip: "10.10.1.5".into(),
            ..Default::default()
        });
        s.software.push(Software {
            name: "Chrome".into(),
            ver: "143.0.7499".into(),
            ..Default::default()
        });
        s.emails.push(Email {
            addr: "o.kovalenko@contoso.example".into(),
            ..Default::default()
        });
        s.findings.push(Finding {
            id: 1,
            title: "Телефон +380501234567 ОЛЕНА КОВАЛЕНКО".into(),
            sev: foca_core::Severity::High,
            status: foca_core::FindingStatus::New,
            host: "o.kovalenko.corp.example".into(),
            category: "pii".into(),
            confidence: Default::default(),
            surface: foca_core::FindingSurface::Document,
            source: "doc".into(),
            module: "pii".into(),
            active: true,
            time: String::new(),
            first_scan: None,
            fixed_scan: None,
            tags: vec![],
            cve: vec![],
            cvss: None,
            mitre: String::new(),
            description: "Пароль {{s:Buh2023!}} и IBAN UA213223130000026007233566001".into(),
            recommendation: String::new(),
            evidence: "pwd={{s:Buh2023!}}".into(),
            request: String::new(),
            url: Some("https://o.kovalenko.corp.example/doc.pdf".into()),
            doc: None,
            notes: vec![],
            photos: vec![],
            rel: Default::default(),
            provenance: Default::default(),
        });

        // CODE_KEYS (url/host/ver) are preserved.
        let m = mask_snapshot(&s);
        assert_eq!(m.hosts[0].name, "o.kovalenko.corp.example");
        assert_eq!(m.software[0].ver, "143.0.7499");
        assert_eq!(
            m.findings[0].url.as_deref(),
            Some("https://o.kovalenko.corp.example/doc.pdf")
        );
        assert!(!m.findings[0].title.contains("КОВАЛЕНКО"));
        assert!(!m.findings[0].title.contains("380501234567"));

        // STIX never leaks raw PII (phone/IBAN) and drops masked ***@ emails.
        let stix_art = crate::export::export(
            &s,
            crate::ExportKind::All,
            crate::ExportFormat::Stix,
            &crate::ExportOptions::default(),
        );
        let stix_txt = String::from_utf8_lossy(&stix_art.bytes);
        assert!(!stix_txt.contains("380501234567"), "{stix_txt}");
        assert!(!stix_txt.contains("26007233566001"), "{stix_txt}");
        assert!(!stix_txt.contains("КОВАЛЕНКО"), "{stix_txt}");
        assert!(!stix_txt.contains("***@"), "{stix_txt}");

        // mask=true downgrades SecretMode::Full to Partial and masks Visuals + RequestLog.
        let log = vec![crate::data::RequestEntry {
            url: "https://corp.example/?user=o.kovalenko&tel=+380501234567".into(),
            host: "corp.example".into(),
            active: true,
            error: Some("Олена Коваленко".into()),
            ..Default::default()
        }];
        let mut vis = crate::Visuals::default();
        vis.graph.nodes.push(crate::svg::GraphNode {
            id: "n1".into(),
            label: "Олена Коваленко +380501234567".into(),
            kind: crate::svg::NodeKind::Person,
            critical: false,
        });
        let opts = crate::ReportOptions {
            mask: true,
            ..Default::default()
        };
        let rep = crate::build_report_with_visuals(
            &s,
            &log,
            &vis,
            &opts,
            time::OffsetDateTime::UNIX_EPOCH,
        );
        let html = String::from_utf8_lossy(&rep.bytes);
        assert!(!html.contains("Buh2023!"), "full secret leaked");
        assert!(
            !html.contains("380501234567"),
            "phone leaked in log/visuals"
        );
        assert!(!html.contains("Коваленко"), "name leaked in log/visuals");
        assert_eq!(rep.opts["secrets"], "partial");

        // RequestLog in export_with_log is masked when redact_pii = true.
        let exp = crate::export::export_with_log(
            &s,
            &log,
            crate::ExportKind::Log,
            crate::ExportFormat::Csv,
            &crate::ExportOptions {
                redact_pii: true,
                ..Default::default()
            },
        );
        let csv = String::from_utf8_lossy(&exp.bytes);
        assert!(
            !csv.contains("Коваленко") && !csv.contains("380501234567"),
            "{csv}"
        );
    }
}
