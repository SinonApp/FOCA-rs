//! Public contact extraction from fetched site HTML and public JS bundles: `mailto:` and
//! `tel:` links, addresses written in the page text, Cloudflare `data-cfemail` (XOR), `[at]` /
//! `[dot]` obfuscation and JSON-LD `email` properties.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use regex::Regex;

use serde::{Deserialize, Serialize};

const MAX_EMAILS: usize = 64;
const MAX_PHONES: usize = 32;

const SKIP_LOCAL: &[&str] = &[
    "noreply",
    "no-reply",
    "donotreply",
    "do-not-reply",
    "mailer-daemon",
];
const SKIP_DOMAIN: &[&str] = &[
    "example.com",
    "example.org",
    "example.net",
    "wixpress.com",
    "sentry.io",
    "sentry-next.wixpress.com",
];
const SKIP_EXT: &[&str] = &[
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".css", ".js",
];

/// Public contact details extracted from site pages.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SiteContacts {
    pub emails: Vec<String>,
    pub phones: Vec<String>,
    /// How each address was found: `mailto`, `text`, `cfemail`, `obfuscated`, `jsonld`, `js`.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub sources: BTreeMap<String, Vec<String>>,
}

impl SiteContacts {
    /// Merges unique contacts from `other` up to the configured caps.
    pub fn merge(&mut self, other: Self) {
        let mut seen_e: BTreeSet<String> = self.emails.iter().cloned().collect();
        for e in other.emails {
            if self.emails.len() >= MAX_EMAILS {
                break;
            }
            if seen_e.insert(e.clone()) {
                self.emails.push(e);
            }
        }
        for (addr, srcs) in other.sources {
            if !seen_e.contains(&addr) {
                continue;
            }
            let mine = self.sources.entry(addr).or_default();
            for x in srcs {
                if !mine.contains(&x) {
                    mine.push(x);
                }
            }
        }
        let mut seen_p: BTreeSet<String> = self.phones.iter().cloned().collect();
        for p in other.phones {
            if self.phones.len() >= MAX_PHONES {
                break;
            }
            if seen_p.insert(p.clone()) {
                self.phones.push(p);
            }
        }
    }
}

impl SiteContacts {
    fn add_email(&mut self, addr: String, source: &str) {
        if !self.emails.contains(&addr) {
            if self.emails.len() >= MAX_EMAILS {
                return;
            }
            self.emails.push(addr.clone());
        }
        let v = self.sources.entry(addr).or_default();
        if !v.iter().any(|x| x == source) {
            v.push(source.to_string());
        }
    }
}

fn re_email() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(r"[A-Za-z0-9][A-Za-z0-9._%+\-]{0,63}@[A-Za-z0-9](?:[A-Za-z0-9\-]{0,62}\.)+[A-Za-z]{2,24}")
            .expect("email regex")
    })
}

fn re_obfuscated() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(
            r"(?i)([a-z0-9][a-z0-9._+\-]{0,63})\s*[\[\(\{]\s*(?:at|@|собака)\s*[\]\)\}]\s*([a-z0-9\-]+(?:\s*(?:[\[\(\{]\s*(?:dot|\.|точка)\s*[\]\)\}]|\.)\s*[a-z0-9\-]+)+)",
        )
        .expect("obfuscated email regex")
    })
}

fn re_dot() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(r"(?i)\s*[\[\(\{]\s*(?:dot|\.|точка)\s*[\]\)\}]\s*|\s*\.\s*").expect("dot regex")
    })
}

/// Decodes a Cloudflare e-mail protection value (`data-cfemail` or the hex after
/// `/cdn-cgi/l/email-protection#`): the first byte is the XOR key of the rest.
pub fn decode_cfemail(hex: &str) -> Option<String> {
    let hex = hex.trim();
    if hex.len() < 4 || !hex.len().is_multiple_of(2) || hex.len() > 600 {
        return None;
    }
    let bytes: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(hex.get(i..i + 2)?, 16).ok())
        .collect::<Option<Vec<u8>>>()?;
    let key = bytes[0];
    let out: Vec<u8> = bytes[1..].iter().map(|b| b ^ key).collect();
    String::from_utf8(out).ok()
}

/// Values of `data-cfemail="..."` and `email-protection#...` in the HTML.
fn cfemail_values(html: &str) -> Vec<String> {
    let mut out = Vec::new();
    for marker in ["data-cfemail=\"", "data-cfemail='", "email-protection#"] {
        let mut at = 0;
        while let Some(p) = html[at..].find(marker) {
            let s = at + p + marker.len();
            let len = html[s..]
                .find(|c: char| !c.is_ascii_hexdigit())
                .unwrap_or(html.len() - s);
            out.push(html[s..s + len].to_string());
            at = s + len;
        }
    }
    out
}

/// `email` properties of JSON-LD blocks (`<script type="application/ld+json">`).
fn jsonld_emails(html: &str, lower: &str) -> Vec<String> {
    fn walk(v: &serde_json::Value, out: &mut Vec<String>, depth: u8) {
        if depth > 8 {
            return;
        }
        match v {
            serde_json::Value::Object(m) => {
                for (k, x) in m {
                    if k.eq_ignore_ascii_case("email") {
                        if let Some(s) = x.as_str() {
                            out.push(s.trim_start_matches("mailto:").to_string());
                        }
                    }
                    walk(x, out, depth + 1);
                }
            }
            serde_json::Value::Array(a) => a.iter().for_each(|x| walk(x, out, depth + 1)),
            _ => {}
        }
    }
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(p) = lower[at..].find("application/ld+json") {
        let tag_end = match lower[at + p..].find('>') {
            Some(e) => at + p + e + 1,
            None => break,
        };
        let end = lower[tag_end..]
            .find("</script")
            .map_or(lower.len(), |e| tag_end + e);
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&html[tag_end..end]) {
            walk(&v, &mut out, 0);
        }
        at = end;
    }
    out
}

/// `name [at] domain [dot] ua`, `name(at)domain(dot)com` written to fool harvesters.
fn obfuscated_emails(text: &str) -> Vec<String> {
    re_obfuscated()
        .captures_iter(text)
        .filter_map(|c| {
            let local = c.get(1)?.as_str();
            let dom = re_dot().replace_all(c.get(2)?.as_str(), ".");
            Some(format!("{local}@{dom}"))
        })
        .collect()
}

/// Extracts public e-mail addresses (`mailto:` links, plain addresses in the page, Cloudflare
/// `data-cfemail`, `[at]`/`[dot]` forms, JSON-LD) and `tel:` phone numbers from HTML.
pub fn extract_page_contacts(html: &str) -> SiteContacts {
    let mut out = SiteContacts::default();
    let lower = html.to_ascii_lowercase();
    let mut seen_p = BTreeSet::new();

    for raw in scheme_targets(html, &lower, "mailto:") {
        if let Some(addr) = normalize_email(raw) {
            out.add_email(addr, "mailto");
        }
    }
    for hex in cfemail_values(html) {
        if let Some(addr) = decode_cfemail(&hex).and_then(|a| normalize_email(&a)) {
            out.add_email(addr, "cfemail");
        }
    }
    for raw in jsonld_emails(html, &lower) {
        if let Some(addr) = normalize_email(&raw) {
            out.add_email(addr, "jsonld");
        }
    }
    for m in re_email().find_iter(html) {
        if let Some(addr) = normalize_email(m.as_str()) {
            out.add_email(addr, "text");
        }
    }
    for raw in obfuscated_emails(html) {
        if let Some(addr) = normalize_email(&raw) {
            out.add_email(addr, "obfuscated");
        }
    }

    for raw in scheme_targets(html, &lower, "tel:") {
        if out.phones.len() >= MAX_PHONES {
            break;
        }
        if let Some(phone) = normalize_phone(raw) {
            if seen_p.insert(phone.clone()) {
                out.phones.push(phone);
            }
        }
    }

    out
}

/// Addresses written in a public JS bundle that belong to the target's domain (`target` and its
/// subdomains or parent zone): library authors' addresses in third-party code are left out.
pub fn extract_script_emails(js: &str, target: &str) -> SiteContacts {
    let mut out = SiteContacts::default();
    let t = target
        .trim()
        .trim_start_matches("www.")
        .to_ascii_lowercase();
    if t.is_empty() {
        return out;
    }
    for m in re_email().find_iter(js) {
        let Some(addr) = normalize_email(m.as_str()) else {
            continue;
        };
        let dom = addr.rsplit('@').next().unwrap_or("");
        if dom == t || dom.ends_with(&format!(".{t}")) || t.ends_with(&format!(".{dom}")) {
            out.add_email(addr, "js");
        }
    }
    out
}

fn scheme_targets<'a>(orig: &'a str, lower: &str, scheme: &str) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while let Some(pos) = lower[at..].find(scheme) {
        let scheme_at = at + pos;
        let start = scheme_at + scheme.len();
        let rest = &orig[start..];
        let quoted = orig.as_bytes()[..scheme_at].last().copied();
        let end = match quoted {
            Some(q @ (b'"' | b'\'')) => rest
                .find(|c: char| c as u32 == u32::from(q) || matches!(c, '<' | '>' | '\r' | '\n'))
                .unwrap_or(rest.len()),
            _ => rest
                .find(['"', '\'', '<', '>', ' ', '\t', '\r', '\n'])
                .unwrap_or(rest.len()),
        };
        let candidate = &rest[..end];
        if !candidate.is_empty() {
            out.push(candidate);
        }
        at = start + end;
    }
    out
}

pub(crate) fn normalize_email(raw: &str) -> Option<String> {
    let base = raw.split(['?', '#']).next().unwrap_or(raw).trim();
    let base = base.trim_matches(|c: char| matches!(c, '<' | '>' | ',' | ';'));
    let lower = base.to_ascii_lowercase();
    let (local, domain) = lower.split_once('@')?;
    if local.is_empty() || local.len() > 64 || domain.is_empty() || domain.len() > 253 {
        return None;
    }
    if !domain.contains('.')
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.contains("..")
    {
        return None;
    }
    if SKIP_LOCAL.contains(&local)
        || SKIP_DOMAIN
            .iter()
            .any(|d| domain == *d || domain.ends_with(&format!(".{d}")))
    {
        return None;
    }
    if SKIP_EXT.iter().any(|ext| domain.ends_with(ext)) {
        return None;
    }
    let valid_local = local
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'));
    let valid_domain = domain
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'));
    if !valid_local || !valid_domain {
        return None;
    }
    Some(lower)
}

fn normalize_phone(raw: &str) -> Option<String> {
    let base = raw.split(['?', '#']).next().unwrap_or(raw).trim();
    let mut cleaned = String::with_capacity(base.len());
    for (i, ch) in base.chars().enumerate() {
        if (ch == '+' && i == 0) || ch.is_ascii_digit() {
            cleaned.push(ch);
        }
    }
    let digits = cleaned.bytes().filter(|b| b.is_ascii_digit()).count();
    if !(7..=15).contains(&digits) {
        return None;
    }
    Some(cleaned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_and_filters_mailto_and_tel() {
        let html = r#"
            <a href="MAILTO:Alice.Smith@Corp.Test?subject=Hello">Mail</a>
            <a href="mailto:info@corp.test">Info</a>
            <a href="mailto:noreply@corp.test">NoReply</a>
            <a href="mailto:dev@example.org">Example</a>
            <a href="mailto:icon@2x.png">Icon</a>
            <a href="tel:+380 (44) 123-45-67">Call</a>
            <a href="tel:12345">Short</a>
        "#;
        let got = extract_page_contacts(html);
        assert_eq!(got.emails, vec!["alice.smith@corp.test", "info@corp.test"]);
        assert_eq!(got.sources["info@corp.test"], vec!["mailto", "text"]);
        assert_eq!(got.phones, vec!["+380441234567"]);
    }

    fn cf_encode(addr: &str, key: u8) -> String {
        std::iter::once(key)
            .chain(addr.bytes().map(|b| b ^ key))
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    #[test]
    fn decodes_cloudflare_obfuscation_jsonld_and_text() {
        let cf = cf_encode("rector@univ.edu.ua", 0x5a);
        let html = format!(
            r#"<a href="/cdn-cgi/l/email-protection" class="__cf_email__" data-cfemail="{cf}">[email&#160;protected]</a>
            <a href="/cdn-cgi/l/email-protection#{}">mail</a>
            <p>Пишіть: kanc [at] univ [dot] edu [dot] ua або dekanat(at)univ.edu.ua</p>
            <script type="application/ld+json">{{"@type":"Organization","contactPoint":{{"email":"mailto:Press@Univ.edu.ua"}}}}</script>
            <p>Відділ кадрів: hr.office@univ.edu.ua, logo@2x.png</p>"#,
            cf_encode("it@univ.edu.ua", 0x13)
        );
        let got = extract_page_contacts(&html);
        for (a, src) in [
            ("rector@univ.edu.ua", "cfemail"),
            ("it@univ.edu.ua", "cfemail"),
            ("kanc@univ.edu.ua", "obfuscated"),
            ("dekanat@univ.edu.ua", "obfuscated"),
            ("press@univ.edu.ua", "jsonld"),
            ("hr.office@univ.edu.ua", "text"),
        ] {
            assert!(got.emails.contains(&a.to_string()), "{a}: {:?}", got.emails);
            assert!(
                got.sources[a].iter().any(|x| x == src),
                "{a}: {:?}",
                got.sources[a]
            );
        }
        assert!(
            !got.emails.iter().any(|e| e.contains("2x")),
            "{:?}",
            got.emails
        );
        assert_eq!(decode_cfemail("zz"), None);
    }

    #[test]
    fn script_emails_keep_only_the_target_domain() {
        let js = r#"var a="support@univ.edu.ua",b="author@jquery.com",c="x@mail.univ.edu.ua";"#;
        let got = extract_script_emails(js, "www.univ.edu.ua");
        assert_eq!(
            got.emails,
            vec!["support@univ.edu.ua", "x@mail.univ.edu.ua"]
        );
        assert_eq!(got.sources["support@univ.edu.ua"], vec!["js"]);
    }
}
