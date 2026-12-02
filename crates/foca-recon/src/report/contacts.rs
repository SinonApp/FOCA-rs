//! Public contact extraction (`mailto:` and `tel:` links) from fetched site HTML.

use std::collections::BTreeSet;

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

/// Extracts public `mailto:` e-mail addresses and `tel:` phone numbers from HTML.
pub fn extract_page_contacts(html: &str) -> SiteContacts {
    let mut out = SiteContacts::default();
    let lower = html.to_ascii_lowercase();
    let mut seen_e = BTreeSet::new();
    let mut seen_p = BTreeSet::new();

    for raw in scheme_targets(html, &lower, "mailto:") {
        if out.emails.len() >= MAX_EMAILS {
            break;
        }
        if let Some(addr) = normalize_email(raw) {
            if seen_e.insert(addr.clone()) {
                out.emails.push(addr);
            }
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

fn normalize_email(raw: &str) -> Option<String> {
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
        assert_eq!(got.phones, vec!["+380441234567"]);
    }
}
