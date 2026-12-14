//! Externalized identity/organization/email wordlists loaded from embedded signature assets
//! (`rigour_names.tsv.gz`, `email_lists.tsv.gz`, `service_accounts.txt`).

use std::collections::HashSet;
use std::io::Read;
use std::sync::OnceLock;

use flate2::read::GzDecoder;

const RIGOUR_GZ: &[u8] = include_bytes!("../../signatures/rigour_names.tsv.gz");
const EMAIL_LISTS_GZ: &[u8] = include_bytes!("../../signatures/email_lists.tsv.gz");
const SERVICE_ACCOUNTS_TXT: &str = include_str!("../../signatures/service_accounts.txt");

struct RigourLists {
    forms: HashSet<String>,
    org_words: HashSet<String>,
}

struct EmailLists {
    roles: HashSet<String>,
    free_domains: HashSet<String>,
}

struct ServiceLists {
    service: HashSet<String>,
    meta_junk: HashSet<String>,
    tech_substr: Vec<String>,
    tech_suffix: Vec<String>,
}

fn rigour() -> &'static RigourLists {
    static R: OnceLock<RigourLists> = OnceLock::new();
    R.get_or_init(|| {
        let mut forms = HashSet::new();
        let mut org_words = HashSet::new();
        let mut raw = String::new();
        if GzDecoder::new(RIGOUR_GZ).read_to_string(&mut raw).is_ok() {
            for line in raw.lines() {
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                if let Some((kind, val)) = line.split_once('\t') {
                    match kind {
                        "form" => {
                            forms.insert(val.to_string());
                        }
                        "org" => {
                            org_words.insert(val.to_string());
                        }
                        _ => {}
                    }
                }
            }
        }
        RigourLists { forms, org_words }
    })
}

fn email_lists() -> &'static EmailLists {
    static E: OnceLock<EmailLists> = OnceLock::new();
    E.get_or_init(|| {
        let mut roles = HashSet::new();
        let mut free_domains = HashSet::new();
        let mut raw = String::new();
        if GzDecoder::new(EMAIL_LISTS_GZ)
            .read_to_string(&mut raw)
            .is_ok()
        {
            for line in raw.lines() {
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                if let Some((kind, val)) = line.split_once('\t') {
                    match kind {
                        "role" => {
                            roles.insert(val.to_string());
                        }
                        "free" => {
                            free_domains.insert(val.to_string());
                        }
                        _ => {}
                    }
                }
            }
        }
        EmailLists {
            roles,
            free_domains,
        }
    })
}

fn service_lists() -> &'static ServiceLists {
    static S: OnceLock<ServiceLists> = OnceLock::new();
    S.get_or_init(|| {
        let mut service = HashSet::new();
        let mut meta_junk = HashSet::new();
        let mut tech_substr = Vec::new();
        let mut tech_suffix = Vec::new();
        let mut sec = "";
        for raw in SERVICE_ACCOUNTS_TXT.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
                sec = name;
                continue;
            }
            let val = line.to_lowercase();
            match sec {
                "service" => {
                    service.insert(val);
                }
                "meta_junk" => {
                    meta_junk.insert(val);
                }
                "tech_substr" => tech_substr.push(val),
                "tech_suffix" => tech_suffix.push(val),
                _ => {}
            }
        }
        ServiceLists {
            service,
            meta_junk,
            tech_substr,
            tech_suffix,
        }
    })
}

/// Returns `true` if `tok` (lowercased) is a legal entity form (`llc`, `gmbh`, `тов`, ...).
pub fn is_org_form(tok: &str) -> bool {
    rigour().forms.contains(tok)
}

/// Returns `true` if `tok` (lowercased) is an organization/institution word (`committee`, `інститут`, ...).
pub fn is_org_word(tok: &str) -> bool {
    rigour().org_words.contains(tok)
}

/// Returns `true` if `local` (lowercased) is a role/functional mailbox (`info`, `hr`, `noreply`, ...).
pub fn is_role_local(local: &str) -> bool {
    email_lists().roles.contains(local)
}

/// Returns `true` if `domain` (lowercased) is a public/free webmail provider (`gmail.com`, `ukr.net`, ...).
pub fn is_free_email_domain(domain: &str) -> bool {
    email_lists().free_domains.contains(domain)
}

/// Returns `true` if `key` (lowercased) is a shared/generic account (`administrator`, `user`, ...).
pub fn is_service_account(key: &str) -> bool {
    service_lists().service.contains(key)
}

/// Returns `true` if `key` (lowercased) is OS/Office template metadata junk (`professional`, `normal`, ...).
pub fn is_meta_junk(key: &str) -> bool {
    service_lists().meta_junk.contains(key)
}

/// Returns `true` if `key` (lowercased) contains a generic document-generator marker (`pdf`, `converter`, ...).
pub fn has_tech_substr(key: &str) -> bool {
    service_lists()
        .tech_substr
        .iter()
        .any(|s| key.contains(s.as_str()))
}

/// Returns `true` if `key` (lowercased) ends with an OS/host tag suffix (`_xp`, `_win`, `_pc`, ...).
pub fn has_tech_suffix(key: &str) -> bool {
    service_lists()
        .tech_suffix
        .iter()
        .any(|s| key.ends_with(s.as_str()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_lists_load_non_empty() {
        assert!(rigour().forms.len() >= 500);
        assert!(rigour().org_words.len() >= 1000);
        assert!(email_lists().roles.len() >= 400);
        assert!(email_lists().free_domains.len() >= 30_000);
        assert!(is_org_form("llc") && is_org_form("тов") && is_org_form("gmbh"));
        assert!(is_org_word("committee") && is_org_word("інститут") && is_org_word("university"));
        assert!(is_role_local("info") && is_role_local("hr") && is_role_local("kadry"));
        assert!(
            is_free_email_domain("gmail.com")
                && is_free_email_domain("ukr.net")
                && is_free_email_domain("proton.me")
        );
        assert!(is_service_account("administrator") && is_meta_junk("normal"));
    }
}
