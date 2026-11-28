//! Unlicensed (repacked or activator-patched) software builds recognised in document metadata:
//! the curated `[[repack]]` table of `signatures/software.toml` (the signature data shipped
//! and updated with the signature catalogue). Older parsers ignore the table.
//!
//! Matching is case-insensitive with word boundaries (the table's regexes) after Cyrillic
//! look-alike letters are folded to Latin (`RеPаck` with Cyrillic `е`/`а` still matches).

use std::sync::OnceLock;

use regex::Regex;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct RepackDef {
    id: String,
    name: String,
    re: String,
}

#[derive(Debug, Default, Deserialize)]
struct RepackFile {
    #[serde(default)]
    repack: Vec<RepackDef>,
}

/// A compiled repack signature.
#[derive(Debug)]
pub struct Repack {
    pub id: String,
    pub name: String,
    re: Regex,
}

/// A repack signature found in one metadata field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepackHit {
    pub id: String,
    pub name: String,
    /// `field: value` as found.
    pub evidence: String,
}

/// Folds Cyrillic letters that look like Latin ones (`а е о р с х у к м т н в`).
fn fold(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'а' => 'a',
            'А' => 'A',
            'е' => 'e',
            'Е' => 'E',
            'о' => 'o',
            'О' => 'O',
            'р' => 'p',
            'Р' => 'P',
            'с' => 'c',
            'С' => 'C',
            'х' => 'x',
            'Х' => 'X',
            'у' => 'y',
            'У' => 'Y',
            'к' => 'k',
            'К' => 'K',
            'м' => 'm',
            'М' => 'M',
            'Т' => 'T',
            'Н' => 'H',
            'В' => 'B',
            'і' => 'i',
            'І' => 'I',
            _ => c,
        })
        .collect()
}

/// Parses the `[[repack]]` table of a signature file.
pub fn parse(text: &str) -> Result<Vec<Repack>, String> {
    let f: RepackFile = toml::from_str(text).map_err(|e| e.to_string())?;
    f.repack
        .into_iter()
        .map(|d| {
            Regex::new(&format!("(?i){}", d.re))
                .map(|re| Repack {
                    id: d.id.clone(),
                    name: d.name,
                    re,
                })
                .map_err(|e| format!("repack {}: {e}", d.id))
        })
        .collect()
}

/// The built-in table.
pub fn builtin() -> &'static [Repack] {
    static T: OnceLock<Vec<Repack>> = OnceLock::new();
    T.get_or_init(|| parse(crate::software::BUILTIN_TOML).expect("built-in repack table"))
}

/// The first repack signature that matches one of `fields` (`(name, value)`).
pub fn detect(table: &[Repack], fields: &[(&str, &str)]) -> Option<RepackHit> {
    for (field, value) in fields {
        let v = fold(value);
        if let Some(r) = table.iter().find(|r| r.re.is_match(&v)) {
            return Some(RepackHit {
                id: r.id.clone(),
                name: r.name.clone(),
                evidence: format!("{field}: {}", value.trim()),
            });
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hit(v: &str) -> Option<String> {
        detect(builtin(), &[("company", v)]).map(|h| h.id)
    }

    #[test]
    fn known_repacks_match_and_company_names_do_not() {
        for (v, id) in [
            ("SPecialiST RePack", "specialist_repack"),
            ("SPecialiST RеPаck", "specialist_repack"), // Cyrillic е, а
            ("Ya Blondinko Edition", "ya_blondinko"),
            ("Office 2010 RePack by Example", "repack"),
            ("Office 2016 Pro Plus by KpoJIuK", "kpojiuk"),
            ("Adobe Photoshop CS6 by m0nkrus", "m0nkrus"),
            ("C:\\Program Files\\KMSAuto Net\\x.dotx", "kms_activator"),
            ("BoBoBo", "bobobo"),
        ] {
            assert_eq!(hit(v).as_deref(), Some(id), "{v}");
        }
        for v in [
            "Microsoft Corporation",
            "Repackaging Solutions Ltd",
            "Pack & Ship Example Inc.",
            "Special Edition Media",
            "Gold Edition Foods",
            "Kms Logistics",
            "Bobobox Example",
            "Example University",
        ] {
            assert_eq!(hit(v), None, "{v}");
        }
    }
}
