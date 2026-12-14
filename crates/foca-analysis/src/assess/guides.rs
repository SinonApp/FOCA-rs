//! Localized 5-field reference guidance per finding rule (`locales/{en,ru,uk}/finding_guides.json`).

use std::collections::BTreeMap;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use foca_core::Lang;

/// Localized field labels for a finding guide.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct GuideLabels {
    pub heading: String,
    pub summary: String,
    pub risk: String,
    pub verify: String,
    pub fix: String,
    pub false_positive: String,
}

/// Five-field reference guide for one finding family.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct FindingGuide {
    pub key: String,
    pub title: String,
    pub summary: String,
    pub risk: String,
    pub verify: String,
    pub fix: String,
    pub false_positive: String,
}

/// Parsed `locales/{lang}/finding_guides.json` bundle.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct FindingGuidesFile {
    pub labels: GuideLabels,
    pub rules: BTreeMap<String, String>,
    pub guides: BTreeMap<String, FindingGuide>,
}

/// Loads and caches the finding guides bundle for `lang` (`en` / `ru` / `uk`).
pub fn for_locale(lang: &str) -> &'static FindingGuidesFile {
    static EN: OnceLock<FindingGuidesFile> = OnceLock::new();
    static RU: OnceLock<FindingGuidesFile> = OnceLock::new();
    static UK: OnceLock<FindingGuidesFile> = OnceLock::new();
    match Lang::parse(lang).unwrap_or(Lang::Ru) {
        Lang::En => EN.get_or_init(|| {
            serde_json::from_str(include_str!("../../../../locales/en/finding_guides.json"))
                .expect("valid locales/en/finding_guides.json")
        }),
        Lang::Ru => RU.get_or_init(|| {
            serde_json::from_str(include_str!("../../../../locales/ru/finding_guides.json"))
                .expect("valid locales/ru/finding_guides.json")
        }),
        Lang::Uk => UK.get_or_init(|| {
            serde_json::from_str(include_str!("../../../../locales/uk/finding_guides.json"))
                .expect("valid locales/uk/finding_guides.json")
        }),
    }
}

/// Resolves the localized 5-field guide for `rule`, falling back to `general`.
pub fn guide_for_rule(
    lang: &str,
    rule: &str,
) -> (&'static str, &'static GuideLabels, &'static FindingGuide) {
    let f = for_locale(lang);
    let r = rule.trim();
    let key = f
        .rules
        .get(r)
        .map(String::as_str)
        .unwrap_or_else(|| super::playbooks::template_key_for(r, ""));
    let guide = f
        .guides
        .get(key)
        .or_else(|| f.guides.get("general"))
        .expect("general guide missing from locale");
    let resolved_key = if f.guides.contains_key(key) {
        key
    } else {
        "general"
    };
    (resolved_key, &f.labels, guide)
}

/// Serializes the full localized guides bundle for `i18n_bundle().guides`.
pub fn bundle_json(lang: &str) -> Value {
    serde_json::to_value(for_locale(lang)).unwrap_or(Value::Null)
}
