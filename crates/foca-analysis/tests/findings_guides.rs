//! Integration tests for localized 5-field finding guidance (`locales/{en,ru,uk}/finding_guides.json`).

use std::collections::BTreeSet;

use foca_analysis::guides::{bundle_json, for_locale, guide_for_rule};
use foca_analysis::infra::RULES;

#[test]
fn findings_guides_all_locales_have_five_fields_and_cover_rules() {
    let mut keys_by_lang: Vec<BTreeSet<String>> = Vec::new();
    for lang in ["en", "ru", "uk"] {
        let f = for_locale(lang);
        assert!(
            !f.labels.summary.trim().is_empty(),
            "{lang} empty summary label"
        );
        assert!(!f.labels.risk.trim().is_empty(), "{lang} empty risk label");
        assert!(
            !f.labels.verify.trim().is_empty(),
            "{lang} empty verify label"
        );
        assert!(!f.labels.fix.trim().is_empty(), "{lang} empty fix label");
        assert!(
            !f.labels.false_positive.trim().is_empty(),
            "{lang} empty false_positive label"
        );
        assert!(
            f.guides.contains_key("general"),
            "{lang} missing general guide"
        );
        let mut ks = BTreeSet::new();
        for (k, g) in &f.guides {
            assert_eq!(&g.key, k, "{lang} guide key mismatch");
            assert!(!g.title.trim().is_empty(), "{lang}:{k} empty title");
            assert!(!g.summary.trim().is_empty(), "{lang}:{k} empty summary");
            assert!(!g.risk.trim().is_empty(), "{lang}:{k} empty risk");
            assert!(!g.verify.trim().is_empty(), "{lang}:{k} empty verify");
            assert!(!g.fix.trim().is_empty(), "{lang}:{k} empty fix");
            assert!(
                !g.false_positive.trim().is_empty(),
                "{lang}:{k} empty false_positive"
            );
            ks.insert(k.clone());
        }
        keys_by_lang.push(ks);

        // Every infrastructure rule resolves cleanly to a domain guide.
        for r in RULES {
            let rid = format!("infra.{}", r.code);
            let (key, _labels, guide) = guide_for_rule(lang, &rid);
            assert_ne!(key, "general", "{lang} {rid} fell back to general");
            assert!(!guide.summary.is_empty());
        }

        // Core rule families resolve to non-general guides.
        for rule in [
            "ports-exposed",
            "ports-admin",
            "ports-unconfirmed",
            "ports-outdated",
            "mail-mta_sts_policy_unreachable",
            "sw.office_outdated",
            "secret",
            "pii.iban",
            "doc.hidden_text",
            "recon.outdated_tech",
        ] {
            let (key, _, _) = guide_for_rule(lang, rule);
            assert_ne!(key, "general", "{lang} {rule} fell back to general");
        }

        // Unknown rule falls back safely to general.
        let (gk, _, _) = guide_for_rule(lang, "custom.unknown_rule_xyz");
        assert_eq!(gk, "general");

        // Bundle JSON exposes labels, guides, and rule index.
        let b = bundle_json(lang);
        assert!(b["labels"]["summary"].is_string());
        assert!(b["guides"]["general"]["false_positive"].is_string());
        assert!(b["rules"].is_object());
    }
    assert_eq!(keys_by_lang[0], keys_by_lang[1], "en vs ru keys mismatch");
    assert_eq!(keys_by_lang[0], keys_by_lang[2], "en vs uk keys mismatch");
}
