//! Declarative severity, threshold and grouping policy loaded from
//! `signatures/severity_policy.toml` (SSVC / OWASP Risk Rating).

use std::sync::OnceLock;

use foca_core::Severity;
use serde::Deserialize;

/// Embedded built-in severity policy TOML.
pub const BUILTIN_TOML: &str = include_str!("../../signatures/severity_policy.toml");

#[derive(Debug, Clone, Deserialize)]
pub struct SeverityPolicy {
    pub pii: PiiPolicy,
    pub forensics: ForensicsPolicy,
    pub exposure: ExposurePolicy,
    pub grouping: GroupingPolicy,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PiiPolicy {
    pub bulk_rnokpp_min: usize,
    pub rnokpp_single_sev: Severity,
    pub rnokpp_bulk_sev: Severity,
    pub bulk_iban_min: usize,
    pub iban_org_sev: Severity,
    pub iban_single_sev: Severity,
    pub iban_bulk_sev: Severity,
    pub card_sev: Severity,
    pub passport_sev: Severity,
    pub id_card_sev: Severity,
    pub phone_sev: Severity,
    pub marking_default_sev: Severity,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ForensicsPolicy {
    pub hidden_default_sev: Severity,
    pub hidden_pii_sev: Severity,
    pub hidden_secret_sev: Severity,
    pub removed_text_secret_sev: Severity,
    pub removed_text_prose_sev: Severity,
    pub removed_text_short_sev: Severity,
    pub removed_text_noise_sev: Severity,
    pub removed_text_min_words: usize,
    pub removed_text_min_letters: usize,
    pub pdf_revision_authors_sev: Severity,
    pub signer_personal_sev: Severity,
    pub signer_org_sev: Severity,
    pub meeting_announcement_sev: Severity,
    pub meeting_private_sev: Severity,
    pub revisions_comments_sev: Severity,
    pub revisions_changes_sev: Severity,
    pub hidden_sheets_default_sev: Severity,
    pub hidden_sheets_sensitive_sev: Severity,
    pub macros_sev: Severity,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ExposurePolicy {
    pub mass_names_min_people: usize,
    pub mass_names_sev: Severity,
    pub eol_workstation_sev: Severity,
    pub eol_server_sev: Severity,
    pub eol_os_sev: Severity,
    pub hsts_missing_no_auth_sev: Severity,
    pub hsts_missing_with_auth_sev: Severity,
}

#[derive(Debug, Clone, Deserialize)]
pub struct GroupingPolicy {
    pub group_phones: bool,
    pub group_non_bulk_pii: bool,
    pub group_hidden_content_low: bool,
    pub group_hidden_sheets: bool,
    pub group_reviewer_comments: bool,
    pub group_public_meetings: bool,
    pub group_pdf_revision_authors: bool,
    pub group_macros: bool,
    pub group_anomalies_by_code: bool,
    pub group_lineages: bool,
}

impl SeverityPolicy {
    /// Parses a TOML policy document.
    pub fn parse(src: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(src)
    }

    /// Returns the built-in policy parsed once from `signatures/severity_policy.toml`.
    pub fn builtin() -> &'static Self {
        static P: OnceLock<SeverityPolicy> = OnceLock::new();
        P.get_or_init(|| {
            Self::parse(BUILTIN_TOML).expect("embedded signatures/severity_policy.toml must parse")
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_policy_parses_with_ssvc_defaults() {
        let p = SeverityPolicy::builtin();
        assert_eq!(p.pii.bulk_rnokpp_min, 10);
        assert_eq!(p.pii.rnokpp_single_sev, Severity::Medium);
        assert_eq!(p.pii.rnokpp_bulk_sev, Severity::High);
        assert_eq!(p.forensics.hidden_default_sev, Severity::Low);
        assert_eq!(p.forensics.removed_text_prose_sev, Severity::Medium);
        assert_eq!(p.forensics.removed_text_secret_sev, Severity::High);
        assert_eq!(p.exposure.eol_workstation_sev, Severity::Low);
        assert_eq!(p.exposure.eol_server_sev, Severity::Medium);
        assert_eq!(p.exposure.mass_names_sev, Severity::Low);
        assert!(p.grouping.group_phones);
        assert!(p.grouping.group_hidden_content_low);
    }
}
