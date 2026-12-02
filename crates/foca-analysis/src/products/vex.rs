//! Mini-OpenVEX support: version-bounded vulnerability exploitability assertions.
//!
//! Separate from administrative risk acceptance (`FindingStatus::Accepted`): an OpenVEX statement
//! records a technical determination for a specific CVE (or `*`) within a **bounded** product
//! version range, carrying one of the 4 official OpenVEX statuses and 5 standard `not_affected`
//! machine-readable justifications. Unbounded ranges (`*`) are rejected so future upgrades can
//! never be silently masked.

use serde::{Deserialize, Serialize};

use super::vercmp::extract_semver;
use super::verparse::{cpe_key, VerRange};

/// Four official OpenVEX status values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VexStatus {
    NotAffected,
    Affected,
    Fixed,
    UnderInvestigation,
}

/// Five machine-readable OpenVEX justifications required for `not_affected`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VexJustification {
    ComponentNotPresent,
    VulnerableCodeNotPresent,
    VulnerableCodeNotInExecutePath,
    VulnerableCodeCannotBeControlledByAdversary,
    InlineMitigationsAlreadyExist,
}

impl VexJustification {
    /// Wire identifier in OpenVEX documents.
    pub const fn as_str(self) -> &'static str {
        match self {
            VexJustification::ComponentNotPresent => "component_not_present",
            VexJustification::VulnerableCodeNotPresent => "vulnerable_code_not_present",
            VexJustification::VulnerableCodeNotInExecutePath => {
                "vulnerable_code_not_in_execute_path"
            }
            VexJustification::VulnerableCodeCannotBeControlledByAdversary => {
                "vulnerable_code_cannot_be_controlled_by_adversary"
            }
            VexJustification::InlineMitigationsAlreadyExist => "inline_mitigations_already_exist",
        }
    }
}

/// One version-bounded OpenVEX rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VexStatement {
    /// CVE id (`CVE-2021-41773`), case-insensitive.
    pub cve: String,
    /// Product CPE key (`artifex:ghostscript`, `adobe:acrobat`, `f5:nginx`) or `kev_products.toml` key.
    pub product: String,
    /// Bounded version range in table syntax (`=10.04.0`, `[1.0,2.0)`). `*` is disallowed.
    pub range: String,
    pub status: VexStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub justification: Option<VexJustification>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub impact_statement: String,
}

impl VexStatement {
    /// Returns the parsed bounded [`VerRange`] (`None` when `range` is invalid or unbounded `*`).
    pub fn bounded_range(&self) -> Option<VerRange> {
        let r = VerRange::parse(self.range.trim())?;
        if matches!(r, VerRange::All) {
            return None;
        }
        if matches!(r, VerRange::Between(None, None)) {
            return None;
        }
        Some(r)
    }

    /// Returns `true` when the rule is structurally valid: bounded version range, non-empty CVE/product,
    /// and a machine-readable justification when `status == VexStatus::NotAffected`.
    pub fn is_valid(&self) -> bool {
        !self.cve.trim().is_empty()
            && !self.product.trim().is_empty()
            && self.bounded_range().is_some()
            && (self.status != VexStatus::NotAffected || self.justification.is_some())
    }

    /// Whether this valid rule matches `cve_id`, any `product_keys`, and concrete version `ver`.
    pub fn matches(&self, cve_id: &str, product_keys: &[&str], ver: &str) -> bool {
        if !self.is_valid() || !self.cve.trim().eq_ignore_ascii_case(cve_id.trim()) {
            return false;
        }
        let Some(range) = self.bounded_range() else {
            return false;
        };
        let target_prod = cpe_key(self.product.trim())
            .unwrap_or_else(|| self.product.trim().to_ascii_lowercase());
        let prod_hit = product_keys.iter().any(|k| {
            let nk = cpe_key(k.trim()).unwrap_or_else(|| k.trim().to_ascii_lowercase());
            nk == target_prod
        });
        if !prod_hit {
            return false;
        }
        let Some(v) = super::cve::norm_ver(ver).or_else(|| extract_semver("", ver)) else {
            return false;
        };
        range.contains(&v)
    }
}

/// A collection of OpenVEX rules evaluated before raising CVE/KEV findings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VexRuleSet {
    #[serde(default)]
    pub statements: Vec<VexStatement>,
}

impl VexRuleSet {
    /// Empty rule set (no VEX overrides active).
    pub fn builtin() -> Self {
        Self::default()
    }

    /// Adds a rule if valid; returns `false` and ignores unbounded/malformed statements.
    pub fn push(&mut self, stmt: VexStatement) -> bool {
        if stmt.is_valid() {
            self.statements.push(stmt);
            true
        } else {
            false
        }
    }

    /// Returns the matching VEX statement for `(cve_id, product_keys, ver)`, if any.
    pub fn evaluate(
        &self,
        cve_id: &str,
        product_keys: &[&str],
        ver: &str,
    ) -> Option<&VexStatement> {
        self.statements
            .iter()
            .find(|s| s.matches(cve_id, product_keys, ver))
    }

    /// Returns `true` when a valid version-bounded statement marks the CVE `not_affected` or `fixed`.
    pub fn is_suppressed(&self, cve_id: &str, product_keys: &[&str], ver: &str) -> bool {
        self.evaluate(cve_id, product_keys, ver)
            .is_some_and(|s| matches!(s.status, VexStatus::NotAffected | VexStatus::Fixed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openvex_rules_are_version_bounded_and_validate_justifications() {
        let mut set = VexRuleSet::default();
        // Unbounded wildcard rule must be rejected so version upgrades are never hidden.
        assert!(!set.push(VexStatement {
            cve: "CVE-2017-8291".into(),
            product: "artifex:ghostscript".into(),
            range: "*".into(),
            status: VexStatus::NotAffected,
            justification: Some(VexJustification::VulnerableCodeNotPresent),
            impact_statement: "bad unbounded rule".into(),
        }));
        // Missing justification for not_affected must be rejected.
        assert!(!set.push(VexStatement {
            cve: "CVE-2017-8291".into(),
            product: "artifex:ghostscript".into(),
            range: "[9.50,10.04.0]".into(),
            status: VexStatus::NotAffected,
            justification: None,
            impact_statement: String::new(),
        }));
        // Valid version-bounded rule with inline mitigation.
        assert!(set.push(VexStatement {
            cve: "CVE-2024-4577".into(),
            product: "php:php".into(),
            range: "[8.1.0,8.1.29)".into(),
            status: VexStatus::NotAffected,
            justification: Some(VexJustification::VulnerableCodeCannotBeControlledByAdversary),
            impact_statement: "PHP CGI disabled behind PHP-FPM".into(),
        }));
        assert!(set.is_suppressed("CVE-2024-4577", &["php:php"], "8.1.2"));
        // Regression guard: an upgrade outside the bounded range (e.g. 8.2.0) is NOT suppressed.
        assert!(!set.is_suppressed("CVE-2024-4577", &["php:php"], "8.2.0"));
        let st = set
            .evaluate("CVE-2024-4577", &["php:php"], "8.1.2")
            .unwrap();
        assert_eq!(
            st.justification.unwrap().as_str(),
            "vulnerable_code_cannot_be_controlled_by_adversary"
        );
    }
}
