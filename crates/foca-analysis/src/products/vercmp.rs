//! Version comparison helpers, patch-precision policy, and host OS/distro context checks.
//!
//! Version ordering delegates directly to [`super::verparse::cmp_ver`]; CVE affected ranges live
//! in the offline NIST NVD table (`signatures/nvd_cve.tsv.gz`) rather than hardcoded Rust lists.

use std::cmp::Ordering;

/// Compares two software version strings (`a` vs `b`) via [`super::verparse::cmp_ver`].
pub fn compare_versions(a: &str, b: &str) -> Ordering {
    super::verparse::cmp_ver(a, b)
}

/// Whether `ver` lies within `[from_inc, to_exc)`.
pub fn in_range(ver: &str, from_inc: &str, to_exc: &str) -> bool {
    compare_versions(ver, from_inc) != Ordering::Less
        && compare_versions(ver, to_exc) == Ordering::Less
}

/// Extracts a version (`2.4.49`, `8.3.6`, `10.0.19045`, `m143`, or an integer major version in
/// `explicit_ver`) from a product display string or explicit version field. Single 4-digit
/// marketing years (`2007`, `2010`, `2016`, `2019`) and `365` without a dot are treated as
/// marketing editions, not patch versions.
pub fn extract_semver(name: &str, explicit_ver: &str) -> Option<String> {
    let is_marketing_edition = |digits: &str| -> bool {
        digits == "365"
            || (digits.len() == 4
                && digits
                    .parse::<u32>()
                    .is_ok_and(|y| (1990..=2099).contains(&y)))
    };

    for (idx, candidate) in [explicit_ver.trim(), name.trim()].into_iter().enumerate() {
        if candidate.is_empty() {
            continue;
        }
        let is_explicit = idx == 0;
        for raw_tok in
            candidate.split(|c: char| c.is_whitespace() || matches!(c, '/' | '(' | ')' | ',' | ';'))
        {
            let tok = raw_tok.trim_matches(|c: char| !c.is_ascii_alphanumeric());
            if tok.is_empty() {
                continue;
            }
            if tok.contains('.') {
                let first = tok.chars().next().unwrap_or(' ');
                if !first.is_ascii_digit() {
                    continue;
                }
                let nums = tok
                    .split('.')
                    .filter(|p| p.chars().next().is_some_and(|c| c.is_ascii_digit()))
                    .count();
                if nums >= 2 {
                    return Some(tok.to_string());
                }
                continue;
            }
            // Milestone / major version tokens like `m143` or `v142`
            if let Some(rest) = tok.strip_prefix(['m', 'M', 'v', 'V']) {
                if !rest.is_empty()
                    && rest.chars().all(|c| c.is_ascii_digit())
                    && !is_marketing_edition(rest)
                {
                    return Some(rest.to_string());
                }
            }
            // Bare integer version in explicit_ver (e.g. `143`), excluding marketing years and `365`
            if is_explicit && tok.chars().all(|c| c.is_ascii_digit()) && !is_marketing_edition(tok)
            {
                return Some(tok.to_string());
            }
        }
    }
    None
}

/// Returns `true` when `ver` carries patch/build precision (at least `major.minor.patch`,
/// e.g. `3.3.5`, `0.12.4`, `15.6.1`, `7.0.3.1`, `1.0.2k`, `8.3.6-1ubuntu2`, `10.2p1`).
/// Marketing years (`2021`), single majors (`m152`, `22`), and two-segment versions (`10.0`,
/// `15.6`, `26.0`) return `false`.
/// The version CVE ranges are matched with: the version field, else a version in the display
/// name (`Chromium 120.0.6099.71`), when it carries patch precision. One policy for KEV
/// subjects, NVD findings and the CVE pills of the software and OS cards.
pub fn patch_version(name: &str, ver: &str) -> Option<String> {
    if has_patch_precision(ver) {
        return Some(ver.trim().to_string());
    }
    extract_semver(name, ver).filter(|v| has_patch_precision(v))
}

/// Why a product with CVE data has no CVE match: `eol_coarse` (end of life, the version is too
/// coarse for NVD ranges; KEV and end-of-life findings still cover it) or `version_coarse`
/// (`macOS 15.6`, `Windows 10.0`: no match is not the same as no known CVEs). `None` when the
/// version can be matched.
pub fn match_note(name: &str, ver: &str, eol: bool) -> Option<&'static str> {
    if patch_version(name, ver).is_some() {
        None
    } else if eol {
        Some("eol_coarse")
    } else {
        Some("version_coarse")
    }
}

pub fn has_patch_precision(ver: &str) -> bool {
    let v = ver.trim().trim_start_matches(['v', 'V', 'm', 'M']);
    if v.is_empty() {
        return false;
    }
    // OpenSSH-style `10.2p1` counts as patch-level precision.
    if let Some((head, tail)) = v.split_once(['p', 'P']) {
        let mut hp = head.split('.');
        let ok_head = hp
            .next()
            .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            && hp
                .next()
                .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            && hp.next().is_none();
        if ok_head && !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit()) {
            return true;
        }
    }
    let segs: Vec<&str> = v.split('.').collect();
    segs.len() >= 3
        && segs[0..2]
            .iter()
            .all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        && segs[2].bytes().next().is_some_and(|b| b.is_ascii_digit())
}

/// Whether surrounding host/banner context indicates a Unix/Linux/macOS environment.
pub fn context_is_unix(ctx: &str) -> bool {
    let low = ctx.to_ascii_lowercase();
    [
        "ubuntu",
        "debian",
        "linux",
        "centos",
        "rhel",
        "red hat",
        "alpine",
        "freebsd",
        "openbsd",
        "netbsd",
        "suse",
        "opensuse",
        "fedora",
        "arch linux",
        "archlinux",
        "macos",
        "darwin",
        "php-fpm",
    ]
    .iter()
    .any(|t| low.contains(t))
}

/// Whether surrounding host/banner context indicates a Windows environment.
pub fn context_is_windows(ctx: &str) -> bool {
    let low = ctx.to_ascii_lowercase();
    ["windows", "win32", "win64", "iis", "xampp", "wamp"]
        .iter()
        .any(|t| low.contains(t))
}

/// Whether surrounding host/banner context indicates a Linux distribution package that may carry
/// backported security fixes.
pub fn context_has_distro_backport(ctx: &str) -> bool {
    let low = ctx.to_ascii_lowercase();
    [
        "ubuntu", "debian", "-1ubuntu", "deb10", "deb11", "deb12", "deb13", ".el7", ".el8", ".el9",
        "centos", "rhel", "alpine", "suse",
    ]
    .iter()
    .any(|t| low.contains(t))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compare_versions_handles_dotted_and_vendor_suffixes() {
        assert_eq!(compare_versions("2.4.49", "2.4.50"), Ordering::Less);
        assert_eq!(compare_versions("2.4.50", "2.4.49"), Ordering::Greater);
        assert_eq!(compare_versions("2.4.0", "2.4"), Ordering::Equal);
        assert_eq!(compare_versions("8.3.6-1ubuntu2", "8.3.8"), Ordering::Less);
        assert_eq!(compare_versions("1.0.1f", "1.0.1g"), Ordering::Less);
        assert_eq!(compare_versions("2.4.60-rc1", "2.4.60"), Ordering::Less);
        assert_eq!(compare_versions("2.4.60", "2.4.60-rc1"), Ordering::Greater);
        assert_eq!(compare_versions("1.0.2k", "1.0.2"), Ordering::Greater);
        assert_eq!(
            compare_versions("10.0.20348.2582", "10.0.20348.1000"),
            Ordering::Greater
        );
    }

    #[test]
    fn extract_semver_handles_milestones_and_skips_editions() {
        assert_eq!(
            extract_semver("Chromium (Skia/PDF)", "m143").as_deref(),
            Some("143")
        );
        assert_eq!(
            extract_semver("Chromium (Skia/PDF) m122", "").as_deref(),
            Some("122")
        );
        assert_eq!(extract_semver("Chromium", "143").as_deref(), Some("143"));
        assert_eq!(extract_semver("Microsoft Office Word 2019", "2019"), None);
        assert_eq!(
            extract_semver("Microsoft Word (Microsoft 365)", "365"),
            None
        );
    }

    #[test]
    fn one_version_policy_for_kev_nvd_and_cards() {
        assert_eq!(patch_version("Nginx", "1.18.0").as_deref(), Some("1.18.0"));
        assert_eq!(
            patch_version("Apache HTTP Server 2.4.41", "").as_deref(),
            Some("2.4.41")
        );
        assert_eq!(patch_version("macOS", "15.6"), None);
        assert_eq!(match_note("macOS", "15.6", false), Some("version_coarse"));
        assert_eq!(
            match_note("Windows NT", "10.0", false),
            Some("version_coarse")
        );
        assert_eq!(
            match_note("Microsoft Office Word 2010", "2010", true),
            Some("eol_coarse")
        );
        assert_eq!(match_note("OpenSSL", "1.1.1w", false), None);
    }

    #[test]
    fn has_patch_precision_distinguishes_exact_from_coarse() {
        for exact in [
            "3.3.5",
            "2.2.4",
            "0.12.4",
            "4.5.0",
            "7.0.3.1",
            "15.6.1",
            "10.0.19045",
            "10.2p1",
            "1.0.2k",
            "8.3.6-1ubuntu2",
            "2.4.60-rc1",
            "v3.3.5",
        ] {
            assert!(has_patch_precision(exact), "expected exact: {exact}");
        }
        for coarse in [
            "", "10.0", "2019", "2021", "m142", "m152", "22", "15.0", "15.6", "26.0", "16.0000",
            "CS6", "365", "14",
        ] {
            assert!(!has_patch_precision(coarse), "expected coarse: {coarse}");
        }
    }
}
