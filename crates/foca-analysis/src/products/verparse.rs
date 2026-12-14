//! Pure version-range parsing, version normalization/comparison, and CPE key extraction
//! shared across CVE and OpenVEX modules.

use std::cmp::Ordering;

/// An affected version range of one product.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerRange {
    All,
    Exact(String),
    /// Lower and upper bound, each `(version, inclusive)`; `None` is open.
    Between(Option<(String, bool)>, Option<(String, bool)>),
}

impl VerRange {
    /// Parses a range expression (`*`, `=1.2.3`, `[1.0,2.0)`).
    pub fn parse(s: &str) -> Option<VerRange> {
        if s == "*" {
            return Some(VerRange::All);
        }
        if let Some(v) = s.strip_prefix('=') {
            return Some(VerRange::Exact(v.to_string()));
        }
        let lo_inc = match s.chars().next()? {
            '[' => true,
            '(' => false,
            _ => return None,
        };
        let hi_inc = match s.chars().last()? {
            ']' => true,
            ')' => false,
            _ => return None,
        };
        let (a, b) = s.get(1..s.len() - 1)?.split_once(',')?;
        let side = |v: &str, inc: bool| (!v.is_empty()).then(|| (v.to_string(), inc));
        Some(VerRange::Between(side(a, lo_inc), side(b, hi_inc)))
    }

    /// Whether `ver` lies in the range.
    pub fn contains(&self, ver: &str) -> bool {
        match self {
            VerRange::All => true,
            VerRange::Exact(v) => cmp_ver(ver, v) == Ordering::Equal,
            VerRange::Between(lo, hi) => {
                let lo_ok = lo.as_ref().is_none_or(|(v, inc)| match cmp_ver(ver, v) {
                    Ordering::Greater => true,
                    Ordering::Equal => *inc,
                    Ordering::Less => false,
                });
                let hi_ok = hi.as_ref().is_none_or(|(v, inc)| match cmp_ver(ver, v) {
                    Ordering::Less => true,
                    Ordering::Equal => *inc,
                    Ordering::Greater => false,
                });
                lo_ok && hi_ok
            }
        }
    }
}

/// Normalizes a real-world version string for comparison: first token that starts with a digit
/// (after an optional `v`/`m` prefix: `v2.1`, `m120`), build metadata after `+` dropped.
pub fn norm_ver(v: &str) -> Option<String> {
    for tok in v.split(|c: char| c.is_whitespace() || matches!(c, '/' | '(' | ')' | ',' | ';')) {
        let t = tok
            .strip_prefix(['v', 'V', 'm', 'M'])
            .filter(|r| r.starts_with(|c: char| c.is_ascii_digit()))
            .unwrap_or(tok);
        if t.starts_with(|c: char| c.is_ascii_digit()) {
            let t = t.split('+').next().unwrap_or(t);
            return Some(t.trim_end_matches(['.', '-', '_']).to_string());
        }
    }
    None
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Tok<'a> {
    Num(u64),
    Pre(u8),
    Word(&'a str),
}

const PRE: &[(&str, u8)] = &[
    ("dev", 0),
    ("snapshot", 0),
    ("nightly", 0),
    ("alpha", 1),
    ("a", 1),
    ("beta", 2),
    ("b", 2),
    ("pre", 3),
    ("preview", 3),
    ("rc", 4),
    ("cr", 4),
];

pub(super) fn toks(v: &str) -> Vec<Tok<'_>> {
    let b = v.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let s = i;
        if b[i].is_ascii_digit() {
            while i < b.len() && b[i].is_ascii_digit() {
                i += 1;
            }
            out.push(Tok::Num(v[s..i].parse().unwrap_or(u64::MAX)));
        } else if b[i].is_ascii_alphabetic() {
            while i < b.len() && b[i].is_ascii_alphabetic() {
                i += 1;
            }
            let w = &v[s..i];
            let lw = w.to_ascii_lowercase();
            // A single letter glued to the release number and not followed by a number is a
            // patch letter after the release (`1.1.1a`, `1.3.5b`), not `alpha`/`beta` (`2.0b1`).
            let post_letter = w.len() == 1
                && lw != "r"
                && s > 0
                && b[s - 1].is_ascii_digit()
                && !b.get(i).is_some_and(u8::is_ascii_digit);
            if post_letter {
                out.push(Tok::Word(w));
                continue;
            }
            match PRE.iter().find(|(p, _)| *p == lw) {
                Some((_, r)) => out.push(Tok::Pre(*r)),
                // Release markers that do not change the order.
                None if matches!(lw.as_str(), "final" | "ga" | "release" | "stable" | "r") => {}
                None => out.push(Tok::Word(w)),
            }
        } else {
            i += 1;
        }
    }
    out
}

/// Compares two version strings (`2.4.49` vs `2.4.50`, pre-release tags before release).
pub fn cmp_ver(a: &str, b: &str) -> Ordering {
    let (na, nb) = (norm_ver(a), norm_ver(b));
    let (ta, tb) = (
        toks(na.as_deref().unwrap_or(a)),
        toks(nb.as_deref().unwrap_or(b)),
    );
    let n = ta.len().max(tb.len());
    for i in 0..n {
        let o = match (ta.get(i), tb.get(i)) {
            (Some(Tok::Num(x)), Some(Tok::Num(y))) => x.cmp(y),
            (Some(Tok::Pre(x)), Some(Tok::Pre(y))) => x.cmp(y),
            (Some(Tok::Word(x)), Some(Tok::Word(y))) => {
                x.to_ascii_lowercase().cmp(&y.to_ascii_lowercase())
            }
            // A pre-release sorts before anything, a letter suffix before a further number.
            (Some(Tok::Pre(_)), Some(_)) => Ordering::Less,
            (Some(_), Some(Tok::Pre(_))) => Ordering::Greater,
            (Some(Tok::Num(_)), Some(Tok::Word(_))) => Ordering::Greater,
            (Some(Tok::Word(_)), Some(Tok::Num(_))) => Ordering::Less,
            (Some(Tok::Num(0)), None) | (None, Some(Tok::Num(0))) => Ordering::Equal,
            (Some(Tok::Pre(_)), None) => Ordering::Less,
            (None, Some(Tok::Pre(_))) => Ordering::Greater,
            (Some(_), None) => Ordering::Greater,
            (None, Some(_)) => Ordering::Less,
            (None, None) => Ordering::Equal,
        };
        if o != Ordering::Equal {
            return o;
        }
    }
    Ordering::Equal
}

/// `vendor:product` of a CPE 2.3 (`cpe:2.3:a:f5:nginx:*:...`), 2.2 (`cpe:/a:f5:nginx`) name or
/// of an already short key.
pub fn cpe_key(cpe: &str) -> Option<String> {
    let c = cpe.trim().to_ascii_lowercase();
    let parts: Vec<&str> = c.split(':').collect();
    let (v, p) = if c.starts_with("cpe:2.3:") {
        (parts.get(3)?, parts.get(4)?)
    } else if c.starts_with("cpe:/") {
        (parts.get(2)?, parts.get(3)?)
    } else if parts.len() == 2 {
        (parts.first()?, parts.get(1)?)
    } else {
        return None;
    };
    (!v.is_empty() && !p.is_empty()).then(|| format!("{v}:{p}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use Ordering::*;

    #[test]
    fn patch_letters_sort_after_the_release() {
        for (a, b, o) in [
            ("1.1.1a", "1.1.1", Greater),
            ("1.1.1w", "1.1.1a", Greater),
            ("1.1.1t", "1.1.1w", Less),
            ("1.1.1a", "1.1.2", Less),
            ("1.3.5a", "1.3.5", Greater),
            ("1.3.5b", "1.3.5a", Greater),
            ("1.3.5b", "1.3.6rc1", Less),
            ("1.3.5a", "1.3.5rc4", Greater),
        ] {
            assert_eq!(cmp_ver(a, b), o, "{a} vs {b}");
        }
        assert!(VerRange::parse("[1.1.1,1.1.1w)")
            .unwrap()
            .contains("1.1.1a"));
        assert!(!VerRange::parse("[1.1.1,1.1.1h)")
            .unwrap()
            .contains("1.1.1k"));
        assert!(!VerRange::parse("(,1.3.5]").unwrap().contains("1.3.5b"));
    }

    #[test]
    fn genuine_prereleases_sort_before_the_release() {
        for (a, b, o) in [
            ("1.0.0-beta", "1.0.0", Less),
            ("1.0.0-a", "1.0.0", Less),
            ("2.0b1", "2.0", Less),
            ("2.0a1", "2.0b1", Less),
            ("2.0b2", "2.0rc1", Less),
            ("3.0.0-alpha2", "3.0.0-beta1", Less),
        ] {
            assert_eq!(cmp_ver(a, b), o, "{a} vs {b}");
        }
    }
}
