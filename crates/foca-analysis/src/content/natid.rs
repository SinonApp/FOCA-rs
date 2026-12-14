//! National identifiers, IBANs of every country and national phone formats, with check digits
//! wherever an official algorithm exists.
//!
//! Ukrainian RNOKPP / EDRPOU / IBAN `UA`, payment cards and Ukrainian passports live in
//! [`crate::pii`]; this module adds the other countries:
//!
//! | id | country | check |
//! |---|---|---|
//! | `ru_inn` | RU INN (10 or 12 digits) | weighted mod 11 |
//! | `ru_snils` | RU SNILS | mod 101 |
//! | `ru_ogrn` | RU OGRN / OGRNIP | mod 11 / mod 13 |
//! | `pl_pesel` | PL PESEL | weighted mod 10 + birth date |
//! | `pl_nip` | PL NIP | weighted mod 11 |
//! | `de_steuer_id` | DE Steuer-ID | ISO 7064 MOD 11,10 |
//! | `us_ssn` | US SSN | area/group/serial ranges, context only |
//! | `uk_nino` | UK National Insurance number | prefix rules |
//! | `es_dni` | ES DNI / NIE | mod 23 letter |
//! | `it_cf` | IT codice fiscale | odd/even table check letter |
//! | `fr_nir` | FR NIR (social security) | 97 - n mod 97, context only |
//! | `iban` | IBAN of any country except UA | ISO 13616 mod 97 + country length |
//! | `passport` | passport numbers next to a passport word in any language | context only |
//!
//! Numbers that are only digits demand a context word (`ИНН`, `PESEL`, `Steuer-ID`, ...);
//! letter-bearing formats with a check character (DNI, codice fiscale, NINO) stand alone.

use std::sync::OnceLock;

use regex::Regex;
use stdnum::{country, Validator};

/// One identifier found in text.
#[derive(Clone, PartialEq, Eq)]
pub struct IdHit {
    /// Stable id (`pl_pesel`, `iban`, ...).
    pub kind: &'static str,
    /// Display label (`PL PESEL`).
    pub label: &'static str,
    pub start: usize,
    pub end: usize,
    /// Normalised value (no separators).
    pub value: String,
}

impl std::fmt::Debug for IdHit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdHit")
            .field("kind", &self.kind)
            .field("start", &self.start)
            .field("end", &self.end)
            .finish_non_exhaustive()
    }
}

fn re(p: &str) -> Regex {
    Regex::new(p).expect("builtin id regex")
}

macro_rules! lazy_re {
    ($name:ident, $pat:expr) => {
        fn $name() -> &'static Regex {
            static R: OnceLock<Regex> = OnceLock::new();
            R.get_or_init(|| re($pat))
        }
    };
}

lazy_re!(re_digits, r"\d[\d \-\u00a0]{6,22}\d");
lazy_re!(re_ssn, r"\b(\d{3})-(\d{2})-(\d{4})\b");
lazy_re!(
    re_nino,
    r"\b([A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z]) ?(\d{2}) ?(\d{2}) ?(\d{2}) ?([A-D])\b"
);
lazy_re!(re_dni, r"\b([XYZ]?)(\d{7,8})[\- ]?([A-Z])\b");
lazy_re!(
    re_cf,
    r"\b[A-Z]{6}[0-9LMNPQRSTUV]{2}[ABCDEHLMPRST][0-9LMNPQRSTUV]{2}[A-Z][0-9LMNPQRSTUV]{3}[A-Z]\b"
);
lazy_re!(
    re_iban,
    r"\b([A-Z]{2})(\d{2})((?:[ \u00a0]?[A-Z0-9]){10,30})"
);
lazy_re!(
    re_nir,
    r"\b([12])[ ]?(\d{2})[ ]?(\d{2})[ ]?(\d{2}|2A|2B)[ ]?(\d{3})[ ]?(\d{3})[ ]?(\d{2})\b"
);
lazy_re!(re_passport_no, r"\b([A-Z]{0,2}[0-9][A-Z0-9]{5,8})\b");

/// Lower-cased text around a match (60 characters before, 25 after) on the same line.
fn around(text: &str, s: usize, e: usize) -> String {
    // 60 UTF-8 characters fit in at most 240 bytes, 25 in 100 bytes; bounding the window keeps
    // `rfind`/`find` O(1) even on multi-megabyte single-line minified JSON/CSV files.
    let mut win_s = s.saturating_sub(240);
    while !text.is_char_boundary(win_s) {
        win_s += 1;
    }
    let mut win_e = (e + 100).min(text.len());
    while !text.is_char_boundary(win_e) {
        win_e -= 1;
    }
    let ls = text[win_s..s].rfind('\n').map_or(win_s, |i| win_s + i + 1);
    let le = text[e..win_e].find('\n').map_or(win_e, |i| e + i);
    let b: String = {
        let part = &text[ls..s];
        let n = part.chars().count();
        part.chars().skip(n.saturating_sub(60)).collect()
    };
    let a: String = text[e..le].chars().take(25).collect();
    format!("{b} {a}").to_lowercase()
}

fn is_cjk(c: char) -> bool {
    matches!(
        c,
        '\u{3040}'..='\u{30FF}' | '\u{3400}'..='\u{9FFF}' | '\u{AC00}'..='\u{D7AF}'
    )
}

/// A context word around the match, bounded on both sides (`tel` in `Tel.:`, not in `Intel` or
/// `hotel`; `инн` not in `инновация`). CJK words and explicit Cyrillic stems allow trailing letters.
fn near(text: &str, s: usize, e: usize, words: &[&str]) -> bool {
    let a = around(text, s, e);
    words.iter().any(|w| {
        let check_left = w
            .chars()
            .next()
            .is_some_and(|c| c.is_alphabetic() && !is_cjk(c));
        let is_stem = matches!(*w, "страхов" | "паспорт");
        let check_right = !is_stem
            && w.chars()
                .next_back()
                .is_some_and(|c| c.is_alphabetic() && !is_cjk(c));
        a.match_indices(w).any(|(i, _)| {
            let left_ok = !check_left
                || a[..i]
                    .chars()
                    .next_back()
                    .is_none_or(|c| !c.is_alphabetic());
            let right_ok = !check_right
                || a[i + w.len()..]
                    .chars()
                    .next()
                    .is_none_or(|c| !c.is_alphabetic());
            left_ok && right_ok
        })
    })
}

fn glued(text: &str, s: usize, e: usize) -> bool {
    let p = text[..s].chars().next_back();
    let n = text[e..].chars().next();
    p.is_some_and(|c| c.is_alphanumeric()) || n.is_some_and(|c| c.is_alphanumeric())
}

fn dv(s: &str) -> Vec<u32> {
    s.bytes()
        .filter(u8::is_ascii_digit)
        .map(|b| (b - b'0') as u32)
        .collect()
}

/// RU INN, 10 (legal entity) or 12 digits (individual), validated via `stdnum`.
pub fn ru_inn_valid(s: &str) -> bool {
    country::ru::INN.validate(s).is_ok()
}

/// RU SNILS (11 digits, the last two are the check number; not yet in `stdnum` 0.2).
pub fn ru_snils_valid(s: &str) -> bool {
    let d = dv(s);
    if d.len() != 11 {
        return false;
    }
    let sum: u32 = d[..9]
        .iter()
        .enumerate()
        .map(|(i, x)| x * (9 - i as u32))
        .sum();
    let check = match sum {
        0..=99 => sum,
        100 | 101 => 0,
        _ => match sum % 101 {
            100 => 0,
            r => r,
        },
    };
    check == d[9] * 10 + d[10]
}

/// RU OGRN (13 digits) or OGRNIP (15 digits; not yet in `stdnum` 0.2).
pub fn ru_ogrn_valid(s: &str) -> bool {
    let d: String = s.chars().filter(char::is_ascii_digit).collect();
    let (body, m) = match d.len() {
        13 => (&d[..12], 11u64),
        15 => (&d[..14], 13u64),
        _ => return false,
    };
    let Ok(n) = body.parse::<u64>() else {
        return false;
    };
    let last = d.as_bytes()[d.len() - 1] - b'0';
    ((n % m) % 10) as u8 == last
}

/// PL PESEL: check digit and valid birth date, via `stdnum`.
pub fn pl_pesel_valid(s: &str) -> bool {
    country::pl::PESEL.validate(s).is_ok()
}

/// PL NIP (tax number), via `stdnum`.
pub fn pl_nip_valid(s: &str) -> bool {
    country::pl::NIP.validate(s).is_ok()
}

/// DE Steuer-ID (11 digits, ISO 7064 MOD 11,10), via `stdnum`.
pub fn de_steuer_id_valid(s: &str) -> bool {
    country::de::IDNR.validate(s).is_ok()
}

/// ES DNI (8 digits + letter) or NIE (X/Y/Z + 7 digits + letter), via `stdnum`.
pub fn es_dni_valid(prefix: &str, digits: &str, letter: char) -> bool {
    let full = format!("{prefix}{digits}{letter}");
    if prefix.is_empty() {
        digits.len() == 8 && country::es::DNI.validate(&full).is_ok()
    } else {
        digits.len() == 7 && country::es::NIE.validate(&full).is_ok()
    }
}

/// IT codice fiscale format and check letter, via `stdnum`.
pub fn it_cf_valid(s: &str) -> bool {
    country::it::CODICEFISCALE.validate(s).is_ok()
}

/// FR NIR key: 97 - (number mod 97), via `stdnum`.
pub fn fr_nir_valid(body13: &str, key: &str) -> bool {
    body13.len() == 13
        && key.len() == 2
        && country::fr::NIR.validate(&format!("{body13}{key}")).is_ok()
}

/// ISO 13616 / SWIFT IBAN Registry validation (country length, BBAN structure, mod-97).
pub fn iban_valid(s: &str) -> bool {
    iban_validation_rs::validate_iban_str(s).is_ok()
}

const INN_WORDS: &[&str] = &["инн", "inn", "taxpayer"];
const SNILS_WORDS: &[&str] = &["снилс", "страхов", "snils"];
const OGRN_WORDS: &[&str] = &["огрн", "ogrn"];
const PESEL_WORDS: &[&str] = &["pesel"];
const NIP_WORDS: &[&str] = &["nip"];
const STEUER_WORDS: &[&str] = &[
    "steuer-id",
    "steuerid",
    "steuer-identifikationsnummer",
    "steueridentifikationsnummer",
    "identifikationsnummer",
    "idnr",
    "tin",
];
const SSN_WORDS: &[&str] = &["ssn", "social security"];
const NINO_WORDS: &[&str] = &["national insurance", "nino", "ni number", "ni no"];
const NIR_WORDS: &[&str] = &[
    "sécurité sociale",
    "securite sociale",
    "nir",
    "n° ss",
    "insee",
    "numéro de sécu",
];
/// Passport words in many languages.
pub const PASSPORT_WORDS: &[&str] = &[
    "passport",
    "паспорт",
    "reisepass",
    "pass-nr",
    "passnummer",
    "passeport",
    "pasaporte",
    "passaporto",
    "passaporte",
    "paszport",
    "pasaport",
    "cestovní pas",
    "护照",
    "護照",
    "旅券",
    "여권",
    "جواز",
    "דרכון",
    "пашпарт",
];

/// Finds national identifiers (see the module table) in `text`.
pub fn scan_ids(text: &str) -> Vec<IdHit> {
    let mut out: Vec<IdHit> = Vec::new();
    let push = |out: &mut Vec<IdHit>, kind, label, s: usize, e: usize, value: String| {
        if !out.iter().any(|h| h.start < e && s < h.end) {
            out.push(IdHit {
                kind,
                label,
                start: s,
                end: e,
                value,
            });
        }
    };
    if !text.bytes().any(|b| b.is_ascii_digit()) {
        return out;
    }
    for m in re_iban().captures_iter(text) {
        let (Some(all), Some(cc)) = (m.get(0), m.get(1)) else {
            continue;
        };
        if cc.as_str() == "UA"
            || text[..all.start()]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_alphanumeric())
        {
            continue;
        }
        // Take the shortest valid SWIFT IBAN prefix so a following word is not swallowed.
        let mut clean = String::new();
        let mut end = all.start();
        let mut matched = false;
        for (i, c) in all.as_str().char_indices() {
            if c.is_ascii_alphanumeric() {
                clean.push(c);
                end = all.start() + i + c.len_utf8();
                if clean.len() >= usize::from(iban_validation_rs::IBAN_MIN_LEN)
                    && iban_valid(&clean)
                {
                    matched = true;
                    break;
                }
                if clean.len() >= usize::from(iban_validation_rs::IBAN_MAX_LEN) {
                    break;
                }
            }
        }
        if !matched {
            continue;
        }
        if text[end..]
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
            && !text[end..].starts_with(' ')
        {
            continue;
        }
        if iban_valid(&clean) {
            push(&mut out, "iban", "IBAN", all.start(), end, clean);
        }
    }
    for m in re_cf().find_iter(text) {
        if it_cf_valid(m.as_str()) {
            push(
                &mut out,
                "it_cf",
                "IT codice fiscale",
                m.start(),
                m.end(),
                m.as_str().into(),
            );
        }
    }
    for c in re_dni().captures_iter(text) {
        let (Some(all), Some(p), Some(d), Some(l)) = (c.get(0), c.get(1), c.get(2), c.get(3))
        else {
            continue;
        };
        let letter = l.as_str().chars().next().unwrap_or(' ');
        if es_dni_valid(p.as_str(), d.as_str(), letter) {
            push(
                &mut out,
                "es_dni",
                "ES DNI/NIE",
                all.start(),
                all.end(),
                format!("{}{}{}", p.as_str(), d.as_str(), letter),
            );
        }
    }
    for c in re_nino().captures_iter(text) {
        let Some(all) = c.get(0) else { continue };
        let Ok(valid) = country::gb::NINO.validate(all.as_str()) else {
            continue;
        };
        let spaced = all.as_str().matches(' ').count() == 4;
        if spaced || near(text, all.start(), all.end(), NINO_WORDS) {
            push(
                &mut out,
                "uk_nino",
                "UK NINO",
                all.start(),
                all.end(),
                valid.compact,
            );
        }
    }
    for c in re_ssn().captures_iter(text) {
        let (Some(all), Some(n)) = (c.get(0), c.get(3)) else {
            continue;
        };
        if n.as_str() == "0000" {
            continue;
        }
        let Ok(valid) = country::us::SSN.validate(all.as_str()) else {
            continue;
        };
        if near(text, all.start(), all.end(), SSN_WORDS) {
            push(
                &mut out,
                "us_ssn",
                "US SSN",
                all.start(),
                all.end(),
                valid.compact,
            );
        }
    }
    for c in re_nir().captures_iter(text) {
        let Some(all) = c.get(0) else { continue };
        let parts: Vec<&str> = (1..=6)
            .filter_map(|i| c.get(i))
            .map(|m| m.as_str())
            .collect();
        let key = c.get(7).map(|m| m.as_str()).unwrap_or("");
        let body = parts.concat();
        if body.len() == 13
            && fr_nir_valid(&body, key)
            && near(text, all.start(), all.end(), NIR_WORDS)
        {
            push(
                &mut out,
                "fr_nir",
                "FR NIR",
                all.start(),
                all.end(),
                format!("{body}{key}"),
            );
        }
    }
    for m in re_digits().find_iter(text) {
        let raw = m.as_str().trim_end_matches([' ', '-', '\u{a0}']);
        let (s, e) = (m.start(), m.start() + raw.len());
        if glued(text, s, e) {
            continue;
        }
        let d: String = raw.chars().filter(char::is_ascii_digit).collect();
        // Separators are allowed only in the usual groupings (SNILS `123-456-789 01`, NIP).
        let seps = raw.chars().any(|c| !c.is_ascii_digit());
        let checks: [DigitCheck; 7] = [
            ("ru_inn", "RU INN", INN_WORDS, ru_inn_valid, false),
            ("ru_snils", "RU SNILS", SNILS_WORDS, ru_snils_valid, true),
            ("ru_ogrn", "RU OGRN", OGRN_WORDS, ru_ogrn_valid, false),
            ("pl_pesel", "PL PESEL", PESEL_WORDS, pl_pesel_valid, false),
            ("pl_nip", "PL NIP", NIP_WORDS, pl_nip_valid, true),
            (
                "de_steuer_id",
                "DE Steuer-ID",
                STEUER_WORDS,
                de_steuer_id_valid,
                true,
            ),
            (
                "ru_inn",
                "RU INN",
                &["инн физ", "инн:"],
                ru_inn_valid,
                false,
            ),
        ];
        for (kind, label, words, valid, sep_ok) in checks {
            if (seps && !sep_ok) || !valid(&d) {
                continue;
            }
            if near(text, s, e, words) {
                push(&mut out, kind, label, s, e, d.clone());
                break;
            }
        }
    }
    for m in re_passport_no().find_iter(text) {
        if m.as_str().chars().filter(char::is_ascii_digit).count() < 5 {
            continue;
        }
        let (s, e) = (m.start(), m.end());
        if out.iter().any(|h| h.start < e && s < h.end) {
            continue;
        }
        let mut win_s = s.saturating_sub(120);
        while !text.is_char_boundary(win_s) {
            win_s += 1;
        }
        let ls = text[win_s..s].rfind('\n').map_or(win_s, |i| win_s + i + 1);
        let before: String = {
            let p = &text[ls..s];
            let n = p.chars().count();
            p.chars()
                .skip(n.saturating_sub(30))
                .collect::<String>()
                .to_lowercase()
        };
        if PASSPORT_WORDS.iter().any(|w| before.contains(w)) {
            push(&mut out, "passport", "passport", s, e, m.as_str().into());
        }
    }
    out.sort_by_key(|h| h.start);
    out
}

/// A phone number in a national format.
#[derive(Clone, PartialEq, Eq)]
pub struct PhoneMatch {
    pub start: usize,
    pub end: usize,
    /// E.164 digits with `+` when the country is known, otherwise the national digits.
    pub value: String,
    /// ISO country code (`US`, `DE`, ...), or `` when only the number shape is known.
    pub country: String,
}

impl std::fmt::Debug for PhoneMatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PhoneMatch")
            .field("country", &self.country)
            .field("start", &self.start)
            .finish_non_exhaustive()
    }
}

/// Phone words in many languages.
pub const PHONE_WORDS: &[&str] = &[
    "tel",
    "tél",
    "тел",
    "телефон",
    "телефона",
    "телефону",
    "phone",
    "моб",
    "мобільний",
    "мобильный",
    "mob",
    "mobile",
    "fax",
    "факс",
    "cell",
    "handy",
    "telefon",
    "téléphone",
    "teléfono",
    "telefono",
    "telefone",
    "tlf",
    "móvil",
    "movil",
    "cellulare",
    "celular",
    "portable",
    "gsm",
    "viber",
    "whatsapp",
    "telegram",
    "電話",
    "电话",
    "전화",
    "هاتف",
    "تلفن",
    "טלפון",
    "тэл",
];

lazy_re!(
    re_national,
    r"(?:^|[^\d+])((?:\(\d{2,5}\)|\d{1,5})(?:[ .\-\u00a0/]?\(?\d{1,5}\)?){1,5})"
);

/// Digit-only identifier check: kind, label, context words, validator, separators allowed.
type DigitCheck = (
    &'static str,
    &'static str,
    &'static [&'static str],
    fn(&str) -> bool,
    bool,
);

/// A phone word right before the number (`тел. `, `Tel.: `, `моб.`, `phone #`), within a few
/// punctuation characters, on the same line.
fn phone_prefixed(text: &str, s: usize) -> bool {
    let mut from = s.saturating_sub(40);
    while !text.is_char_boundary(from) {
        from += 1;
    }
    let before = &text[from..s];
    let before = before.rsplit('\n').next().unwrap_or(before).to_lowercase();
    let head = before.trim_end_matches(|c: char| {
        c.is_whitespace() || matches!(c, '.' | ':' | '-' | '–' | '№' | '#' | '/' | '(' | ',')
    });
    PHONE_WORDS.iter().any(|w| {
        head.strip_suffix(w).is_some_and(|rest| {
            rest.chars()
                .next_back()
                .is_none_or(|c| !c.is_alphabetic() || is_cjk(c))
        })
    })
}

/// Context score of a phone candidate (0..100), in the spirit of Presidio's context
/// enhancement: the number shape gives the base, a phone word raises it. An unformatted run of
/// seven or more digits (`2271288`, a table ID) scores low and passes only with a phone word
/// right before it.
fn phone_score(raw: &str, ctx: bool, prefixed: bool) -> u8 {
    let longest = raw
        .split(|c: char| !c.is_ascii_digit())
        .map(str::len)
        .max()
        .unwrap_or(0);
    let base: u8 = if raw.contains('(') {
        60
    } else if longest >= 7 {
        20
    } else {
        50
    };
    let boost = if prefixed {
        40
    } else if ctx {
        15
    } else {
        0
    };
    base + boost
}

/// Minimum [`phone_score`] for a phone without a country-specific shape.
const PHONE_MIN_SCORE: u8 = 60;

fn regions_for_lang(lang: &str) -> &'static [rlibphonenumber::Region] {
    use rlibphonenumber::Region;
    match lang {
        "uk" => &[Region::UA],
        "ru" => &[Region::RU, Region::UA],
        "be" => &[Region::BY, Region::UA],
        "kk" => &[Region::KZ],
        "de" => &[Region::DE, Region::AT, Region::CH],
        "fr" => &[Region::FR, Region::BE, Region::CH],
        "it" => &[Region::IT],
        "es" => &[Region::ES],
        "pl" => &[Region::PL],
        "tr" => &[Region::TR],
        "nl" => &[Region::NL, Region::BE],
        "pt" => &[Region::PT, Region::BR],
        "cs" => &[Region::CZ],
        // English or undetected text is common in Ukrainian and German documents too.
        "en" | "und" => &[Region::US, Region::GB, Region::CA, Region::UA, Region::DE],
        _ => &[Region::UA, Region::US, Region::GB, Region::DE],
    }
}

/// Parses and validates a phone number via Google `libphonenumber` (`rlibphonenumber`), returning
/// its canonical E.164 value and ISO 3166-1 alpha-2 country code.
pub fn parse_phone(raw: &str, lang: &str) -> Option<(String, String)> {
    use rlibphonenumber::{PhoneNumberFormat, PHONE_NUMBER_UTIL};
    let trimmed = raw.trim();
    if trimmed.starts_with('+') {
        let num = PHONE_NUMBER_UTIL.parse(trimmed, None).ok()?;
        if !PHONE_NUMBER_UTIL.is_valid_number(&num) {
            return None;
        }
        let region = PHONE_NUMBER_UTIL.get_region_for_number(&num)?;
        let e164 = PHONE_NUMBER_UTIL
            .format(&num, PhoneNumberFormat::E164)
            .into_owned();
        let iso = format!("{region:?}");
        return Some((e164, if iso == "World" { String::new() } else { iso }));
    }
    for &region in regions_for_lang(lang) {
        if let Ok(num) = PHONE_NUMBER_UTIL.parse(trimmed, Some(region)) {
            if PHONE_NUMBER_UTIL.is_valid_number(&num) {
                let actual = PHONE_NUMBER_UTIL
                    .get_region_for_number(&num)
                    .unwrap_or(region);
                let e164 = PHONE_NUMBER_UTIL
                    .format(&num, PhoneNumberFormat::E164)
                    .into_owned();
                let iso = format!("{actual:?}");
                return Some((e164, if iso == "World" { String::new() } else { iso }));
            }
        }
    }
    None
}

/// National phone numbers without a `+` (the international form is in [`crate::pii`]):
/// validated and normalised to E.164 via `rlibphonenumber` using the document language as default
/// region. Ambiguous shapes still require a phone word on the line.
pub fn national_phones(text: &str, lang: &str) -> Vec<PhoneMatch> {
    let mut out: Vec<PhoneMatch> = Vec::new();
    for c in re_national().captures_iter(text) {
        let Some(m) = c.get(1) else { continue };
        let raw = m.as_str().trim_end_matches(|c: char| !c.is_ascii_digit());
        let (s, e) = (m.start(), m.start() + raw.len());
        if text[e..]
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_digit() || c.is_alphabetic())
        {
            continue;
        }
        let d: String = raw.chars().filter(char::is_ascii_digit).collect();
        let groups = raw
            .split(|c: char| !c.is_ascii_digit())
            .filter(|g| !g.is_empty())
            .count();
        let bare = groups < 2 && !raw.starts_with('(');
        let ctx = near(text, s, e, PHONE_WORDS);
        let prefixed = phone_prefixed(text, s);
        if bare && !(prefixed && (7..=12).contains(&d.len())) {
            continue; // a bare digit run is a number, not a phone
        }
        // Reject bare 8-digit DDMMYYYY dates (`02052016`, `04052016`) and placeholder runs (`08001111`).
        if bare && d.len() == 8 {
            let dd: u32 = d[0..2].parse().unwrap_or(0);
            let mm: u32 = d[2..4].parse().unwrap_or(0);
            let yyyy: u32 = d[4..8].parse().unwrap_or(0);
            if (1..=31).contains(&dd) && (1..=12).contains(&mm) && (1950..=2050).contains(&yyyy) {
                continue;
            }
        }
        if d.as_bytes()
            .windows(4)
            .any(|w| w[0] == w[1] && w[1] == w[2] && w[2] == w[3])
            && d.bytes().collect::<std::collections::HashSet<_>>().len() <= 3
        {
            continue;
        }
        let strongly_shaped = !bare && (raw.contains('(') || groups >= 3);
        if !ctx && !strongly_shaped {
            continue;
        }
        if phone_score(raw, ctx, prefixed) < PHONE_MIN_SCORE && !(strongly_shaped && ctx) {
            continue;
        }
        let (country, value): (String, String) = if let Some((e164, iso)) = parse_phone(raw, lang) {
            (iso, e164)
        } else if ctx && prefixed && d.len() == 7 && !d.starts_with('0') {
            // Local 7-digit city subscriber number directly prefixed by `тел.` / `Tel.`.
            (String::new(), d.clone())
        } else {
            continue;
        };
        if !out.iter().any(|p| p.start < e && s < p.end) {
            out.push(PhoneMatch {
                start: s,
                end: e,
                value,
                country,
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn english_and_undetected_text_reads_ukrainian_and_german_numbers() {
        for lang in ["en", "und"] {
            assert_eq!(
                parse_phone("044 123 45 67", lang).map(|x| x.1).as_deref(),
                Some("UA"),
                "{lang}"
            );
            assert_eq!(
                parse_phone("0151 23456789", lang).map(|x| x.1).as_deref(),
                Some("DE"),
                "{lang}"
            );
        }
    }

    fn kinds(t: &str) -> Vec<&'static str> {
        scan_ids(t).into_iter().map(|h| h.kind).collect()
    }

    #[test]
    fn check_digits() {
        assert!(ru_inn_valid("7707083893"));
        assert!(ru_inn_valid("500100732259"));
        assert!(!ru_inn_valid("7707083894"));
        assert!(ru_snils_valid("11223344595"));
        assert!(!ru_snils_valid("11223344596"));
        assert!(ru_ogrn_valid("1027700132195"));
        assert!(pl_pesel_valid("44051401359"));
        assert!(!pl_pesel_valid("44051401358"));
        assert!(pl_nip_valid("1234563218"));
        assert!(de_steuer_id_valid("86095742719"));
        assert!(!de_steuer_id_valid("86095742718"));
        assert!(es_dni_valid("", "12345678", 'Z'));
        assert!(es_dni_valid("X", "1234567", 'L'));
        assert!(it_cf_valid("RSSMRA85T10A562S"));
        assert!(!it_cf_valid("RSSMRA85T10A562T"));
        assert!(iban_valid("DE89370400440532013000"));
        assert!(iban_valid("GB82WEST12345698765432"));
        assert!(!iban_valid("DE89370400440532013001"));
        assert!(fr_nir_valid(
            "1850775123456",
            &format!("{:02}", 97 - 1850775123456u64 % 97)
        ));
    }

    #[test]
    fn ids_need_context_or_strong_format() {
        assert_eq!(kinds("ИНН 500100732259"), ["ru_inn"]);
        assert!(kinds("Заказ 500100732259").is_empty());
        assert_eq!(kinds("СНИЛС 112-233-445 95"), ["ru_snils"]);
        assert_eq!(kinds("PESEL: 44051401359"), ["pl_pesel"]);
        assert_eq!(kinds("NIP 123-456-32-18"), ["pl_nip"]);
        assert_eq!(kinds("Steuer-ID 86095742719"), ["de_steuer_id"]);
        assert_eq!(kinds("SSN 123-45-6789"), ["us_ssn"]);
        assert!(kinds("Order 123-45-6789").is_empty());
        assert_eq!(kinds("NI number AB123456C"), ["uk_nino"]);
        assert_eq!(kinds("DNI 12345678Z"), ["es_dni"]);
        assert_eq!(kinds("CF: RSSMRA85T10A562S"), ["it_cf"]);
        assert_eq!(kinds("IBAN DE89 3704 0044 0532 0130 00 BIC"), ["iban"]);
        assert_eq!(kinds("Reisepass Nr. C01X00T47"), ["passport"]);
    }

    #[test]
    fn national_phone_shapes() {
        let p = national_phones("Тел.: 8 (912) 345-67-89", "ru");
        assert_eq!(p[0].value, "+79123456789");
        let p = national_phones("Call (415) 555-2671 today", "en");
        assert_eq!(
            (p[0].country.as_str(), p[0].value.as_str()),
            ("US", "+14155552671")
        );
        let p = national_phones("Tél. 01 23 45 67 89", "fr");
        assert_eq!(p[0].country, "FR");
        let p = national_phones("Telefon: 030 1234567", "de");
        assert_eq!(p[0].country, "DE");
        assert!(national_phones("Seite 12 von 30, Jahr 2024", "de").is_empty());
        assert!(national_phones("ISBN 978-3-16-148410-0", "en").is_empty());
        // Table IDs: an unformatted 7+ digit run needs a phone word right before it.
        assert!(national_phones("12 2271288 Бабенко Є.К., тел. каф.", "uk").is_empty());
        assert!(national_phones("№ 5759084 (тел. відділу кадрів)", "uk").is_empty());
        assert!(national_phones("ID 3 5759084 phone list", "en").is_empty());
        assert_eq!(national_phones("тел. 2271288", "uk").len(), 1);
        assert_eq!(national_phones("Тел.: 22-71-288", "uk").len(), 1);
        // Real-world international numbers and date false-positives from corpus.
        assert_eq!(
            parse_phone("+49381208620", "de"),
            Some(("+49381208620".to_string(), "DE".to_string()))
        );
        assert!(national_phones("Tel.: 02052016", "de").is_empty());
        assert!(national_phones("Tel.: 08001111", "de").is_empty());
    }
}
