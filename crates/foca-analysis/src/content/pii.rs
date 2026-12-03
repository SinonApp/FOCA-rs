//! Personal data and access markings in document text (`foca-analysis::pii`).
//!
//! Detectors validate check digits wherever an official algorithm exists, so a random run of
//! digits rarely passes:
//!
//! * RNOKPP / IPN (Ukrainian individual tax number): 10 digits, weighted mod 11 check digit;
//! * EDRPOU (legal entity code): 8 digits, weighted mod 11 check digit with the second pass;
//! * IBAN `UA`: 29 characters, ISO 13616 mod 97;
//! * payment cards: Luhn plus the issuer (BIN) range and the allowed length of the brand;
//! * passports: the old booklet (two Cyrillic letters + 6 digits) and the ID card (9 digits),
//!   accepted only next to a context word;
//! * phone numbers: `+380` / national mobile format and international E.164 with a `+`;
//! * access restriction markings (`ДСК`, `Для службового користування`, `Таємно`,
//!   `Confidential`, `Draft`, …) recognised only as a stamp line at the top or bottom of a
//!   page or block, never inside a sentence or before a series number (see
//!   [`crate::content::markings`]).
//!
//! Values are wrapped in [`SecretValue`]: `Debug`/`Display` print only the mask, the context
//! carries the value as `{{s:…}}` exactly like secrets. Stored text and [`annotate`] keep full
//! values (the user sees what the document holds); [`redact`] returns text with every secret
//! and PII value replaced by its mask, for logs, AI payloads and the masked report option.

use std::sync::OnceLock;

use foca_core::{api::SecretValue, Severity};
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::secrets;
pub use crate::secrets::mask_markers;

/// PII category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PiiKind {
    Rnokpp,
    Edrpou,
    Iban,
    Card,
    Passport,
    IdCard,
    Phone,
    /// Access restriction marking (not a personal value, kept unmasked in `detail`).
    Marking,
}

impl PiiKind {
    pub fn id(self) -> &'static str {
        match self {
            PiiKind::Rnokpp => "rnokpp",
            PiiKind::Edrpou => "edrpou",
            PiiKind::Iban => "iban",
            PiiKind::Card => "card",
            PiiKind::Passport => "passport",
            PiiKind::IdCard => "id_card",
            PiiKind::Phone => "phone",
            PiiKind::Marking => "marking",
        }
    }

    /// UI title of the proposed finding.
    pub fn title(self) -> &'static str {
        match self {
            PiiKind::Rnokpp => "РНОКПП (ІПН) физлица в документе",
            PiiKind::Edrpou => "Код ЄДРПОУ в документе",
            PiiKind::Iban => "Номер счёта IBAN в документе",
            PiiKind::Card => "Номер банковской карты в документе",
            PiiKind::Passport => "Серия и номер паспорта в документе",
            PiiKind::IdCard => "Номер ID-карты в документе",
            PiiKind::Phone => "Номер телефона в документе",
            PiiKind::Marking => "Гриф ограничения доступа в документе",
        }
    }

    /// Default severity (markings get theirs from the marking level).
    pub fn sev(self) -> Severity {
        match self {
            PiiKind::Card | PiiKind::Passport | PiiKind::IdCard => Severity::High,
            // High next to a person's name or with several values ([`summarize`]); an
            // organisation's own account (requisites) is low.
            PiiKind::Rnokpp | PiiKind::Iban => Severity::Medium,
            PiiKind::Edrpou => Severity::Info,
            PiiKind::Phone => Severity::Low,
            PiiKind::Marking => Severity::Medium,
        }
    }
}

/// How sure the detector is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// Valid check digit only.
    Medium,
    /// Valid check digit (where applicable) and a context word nearby.
    High,
}

/// A detected PII value or marking. `value` and `context` are masked in `Debug`.
#[derive(Clone, PartialEq, Serialize)]
pub struct PiiHit {
    pub kind: PiiKind,
    pub title: String,
    pub sev: Severity,
    /// Normalised value (digits only for numbers, `UA…` without spaces for IBAN).
    pub value: SecretValue,
    /// Byte range of the raw match in the scanned text.
    pub start: usize,
    pub end: usize,
    /// The line with the value wrapped as `{{s:…}}` (masked by the UI like secrets).
    pub context: String,
    /// `place` or `place, строка N`.
    pub location: String,
    pub confidence: Confidence,
    /// Non-sensitive detail: card brand, IBAN bank code (MFO), the marking text.
    pub detail: Option<String>,
}

impl std::fmt::Debug for PiiHit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PiiHit")
            .field("kind", &self.kind)
            .field("sev", &self.sev)
            .field("value", &self.value)
            .field("start", &self.start)
            .field("end", &self.end)
            .field("context", &format_args!("<{} bytes>", self.context.len()))
            .field("location", &self.location)
            .field("confidence", &self.confidence)
            .field("detail", &self.detail)
            .finish()
    }
}

impl PiiHit {
    /// Category of the value.
    pub fn kind(&self) -> PiiKind {
        self.kind
    }

    /// The normalised value (exposed: callers show it to the user or compare it).
    pub fn value(&self) -> &str {
        self.value.expose()
    }
}

/// Maximum text size scanned in one call; the rest is ignored (time budget on a phone).
pub const MAX_SCAN_BYTES: usize = 4 * 1024 * 1024;
/// Maximum hits returned per call.
pub const MAX_HITS: usize = 500;

fn re(p: &str) -> Regex {
    Regex::new(p).expect("builtin PII regex")
}

macro_rules! lazy_re {
    ($name:ident, $pat:expr) => {
        fn $name() -> &'static Regex {
            static R: OnceLock<Regex> = OnceLock::new();
            R.get_or_init(|| re($pat))
        }
    };
}

lazy_re!(re_iban, r"(?i)\bUA[ \u00a0]?\d{2}(?:[ \u00a0]?\d){25}\b");
lazy_re!(re_card, r"\b\d(?:[ \-]?\d){11,18}\b");
lazy_re!(re_d10, r"\b\d{10}\b");
lazy_re!(re_d8, r"\b\d{8}\b");
lazy_re!(
    re_passport,
    r"(?:^|[^\p{L}\p{N}])([АВЕІКМНОРСТХЮЯБГДЖЗЛПУФЦЧШЩЄЇҐ]{2})[ \u00a0]?(?:№[ \u00a0]?)?(\d{6})\b"
);
lazy_re!(re_d9, r"\b\d{9}\b");
lazy_re!(
    re_phone_ua,
    r"(?:\+[ \u00a0]?|\b)38[ \u00a0\-]?\(?0[ \u00a0\-]?[1-9]\d\)?[ \u00a0\-]?\d{3}[ \u00a0\-]?\d{2}[ \u00a0\-]?\d{2}\b|(?:^|[^\d+])(\(?0(?:39|50|63|66|67|68|73|89|91|92|93|94|95|96|97|98|99)\)?[ \u00a0\-]\d{3}[ \u00a0\-]?\d{2}[ \u00a0\-]?\d{2})\b"
);
lazy_re!(
    re_phone_intl,
    r"\+[1-9]\d{0,2}(?:[ \u00a0.\-]?\(?\d{1,4}\)?){2,5}\b"
);

/// Finds PII values and access markings in `text`. `place` names the location; for
/// multi-line text the line number is appended.
pub fn scan(text: &str, place: &str) -> Vec<PiiHit> {
    scan_inner(text, place, true, Some(MAX_HITS))
}

fn scan_inner(text: &str, place: &str, dedup: bool, max_hits: Option<usize>) -> Vec<PiiHit> {
    let text = clip(text, MAX_SCAN_BYTES);
    let mut out: Vec<PiiHit> = Vec::new();
    if text.len() < 3 {
        return out;
    }
    let lower = text.to_lowercase();
    let has_digits = text.bytes().any(|b| b.is_ascii_digit());
    let has_cyrillic = text
        .chars()
        .any(|ch| ('\u{0400}'..='\u{04FF}').contains(&ch));
    let ctx = Ctx {
        text,
        place,
        multiline: text.contains('\n'),
        has_cyrillic,
        dedup,
        max_hits,
    };
    if has_digits {
        iban(&ctx, &mut out);
        cards(&ctx, &mut out);
        rnokpp(&ctx, &mut out);
        edrpou(&ctx, &mut out);
        if lower.contains("паспорт")
            || lower.contains("passport")
            || lower.contains("серія")
            || lower.contains("серия")
            || IDCARD_WORDS
                .iter()
                .any(|w| lower.contains(w.trim_end_matches('*')))
        {
            passports(&ctx, &mut out);
        }
        phones(&ctx, &mut out);
    }
    markings(&ctx, &mut out);
    out.sort_by_key(|h| h.start);
    if let Some(m) = max_hits {
        out.truncate(m);
    }
    out
}

struct Ctx<'a> {
    text: &'a str,
    place: &'a str,
    multiline: bool,
    has_cyrillic: bool,
    dedup: bool,
    max_hits: Option<usize>,
}

impl Ctx<'_> {
    fn overlaps(out: &[PiiHit], s: usize, e: usize) -> bool {
        out.iter().any(|h| h.start < e && s < h.end)
    }

    #[allow(clippy::too_many_arguments)]
    fn push(
        &self,
        out: &mut Vec<PiiHit>,
        kind: PiiKind,
        s: usize,
        e: usize,
        value: String,
        confidence: Confidence,
        detail: Option<String>,
        sev: Option<Severity>,
    ) {
        if self.max_hits.is_some_and(|m| out.len() >= m) || Self::overlaps(out, s, e) {
            return;
        }
        // One value, one hit per kind (disabled when collecting all occurrences to mask).
        if self.dedup
            && kind != PiiKind::Marking
            && out
                .iter()
                .any(|h| h.kind == kind && h.value.expose() == value)
        {
            return;
        }
        let location = if self.multiline {
            let line = self.text[..s].matches('\n').count() + 1;
            format!("{}, строка {line}", self.place)
        } else {
            self.place.to_string()
        };
        out.push(PiiHit {
            kind,
            title: kind.title().to_string(),
            sev: sev.unwrap_or(kind.sev()),
            value: SecretValue::new(value),
            start: s,
            end: e,
            context: if kind == PiiKind::Marking {
                line_of(self.text, s, e).trim().to_string()
            } else {
                secret_context(self.text, s, e)
            },
            location,
            confidence,
            detail,
        });
    }

    /// Lower-cased text of up to `n` characters before byte `s` (same line or the previous one).
    fn before(&self, s: usize, n: usize) -> String {
        let b = &self.text[..s];
        let start = b
            .char_indices()
            .rev()
            .nth(n.saturating_sub(1))
            .map(|(i, _)| i)
            .unwrap_or(0);
        b[start..].to_lowercase()
    }

    fn after(&self, e: usize, n: usize) -> String {
        let a = &self.text[e..];
        let end = a.char_indices().nth(n).map(|(i, _)| i).unwrap_or(a.len());
        a[..end].to_lowercase()
    }

    /// A person's full name within ~80 characters around the value.
    fn near_name(&self, s: usize, e: usize) -> bool {
        let mut a = s.saturating_sub(240);
        while !self.text.is_char_boundary(a) {
            a -= 1;
        }
        let mut b = (e + 240).min(self.text.len());
        while !self.text.is_char_boundary(b) {
            b += 1;
        }
        let around: String = {
            let before: String = self.text[a..s].chars().rev().take(80).collect();
            let after: String = self.text[e..b].chars().take(80).collect();
            before.chars().rev().collect::<String>() + " " + &after
        };
        re_person().is_match(&around)
    }

    fn near(&self, s: usize, e: usize, words: &[&str]) -> bool {
        let b = self.before(s, 60);
        let a = self.after(e, 20);
        words
            .iter()
            .any(|w| contains_word(&b, w) || contains_word(&a, w))
    }

    /// Like [`Ctx::near`] with a longer look-ahead, for words that rule a value out.
    fn near_wide(&self, s: usize, e: usize, words: &[&str]) -> bool {
        let b = self.before(s, 60);
        let a = self.after(e, 60);
        words
            .iter()
            .any(|w| contains_word(&b, w) || contains_word(&a, w))
    }
}

fn contains_word(haystack: &str, pattern: &str) -> bool {
    let (prefix_only, w) = match pattern.strip_suffix('*') {
        Some(stem) => (true, stem),
        None => (false, pattern),
    };
    if w.is_empty() {
        return false;
    }
    let check_left = w.chars().next().is_some_and(char::is_alphabetic);
    let check_right = !prefix_only && w.chars().next_back().is_some_and(char::is_alphabetic);
    haystack.match_indices(w).any(|(i, _)| {
        let left_ok = !check_left
            || haystack[..i]
                .chars()
                .next_back()
                .is_none_or(|c| !c.is_alphabetic());
        let right_ok = !check_right
            || haystack[i + w.len()..]
                .chars()
                .next()
                .is_none_or(|c| !c.is_alphabetic());
        left_ok && right_ok
    })
}

fn digits(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_digit()).collect()
}

fn dvec(s: &str) -> Vec<u32> {
    s.bytes()
        .filter(u8::is_ascii_digit)
        .map(|b| (b - b'0') as u32)
        .collect()
}

/// `true` when the match is glued to other digits or a decimal separator (part of a longer
/// number, an amount or a version).
fn glued(text: &str, s: usize, e: usize) -> bool {
    let prev = text[..s].chars().next_back();
    let prev2 = text[..s].chars().rev().nth(1);
    let next = text[e..].chars().next();
    let next2 = text[e..].chars().nth(1);
    let digitish = |c: Option<char>| c.is_some_and(|c| c.is_ascii_digit());
    digitish(prev)
        || digitish(next)
        || (matches!(prev, Some('.' | ',' | '-' | '/')) && digitish(prev2))
        || (matches!(next, Some('.' | ',' | '-' | '/')) && digitish(next2))
}

// ---------------- Check digits ----------------

/// RNOKPP check digit (State Tax Service algorithm): weights `-1 5 7 9 4 6 10 5 7`,
/// `(Σ mod 11) mod 10`.
pub fn rnokpp_valid(s: &str) -> bool {
    let d = dvec(s);
    if d.len() != 10 || s.len() != 10 {
        return false;
    }
    const W: [i64; 9] = [-1, 5, 7, 9, 4, 6, 10, 5, 7];
    let sum: i64 = W.iter().zip(&d).map(|(w, x)| w * *x as i64).sum();
    (sum.rem_euclid(11) % 10) as u32 == d[9]
}

/// EDRPOU check digit: weights `1..7` (or `7 1..6` for codes in 30000000..60000000), mod 11;
/// on remainder 10 the weights are increased by 2 and the remainder 10 becomes 0.
pub fn edrpou_valid(s: &str) -> bool {
    let d = dvec(s);
    if d.len() != 8 || s.len() != 8 {
        return false;
    }
    let code: u32 = s.parse().unwrap_or(0);
    let base: [u32; 7] = if (30_000_000..=60_000_000).contains(&code) {
        [7, 1, 2, 3, 4, 5, 6]
    } else {
        [1, 2, 3, 4, 5, 6, 7]
    };
    let sum = |add: u32| -> u32 { base.iter().zip(&d).map(|(w, x)| (w + add) * x).sum() };
    let mut r = sum(0) % 11;
    if r == 10 {
        r = sum(2) % 11;
        if r == 10 {
            r = 0;
        }
    }
    r == d[7]
}

/// ISO 13616 IBAN check (mod 97 == 1) for the `UA` format (29 characters).
pub fn iban_ua_valid(s: &str) -> bool {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    let s = s.to_ascii_uppercase();
    if s.len() != 29 || !s.starts_with("UA") || !s[2..].bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    iban_mod97(&s) == 1
}

fn iban_mod97(s: &str) -> u32 {
    let rearranged = format!("{}{}", &s[4..], &s[..4]);
    let mut r: u32 = 0;
    for c in rearranged.chars() {
        let v = match c {
            '0'..='9' => c as u32 - '0' as u32,
            'A'..='Z' => c as u32 - 'A' as u32 + 10,
            _ => return 0,
        };
        r = if v >= 10 {
            (r * 100 + v) % 97
        } else {
            (r * 10 + v) % 97
        };
    }
    r
}

pub fn luhn_valid(s: &str) -> bool {
    let d = dvec(s);
    if d.len() < 12 {
        return false;
    }
    let sum: u32 = d
        .iter()
        .rev()
        .enumerate()
        .map(|(i, &x)| {
            if i % 2 == 1 {
                let y = x * 2;
                if y > 9 {
                    y - 9
                } else {
                    y
                }
            } else {
                x
            }
        })
        .sum();
    sum.is_multiple_of(10)
}

/// Card brand by issuer range and length; `None` if the number fits no known brand.
pub fn card_brand(num: &str) -> Option<&'static str> {
    let n = num.len();
    let p = |k: usize| -> u32 { num.get(..k).and_then(|x| x.parse().ok()).unwrap_or(0) };
    let brand = if num.starts_with('4') && matches!(n, 13 | 16 | 19) {
        "Visa"
    } else if ((51..=55).contains(&p(2)) || (2221..=2720).contains(&p(4))) && n == 16 {
        "Mastercard"
    } else if matches!(p(2), 34 | 37) && n == 15 {
        "American Express"
    } else if p(4) == 9804 && n == 16 {
        "ПРОСТІР"
    } else if (2200..=2204).contains(&p(4)) && n == 16 {
        "Mir"
    } else if (3528..=3589).contains(&p(4)) && (16..=19).contains(&n) {
        "JCB"
    } else if (p(4) == 6011 || p(2) == 65 || (644..=649).contains(&p(3))) && (16..=19).contains(&n)
    {
        "Discover"
    } else if p(2) == 62 && (16..=19).contains(&n) {
        "UnionPay"
    } else if (matches!(
        p(4),
        5018 | 5020 | 5038 | 5893 | 6304 | 6759 | 6761 | 6762 | 6763
    ) || matches!(p(2), 50 | 56..=58 | 67))
        && (16..=19).contains(&n)
    {
        "Maestro"
    } else {
        return None;
    };
    Some(brand)
}

// ---------------- Detectors ----------------

const RNOKPP_WORDS: &[&str] = &[
    "рнокпп",
    "іпн",
    "инн",
    "ідентифікаційний номер",
    "идентификационный номер",
    "ідентифікаційний код",
    "податковий номер",
    "реєстраційний номер облікової картки",
    "tax id",
    "taxpayer",
    "tin",
];
const EDRPOU_WORDS: &[&str] = &[
    "єдрпоу",
    "едрпоу",
    "edrpou",
    "usreou",
    "код юридичної особи",
];
const PASSPORT_WORDS: &[&str] = &["паспорт*", "passport", "серія", "серия"];
/// Series and numbers of other papers (qualification and professional certificates,
/// diplomas, attestation decisions): not a passport unless the word passport is there.
const NOT_PASSPORT_WORDS: &[&str] = &[
    "кваліфікаційн*",
    "квалификацион*",
    "сертифікат*",
    "сертификат*",
    "certificate*",
    "атестаці*",
    "аттестац*",
    "диплом*",
    "diploma*",
    "свідоцтв*",
    "свидетельств*",
    "ліценз*",
    "лиценз*",
    "бланк*",
];
/// Ten-digit numbers of patents, bulletins, land registry and territory codes: never a tax
/// number without an explicit tax number label.
const NOT_RNOKPP_WORDS: &[&str] = &[
    "пат.",
    "патент*",
    "patent*",
    "заявл.",
    "опубл.",
    "бюл.",
    "кадастров*",
    "cadastr*",
    "коатуу",
    "катоттг",
    "koatuu",
];
const IDCARD_WORDS: &[&str] = &[
    "id-карт*",
    "id карт*",
    "ід-карт*",
    "id-card*",
    "id card*",
    "паспорт громадянина україни",
    "номер документа",
    "документ №",
];
const CARD_WORDS: &[&str] = &[
    "картк*",
    "карточ*",
    "номер карт*",
    "№ карт*",
    "банківськ* карт*",
    "банковск* карт*",
    "платіжн* карт*",
    "платежн* карт*",
    "кредитн* карт*",
    "дебетов* карт*",
    "credit card",
    "debit card",
    "payment card",
    "bank card",
    "card number",
    "card no",
    "card #",
    "visa",
    "mastercard",
    "№ рахунку",
    "cvv",
    "cvc",
    "термін дії",
    "срок действия",
    "expiry",
    "exp.",
    "valid thru",
];
/// Words of an organisation's requisites (its own account in a licence or invoice).
const ORG_WORDS: &[&str] = &[
    "єдрпоу",
    "едрпоу",
    "тов ",
    "університет*",
    "университет*",
    "установ*",
    "заклад*",
    "підприємств*",
    "предприят*",
    "казначейств*",
    "дксу",
    "реквізит*",
    "реквизит*",
    "юридична адреса",
    "юридический адрес",
];
/// A person's full name: surname with initials, three capitalised words, or a ПІБ label.
fn re_person() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        re(r"(?:\b(?:ПІБ|ФІО|ФИО|П\.І\.Б\.|Ф\.И\.О\.)|[А-ЯІЇЄҐ][а-яіїєґ'’]{2,}\s+[А-ЯІЇЄҐ]\.\s?[А-ЯІЇЄҐ]\.|[А-ЯІЇЄҐ]\.\s?[А-ЯІЇЄҐ]\.\s?[А-ЯІЇЄҐ][а-яіїєґ'’]{2,}|[А-ЯІЇЄҐ][а-яіїєґ'’]{2,}\s+[А-ЯІЇЄҐ][а-яіїєґ'’]{2,}\s+[А-ЯІЇЄҐ][а-яіїєґ'’]{2,}(?:вич|вна|ович|івна|ївна|евич|евна|ич|на)\b|[А-ЯІЇЄҐ][а-яіїєґ'’]{2,}\s+[А-ЯІЇЄҐ][а-яіїєґ'’]+(?:енко|ук|юк|чук|ський|цький|ська|цька|ов|ова|ев|ева|ін|іна|ин|ина|як|ко)\b)")
    })
}
const PHONE_WORDS: &[&str] = &[
    "тел",
    "телефон*",
    "моб",
    "мобільн*",
    "мобильн*",
    "mobile",
    "phone",
    "tel",
    "факс",
    "fax",
    "viber",
    "telegram",
];

const PUBLIC_CONTACT_WORDS: &[&str] = &[
    "контакт-центр*",
    "контактний центр*",
    "контактный центр*",
    "contact center*",
    "contact-center*",
    "call-центр*",
    "call center*",
    "кол-центр*",
    "гаряча ліні*",
    "гарячої ліні*",
    "горячая лини*",
    "hotline",
    "телефон довір*",
    "телефон довер*",
    "єспл",
    "еспч",
    "echr",
    "факс",
    "fax",
    "приймальн*",
    "приемн*",
    "довідков*",
    "справочн*",
    "канцелярі*",
    "канцеляри*",
    "прес-служб*",
    "пресс-служб*",
];

fn iban(c: &Ctx, out: &mut Vec<PiiHit>) {
    for m in re_iban().find_iter(c.text) {
        let v: String = m
            .as_str()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .collect::<String>()
            .to_ascii_uppercase();
        if iban_ua_valid(&v) {
            let mfo = v[4..10].to_string();
            // State Treasury of Ukraine (ДКСУ central/local budget accounts) are public
            // institutional requisites, never personal PII.
            if matches!(mfo.as_str(), "820172" | "899998") {
                continue;
            }
            let sev = if c.near_name(m.start(), m.end()) {
                Some(Severity::High)
            } else if c.near(m.start(), m.end(), ORG_WORDS) {
                Some(Severity::Low)
            } else {
                None
            };
            c.push(
                out,
                PiiKind::Iban,
                m.start(),
                m.end(),
                v,
                Confidence::High,
                Some(format!("МФО {mfo}")),
                sev,
            );
        }
    }
}

/// Standard payment-card digit groupings when separated by spaces or dashes. Rejects arbitrary
/// table columns joined by spaces (`506 132756 16186 500`).
fn valid_card_grouping(raw: &str) -> bool {
    let sep = if raw.contains(' ') {
        ' '
    } else if raw.contains('-') {
        '-'
    } else {
        return true; // contiguous digits
    };
    let lens: Vec<usize> = raw.split(sep).map(str::len).collect();
    matches!(
        lens.as_slice(),
        [4, 4, 4, 4] | [4, 6, 5] | [4, 6, 4] | [4, 4, 4, 4, 1..=3] | [4, 4, 4, 1] | [4, 4, 4, 3]
    )
}

fn cards(c: &Ctx, out: &mut Vec<PiiHit>) {
    for m in re_card().find_iter(c.text) {
        let raw = m.as_str();
        // Separators must be consistent: none, only spaces or only dashes, and in standard card
        // groups (4-4-4-4, 4-6-5, etc.) so space-separated table columns are not stitched together.
        if (raw.contains(' ') && raw.contains('-')) || !valid_card_grouping(raw) {
            continue;
        }
        if glued(c.text, m.start(), m.end()) {
            continue;
        }
        // Reject numbers embedded in URLs (`/viaf/41602426393524`, `-4942697814001-mm`).
        let prev_b = c.text[..m.start()].bytes().next_back();
        let next_b = c.text[m.end()..].bytes().next();
        if prev_b.is_some_and(|b| matches!(b, b'/' | b'=' | b'?' | b'&'))
            || (prev_b == Some(b'-')
                && c.text[..m.start().saturating_sub(1)]
                    .bytes()
                    .next_back()
                    .is_some_and(|b| b.is_ascii_alphanumeric()))
            || (next_b == Some(b'-')
                && c.text[m.end() + 1..]
                    .bytes()
                    .next()
                    .is_some_and(|b| b.is_ascii_alphanumeric()))
        {
            continue;
        }
        // Space-grouped card (`4267 4590 4860 5073`) adjacent to another space-separated numeric
        // column (`... 5213 5338`) is a multi-column statistical table row, not a card number.
        if raw.contains(' ') {
            let before_col = c.text[..m.start()]
                .strip_suffix(' ')
                .and_then(|s| s.bytes().next_back())
                .is_some_and(|b| b.is_ascii_digit());
            let after_col = c.text[m.end()..]
                .strip_prefix(' ')
                .and_then(|s| s.bytes().next())
                .is_some_and(|b| b.is_ascii_digit());
            if before_col || after_col {
                continue;
            }
        }
        let num = digits(raw);
        if !(12..=19).contains(&num.len()) || num.bytes().all(|b| b == num.as_bytes()[0]) {
            continue;
        }
        if !luhn_valid(&num) {
            continue;
        }
        let Some(brand) = card_brand(&num) else {
            continue;
        };
        // Card context: a card word, CVV or expiry nearby, or the printed 4x4 grouping.
        // Without it a lone Luhn-valid number is dropped from the findings ([`summarize`]),
        // still masked.
        let grouped =
            raw.len() == 19 && raw.split([' ', '-']).filter(|g| g.len() == 4).count() == 4;
        let conf = if grouped || c.near(m.start(), m.end(), CARD_WORDS) {
            Confidence::High
        } else {
            Confidence::Medium
        };
        c.push(
            out,
            PiiKind::Card,
            m.start(),
            m.end(),
            num,
            conf,
            Some(brand.to_string()),
            None,
        );
    }
}

fn rnokpp(c: &Ctx, out: &mut Vec<PiiHit>) {
    for m in re_d10().find_iter(c.text) {
        let v = m.as_str();
        if glued(c.text, m.start(), m.end()) || !rnokpp_valid(v) {
            continue;
        }
        if c.text[..m.start()]
            .bytes()
            .next_back()
            .is_some_and(|b| matches!(b, b'+' | b'=' | b'/' | b'#' | b'?' | b'&'))
        {
            continue;
        }
        // Land registry numbers `NNNNNNNNNN:NN:NNN:NNNN` and other colon-joined codes.
        let after = &c.text[m.end()..];
        if after.starts_with(':') && after[1..].starts_with(|ch: char| ch.is_ascii_digit()) {
            continue;
        }
        let ctx = c.near(m.start(), m.end(), RNOKPP_WORDS);
        if !ctx && (!c.has_cyrillic || c.near_wide(m.start(), m.end(), NOT_RNOKPP_WORDS)) {
            continue;
        }
        // Without a context word demand a plausible birth date: the first five digits are
        // days since 1899-12-31, so a leading zero (born before 1927) or a phone-like
        // `0XX…` is rejected, as is a date in the future (> ~2026).
        if !ctx {
            let days: u32 = v[..5].parse().unwrap_or(0);
            if !(10_000..=46_500).contains(&days) || c.near(m.start(), m.end(), PHONE_WORDS) {
                continue;
            }
        }
        c.push(
            out,
            PiiKind::Rnokpp,
            m.start(),
            m.end(),
            v.to_string(),
            if ctx {
                Confidence::High
            } else {
                Confidence::Medium
            },
            None,
            c.near_name(m.start(), m.end()).then_some(Severity::High),
        );
    }
}

fn edrpou(c: &Ctx, out: &mut Vec<PiiHit>) {
    for m in re_d8().find_iter(c.text) {
        let v = m.as_str();
        if glued(c.text, m.start(), m.end()) || !edrpou_valid(v) {
            continue;
        }
        // Eight digits are everywhere (dates, amounts): the context word is mandatory.
        if !c.near(m.start(), m.end(), EDRPOU_WORDS) {
            continue;
        }
        c.push(
            out,
            PiiKind::Edrpou,
            m.start(),
            m.end(),
            v.to_string(),
            Confidence::High,
            None,
            None,
        );
    }
}

fn passports(c: &Ctx, out: &mut Vec<PiiHit>) {
    for cap in re_passport().captures_iter(c.text) {
        let (Some(ser), Some(num)) = (cap.get(1), cap.get(2)) else {
            continue;
        };
        if glued(c.text, num.start(), num.end()) {
            continue;
        }
        if !c.near(ser.start(), num.end(), PASSPORT_WORDS) {
            continue;
        }
        if c.near_wide(ser.start(), num.end(), NOT_PASSPORT_WORDS)
            && !c.near(ser.start(), num.end(), &["паспорт*", "passport"])
        {
            continue;
        }
        c.push(
            out,
            PiiKind::Passport,
            ser.start(),
            num.end(),
            format!("{}{}", ser.as_str(), num.as_str()),
            Confidence::High,
            None,
            None,
        );
    }
    for m in re_d9().find_iter(c.text) {
        if glued(c.text, m.start(), m.end()) {
            continue;
        }
        if !c.near(m.start(), m.end(), IDCARD_WORDS) {
            continue;
        }
        c.push(
            out,
            PiiKind::IdCard,
            m.start(),
            m.end(),
            m.as_str().to_string(),
            Confidence::High,
            None,
            None,
        );
    }
}

fn phones(c: &Ctx, out: &mut Vec<PiiHit>) {
    for cap in re_phone_ua().captures_iter(c.text) {
        let m = cap.get(1).or_else(|| cap.get(0)).expect("match");
        let (s, e) = (m.start(), m.end());
        if glued(c.text, s, e) || c.near(s, e, PUBLIC_CONTACT_WORDS) {
            continue;
        }
        // Reject numeric IDs embedded inside URL paths (`/proyecto/38003185-0001/`).
        if c.text[..s].ends_with('/') && c.text[e..].starts_with('/') {
            continue;
        }
        let mut d = digits(m.as_str());
        if d.len() == 10 {
            d = format!("38{d}");
        }
        // Ukrainian numbers are +380 followed by a non-zero area/operator digit (1..=9).
        if d.len() != 12 || d.as_bytes()[3] == b'0' {
            continue;
        }
        let conf = if c.near(s, e, PHONE_WORDS) {
            Confidence::High
        } else {
            Confidence::Medium
        };
        c.push(out, PiiKind::Phone, s, e, format!("+{d}"), conf, None, None);
    }
    for m in re_phone_intl().find_iter(c.text) {
        let raw = m.as_str();
        let d = digits(raw);
        // Reject Unicode codepoint ranges (`U+2016-2017`) and alphanumeric prefixes before `+`.
        let prev_alnum = c.text[..m.start()]
            .chars()
            .next_back()
            .is_some_and(|ch| ch.is_alphanumeric());
        if prev_alnum
            || d.starts_with("380")
            || !(8..=15).contains(&d.len())
            || glued(c.text, m.start(), m.end())
            || c.near(m.start(), m.end(), PUBLIC_CONTACT_WORDS)
        {
            continue;
        }
        // A bare `+` followed by digits with dots is more likely arithmetic or a version.
        if raw.contains('.') && !c.near(m.start(), m.end(), PHONE_WORDS) {
            continue;
        }
        let conf = if c.near(m.start(), m.end(), PHONE_WORDS) {
            Confidence::High
        } else {
            Confidence::Medium
        };
        c.push(
            out,
            PiiKind::Phone,
            m.start(),
            m.end(),
            format!("+{d}"),
            conf,
            None,
            None,
        );
    }
}

fn line_of(text: &str, s: usize, e: usize) -> &str {
    let mut win_s = s.saturating_sub(256);
    while !text.is_char_boundary(win_s) {
        win_s += 1;
    }
    let mut win_e = (e + 256).min(text.len());
    while !text.is_char_boundary(win_e) {
        win_e -= 1;
    }
    let ls = text[win_s..s].rfind('\n').map_or(win_s, |i| win_s + i + 1);
    let le = text[e..win_e].find('\n').map_or(win_e, |i| e + i);
    &text[ls..le]
}

fn markings(c: &Ctx, out: &mut Vec<PiiHit>) {
    for m in crate::content::markings::find(c.text) {
        c.push(
            out,
            PiiKind::Marking,
            m.start,
            m.end,
            m.label.to_string(),
            Confidence::High,
            Some(m.label.to_string()),
            Some(m.sev),
        );
    }
}

// ---------------- Context and redaction ----------------

fn clip(t: &str, max: usize) -> &str {
    if t.len() <= max {
        return t;
    }
    let mut end = max;
    while !t.is_char_boundary(end) {
        end -= 1;
    }
    &t[..end]
}

/// The line around the match with the value wrapped as `{{s:…}}`, 60 characters each side.
fn secret_context(text: &str, s: usize, e: usize) -> String {
    let (before, after) = around(text, s, e);
    format!(
        "{before}{{{{s:{}}}}}{after}",
        foca_core::api::escape_secret_marker(&text[s..e])
    )
}

fn secrets_mask(v: &str) -> String {
    foca_core::api::mask(v)
}

/// A sensitive byte range of a text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Span {
    pub start: usize,
    pub end: usize,
    /// `secret:<rule>` or `pii:<kind>`.
    pub label: String,
}

/// Byte ranges of secrets (built-in rules) and PII values (markings excluded) in `text`,
/// sorted and non-overlapping.
pub fn sensitive_spans(text: &str) -> Vec<Span> {
    let text = clip(text, MAX_SCAN_BYTES);
    let mut spans: Vec<Span> = Vec::new();
    for h in secrets::Rules::builtin().scan(text, "") {
        let v = h.value.expose();
        if v.is_empty() {
            continue;
        }
        let mut from = 0;
        while let Some(i) = text[from..].find(v) {
            let s = from + i;
            spans.push(Span {
                start: s,
                end: s + v.len(),
                label: format!("secret:{}", h.rule),
            });
            from = s + v.len();
        }
    }
    spans.extend(ua_ident_spans(text));
    for h in scan_inner(text, "", false, None) {
        if h.kind != PiiKind::Marking {
            spans.push(Span {
                start: h.start,
                end: h.end,
                label: format!("pii:{}", h.kind.id()),
            });
        }
    }
    spans.sort_by_key(|s| (s.start, std::cmp::Reverse(s.end)));
    let mut merged: Vec<Span> = Vec::new();
    for s in spans {
        match merged.last_mut() {
            Some(l) if s.start < l.end => {
                l.end = l.end.max(s.end);
                // Secret spans always take precedence over overlapping PII spans so `secrets=true,
                // pii=false` never lets a secret through unmasked.
                if s.label.starts_with("secret:") && !l.label.starts_with("secret:") {
                    l.label = s.label;
                }
            }
            _ => merged.push(s),
        }
    }
    merged
}

/// Text with every secret and PII value replaced by `{{s:<mask>}}`; returns the text and the
/// labels of the masked ranges.
pub fn redact(text: &str) -> (String, Vec<String>) {
    let spans = sensitive_spans(text);
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    let mut labels = Vec::new();
    for s in &spans {
        out.push_str(&text[at..s.start]);
        out.push_str("{{s:");
        out.push_str(&secrets_mask(&text[s.start..s.end]));
        out.push_str("}}");
        at = s.end;
        labels.push(s.label.clone());
    }
    out.push_str(&text[at..]);
    (out, labels)
}

// ---------------- Storage summary ----------------

lazy_re!(re_ua_ident, r"\b(?:TINUA|PNOUA|IDCUA|PASUA)-?(\d{6,})");

/// Byte ranges of the digits of Ukrainian qualified certificate identifiers (`TINUA-<РНОКПП>`,
/// `PNOUA-`, `IDCUA-`, `PASUA-`), regardless of check digits (for [`redact`]).
fn ua_ident_spans(text: &str) -> Vec<Span> {
    if !text.contains("UA") {
        return Vec::new();
    }
    re_ua_ident()
        .captures_iter(text)
        .filter_map(|c| c.get(1))
        .map(|m| Span {
            start: m.start(),
            end: m.end(),
            label: "pii:rnokpp".into(),
        })
        .collect()
}

/// The line around `text[s..e]`, 60 characters each side, as (before, after).
fn around(text: &str, s: usize, e: usize) -> (String, String) {
    let line = line_of(text, s, e);
    let ls = s - (line.as_ptr() as usize - text.as_ptr() as usize);
    let le = ls + (e - s);
    let b = &line[..ls];
    let n = b.chars().count();
    let before: String = b.chars().skip(n.saturating_sub(60)).collect();
    let after: String = line[le..].chars().take(60).collect();
    (
        before.trim_start().to_string(),
        after.trim_end().to_string(),
    )
}

/// All hits of `text` (overlaps dropped), the first of each value paired with its line.
fn hits_with_samples(text: &str, place: &str) -> Vec<(PiiHit, String)> {
    let mut at = 0;
    let mut seen: Vec<(PiiKind, String)> = Vec::new();
    let mut out = Vec::new();
    for h in scan_inner(text, place, false, Some(MAX_HITS)) {
        if h.start < at || h.end > text.len() {
            continue;
        }
        at = h.end;
        if h.kind() != PiiKind::Marking {
            let key = (h.kind(), h.value().to_string());
            if seen.contains(&key) {
                continue;
            }
            seen.push(key);
        }
        let (before, after) = around(text, h.start, h.end);
        let sample = format!("{before}{}{after}", &text[h.start..h.end]);
        out.push((h, sample));
    }
    out
}

fn summarize(hits: &[(PiiHit, String)], into: &mut Vec<foca_core::PiiFound>) {
    // A lone card-like number without card context is not reported.
    let cards: Vec<&PiiHit> = hits
        .iter()
        .map(|(h, _)| h)
        .filter(|h| h.kind() == PiiKind::Card)
        .collect();
    let mut card_values: Vec<&str> = cards.iter().map(|h| h.value()).collect();
    card_values.sort_unstable();
    card_values.dedup();
    let drop_cards =
        card_values.len() < 2 && cards.iter().all(|h| h.confidence == Confidence::Medium);
    // Several personal account or tax numbers (not an organisation's requisites): high.
    let several = |k: PiiKind| {
        let mut v: Vec<&str> = hits
            .iter()
            .filter(|(h, _)| h.kind() == k && h.sev != Severity::Low)
            .map(|(h, _)| h.value())
            .collect();
        v.sort_unstable();
        v.dedup();
        v.len() >= 2
    };
    let (many_iban, many_rnokpp) = (several(PiiKind::Iban), several(PiiKind::Rnokpp));
    // A state secret stamp becomes Critical only next to real personal values.
    let personal = hits.iter().any(|(h, _)| {
        !matches!(
            h.kind(),
            PiiKind::Marking | PiiKind::Edrpou | PiiKind::Phone
        ) && !(h.kind() == PiiKind::Card && drop_cards)
    });
    for (h, sample) in hits {
        if (h.kind() == PiiKind::Card && drop_cards) || h.kind() == PiiKind::Edrpou {
            continue;
        }
        let kind = h.kind().id();
        let i = match into.iter().position(|p| p.kind == kind) {
            Some(i) => i,
            None => {
                into.push(foca_core::PiiFound {
                    kind: kind.into(),
                    sev: h.sev,
                    location: h.location.clone(),
                    ..Default::default()
                });
                into.len() - 1
            }
        };
        let p = &mut into[i];
        p.count += 1;
        let sev = match h.kind() {
            PiiKind::Iban if many_iban && h.sev != Severity::Low => Severity::High,
            PiiKind::Rnokpp if many_rnokpp => Severity::High,
            PiiKind::Marking if personal && h.sev == Severity::High => Severity::Critical,
            _ => h.sev,
        };
        if p.count == 1 || sev < p.sev {
            p.sev = sev;
        }
        if p.samples.len() < 3 {
            let c: String = sample.chars().take(160).collect();
            if !p.samples.contains(&c) {
                p.samples.push(c);
            }
        }
        if h.kind() != PiiKind::Marking
            && p.values.len() < 50
            && !p.values.iter().any(|v| v == h.value())
        {
            p.values.push(h.value().to_string());
        }
        if let Some(d) = &h.detail {
            if p.details.len() < 5 && !p.details.contains(d) {
                p.details.push(d.clone());
            }
        }
    }
}

fn walk_strings(
    v: &serde_json::Value,
    place: &str,
    hits: &mut Vec<(PiiHit, String)>,
    budget: &mut usize,
) {
    match v {
        serde_json::Value::String(s) => {
            if s.len() < 6 || *budget == 0 {
                return;
            }
            *budget = budget.saturating_sub(s.len());
            hits.extend(hits_with_samples(s, place));
        }
        serde_json::Value::Array(a) => {
            for x in a {
                walk_strings(x, place, hits, budget);
            }
        }
        serde_json::Value::Object(o) => {
            for (k, x) in o {
                // Map entries (`fields`, `custom`, `xmp`) are named by their key.
                let p = if place.is_empty()
                    || matches!(place, "поле fields" | "поле custom" | "поле xmp")
                {
                    format!("поле {k}")
                } else {
                    place.to_string()
                };
                walk_strings(x, &p, hits, budget);
            }
        }
        _ => {}
    }
}

/// Summarizes the personal data of a parsed document into `Metadata::pii`: scans the text and
/// every metadata string. Values are kept in full (the project database is local and
/// encrypted, the user sees what the document holds); `Debug` output, logs and the masked
/// report option go through [`redact`] / [`foca_core::api::mask`] instead.
pub fn annotate(meta: &foca_core::Metadata, text: Option<&str>) -> foca_core::Metadata {
    let mut found: Vec<foca_core::PiiFound> = Vec::new();
    if let Some(t) = text {
        summarize(&hits_with_samples(t, "текст"), &mut found);
    }
    let mut meta_out = meta.clone();
    meta_out.pii.clear();
    if let Ok(mut v) = serde_json::to_value(&meta_out) {
        // Thumbnails and binary-ish data are not text.
        if let Some(o) = v.as_object_mut() {
            o.remove("thumbnail");
        }
        let mut hits = Vec::new();
        let mut budget = MAX_SCAN_BYTES;
        walk_strings(&v, "", &mut hits, &mut budget);
        summarize(&hits, &mut found);
    }
    meta_out.pii = found;
    meta_out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a synthetic RNOKPP with a valid check digit from 9 leading digits.
    pub(crate) fn mk_rnokpp(p: &str) -> String {
        for d in 0..10 {
            let s = format!("{p}{d}");
            if rnokpp_valid(&s) {
                return s;
            }
        }
        unreachable!()
    }

    pub(crate) fn mk_edrpou(p: &str) -> Option<String> {
        (0..10).map(|d| format!("{p}{d}")).find(|s| edrpou_valid(s))
    }

    /// Builds a synthetic UA IBAN with valid check digits (MFO 300001 is a placeholder).
    pub(crate) fn mk_iban(bban: &str) -> String {
        assert_eq!(bban.len(), 25);
        let probe = format!("UA00{bban}");
        let r = iban_mod97(&probe);
        let check = 98 - r;
        format!("UA{check:02}{bban}")
    }

    fn kinds(t: &str) -> Vec<PiiKind> {
        scan(t, "текст").into_iter().map(|h| h.kind).collect()
    }

    fn found(t: &str) -> Vec<(String, Severity)> {
        let m = foca_core::Metadata::default();
        annotate(&m, Some(t))
            .pii
            .into_iter()
            .map(|p| (p.kind, p.sev))
            .collect()
    }

    #[test]
    fn card_numbers_need_context_or_several_values() {
        assert!(found("Номер замовлення 4111111111111111 від 12.03").is_empty());
        let k = |t: &str| found(t).into_iter().any(|(k, _)| k == "card");
        assert!(k("Картка: 4111111111111111"));
        assert!(k("Номер 4111 1111 1111 1111"));
        assert!(k("4111111111111111 та 5500000000000004"));
    }

    #[test]
    fn iban_and_rnokpp_severity_by_context() {
        let iban = mk_iban("3052990000026007233566001");
        let sev = |t: &str, kind: &str| {
            found(t)
                .into_iter()
                .find(|(k, _)| k == kind)
                .map(|(_, s)| s)
        };
        assert_eq!(
            sev(&format!("Рахунок {iban}"), "iban"),
            Some(Severity::Medium)
        );
        assert_eq!(
            sev(
                &format!("ТОВ «Приклад», код ЄДРПОУ 12345678, р/р {iban}"),
                "iban"
            ),
            Some(Severity::Low)
        );
        assert_eq!(
            sev(&format!("Отримувач: Іван Петренко, рахунок {iban}"), "iban"),
            Some(Severity::High)
        );
        let iban2 = mk_iban("3052990000026007233566002");
        assert_eq!(
            sev(&format!("Рахунок {iban}\nРахунок {iban2}"), "iban"),
            Some(Severity::High)
        );
        let r = mk_rnokpp("312456789");
        assert_eq!(
            sev(&format!("РНОКПП {r}"), "rnokpp"),
            Some(Severity::Medium)
        );
        assert_eq!(
            sev(&format!("Петренко І. П., РНОКПП {r}"), "rnokpp"),
            Some(Severity::High)
        );
    }

    #[test]
    fn check_digit_algorithms() {
        let r = mk_rnokpp("312456789");
        assert!(rnokpp_valid(&r));
        let mut bad = r.clone().into_bytes();
        bad[9] = b'0' + ((bad[9] - b'0' + 1) % 10);
        assert!(!rnokpp_valid(std::str::from_utf8(&bad).unwrap()));
        // Published sample codes of the EDRPOU algorithm.
        assert!(edrpou_valid("32855961"));
        assert!(edrpou_valid("00032129"));
        assert!(!edrpou_valid("32855962"));
        let iban = mk_iban("3000010000026007233566001");
        assert!(iban_ua_valid(&iban), "{iban}");
        assert!(!iban_ua_valid(&iban.replace("UA", "UB")));
        assert!(luhn_valid("4111111111111111"));
        assert!(!luhn_valid("4111111111111112"));
        assert_eq!(card_brand("4111111111111111"), Some("Visa"));
        assert_eq!(card_brand("5500000000000004"), Some("Mastercard"));
        assert_eq!(card_brand("378282246310005"), Some("American Express"));
        assert_eq!(card_brand("9111111111111111"), None);
    }

    #[test]
    fn detects_synthetic_pii() {
        let r = mk_rnokpp("345678901");
        let e = mk_edrpou("3400000").unwrap();
        let iban = mk_iban("3000010000026007233566001");
        let spaced = format!(
            "{} {} {} {} {} {} {} {}",
            &iban[..4],
            &iban[4..8],
            &iban[8..12],
            &iban[12..16],
            &iban[16..20],
            &iban[20..24],
            &iban[24..28],
            &iban[28..]
        );
        let t = format!(
            "Тестова Особа, РНОКПП {r}\nТОВ «Приклад», код ЄДРПОУ {e}\nIBAN: {spaced}\n\
             Картка 4111 1111 1111 1111, тел. +38 (050) 123-45-67\n\
             Паспорт серія КМ 123456, ID-картка № 001234567\nPhone: +1 415 555 2671"
        );
        let hits = scan(&t, "текст");
        let k: Vec<PiiKind> = hits.iter().map(|h| h.kind).collect();
        for want in [
            PiiKind::Rnokpp,
            PiiKind::Edrpou,
            PiiKind::Iban,
            PiiKind::Card,
            PiiKind::Phone,
            PiiKind::Passport,
            PiiKind::IdCard,
        ] {
            assert!(k.contains(&want), "{want:?} missing in {k:?}");
        }
        assert_eq!(k.iter().filter(|x| **x == PiiKind::Phone).count(), 2);
        let card = hits.iter().find(|h| h.kind == PiiKind::Card).unwrap();
        assert_eq!(card.value.expose(), "4111111111111111");
        assert_eq!(card.detail.as_deref(), Some("Visa"));
        assert_eq!(card.location, "текст, строка 4");
        let ib = hits.iter().find(|h| h.kind == PiiKind::Iban).unwrap();
        assert_eq!(ib.value.expose(), iban);
        assert_eq!(ib.detail.as_deref(), Some("МФО 300001"));
        // Values never leak through Debug/Display.
        let dbg = format!("{hits:?}");
        assert!(!dbg.contains("4111111111111111") && !dbg.contains(&r));
        assert!(!format!("{card:?}").contains("4111 1111 1111 1111"));
        assert!(card.context.contains("{{s:4111 1111 1111 1111}}"));
    }

    #[test]
    fn false_positives_suppressed() {
        let r = mk_rnokpp("345678901");
        let e = mk_edrpou("3400000").unwrap();
        // EDRPOU without the context word, dates, amounts, versions, order numbers.
        assert!(kinds(&format!("Номер замовлення {e}, дата 20240115")).is_empty());
        assert!(kinds("Сума 4111111111111111.50 грн").is_empty());
        assert!(kinds("Версія 1.2.3.4111111111111111").is_empty());
        // A longer digit run containing a valid number.
        assert!(kinds(&format!("рахунок 9{r}9")).is_empty());
        // Luhn-valid but no brand.
        assert!(kinds("номер 9111 1111 1111 1111").is_empty());
        // Mixed separators.
        assert!(!kinds("4111 1111-1111 1111").contains(&PiiKind::Card));
        // Passport-like letters + digits without context.
        assert!(kinds("Об'єкт КМ 123456 на складі").is_empty());
        // 9 digits without ID-card context.
        assert!(kinds("Інв. 001234567").is_empty());
        // Marking words inside ordinary sentences.
        assert!(kinds("Ця інформація є конфіденційною, як і draft плану.").is_empty());
        assert!(kinds(
            "Ми обговорили confidential computing та restricted mode у звіті щодо платформи."
        )
        .is_empty());
        assert!(kinds("Стільниця з ДСП товщиною 18 мм, колір дуб сонома").is_empty());
        // RNOKPP without context must look like a birth date (no leading zero).
        assert!(!kinds("0501234567").contains(&PiiKind::Rnokpp));
        // patents, land registry and territory codes are not tax numbers
        let r = mk_rnokpp("312345678");
        for t in [
            format!("пат. 76509 Україна. № {r}; заявл. 12.03.2019; опубл. 10.10.2019, бюл. № 19"),
            format!("Patent UA {r}, published 2019"),
            format!("кадастровий номер {r}:01:002:0034"),
            format!("{r}:01:002:0034"),
            format!("код КОАТУУ {r}"),
        ] {
            assert!(!kinds(&t).contains(&PiiKind::Rnokpp), "{t}");
        }
        assert!(kinds(&format!("РНОКПП {r}")).contains(&PiiKind::Rnokpp));
        // qualification certificates are not passports
        for t in [
            "кваліфікаційний сертифікат серія АБ 123456",
            "присвоєно категорію, серія АБ 123456 на підставі рішення атестаційної комісії",
            "квалификационный сертификат серия АБ 123456",
        ] {
            assert!(!kinds(t).contains(&PiiKind::Passport), "{t}");
        }
        assert!(kinds("паспорт серія АБ 123456").contains(&PiiKind::Passport));
    }

    #[test]
    fn markings_as_markings() {
        let t = "ДСК\nПримірник № 2\n\nНАКАЗ №15\nпро порядок роботи\n\nТекст наказу.\n\nDRAFT";
        let hits = scan(t, "текст");
        let labels: Vec<String> = hits.iter().filter_map(|h| h.detail.clone()).collect();
        assert_eq!(labels, ["ДСК", "Draft"]);
        let t2 = "Гриф: Конфіденційно";
        assert_eq!(kinds(t2), [PiiKind::Marking]);
        // A state secret stamp alone is High; Critical needs personal data next to it.
        assert_eq!(scan("ЦІЛКОМ ТАЄМНО", "x")[0].sev, Severity::High);
        let r = mk_rnokpp("301234567");
        let m = annotate(
            &foca_core::Metadata::default(),
            Some(&format!("ЦІЛКОМ ТАЄМНО\nРНОКПП {r}")),
        );
        let mk = m.pii.iter().find(|p| p.kind == "marking").unwrap();
        assert_eq!(mk.sev, Severity::Critical);
        let m = annotate(
            &foca_core::Metadata::default(),
            Some("ДСК\nРНОКПП 3012345670"),
        );
        assert_ne!(
            m.pii.iter().find(|p| p.kind == "marking").unwrap().sev,
            Severity::Critical
        );
    }

    #[test]
    fn redact_masks_secrets_and_pii() {
        let r = mk_rnokpp("345678901");
        let t = format!("ІПН {r}; password = Sup3rS3cret!x; карта 4111111111111111. ДСК");
        let (red, labels) = redact(&t);
        assert!(
            !red.contains(&r) && !red.contains("4111111111111111"),
            "{red}"
        );
        assert!(!red.contains("Sup3rS3cret!x"), "{red}");
        assert!(red.contains("ДСК"));
        assert!(labels.iter().any(|l| l == "pii:rnokpp"));
        assert!(
            labels.iter().any(|l| l.starts_with("secret:")),
            "{labels:?}"
        );
        assert!(red.contains("{{s:41…11}}"));
    }

    #[test]
    fn hostile_input_is_cheap() {
        let big = "1".repeat(200_000) + &" 4".repeat(100_000);
        let t = std::time::Instant::now();
        let _ = scan(&big, "x");
        let _ = redact(&big);
        assert!(t.elapsed().as_secs() < 10);
        let _ = scan("UA", "x");
        let _ = scan("€€€€€€ ДСК", "x");
    }

    #[test]
    fn annotate_keeps_full_values_and_debug_masks_them() {
        let mut m = foca_core::Metadata::new(foca_core::DocFormat::Docx);
        m.description = Some("Картка 4111 1111 1111 1111 клієнта".into());
        m.fields
            .insert("vcf:01.tel".into(), "ІПН 3012345670".into());
        let text = "Договір\nРНОКПП 3012345670, IBAN UA213223130000026007233566001\n";
        let mm = annotate(&m, Some(text));
        assert_eq!(mm.description, m.description);
        assert_eq!(mm.fields, m.fields);
        let kinds: Vec<&str> = mm.pii.iter().map(|p| p.kind.as_str()).collect();
        assert!(
            kinds.contains(&"card") && kinds.contains(&"iban"),
            "{kinds:?}"
        );
        assert!(mm
            .pii
            .iter()
            .any(|p| p.samples.iter().any(|s| s.contains("3012345670"))));
        let hits = scan(text, "текст");
        let dbg = format!("{hits:?}");
        assert!(
            !dbg.contains("3012345670") && !dbg.contains("26007233566001"),
            "{dbg}"
        );
    }

    #[test]
    fn redact_masks_duplicates_and_ua_certs() {
        let r = mk_rnokpp("345678901");
        let text = format!(
            "Перша карта 4111 1111 1111 1111; друга карта 4111 1111 1111 1111;\nИПН1 {r}, ИПН2 {r}\nTINUA-3012345679"
        );
        let (redacted, _) = redact(&text);
        assert!(!redacted.contains("4111"), "{redacted}");
        assert!(!redacted.contains(&r), "{redacted}");
        assert!(!redacted.contains("3012345679"), "{redacted}");

        assert!(kinds("серия КМ 123456").contains(&PiiKind::Passport));
        assert!(kinds("ID-карта 001234567").contains(&PiiKind::IdCard));
    }

    #[test]
    fn redact_has_no_500_hit_cap_and_near_checks_word_boundaries() {
        // All PII values beyond 500 matches must still be redacted.
        let mut lines = String::new();
        for i in 0..520 {
            lines.push_str(&format!("line {i}: +380501234{:03}\n", i % 1000));
        }
        let (redacted, labels) = redact(&lines);
        assert!(labels.len() >= 520, "only {} redacted", labels.len());
        assert!(!redacted.contains("+380501234519"), "tail phone leaked");

        // Word boundaries in near() prevent substring false positives.
        assert!(!contains_word("bulletin 123", "tin"));
        assert!(!contains_word("meeting 123", "tin"));
        assert!(!contains_word("hotel 123", "tel"));
        assert!(!contains_word("житель 123", "тел"));
        assert!(!contains_word("инновация 123", "инн"));
        assert!(contains_word("tel.: +380", "tel"));
        assert!(contains_word("телефон: +380", "телефон*"));
        assert!(contains_word("інн: 123", "інн"));
    }

    #[test]
    fn excludes_treasury_iban_edrpou_findings_and_public_hotline_fax() {
        let mfo_820172 = mk_iban("8201720000031110000000001");
        let mfo_899998 = mk_iban("8999980000031110000000002");
        let e = mk_edrpou("3400000").unwrap();
        let text = format!(
            "Державна казначейська служба: IBAN {mfo_820172}, місцевий бюджет {mfo_899998}\n\
             Код ЄДРПОУ {e}\n\
             Контакт-центр: +38 (044) 222-33-44\n\
             Гаряча лінія: +380501112233\n\
             ЄСПЛ (ECHR) Факс / Fax: +33 3 88 41 27 30\n"
        );
        let hits = scan(&text, "текст");
        assert!(
            !hits
                .iter()
                .any(|h| matches!(h.kind, PiiKind::Iban | PiiKind::Phone)),
            "Treasury IBAN and Contact Center/Hotline/ECHR fax must be excluded: {hits:?}"
        );
        let ann = annotate(&foca_core::Metadata::default(), Some(&text));
        assert!(
            ann.pii.is_empty(),
            "public entity IBAN/EDRPOU/hotline/fax must produce zero PII findings: {:?}",
            ann.pii
        );
    }

    #[test]
    fn excludes_invalid_ua_phone_and_url_path_ids() {
        let url_text =
            "Centro;https://www3.gobiernodecanarias.org/medusa/proyecto/38003185-0001/;;Activa";
        let url_hits = scan(url_text, "текст");
        assert!(
            !url_hits.iter().any(|h| h.kind == PiiKind::Phone),
            "URL path id 38003185-0001 must not match as UA phone: {url_hits:?}"
        );

        let valid_hits = scan("Телефон: +380 67 512-34-89", "текст");
        let valid_phones: Vec<&str> = valid_hits
            .iter()
            .filter(|h| h.kind == PiiKind::Phone)
            .map(|h| h.value.expose())
            .collect();
        assert_eq!(valid_phones, vec!["+380675123489"]);
    }
}
