//! Post-processing of recognised text: restores "ґ", joins words hyphenated across line breaks
//! and normalises whitespace.

use std::sync::OnceLock;

const STEMS_SRC: &str = include_str!("../data/uk-g-stems.txt");

/// Prefixes after which a `*` stem may start inside a word (під-ґрунт-я, за-ґрунт-увати).
const PREFIXES: &[&str] = &[
    "під", "за", "на", "по", "від", "об", "роз", "без", "до", "при", "пере", "над", "у", "з",
];

struct Stem {
    from: Vec<char>,
    to: Vec<char>,
    inner: bool,
}

fn stems() -> &'static [Stem] {
    static S: OnceLock<Vec<Stem>> = OnceLock::new();
    S.get_or_init(|| {
        STEMS_SRC
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .filter_map(|l| {
                let (from, to) = l.split_once(' ')?;
                let inner = from.starts_with('*');
                let from = from.trim_start_matches('*');
                Some(Stem {
                    from: from.chars().collect(),
                    to: to.trim().chars().collect(),
                    inner,
                })
            })
            .collect()
    })
}

fn lower(c: char) -> char {
    c.to_lowercase().next().unwrap_or(c)
}

/// Copies the case of `orig` onto `repl` (`Г` -> `Ґ`, `г` -> `ґ`).
fn with_case(orig: char, repl: char) -> char {
    if orig.is_uppercase() {
        repl.to_uppercase().next().unwrap_or(repl)
    } else {
        repl
    }
}

fn starts_with_at(word: &[char], at: usize, stem: &[char]) -> bool {
    word.len() >= at + stem.len()
        && word[at..at + stem.len()]
            .iter()
            .map(|&c| lower(c))
            .eq(stem.iter().copied())
}

/// Restores "ґ" in one word (letters only).
fn fix_word(word: &mut [char]) {
    for st in stems() {
        let mut starts = vec![0usize];
        if st.inner {
            for p in PREFIXES {
                let p: Vec<char> = p.chars().collect();
                if starts_with_at(word, 0, &p) {
                    starts.push(p.len());
                }
            }
        }
        for at in starts {
            if starts_with_at(word, at, &st.from) {
                for (i, &to) in st.to.iter().enumerate() {
                    word[at + i] = with_case(word[at + i], to);
                }
                return;
            }
        }
    }
}

/// Replaces "г" with "ґ" in words whose stem is on the curated list (`data/uk-g-stems.txt`).
pub fn fix_ge(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 8);
    let mut word: Vec<char> = Vec::new();
    let flush = |word: &mut Vec<char>, out: &mut String| {
        if word.iter().any(|&c| c == 'г' || c == 'Г') {
            fix_word(word);
        }
        out.extend(word.drain(..));
    };
    for c in text.chars() {
        if c.is_alphabetic() || c == '\'' || c == '’' {
            word.push(c);
        } else {
            flush(&mut word, &mut out);
            out.push(c);
        }
    }
    flush(&mut word, &mut out);
    out
}

/// Hyphen-like characters that end a line in the middle of a word.
fn is_break_hyphen(c: char) -> bool {
    matches!(c, '-' | '\u{00AD}' | '\u{2010}' | '\u{00AC}')
}

/// Joins `інфор-` + `мація` across a line break when the next line starts with a lower-case
/// letter; the rest of that line moves up with the word. `Іванов-` + `Петров` stays.
pub fn join_hyphenated(text: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let mut out: Vec<String> = Vec::with_capacity(lines.len());
    let mut i = 0;
    while i < lines.len() {
        let mut cur = lines[i].trim_end().to_string();
        while i + 1 < lines.len() {
            let next = lines[i + 1].trim_start();
            let mut tail = cur.chars().rev();
            let (Some(h), Some(prev)) = (tail.next(), tail.next()) else {
                break;
            };
            let starts_lower = next.chars().next().is_some_and(|c| c.is_lowercase());
            if !(is_break_hyphen(h) && prev.is_alphabetic() && starts_lower) {
                break;
            }
            cur.pop();
            cur.push_str(next.trim_end());
            i += 1;
        }
        out.push(cur);
        i += 1;
    }
    out.join("\n")
}

/// Collapses runs of spaces, trims lines, drops form feeds and keeps at most one empty line
/// between paragraphs.
pub fn normalize_whitespace(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut empty_run = 0;
    for line in text.split(['\n', '\x0c']) {
        let mut l = String::with_capacity(line.len());
        let mut space = false;
        for c in line.trim().chars() {
            if c.is_whitespace() {
                space = true;
            } else {
                if space && !l.is_empty() {
                    l.push(' ');
                }
                space = false;
                l.push(c);
            }
        }
        if l.is_empty() {
            empty_run += 1;
            continue;
        }
        if !out.is_empty() {
            out.push_str(if empty_run > 0 { "\n\n" } else { "\n" });
        }
        empty_run = 0;
        out.push_str(&l);
    }
    out
}

/// Full post-processing chain applied to every recognised page.
pub fn postprocess(text: &str) -> String {
    fix_ge(&join_hyphenated(&normalize_whitespace(text)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ge_fix_keeps_case_and_ambiguous_words() {
        assert_eq!(fix_ge("грунт Грунтовий ГРУНТ"), "ґрунт Ґрунтовий ҐРУНТ");
        assert_eq!(fix_ge("на ганку стоїть"), "на ґанку стоїть");
        assert_eq!(fix_ge("підгрунтя, заґрунтувати"), "підґрунтя, заґрунтувати");
        assert_eq!(fix_ge("дзига і агрус"), "дзиґа і аґрус");
        // homographs with a real "г" word are not touched
        assert_eq!(
            fix_ge("грати гніт гуляти гавань газ"),
            "грати гніт гуляти гавань газ"
        );
        assert_eq!(fix_ge("город голова Гончаренко"), "город голова Гончаренко");
        // a stem inside a word without a known prefix stays as is
        assert_eq!(fix_ge("вугрунт"), "вугрунт");
        assert_eq!(fix_ge("ґудзик"), "ґудзик");
    }

    #[test]
    fn hyphenated_words_are_joined() {
        assert_eq!(
            join_hyphenated("інфор-\nмація про\nнас"),
            "інформація про\nнас"
        );
        assert_eq!(join_hyphenated("Infor-\nmation"), "Information");
        assert_eq!(join_hyphenated("Іванов-\nПетров"), "Іванов-\nПетров");
        assert_eq!(join_hyphenated("1990-\n2000"), "1990-\n2000");
        assert_eq!(join_hyphenated("до-\nку-\nмент"), "документ");
        assert_eq!(join_hyphenated("так -\nні"), "так -\nні");
    }

    #[test]
    fn whitespace_is_normalised() {
        let raw = "  Наказ  №\t5 \n\n\n\nвід 01.02.2026\x0c\n";
        assert_eq!(normalize_whitespace(raw), "Наказ № 5\n\nвід 01.02.2026");
        assert_eq!(postprocess("ґрунт-\nові   води"), "ґрунтові води");
        assert_eq!(postprocess("грунт-\nові води"), "ґрунтові води");
    }
}
