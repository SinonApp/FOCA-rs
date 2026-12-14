//! People whose contacts or personal identifiers are written next to their names in published
//! documents: one aggregated finding per project (phones, e-mails, identifiers).

use foca_core::Severity;

use super::draft::Draft;
use foca_core::api::Person;

/// Identifier kinds that are personal data on their own (not contact channels).
fn personal_id(kind: &str) -> bool {
    !matches!(kind, "edrpou" | "address")
}

/// Adds the `people.text_contacts` finding when at least one person named in document text has a
/// phone, a personal e-mail or an identifier next to the name. PII alone is Medium; identifier
/// values themselves get their own per-document PII findings.
pub(crate) fn drafts(people: &[Person], out: &mut Vec<Draft>) {
    let exposed: Vec<&Person> = people
        .iter()
        .filter(|p| !p.service && looks_like_name(&p.name))
        .filter(|p| {
            !p.phones.is_empty()
                || p.ids.iter().any(|k| personal_id(k))
                || (p.src_kind == "text" && !p.emails.is_empty())
        })
        .collect();
    if exposed.is_empty() {
        return;
    }
    let with_phone = exposed.iter().filter(|p| !p.phones.is_empty()).count();
    let with_mail = exposed.iter().filter(|p| !p.emails.is_empty()).count();
    let with_id = exposed
        .iter()
        .filter(|p| p.ids.iter().any(|k| personal_id(k)))
        .count();
    let mut docs: Vec<u64> = exposed.iter().filter_map(|p| p.src_doc).collect();
    docs.sort_unstable();
    docs.dedup();
    let mut f = Draft::new(
        "people.text_contacts",
        "project",
        format!(
            "Контакты людей в тексте документов: {}",
            people_n(exposed.len())
        ),
        Severity::Medium,
    );
    f.source = "Люди из текста документов";
    f.module = "people";
    f.category = "people";
    f.mitre = "T1589.003 · Gather Victim Identity Information: Employee Names";
    f.cvss = Some(super::draft::band_cvss(Severity::Medium));
    f.description = format!(
        "Рядом с именами в опубликованных документах указаны контакты: телефон: {with_phone}, e-mail: {with_mail}, личные идентификаторы: {with_id}. Такие данные используют для фишинга и социальной инженерии; значения телефонов и идентификаторов хранятся только в виде масок."
    );
    f.recommendation = "Убрать личные контакты и идентификаторы из публикуемых документов (оставить общие контакты подразделений), обезличить списки людей; предупредить сотрудников о целевом фишинге.";
    f.evidence = exposed
        .iter()
        .take(10)
        .map(|p| {
            let mut parts: Vec<String> = Vec::new();
            if let Some(t) = &p.title {
                parts.push(t.clone());
            }
            parts.extend(masked_phones(&p.phones).into_iter().take(2));
            if p.src_kind == "text" {
                parts.extend(p.emails.iter().take(2).cloned());
            }
            let ids: Vec<&str> = p
                .ids
                .iter()
                .map(String::as_str)
                .filter(|k| personal_id(k))
                .collect();
            if !ids.is_empty() {
                parts.push(ids.join(", "));
            }
            if parts.is_empty() {
                p.name.clone()
            } else {
                format!("{}: {}", p.name, parts.join("; "))
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    f.docs = docs;
    f.people = exposed.iter().map(|p| p.login.clone()).collect();
    f.fields = vec!["text".into()];
    f.tags = vec!["pii"];
    out.push(f);
}

/// Phone masks for the evidence (`+38••••••••67`), one per number: `+380501234567` and
/// `0501234567` are the same number. Values masked earlier are kept as they are.
fn masked_phones(phones: &[String]) -> Vec<String> {
    let mut seen: Vec<String> = Vec::new();
    let mut out: Vec<String> = Vec::new();
    for v in phones {
        let digits: String = v.chars().filter(char::is_ascii_digit).collect();
        let (key, mask) = if v.contains('•') || digits.len() < 4 {
            (v.clone(), v.clone())
        } else {
            let key = digits[digits.len().saturating_sub(9)..].to_string();
            let prefix: String = if v.starts_with('+') {
                v.chars().take(3).collect()
            } else {
                String::new()
            };
            (
                key,
                format!("{prefix}••••••••{}", &digits[digits.len() - 2..]),
            )
        };
        if !seen.contains(&key) {
            seen.push(key);
            out.push(mask);
        }
    }
    out
}

/// `false` for e-mail local parts and labels taken for a name (`cherkasy.college:`,
/// `office_desk`): one token with a dot, colon, underscore or @, or without any capital.
fn looks_like_name(n: &str) -> bool {
    let n = n.trim();
    if n.split_whitespace().count() > 1 {
        return !n.contains('@');
    }
    !n.contains(['.', ':', '@', '_']) && n.chars().next().is_some_and(char::is_uppercase)
}

/// "N человек" with the Russian plural (the finding text is matched by the translation catalog).
fn people_n(n: usize) -> String {
    let w = match (n % 10, n % 100) {
        (_, 11..=14) => "человек",
        (2..=4, _) => "человека",
        _ => "человек",
    };
    format!("{n} {w}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn person(name: &str, phones: &[&str], emails: &[&str]) -> Person {
        Person {
            login: name.to_lowercase(),
            name: name.into(),
            src_kind: "text".into(),
            phones: phones.iter().map(|s| s.to_string()).collect(),
            emails: emails.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn evidence_lists_emails_masks_phones_and_has_no_empty_lines() {
        let people = vec![
            person(
                "Бабенко Єлизавета Костянтинівна",
                &[],
                &["babenko@univ.edu.ua"],
            ),
            person(
                "Коваль Ірина Петрівна",
                &["+380501234567", "0501234567", "+380671112233"],
                &[],
            ),
        ];
        let mut out = Vec::new();
        drafts(&people, &mut out);
        let ev = &out[0].evidence;
        for line in ev.lines() {
            assert!(!line.trim_end().ends_with(':'), "{ev}");
        }
        assert!(ev.contains("babenko@univ.edu.ua"), "{ev}");
        assert!(!ev.contains("1234567"), "{ev}");
        assert!(!ev.contains("1112233"), "{ev}");
        // The same number in two spellings is listed once.
        assert_eq!(
            ev.matches("67;").count() + ev.matches("67\n").count(),
            1,
            "{ev}"
        );
        assert!(ev.contains("33"), "{ev}");
    }

    #[test]
    fn mail_local_parts_are_not_people() {
        for n in [
            "cherkasy.college:",
            "office.desk",
            "info@example.com",
            "admin_x",
            "lowercase",
        ] {
            assert!(!looks_like_name(n), "{n}");
        }
        for n in ["Петренко Іван", "Ivanna", "О. Коваленко", "Jean-Luc Picard"]
        {
            assert!(looks_like_name(n), "{n}");
        }
    }
}
