//! Table building blocks shared by the section modules and the format writers: HTML and
//! Markdown table markup and the titled tables handed to the DOCX writer.

use std::fmt::Write as _;

use crate::safe::{html as esc, md as mesc};

/// A titled table handed to the DOCX writer by the section modules (ports, infrastructure,
/// website). Cells hold redacted plain text; the writer escapes XML.
pub(crate) struct DocTable {
    pub title: String,
    pub note: Option<String>,
    pub head: Vec<String>,
    pub rows: Vec<Vec<String>>,
}

impl DocTable {
    pub fn new(title: &str, note: Option<String>, head: &[&str], rows: Vec<Vec<String>>) -> Self {
        DocTable {
            title: title.to_string(),
            note,
            head: head.iter().map(|h| h.to_string()).collect(),
            rows,
        }
    }
}

#[derive(Clone, Copy)]
enum ColKind {
    Narrow,
    NumCode,
    Medium,
    Wide,
    Default,
}

fn classify_col(th: &str, is_num: bool) -> ColKind {
    if is_num {
        return ColKind::NumCode;
    }
    let s = th.trim().to_lowercase();
    if matches!(s.as_str(), "id" | "#" | "№" | "%") {
        return ColKind::Narrow;
    }
    if [
        "порт",
        "port",
        "код",
        "code",
        "cve",
        "cvss",
        "важн",
        "sev",
        "числ",
        "count",
        "кільк",
        "метод",
        "method",
    ]
    .iter()
    .any(|k| s.contains(k))
    {
        return ColKind::NumCode;
    }
    if [
        "url",
        "путь",
        "шлях",
        "path",
        "файл",
        "file",
        "находк",
        "знахідк",
        "finding",
        "доказ",
        "eviden",
        "ошибк",
        "помилк",
        "error",
        "секрет",
        "secret",
        "цел",
        "ціл",
        "target",
        "рекоменд",
        "примечан",
        "приміт",
        "note",
    ]
    .iter()
    .any(|k| s.contains(k))
    {
        return ColKind::Wide;
    }
    if [
        "ip",
        "хост",
        "host",
        "логин",
        "логін",
        "login",
        "автор",
        "author",
        "врем",
        "час",
        "time",
        "дат",
        "date",
        "вид",
        "kind",
        "тип",
    ]
    .iter()
    .any(|k| s.contains(k))
    {
        return ColKind::Medium;
    }
    ColKind::Default
}

/// Emits a balanced `<colgroup>` with percentage widths summing to 100%.
pub(crate) fn write_colgroup(h: &mut String, head: &[&str], num_cols: &[usize]) {
    if head.is_empty() {
        return;
    }
    let weights: Vec<usize> = head
        .iter()
        .enumerate()
        .map(|(i, th)| match classify_col(th, num_cols.contains(&i)) {
            ColKind::Narrow => 7,
            ColKind::NumCode => 11,
            ColKind::Medium => 16,
            ColKind::Wide => 28,
            ColKind::Default => 18,
        })
        .collect();
    let total: usize = weights.iter().sum::<usize>().max(1);
    let mut used = 0usize;
    h.push_str("<colgroup>");
    for (i, w) in weights.iter().enumerate() {
        let pct = if i + 1 == weights.len() {
            100usize.saturating_sub(used).max(1)
        } else {
            let p = ((w * 100 + total / 2) / total).max(6);
            used += p;
            p
        };
        let _ = write!(h, "<col style=\"width:{pct}%\">");
    }
    h.push_str("</colgroup>");
}

/// Renders a table: headers (already in the report language) and rows of ready HTML.
pub(crate) fn html_table(h: &mut String, head: &[&str], rows: &[Vec<String>], num_cols: &[usize]) {
    let kinds: Vec<ColKind> = head
        .iter()
        .enumerate()
        .map(|(i, th)| classify_col(th, num_cols.contains(&i)))
        .collect();
    h.push_str("<table>");
    write_colgroup(h, head, num_cols);
    h.push_str("<thead><tr>");
    for (i, th) in head.iter().enumerate() {
        let cls = if num_cols.contains(&i) {
            " class=\"num nowrap\""
        } else if matches!(kinds[i], ColKind::Narrow | ColKind::NumCode) {
            " class=\"nowrap\""
        } else {
            ""
        };
        let _ = write!(h, "<th{cls}>{}</th>", esc(th));
    }
    h.push_str("</tr></thead><tbody>\n");
    for r in rows {
        h.push_str("<tr>");
        for (i, td) in r.iter().enumerate() {
            let cls = if num_cols.contains(&i) {
                " class=\"num nowrap\""
            } else if i < kinds.len() {
                match kinds[i] {
                    ColKind::Narrow | ColKind::NumCode => " class=\"nowrap\"",
                    ColKind::Wide => " class=\"wrap-url\"",
                    _ => "",
                }
            } else {
                ""
            };
            let _ = write!(h, "<td{cls}>{td}</td>");
        }
        h.push_str("</tr>\n");
    }
    h.push_str("</tbody></table>\n");
}

/// Writes a Markdown table; a table without rows becomes an italic "no data" line, like the
/// HTML report.
pub(crate) fn md_table(no_data: &str, out: &mut String, head: &[&str], rows: &[Vec<String>]) {
    if rows.is_empty() {
        let _ = writeln!(out, "*{}*\n", mesc(no_data));
        return;
    }
    out.push('|');
    for h in head {
        let _ = write!(out, " {} |", mesc(h));
    }
    out.push_str("\n|");
    for _ in head {
        out.push_str(" --- |");
    }
    out.push('\n');
    for r in rows {
        out.push('|');
        for c in r {
            let _ = write!(out, " {c} |");
        }
        out.push('\n');
    }
    out.push('\n');
}
