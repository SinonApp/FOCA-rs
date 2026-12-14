//! Findings that join the same fact across documents: one finding per personal data value
//! seen in several documents, per qualified signer, per cloud link destination, and one for
//! all image-only scans. Each lists every document with its own evidence line.
//!
//! The per-document findings these replace had the document key as their object key; their
//! ids are recorded as `legacy` so the triage of a one-to-one predecessor carries over and the
//! store drops the old rows instead of marking them fixed (see `findings::finalize`).

use std::collections::BTreeMap;

use foca_core::{PiiFound, Severity};

use super::draft::{finding_id, ru_n, ru_one, Draft};
use crate::forensic::{sig_line, SignerFacts};
use crate::links::LinkHit;
use crate::{pii, DocFacts};

/// Most documents named in an evidence list; the rest is summarised as `… и ещё N`.
const EVIDENCE_DOCS: usize = 30;

fn more(n: usize) -> String {
    format!("… и ещё {n}")
}

fn docs_of(list: &[&DocFacts]) -> Vec<u64> {
    let mut v: Vec<u64> = list.iter().map(|d| d.id).collect();
    v.sort_unstable();
    v.dedup();
    v
}

fn people_of(list: &[&DocFacts]) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    for p in list.iter().flat_map(|d| d.people.iter()) {
        if !v.contains(p) && v.len() < 20 {
            v.push(p.clone());
        }
    }
    v
}

/// Evidence with one line per document, capped at [`EVIDENCE_DOCS`].
fn per_doc_lines(lines: &[String]) -> String {
    let mut out: Vec<String> = lines.iter().take(EVIDENCE_DOCS).cloned().collect();
    if lines.len() > EVIDENCE_DOCS {
        out.push(more(lines.len() - EVIDENCE_DOCS));
    }
    out.join("\n")
}

fn grouped_base(rule: &'static str, key: String, title: String, sev: Severity) -> Draft {
    let mut f = Draft::new(rule, key, title, sev);
    f.source = "Форензика документов";
    f.module = "forensics";
    f
}

/// One finding for every image-only scan of the project, with an OCR hint.
pub(crate) fn scans(an: &[&DocFacts], out: &mut Vec<Draft>) {
    let list: Vec<&DocFacts> = an
        .iter()
        .copied()
        .filter(|d| d.fx.scan_without_text)
        .collect();
    if list.is_empty() {
        return;
    }
    let personal: Vec<&DocFacts> = list
        .iter()
        .copied()
        .filter(|d| d.fx.scan_suspicious_name)
        .collect();
    let n = list.len();
    let mut f = grouped_base(
        "doc.scan_without_text",
        "project".into(),
        format!(
            "Сканы без текстового слоя: {}",
            ru_n(n, "документ", "документа", "документов")
        ),
        if personal.is_empty() {
            Severity::Info
        } else {
            Severity::Low
        },
    );
    let mut d = vec![format!(
        "{} {} только из изображений страниц: их содержимое не проверяется поиском, DLP и этим анализом. Включите распознавание текста (OCR) в настройках и повторите анализ документов.",
        ru_n(n, "документ", "документа", "документов"),
        if ru_one(n) { "состоит" } else { "состоят" }
    )];
    if !personal.is_empty() {
        d.push(format!(
            "Имена файлов указывают на личные документы (паспорт, ID-карта, договор с именем человека): {}.",
            personal.len()
        ));
    }
    f.description = d.join("\n");
    f.recommendation =
        "Проверить сканы вручную или включить OCR; не публиковать сканы личных документов.";
    let lines: Vec<String> = personal
        .iter()
        .map(|d| format!("{} (личный документ по имени файла)", d.name))
        .chain(
            list.iter()
                .filter(|d| !d.fx.scan_suspicious_name)
                .map(|d| d.name.clone()),
        )
        .collect();
    f.evidence = per_doc_lines(&lines);
    f.docs = docs_of(&list);
    f.people = people_of(&list);
    f.fields = vec!["scan_without_text".into()];
    f.legacy = list
        .iter()
        .map(|d| finding_id("doc.scan_without_text", &d.key))
        .collect();
    out.push(f);
}

/// Identity of a signer across documents: the tax number when known, else name and org.
fn signer_key(s: &SignerFacts) -> String {
    match &s.rnokpp {
        Some(r) => format!("rnokpp:{r}"),
        None => format!(
            "name:{}|{}",
            s.name.to_lowercase(),
            s.org.as_deref().unwrap_or("").to_lowercase()
        ),
    }
}

/// One finding per qualified signer with every document the signer signed.
pub(crate) fn signers(an: &[&DocFacts], out: &mut Vec<Draft>) {
    let mut by: BTreeMap<String, (&SignerFacts, Vec<&DocFacts>)> = BTreeMap::new();
    let mut order: Vec<String> = Vec::new();
    for d in an {
        for s in d.fx.signers.iter().filter(|s| !s.name.is_empty()) {
            let k = signer_key(s);
            let e = by.entry(k.clone()).or_insert_with(|| {
                order.push(k);
                (s, Vec::new())
            });
            if !e.1.iter().any(|x| x.id == d.id) {
                e.1.push(d);
            }
        }
    }
    for k in order {
        let (s, list) = &by[&k];
        let pol = &crate::policy::SeverityPolicy::builtin().forensics;
        let personal = s.rnokpp.is_some() || s.email.is_some() || s.title.is_some();
        let n = list.len();
        let mut f = grouped_base(
            "doc.signer_identity",
            format!("signer|{k}"),
            format!(
                "Данные подписанта (КЕП): {}, {}",
                s.name,
                ru_n(n, "документ", "документа", "документов")
            ),
            if personal {
                pol.signer_personal_sev
            } else {
                pol.signer_org_sev
            },
        );
        f.category = "people";
        f.mitre = "T1589.001 · Gather Victim Identity Information: Credentials";
        f.description = "Сертификат подписи раскрывает ФИО, должность, организацию и центр сертификации подписанта; для украинского КЕП: коды ЄДРПОУ и РНОКПП.".into();
        f.recommendation = "Учитывать, что подписанные документы раскрывают данные сертификата; для публикации использовать печать организации или отдельную публичную подпись.";
        let names: Vec<String> = list.iter().map(|d| d.name.clone()).collect();
        f.evidence = format!(
            "{}\nДокументы ({n}):\n{}",
            sig_line(s),
            per_doc_lines(&names)
        );
        f.docs = docs_of(list);
        f.people = people_of(list);
        f.fields = vec!["signatures".into()];
        f.tags = vec!["qes"];
        f.legacy = list
            .iter()
            .map(|d| finding_id("doc.signer_identity", &d.key))
            .collect();
        out.push(f);
    }
}

/// Drop prefix-truncated URLs from the same document (e.g. a line-wrapped PDF text URL when
/// the full `/URI` annotation URL is also present).
fn dedup_url_prefixes(lines: &mut Vec<String>, min_pwd_prefix: usize) {
    let snapshot = lines.clone();
    lines.retain(|line| {
        let Some((doc, url)) = line.split_once(": ") else {
            return true;
        };
        let trimmed = url.trim_end_matches('/');
        if min_pwd_prefix > 0 {
            if let Some((_, pwd)) = trimmed.rsplit_once("pwd=") {
                if pwd.len() < min_pwd_prefix {
                    return true;
                }
            }
        }
        !snapshot.iter().any(|other| {
            other != line
                && other.split_once(": ").is_some_and(|(od, ou)| {
                    od == doc && ou.len() > trimmed.len() && ou.starts_with(trimmed)
                })
        })
    });
}

/// Cloud links and URLs with tokens: one finding per destination (a URL with a credential) or
/// per service (public links without tokens), listing the documents.
pub(crate) fn links(per_doc: &[(&DocFacts, Vec<&LinkHit>)], out: &mut Vec<Draft>) {
    struct G<'a> {
        hit: &'a LinkHit,
        sev: Severity,
        lines: Vec<String>,
        docs: Vec<&'a DocFacts>,
    }
    let mut by: BTreeMap<String, G> = BTreeMap::new();
    let mut order: Vec<String> = Vec::new();
    for (d, hits) in per_doc {
        for h in hits {
            let creds = h.has_credential();
            let k = match (creds, h.service) {
                (true, _) | (false, None) => format!("url|{}", h.url),
                (false, Some(s)) => format!("svc|{}", s.label()),
            };
            let g = by.entry(k.clone()).or_insert_with(|| {
                order.push(k);
                G {
                    hit: h,
                    sev: if creds { h.sev } else { Severity::Info },
                    lines: Vec::new(),
                    docs: Vec::new(),
                }
            });
            if creds && h.sev < g.sev {
                g.sev = h.sev;
            }
            let line = format!("{}: {}", d.name, h.url);
            if !g.lines.contains(&line) {
                g.lines.push(line);
            }
            if !g.docs.iter().any(|x| x.id == d.id) {
                g.docs.push(d);
            }
        }
    }
    for k in order {
        let g = &by[&k];
        let creds = g.hit.has_credential();
        let n = g.docs.len();
        let docs_n = ru_n(n, "документ", "документа", "документов");
        let title = if creds {
            format!("URL с токеном доступа ({}): {docs_n}", g.hit.host)
        } else {
            let label = g.hit.service.map(|s| s.label()).unwrap_or("-");
            format!("Ссылки на публичное облачное хранилище {label}: {docs_n}")
        };
        let mut f = grouped_base("doc.links", k.clone(), title, g.sev);
        f.mitre = "T1213.003 · Data from Information Repositories: Code Repositories";
        f.description = if creds {
            "Документы содержат ссылку на облачный ресурс или сервис со встроенным токеном доступа: любой читатель документа получает этот доступ.".into()
        } else {
            "Документы ссылаются на файлы и пространства в облачных сервисах по публичным ссылкам без токенов доступа: это контекст, а не утечка учётных данных.".into()
        };
        f.recommendation = if creds {
            "Проверить права доступа по ссылкам, отозвать токены и SAS-ссылки, закрыть публичный доступ к рабочим пространствам."
        } else {
            "Проверить, что по публичным ссылкам доступны только материалы, предназначенные для публикации."
        };
        let mut lines = g.lines.clone();
        dedup_url_prefixes(&mut lines, 0);
        if lines.is_empty() {
            continue;
        }
        f.evidence = per_doc_lines(&lines);
        f.docs = docs_of(&g.docs);
        f.people = people_of(&g.docs);
        f.fields = vec!["links".into()];
        if creds {
            f.tags = vec!["credential"];
        }
        f.legacy = g
            .docs
            .iter()
            .map(|d| finding_id("doc.links", &d.key))
            .collect();
        out.push(f);
    }
}

/// Meeting of a join link: the numeric meeting id of a Zoom link, else the URL without query.
fn meeting_key(h: &LinkHit) -> String {
    let path = h.url.split(['?', '#']).next().unwrap_or("");
    let id: String = path
        .rsplit('/')
        .find(|s| !s.is_empty())
        .unwrap_or("")
        .chars()
        .filter(char::is_ascii_digit)
        .collect();
    if id.len() >= 9 {
        format!("{}|{id}", h.resource.as_deref().unwrap_or("meeting"))
    } else {
        path.to_ascii_lowercase()
    }
}

/// Meeting join links with the passcode in the URL: one finding per meeting across documents.
pub(crate) fn meetings(per_doc: &[(&DocFacts, Vec<&LinkHit>)], out: &mut Vec<Draft>) {
    let mut by: BTreeMap<String, (Vec<String>, Vec<&DocFacts>, bool)> = BTreeMap::new();
    let mut order: Vec<String> = Vec::new();
    for (d, hits) in per_doc {
        for h in hits {
            let k = meeting_key(h);
            let e = by.entry(k.clone()).or_insert_with(|| {
                order.push(k);
                (Vec::new(), Vec::new(), true)
            });
            let line = format!("{}: {}", d.name, h.url);
            if !e.0.contains(&line) {
                e.0.push(line);
            }
            if !e.1.iter().any(|x| x.id == d.id) {
                e.1.push(d);
                e.2 &= d.fx.announcement;
            }
        }
    }
    let pol = crate::policy::SeverityPolicy::builtin();
    let ann_keys: Vec<String> = order.iter().filter(|k| by[*k].2).cloned().collect();
    let collapse_ann = pol.grouping.group_public_meetings && ann_keys.len() >= 2;
    if collapse_ann {
        let mut all_lines: Vec<String> = Vec::new();
        let mut all_docs: Vec<&DocFacts> = Vec::new();
        let mut legacy: Vec<u64> = Vec::new();
        for k in &ann_keys {
            let (lines, docs, _) = &by[k];
            legacy.push(finding_id("doc.meeting_passcode", &format!("meeting|{k}")));
            for l in lines {
                if !all_lines.contains(l) {
                    all_lines.push(l.clone());
                }
            }
            for d in docs {
                if !all_docs.iter().any(|x| x.id == d.id) {
                    all_docs.push(*d);
                    legacy.push(finding_id("doc.meeting_passcode", &d.key));
                }
            }
        }
        dedup_url_prefixes(&mut all_lines, 10);
        let n = all_docs.len();
        let mut f = grouped_base(
            "doc.meeting_passcode",
            "meeting|announcements".to_string(),
            format!(
                "Ссылка на онлайн-встречу со встроенным паролем: {}",
                ru_n(n, "документ", "документа", "документов")
            ),
            pol.forensics.meeting_announcement_sev,
        );
        f.mitre = "T1213 · Data from Information Repositories";
        f.description = "Публичное объявление содержит ссылки подключения к Zoom/Teams/Meet с паролем прямо в ссылке (pwd=): войти может любой читатель. Для открытого мероприятия это ожидаемо, но пароль ничего не защищает.".into();
        f.recommendation = "Для открытых мероприятий включить регистрацию или зал ожидания; для закрытых встреч не публиковать ссылку с паролем.";
        f.evidence = per_doc_lines(&all_lines);
        f.docs = docs_of(&all_docs);
        f.people = people_of(&all_docs);
        f.fields = vec!["links".into()];
        f.legacy = legacy;
        out.push(f);
    }
    for k in order {
        let (lines, docs, announcement) = &by[&k];
        if collapse_ann && *announcement {
            continue;
        }
        let n = docs.len();
        let mut f = grouped_base(
            "doc.meeting_passcode",
            format!("meeting|{k}"),
            format!(
                "Ссылка на онлайн-встречу со встроенным паролем: {}",
                ru_n(n, "документ", "документа", "документов")
            ),
            if *announcement {
                pol.forensics.meeting_announcement_sev
            } else {
                pol.forensics.meeting_private_sev
            },
        );
        f.mitre = "T1213 · Data from Information Repositories";
        f.description = if *announcement {
            "Публичное объявление содержит ссылки подключения к Zoom/Teams/Meet с паролем прямо в ссылке (pwd=): войти может любой читатель. Для открытого мероприятия это ожидаемо, но пароль ничего не защищает.".into()
        } else {
            "Документ содержит ссылки подключения к Zoom/Teams/Meet с паролем прямо в ссылке (pwd=): посторонний может войти на встречу.".into()
        };
        f.recommendation = "Для открытых мероприятий включить регистрацию или зал ожидания; для закрытых встреч не публиковать ссылку с паролем.";
        let mut lines = lines.clone();
        dedup_url_prefixes(&mut lines, 10);
        f.evidence = per_doc_lines(&lines);
        f.docs = docs_of(docs);
        f.people = people_of(docs);
        f.fields = vec!["links".into()];
        f.legacy = docs
            .iter()
            .map(|d| finding_id("doc.meeting_passcode", &d.key))
            .collect();
        out.push(f);
    }
}

/// Unlicensed (repacked or activator-patched) builds: one finding per build with its documents.
pub(crate) fn unlicensed(an: &[&DocFacts], out: &mut Vec<Draft>) {
    let mut by: BTreeMap<String, (String, Vec<String>, Vec<&DocFacts>)> = BTreeMap::new();
    for d in an {
        let Some(h) = &d.fx.repack else {
            continue;
        };
        let e = by
            .entry(h.id.clone())
            .or_insert_with(|| (h.name.clone(), Vec::new(), Vec::new()));
        e.1.push(format!("{}: {}", d.name, h.evidence));
        e.2.push(d);
    }
    for (id, (name, lines, docs)) in by {
        let n = docs.len();
        let mut f = Draft::new(
            "sw.unlicensed",
            id,
            format!(
                "Нелицензионное ПО на рабочих станциях ({name}): {}",
                ru_n(n, "документ", "документа", "документов")
            ),
            Severity::Low,
        );
        f.category = "sw";
        f.surface = foca_core::FindingSurface::Workstation;
        f.confidence = foca_core::FindingConfidence::Likely;
        f.source = "ПО → EOL";
        f.module = "analysis";
        f.mitre = "T1592.002 · Gather Victim Host Information: Software";
        f.cvss = Some(super::draft::band_cvss(Severity::Low));
        f.description = "Метаданные документов называют пиратскую сборку ПО (репак или активатор): такие сборки часто с отключёнными обновлениями и изменёнными файлами, это риск для рабочих станций и вопрос лицензирования.".into();
        f.recommendation = "Заменить сборку лицензионным ПО из официального источника, включить обновления, проверить рабочие станции на активаторы и вредоносные изменения.";
        f.evidence = per_doc_lines(&lines);
        f.docs = docs_of(&docs);
        f.people = people_of(&docs);
        f.fields = vec!["company".into(), "template".into(), "application".into()];
        f.tags = vec!["workstation"];
        out.push(f);
    }
}

/// Title of a personal data kind for a single document.
pub(crate) fn pii_title(kind: &str) -> Option<&'static str> {
    Some(match kind {
        "rnokpp" => "РНОКПП (ІПН) физлица в документе",
        "iban" => "Номер счёта IBAN в документе",
        "card" => "Номер банковской карты в документе",
        "passport" => "Серия и номер паспорта в документе",
        "id_card" => "Номер ID-карты в документе",
        "phone" => "Номер телефона в документе",
        "marking" => "Гриф ограничения доступа в документе",
        _ => return None,
    })
}

/// Title of a personal data value repeated across documents.
fn pii_group_title(kind: &str) -> &'static str {
    match kind {
        "rnokpp" => "Один РНОКПП (ІПН) физлица",
        "edrpou" => "Один код ЄДРПОУ",
        "iban" => "Один номер счёта IBAN",
        "card" => "Один номер банковской карты",
        "passport" => "Одна серия и номер паспорта",
        "id_card" => "Один номер ID-карты",
        _ => "Один номер телефона",
    }
}

/// Values of a summary; summaries written before `values` existed are re-read from samples.
fn pii_values(p: &PiiFound) -> Vec<String> {
    if !p.values.is_empty() || p.kind == "marking" {
        return p.values.clone();
    }
    let mut v: Vec<String> = Vec::new();
    for s in &p.samples {
        for h in pii::scan(s, "") {
            let x = h.value.expose().to_string();
            if h.kind.id() == p.kind && !v.contains(&x) {
                v.push(x);
            }
        }
    }
    v
}

fn digits(s: &str) -> String {
    s.chars().filter(|c| c.is_alphanumeric()).collect()
}

/// The sample line that holds `value` (formatting such as spaces ignored).
/// Never falls back to an unrelated sample (which would attribute a different value's context
/// to a shared-value finding).
fn sample_for<'a>(p: &'a PiiFound, value: &str) -> Option<&'a str> {
    let needle = digits(value);
    if needle.is_empty() {
        return None;
    }
    p.samples
        .iter()
        .find(|s| digits(s).contains(&needle))
        .map(String::as_str)
}

/// Personal data: groups noisy/non-bulk PII (phones, non-bulk RNOKPP/IBAN across multiple
/// documents) into project summaries per `signatures/severity_policy.toml`, while keeping
/// high-severity/bulk leaks and single-document findings clearly visible.
pub(crate) fn pii(an: &[&DocFacts], out: &mut Vec<Draft>) {
    let pol = crate::policy::SeverityPolicy::builtin();
    let mut skip_grouped_kinds: std::collections::BTreeSet<&str> =
        std::collections::BTreeSet::new();

    // 1. Group phones across documents into one Low summary finding.
    if pol.grouping.group_phones {
        let phone_docs: Vec<(&DocFacts, &PiiFound)> = an
            .iter()
            .flat_map(|d| {
                d.fx.pii
                    .iter()
                    .filter(|p| p.kind == "phone")
                    .map(move |p| (*d, p))
            })
            .collect();
        if phone_docs.len() >= 2 {
            skip_grouped_kinds.insert("phone");
            let n = phone_docs.len();
            let total_vals: usize = {
                let mut s = std::collections::BTreeSet::new();
                for (_, p) in &phone_docs {
                    for v in pii_values(p) {
                        s.insert(v);
                    }
                }
                s.len()
            };
            let mut f = Draft::new(
                "pii",
                "project|phone",
                format!(
                    "Номера телефонов в {}",
                    ru_n(n, "документе", "документах", "документах")
                ),
                pol.pii.phone_sev,
            );
            f.source = "Персональные данные";
            f.module = "pii";
            f.category = "people";
            f.mitre = "T1213 · Data from Information Repositories";
            f.description = format!(
                "В {} найдены телефонные номера (уникальных: {}). Проверьте, какие номера не являются публичными контактами.",
                ru_n(n, "документе", "документах", "документах"),
                if total_vals > 0 { total_vals } else { n }
            );
            f.recommendation = "Удалить личные номера телефонов из публикуемых документов (обезличить), оставив только официальные публичные контакты.";
            let lines: Vec<String> = phone_docs
                .iter()
                .map(|(d, p)| {
                    let s = p
                        .samples
                        .first()
                        .map(String::as_str)
                        .or_else(|| p.values.first().map(String::as_str))
                        .unwrap_or("");
                    format!("{}: {}", d.name, s)
                })
                .collect();
            f.evidence = per_doc_lines(&lines);
            let docs: Vec<&DocFacts> = phone_docs.iter().map(|(d, _)| *d).collect();
            f.docs = docs_of(&docs);
            f.fields = uniq_fields(phone_docs.iter().map(|(_, p)| p.location.clone()));
            f.tags = if phone_docs
                .iter()
                .any(|(d, _)| d.fx.ocr_confidence.is_some())
            {
                vec!["pii", "ocr"]
            } else {
                vec!["pii"]
            };
            for (d, p) in &phone_docs {
                f.legacy
                    .push(finding_id("pii", &format!("{}|phone", d.key)));
                for v in pii_values(p) {
                    let lid = finding_id("pii", &format!("phone|{v}"));
                    if !f.legacy.contains(&lid) {
                        f.legacy.push(lid);
                    }
                }
            }
            out.push(f);
        }
    }

    // 2. Group non-bulk RNOKPP / IBAN (below bulk threshold, not High/Critical) across multiple
    //    documents into one summary finding per kind so repeated values never duplicate.
    if pol.grouping.group_non_bulk_pii {
        for (kind, title_prefix) in [
            ("rnokpp", "РНОКПП (ІПН) физлиц"),
            ("iban", "Номера счетов IBAN"),
        ] {
            let entries: Vec<(&DocFacts, &PiiFound)> = an
                .iter()
                .flat_map(|d| {
                    d.fx.pii
                        .iter()
                        .filter(|p| {
                            p.kind == kind && !matches!(p.sev, Severity::High | Severity::Critical)
                        })
                        .map(move |p| (*d, p))
                })
                .collect();
            if entries.len() >= 2 {
                skip_grouped_kinds.insert(kind);
                let n = entries.len();
                let sev = entries
                    .iter()
                    .map(|(_, p)| p.sev)
                    .min()
                    .unwrap_or(Severity::Low);
                let total_vals: usize = {
                    let mut s = std::collections::BTreeSet::new();
                    for (_, p) in &entries {
                        for v in pii_values(p) {
                            s.insert(v);
                        }
                    }
                    s.len()
                };
                let mut f = Draft::new(
                    "pii",
                    format!("project|{kind}"),
                    format!(
                        "{title_prefix} в {}",
                        ru_n(n, "документе", "документах", "документах")
                    ),
                    sev,
                );
                f.source = "Персональные данные";
                f.module = "pii";
                f.category = "people";
                f.mitre = "T1213 · Data from Information Repositories";
                f.description = format!(
                    "В {} найдено значений: {}. Значения проверены по контрольным суммам, где это возможно.",
                    ru_n(n, "документе", "документах", "документах"),
                    if total_vals > 0 { total_vals } else { n }
                );
                f.recommendation = "Удалить персональные данные из публикуемых документов (обезличить) или убрать документы; оценить уведомление владельцев данных.";
                let lines: Vec<String> = entries
                    .iter()
                    .map(|(d, p)| {
                        let s = p
                            .samples
                            .first()
                            .map(String::as_str)
                            .or_else(|| p.values.first().map(String::as_str))
                            .unwrap_or("");
                        format!("{}: {}", d.name, s)
                    })
                    .collect();
                f.evidence = per_doc_lines(&lines);
                let docs: Vec<&DocFacts> = entries.iter().map(|(d, _)| *d).collect();
                f.docs = docs_of(&docs);
                f.fields = uniq_fields(entries.iter().map(|(_, p)| p.location.clone()));
                f.tags = if entries.iter().any(|(d, _)| d.fx.ocr_confidence.is_some()) {
                    vec!["pii", "ocr"]
                } else {
                    vec!["pii"]
                };
                for (d, p) in &entries {
                    f.legacy
                        .push(finding_id("pii", &format!("{}|{kind}", d.key)));
                    for v in pii_values(p) {
                        let lid = finding_id("pii", &format!("{kind}|{v}"));
                        if !f.legacy.contains(&lid) {
                            f.legacy.push(lid);
                        }
                    }
                }
                out.push(f);
            }
        }
    }

    // (kind, value) -> documents with their summary (remaining kinds & bulk High/Critical docs)
    let mut by: BTreeMap<(String, String), Vec<(&DocFacts, &PiiFound)>> = BTreeMap::new();
    let mut vals: BTreeMap<(u64, String), Vec<String>> = BTreeMap::new();
    let already_grouped = |p: &PiiFound| {
        (p.kind == "phone" && skip_grouped_kinds.contains("phone"))
            || (skip_grouped_kinds.contains(p.kind.as_str())
                && !matches!(p.sev, Severity::High | Severity::Critical))
    };
    for d in an {
        for p in &d.fx.pii {
            if pii_title(&p.kind).is_none() || already_grouped(p) {
                continue;
            }
            let v = pii_values(p);
            for x in &v {
                let e = by.entry((p.kind.clone(), x.clone())).or_default();
                if !e.iter().any(|(dd, _)| dd.id == d.id) {
                    e.push((d, p));
                }
            }
            let slot = vals.entry((d.id, p.kind.clone())).or_default();
            for x in v {
                if !slot.contains(&x) {
                    slot.push(x);
                }
            }
        }
    }
    let shared: BTreeMap<&(String, String), &Vec<(&DocFacts, &PiiFound)>> =
        by.iter().filter(|(_, v)| v.len() >= 2).collect();
    for d in an {
        for p in &d.fx.pii {
            if already_grouped(p) {
                continue;
            }
            let Some(title) = pii_title(&p.kind) else {
                continue;
            };
            let v = vals
                .get(&(d.id, p.kind.clone()))
                .cloned()
                .unwrap_or_default();
            let own: Vec<&String> = v
                .iter()
                .filter(|x| !shared.contains_key(&(p.kind.clone(), (*x).clone())))
                .collect();
            if !v.is_empty() && own.is_empty() {
                continue;
            }
            let mut draft = pii_doc_draft(d, p, title, own.len().max(1) as u32, &v, &own);
            // A merged finding of these values (2+ documents) that fell back to this single
            // document finding hands its triage over (filtered to stored ids at finalize).
            draft.legacy.extend(
                v.iter()
                    .map(|x| finding_id("pii", &format!("{}|{x}", p.kind))),
            );
            out.push(draft);
        }
    }
    for ((kind, value), list) in shared {
        let n = list.len();
        let sev = list
            .iter()
            .map(|(_, p)| p.sev)
            .min()
            .unwrap_or(Severity::Low);
        let mut f = Draft::new(
            "pii",
            format!("{kind}|{value}"),
            format!(
                "{} в {}",
                pii_group_title(kind),
                ru_n(n, "документе", "документах", "документах")
            ),
            sev,
        );
        f.source = "Персональные данные";
        f.module = "pii";
        f.category = "people";
        f.mitre = "T1213 · Data from Information Repositories";
        f.description = format!(
            "Одно и то же значение найдено в {} (часто данные подписанта или реквизиты, повторённые в нескольких публикациях). Значения проверены по контрольным суммам, где это возможно.",
            ru_n(n, "документе", "документах", "документах")
        );
        f.recommendation = "Удалить персональные данные из публикуемых документов (обезличить) или убрать документы; оценить уведомление владельцев данных.";
        let lines: Vec<String> = list
            .iter()
            .map(|(d, p)| format!("{}: {}", d.name, sample_for(p, value).unwrap_or(value)))
            .collect();
        f.evidence = per_doc_lines(&lines);
        let docs: Vec<&DocFacts> = list.iter().map(|(d, _)| *d).collect();
        f.docs = docs_of(&docs);
        f.fields = uniq_fields(list.iter().map(|(_, p)| p.location.clone()));
        // a value read by OCR from a scan in any of the documents needs checking against it
        f.tags = if list.iter().any(|(d, _)| d.fx.ocr_confidence.is_some()) {
            vec!["pii", "ocr"]
        } else {
            vec!["pii"]
        };
        f.legacy = list
            .iter()
            .map(|(d, _)| finding_id("pii", &format!("{}|{kind}", d.key)))
            .collect();
        out.push(f);
    }
}

fn uniq_fields(it: impl Iterator<Item = String>) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    for x in it {
        if !x.is_empty() && !v.contains(&x) {
            v.push(x);
        }
    }
    v
}

fn pii_doc_draft(
    d: &DocFacts,
    p: &PiiFound,
    title: &str,
    count: u32,
    all: &[String],
    own: &[&String],
) -> Draft {
    let kind = p.kind.as_str();
    let mut f = Draft::new(
        "pii",
        format!("{}|{kind}", d.key),
        format!("{title} ({})", d.name),
        p.sev,
    );
    f.source = "Персональные данные";
    f.module = "pii";
    f.category = if kind == "marking" { "docs" } else { "people" };
    f.mitre = "T1213 · Data from Information Repositories";
    f.description = if kind == "marking" {
        "Документ с грифом ограничения доступа опубликован в открытом доступе.".into()
    } else {
        // values shared with other documents have their own findings
        let n = if all.is_empty() { p.count } else { count };
        format!("В документе найдено значений: {n}. Значения проверены по контрольным суммам, где это возможно.")
    };
    f.recommendation = if kind == "marking" {
        "Удалить документ из открытого доступа и проверить процедуру публикации документов с грифом."
    } else {
        "Удалить персональные данные из публикуемого документа (обезличить) или убрать документ; оценить уведомление владельцев данных."
    };
    let mut ev: Vec<String> = if all.is_empty() || own.len() == all.len() {
        p.samples.clone()
    } else {
        own.iter()
            .filter_map(|v| sample_for(p, v).map(str::to_string))
            .fold(Vec::new(), |mut acc, s| {
                if !acc.contains(&s) {
                    acc.push(s);
                }
                acc
            })
    };
    if !p.details.is_empty() {
        ev.push(p.details.join(", "));
    }
    if let Some(c) = d.fx.ocr_confidence {
        // OCR misreads digits: the reader must check values against the scan.
        f.description.push_str(&format!(
            "\nТекст распознан OCR со скана (уверенность {c}%), сверьте значения с оригиналом."
        ));
        ev.push(format!("OCR: {c}%"));
    }
    f.evidence = ev.join("\n");
    f.docs = vec![d.id];
    f.fields = vec![p.location.clone()];
    f.tags = if d.fx.ocr_confidence.is_some() {
        vec!["pii", "ocr"]
    } else {
        vec!["pii"]
    };
    f
}

/// Rules about older versions of one document, most specific first.
const REVISION_FAMILY: &[&str] = &[
    "doc.pdf_removed_text",
    "doc.pdf_revision_authors",
    "revisions",
    "pdf-revisions",
];

/// Joins the revision findings of each document (removed text, revision authors, tracked
/// changes, saved revisions) into one: the most severe stays, the others add their
/// description and evidence.
pub(crate) fn join_revisions(drafts: &mut Vec<Draft>) {
    let rank = |r: &str| REVISION_FAMILY.iter().position(|x| *x == r);
    let mut heads: BTreeMap<u64, usize> = BTreeMap::new();
    for (i, d) in drafts.iter().enumerate() {
        let (Some(r), [doc]) = (rank(d.rule), d.docs.as_slice()) else {
            continue;
        };
        let better = match heads.get(doc) {
            None => true,
            Some(&h) => {
                let o = &drafts[h];
                (d.sev, r) < (o.sev, rank(o.rule).unwrap_or(usize::MAX))
            }
        };
        if better {
            heads.insert(*doc, i);
        }
    }
    let mut absorbed: Vec<(usize, Draft)> = Vec::new();
    let mut keep: Vec<Draft> = Vec::new();
    let mut head_pos: BTreeMap<usize, usize> = BTreeMap::new();
    for (i, d) in std::mem::take(drafts).into_iter().enumerate() {
        let head = match (rank(d.rule), d.docs.as_slice()) {
            (Some(_), [doc]) => heads.get(doc).copied(),
            _ => None,
        };
        match head {
            Some(h) if h != i => absorbed.push((h, d)),
            _ => {
                head_pos.insert(i, keep.len());
                keep.push(d);
            }
        }
    }
    for (h, x) in absorbed {
        let Some(f) = head_pos.get(&h).and_then(|p| keep.get_mut(*p)) else {
            continue;
        };
        if !x.description.is_empty() {
            f.description.push('\n');
            f.description.push_str(&x.description);
        }
        if !x.evidence.is_empty() {
            f.evidence.push('\n');
            f.evidence.push_str(&x.evidence);
        }
        for v in x.fields {
            if !f.fields.contains(&v) {
                f.fields.push(v);
            }
        }
        for p in x.people {
            if !f.people.contains(&p) {
                f.people.push(p);
            }
        }
        f.legacy.push(finding_id(x.rule, &x.key));
    }
    *drafts = keep;
}

/// Collapses repetitive 1-per-doc findings into one project-level summary finding per rule,
/// preserving every absorbed per-doc ID in `legacy` so existing triage carries over.
fn collapse_matching<F>(
    drafts: &mut Vec<Draft>,
    by_id: &BTreeMap<u64, &DocFacts>,
    pred: F,
    key: &str,
    title_fn: impl FnOnce(usize) -> String,
) where
    F: Fn(&Draft) -> bool,
{
    let count = drafts.iter().filter(|d| pred(d)).count();
    if count < 2 {
        return;
    }
    let mut matched: Vec<Draft> = Vec::with_capacity(count);
    let mut rest: Vec<Draft> = Vec::with_capacity(drafts.len() - count);
    for d in std::mem::take(drafts) {
        if pred(&d) {
            matched.push(d);
        } else {
            rest.push(d);
        }
    }
    let first = &matched[0];
    let sev = matched.iter().map(|d| d.sev).min().unwrap_or(first.sev);
    let mut docs: Vec<u64> = matched
        .iter()
        .flat_map(|d| d.docs.iter().copied())
        .collect();
    docs.sort_unstable();
    docs.dedup();
    let n = docs.len().max(matched.len());
    let mut g = Draft::new(first.rule, key.to_string(), title_fn(n), sev);
    g.category = first.category;
    g.surface = first.surface;
    g.confidence = first.confidence;
    g.source = first.source;
    g.module = first.module;
    g.mitre = first.mitre;
    g.cvss = first.cvss.map(|_| super::draft::band_cvss(sev));
    g.description = first.description.clone();
    g.recommendation = first.recommendation;
    let mut lines: Vec<String> = Vec::new();
    for d in &matched {
        let head = d.evidence.lines().next().unwrap_or("").trim();
        let doc_name = d
            .docs
            .first()
            .and_then(|id| by_id.get(id))
            .map(|df| df.name.as_str());
        let line = match (doc_name, head.is_empty()) {
            (Some(nm), false) => format!("{nm}: {head}"),
            (Some(nm), true) => nm.to_string(),
            (None, false) => format!("{} — {head}", d.title),
            (None, true) => d.title.clone(),
        };
        if !lines.contains(&line) {
            lines.push(line);
        }
        for p in &d.people {
            if !g.people.contains(p) && g.people.len() < 20 {
                g.people.push(p.clone());
            }
        }
        for f in &d.fields {
            if !g.fields.contains(f) {
                g.fields.push(f.clone());
            }
        }
        for t in &d.tags {
            if !g.tags.contains(t) {
                g.tags.push(*t);
            }
        }
        g.legacy.push(finding_id(d.rule, &d.key));
        g.legacy.extend(d.legacy.iter().copied());
    }
    g.evidence = per_doc_lines(&lines);
    g.docs = docs;
    rest.push(g);
    *drafts = rest;
}

/// Groups repetitive per-document findings across the project according to
/// `signatures/severity_policy.toml`.
pub(crate) fn group_project_noise(drafts: &mut Vec<Draft>, by_id: &BTreeMap<u64, &DocFacts>) {
    let grp = &crate::policy::SeverityPolicy::builtin().grouping;
    if grp.group_hidden_content_low {
        collapse_matching(
            drafts,
            by_id,
            |d| d.rule == "doc.hidden_content" && d.sev == Severity::Low && d.docs.len() == 1,
            "project",
            |n| {
                format!(
                    "Скрытый текст и скрытые строки/столбцы: {}",
                    ru_n(n, "документ", "документа", "документов")
                )
            },
        );
    }
    if grp.group_hidden_sheets {
        collapse_matching(
            drafts,
            by_id,
            |d| d.rule == "hidden-sheets" && d.sev == Severity::Low && d.docs.len() == 1,
            "project",
            |n| {
                format!(
                    "Скрытые листы в таблицах: {}",
                    ru_n(n, "документ", "документа", "документов")
                )
            },
        );
    }
    if grp.group_reviewer_comments {
        collapse_matching(
            drafts,
            by_id,
            |d| d.rule == "revisions" && d.sev == Severity::Low && d.docs.len() == 1,
            "project|comments",
            |n| {
                format!(
                    "Комментарии рецензентов: {}",
                    ru_n(n, "документ", "документа", "документов")
                )
            },
        );
    }
    if grp.group_pdf_revision_authors {
        collapse_matching(
            drafts,
            by_id,
            |d| d.rule == "doc.pdf_revision_authors" && d.docs.len() == 1,
            "project",
            |n| {
                format!(
                    "Разные авторы или программы в ревизиях PDF: {}",
                    ru_n(n, "документ", "документа", "документов")
                )
            },
        );
    }
    if grp.group_macros {
        collapse_matching(
            drafts,
            by_id,
            |d| d.rule == "macros" && d.docs.len() == 1,
            "project",
            |n| {
                format!(
                    "Документы с макросами VBA: {}",
                    ru_n(n, "документ", "документа", "документов")
                )
            },
        );
    }
}

fn docx_pdf_stem(name: &str) -> Option<(bool, String)> {
    let low = name.trim().to_ascii_lowercase();
    if let Some(stem) = low.strip_suffix(".docx") {
        (!stem.is_empty()).then(|| (true, stem.to_string()))
    } else if let Some(stem) = low.strip_suffix(".pdf") {
        (!stem.is_empty()).then(|| (false, stem.to_string()))
    } else {
        None
    }
}

fn canonical_pair_rule(rule: &str) -> &str {
    match rule {
        "revisions" | "pdf-revisions" => "revisions",
        other => other,
    }
}

/// Merges per-document findings belonging to a DOCX+PDF pair with a matching filename stem (and
/// compatible content/rule) into one combined finding.
pub fn merge_docx_pdf_findings(
    findings: &mut Vec<foca_core::api::Finding>,
    docs: &[DocFacts],
    prev: &BTreeMap<u64, crate::PrevFinding>,
) -> Vec<u64> {
    use std::collections::BTreeSet;

    let mut stems: BTreeMap<String, (bool, bool, BTreeSet<u64>)> = BTreeMap::new();
    let mut doc_stem: BTreeMap<u64, String> = BTreeMap::new();
    let mut doc_name: BTreeMap<u64, String> = BTreeMap::new();
    for d in docs {
        doc_name.insert(d.id, d.name.clone());
        if let Some((is_docx, stem)) = docx_pdf_stem(&d.name) {
            let entry = stems.entry(stem.clone()).or_default();
            if is_docx {
                entry.0 = true;
            } else {
                entry.1 = true;
            }
            entry.2.insert(d.id);
            doc_stem.insert(d.id, stem);
        }
    }
    let paired_stems: BTreeSet<String> = stems
        .into_iter()
        .filter_map(|(stem, (has_docx, has_pdf, ids))| {
            (has_docx && has_pdf && ids.len() >= 2).then_some(stem)
        })
        .collect();
    if paired_stems.is_empty() {
        return Vec::new();
    }

    type PairKey = (String, String);
    let mut groups: BTreeMap<PairKey, Vec<usize>> = BTreeMap::new();
    for (i, f) in findings.iter().enumerate() {
        let doc_id = if f.provenance.docs.len() == 1 {
            Some(f.provenance.docs[0])
        } else if f.provenance.docs.is_empty() {
            f.doc
        } else {
            None
        };
        let Some(did) = doc_id else { continue };
        let Some(stem) = doc_stem.get(&did) else {
            continue;
        };
        if !paired_stems.contains(stem) {
            continue;
        }
        groups
            .entry((
                stem.clone(),
                canonical_pair_rule(&f.provenance.rule).to_string(),
            ))
            .or_default()
            .push(i);
    }

    let mut drop_idx: BTreeSet<usize> = BTreeSet::new();
    let mut add = Vec::new();
    let mut absorbed: Vec<u64> = Vec::new();
    for ((stem, canon_rule), idxs) in groups {
        if idxs.len() < 2 {
            continue;
        }
        let mut members: Vec<foca_core::api::Finding> =
            idxs.iter().map(|&i| findings[i].clone()).collect();
        let distinct_exts: BTreeSet<bool> = members
            .iter()
            .filter_map(|f| f.doc.or_else(|| f.provenance.docs.first().copied()))
            .filter_map(|id| doc_name.get(&id))
            .filter_map(|n| docx_pdf_stem(n).map(|(is_docx, _)| is_docx))
            .collect();
        if distinct_exts.len() < 2 {
            continue;
        }
        members.sort_by(|a, b| b.sev.rank().cmp(&a.sev.rank()).then(a.title.cmp(&b.title)));
        let member_ids: Vec<u64> = members.iter().map(|f| f.id).collect();
        let mut merged = members[0].clone();
        merged.id = finding_id(
            &merged.provenance.rule,
            &format!("pair:{stem}:{canon_rule}"),
        );
        let mut ev = Vec::new();
        for f in &members {
            let fname = f
                .doc
                .or_else(|| f.provenance.docs.first().copied())
                .and_then(|id| doc_name.get(&id))
                .cloned()
                .unwrap_or_default();
            if !f.evidence.is_empty() {
                if fname.is_empty() {
                    ev.push(f.evidence.clone());
                } else {
                    ev.push(format!("[{fname}]\n{}", f.evidence));
                }
            }
        }
        if !ev.is_empty() {
            merged.evidence = ev.join("\n\n");
        }
        let mut all_names = Vec::new();
        for f in &members {
            for &did in &f.provenance.docs {
                if !merged.provenance.docs.contains(&did) {
                    merged.provenance.docs.push(did);
                }
                if !merged.rel.docs.contains(&did) {
                    merged.rel.docs.push(did);
                }
                if let Some(nm) = doc_name.get(&did) {
                    if !all_names.contains(nm) {
                        all_names.push(nm.clone());
                    }
                }
            }
            for t in &f.tags {
                if !merged.tags.contains(t) {
                    merged.tags.push(t.clone());
                }
            }
            for p in &f.rel.people {
                if !merged.rel.people.contains(p) {
                    merged.rel.people.push(p.clone());
                }
            }
            for fld in &f.provenance.fields {
                if !merged.provenance.fields.contains(fld) {
                    merged.provenance.fields.push(fld.clone());
                }
            }
            if f.confidence > merged.confidence {
                merged.confidence = f.confidence;
            }
        }
        merged.provenance.docs.sort_unstable();
        merged.rel.docs.sort_unstable();
        if all_names.len() >= 2 && !merged.title.contains(&all_names[1]) {
            if let Some(first) = all_names
                .first()
                .filter(|n| merged.title.contains(n.as_str()))
            {
                merged.title = merged.title.replacen(
                    first.as_str(),
                    &format!("{first} + {}", all_names[1]),
                    1,
                );
            } else if let Some(stem) = merged.title.strip_suffix(')') {
                merged.title = format!("{stem} + {})", all_names[1]);
            } else {
                merged.title = format!("{} + {}", merged.title, all_names[1]);
            }
        }
        merged.first_scan = members.iter().filter_map(|f| f.first_scan.clone()).min();
        if let Some(t) = members
            .iter()
            .map(|f| f.time.clone())
            .filter(|t| !t.is_empty())
            .min()
        {
            merged.time = t;
        }
        // triage of the pair and of every member (status, severity override, notes, photos,
        // tags, first scan) moves onto the merged finding, as for per-port merges
        let mut carry_from = vec![merged.id];
        carry_from.extend(member_ids.iter().filter(|id| **id != merged.id));
        super::portmerge::carry(&mut merged, &carry_from, prev);
        for id in member_ids {
            if id != merged.id && prev.contains_key(&id) && !absorbed.contains(&id) {
                absorbed.push(id);
            }
        }
        drop_idx.extend(idxs);
        add.push(merged);
    }

    if drop_idx.is_empty() {
        return Vec::new();
    }
    let mut i = 0usize;
    findings.retain(|_| {
        let keep = !drop_idx.contains(&i);
        i += 1;
        keep
    });
    for m in add {
        absorbed.retain(|id| *id != m.id);
        if !findings.iter().any(|x| x.id == m.id) {
            findings.push(m);
        }
    }
    absorbed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::forensic::Fx;

    #[test]
    fn docx_pdf_merge_keeps_triage_of_every_member() {
        use foca_core::api::Note;
        use foca_core::FindingStatus;
        let member = |id: u64, doc: u64, name: &str| {
            let mut f = crate::infra::finding(crate::infra::InfraFinding {
                code: "tls_legacy_version",
                sev: Severity::Medium,
                host: "files.example",
                object: name,
                detail: "x",
                evidence: format!("[{name}]"),
                module: "doc",
                active: false,
                time: "2026-11-20T10:00:00",
                scan: Some("s5"),
                url: None,
                tags: vec![],
            });
            f.id = id;
            f.doc = Some(doc);
            f.provenance.rule = "doc.bad_redaction".into();
            f.provenance.docs = vec![doc];
            f.rel.docs = vec![doc];
            f.title = format!("Невидимый текст под белой заливкой ({name})");
            f
        };
        let facts = [
            DocFacts {
                id: 1,
                name: "notice.docx".into(),
                analyzed: true,
                ..Default::default()
            },
            DocFacts {
                id: 2,
                name: "notice.pdf".into(),
                analyzed: true,
                ..Default::default()
            },
        ];
        let note = |t: &str| Note {
            text: t.into(),
            ..Default::default()
        };
        let prev = BTreeMap::from([
            (
                10,
                crate::PrevFinding {
                    notes: vec![note("docx note")],
                    first_scan: Some("s3".into()),
                    ..Default::default()
                },
            ),
            (
                11,
                crate::PrevFinding {
                    status: FindingStatus::Confirmed,
                    sev: Some(Severity::Critical),
                    notes: vec![note("pdf note")],
                    photos: vec![foca_core::api::Photo::default()],
                    first_scan: Some("s1".into()),
                    ..Default::default()
                },
            ),
        ]);
        let mut fs = vec![member(10, 1, "notice.docx"), member(11, 2, "notice.pdf")];
        let absorbed = merge_docx_pdf_findings(&mut fs, &facts, &prev);
        assert_eq!(fs.len(), 1, "{fs:#?}");
        let f = &fs[0];
        assert_eq!(f.provenance.docs, vec![1, 2]);
        assert_eq!(f.status, FindingStatus::Confirmed);
        assert_eq!(f.sev, Severity::Critical, "severity override moves over");
        let mut texts: Vec<&str> = f.notes.iter().map(|n| n.text.as_str()).collect();
        texts.sort_unstable();
        assert_eq!(texts, vec!["docx note", "pdf note"]);
        assert_eq!(f.photos.len(), 1);
        assert_eq!(f.first_scan.as_deref(), Some("s1"), "earliest first scan");
        let mut absorbed = absorbed;
        absorbed.sort_unstable();
        assert_eq!(absorbed, vec![10, 11]);
    }

    fn doc(id: u64, fx: Fx) -> DocFacts {
        DocFacts {
            id,
            key: format!("k{id}"),
            name: format!("d{id}.pdf"),
            analyzed: true,
            fx,
            ..Default::default()
        }
    }

    fn pii_found(kind: &str, values: &[&str]) -> PiiFound {
        PiiFound {
            kind: kind.into(),
            sev: Severity::Medium,
            count: values.len() as u32,
            samples: values.iter().map(|v| format!("код {v} заявника")).collect(),
            location: "текст, строка 3".into(),
            values: values.iter().map(|v| v.to_string()).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn pii_value_in_several_documents_is_one_finding() {
        let shared = "3012345678";
        let docs: Vec<DocFacts> = (1..=3)
            .map(|i| {
                let mut fx = Fx::default();
                let mut v = vec![shared];
                if i == 3 {
                    v.push("3087654321");
                }
                fx.pii = vec![pii_found("rnokpp", &v)];
                doc(i, fx)
            })
            .collect();
        let an: Vec<&DocFacts> = docs.iter().collect();
        let mut out = Vec::new();
        pii(&an, &mut out);
        // Non-bulk RNOKPP across multiple documents collapses into 1 summary finding (no duplicate cards)
        assert_eq!(
            out.len(),
            1,
            "{:?}",
            out.iter().map(|d| &d.title).collect::<Vec<_>>()
        );
        let g = &out[0];
        assert_eq!(g.title, "РНОКПП (ІПН) физлиц в 3 документах");
        assert_eq!(g.docs, vec![1, 2, 3]);
        assert_eq!(g.evidence.lines().count(), 3);
        assert!(g.evidence.contains("d2.pdf: код 3012345678"));
        assert!(g.description.contains("значений: 2"));
        assert!(g.legacy.len() >= 3);
    }

    #[test]
    fn pii_summaries_without_values_are_read_from_samples() {
        let r = (0..10)
            .map(|d| format!("301234567{d}"))
            .find(|s| pii::rnokpp_valid(s))
            .unwrap();
        let mut p = pii_found("rnokpp", &[]);
        p.samples = vec![format!("РНОКПП {r}")];
        let a = Fx {
            pii: vec![p.clone()],
            ..Default::default()
        };
        let b = Fx {
            pii: vec![p],
            ..Default::default()
        };
        let docs = [doc(1, a), doc(2, b)];
        let an: Vec<&DocFacts> = docs.iter().collect();
        let mut out = Vec::new();
        pii(&an, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].docs, vec![1, 2]);
        assert!(out[0].title.starts_with("РНОКПП (ІПН) физлиц"));
    }

    #[test]
    fn signer_scans_links_and_meetings_join_across_documents() {
        let signer = SignerFacts {
            kind: "cades".into(),
            name: "Іваненко Іван Іванович".into(),
            rnokpp: Some("3012345678".into()),
            ..Default::default()
        };
        let docs: Vec<DocFacts> = (1..=4)
            .map(|i| {
                let fx = Fx {
                    signers: vec![signer.clone()],
                    scan_without_text: i <= 3,
                    scan_suspicious_name: i == 2,
                    ..Default::default()
                };
                doc(i, fx)
            })
            .collect();
        let an: Vec<&DocFacts> = docs.iter().collect();
        let mut out = Vec::new();
        signers(&an, &mut out);
        scans(&an, &mut out);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].docs.len(), 4);
        assert_eq!(out[0].sev, Severity::Low);
        assert!(out[0].title.contains("4 документа"));
        let s = &out[1];
        assert_eq!(s.title, "Сканы без текстового слоя: 3 документа");
        assert_eq!(s.sev, Severity::Low, "one name looks personal");
        assert!(s.description.contains("OCR"));
        assert!(s.evidence.starts_with("d2.pdf (личный документ"));

        let drive = crate::links::classify("https://drive.google.com/file/d/1AbCdEf/view").unwrap();
        let drive2 = crate::links::classify("https://drive.google.com/drive/folders/9XyZ").unwrap();
        let sas = crate::links::classify(
            "https://acct.blob.core.windows.net/c/f.pdf?sv=2024-01-01&sp=r&sig=AbCdEfGhIjKlMnOp",
        )
        .unwrap();
        let per: Vec<(&DocFacts, Vec<&LinkHit>)> = vec![
            (an[0], vec![&drive, &sas]),
            (an[1], vec![&drive2]),
            (an[2], vec![&sas]),
        ];
        let mut out = Vec::new();
        links(&per, &mut out);
        assert_eq!(out.len(), 2, "one per service, one per token URL");
        let d = out.iter().find(|f| f.key == "svc|Google Drive").unwrap();
        assert_eq!((d.docs.clone(), d.sev), (vec![1, 2], Severity::Info));
        let t = out.iter().find(|f| f.key.starts_with("url|")).unwrap();
        assert_eq!(t.docs, vec![1, 3]);
        assert!(t.tags.contains(&"credential"));

        let z1 = crate::links::classify(
            "https://us02web.zoom.us/j/81234567890?pwd=AbCdEfGhIjKlMnOpQrStUvWxYz012345.1",
        )
        .unwrap();
        let z2 =
            crate::links::classify("https://us02web.zoom.us/j/81234567890?pwd=AbCdEfGh").unwrap();
        let per: Vec<(&DocFacts, Vec<&LinkHit>)> =
            vec![(an[0], vec![&z1, &z2]), (an[1], vec![&z1])];
        let mut out = Vec::new();
        meetings(&per, &mut out);
        assert_eq!(out.len(), 1, "one meeting id");
        assert_eq!(out[0].docs, vec![1, 2]);
        assert_eq!(out[0].evidence.lines().count(), 3);
    }

    #[test]
    fn revision_findings_of_one_document_are_joined() {
        let mk = |rule: &'static str, sev: Severity, doc: u64| {
            let mut d = Draft::new(rule, format!("k{doc}"), format!("{rule} d{doc}"), sev);
            d.docs = vec![doc];
            d.evidence = format!("{rule} evidence");
            d
        };
        let mut v = vec![
            mk("pdf-revisions", Severity::Low, 1),
            mk("doc.pdf_revision_authors", Severity::Medium, 1),
            mk("revisions", Severity::Low, 1),
            mk("pdf-revisions", Severity::Info, 2),
            mk("doc.hidden_content", Severity::Low, 1),
        ];
        join_revisions(&mut v);
        assert_eq!(v.len(), 3);
        let h = v
            .iter()
            .find(|d| d.rule == "doc.pdf_revision_authors")
            .unwrap();
        assert!(
            h.evidence.contains("pdf-revisions evidence")
                && h.evidence.contains("revisions evidence")
        );
        assert_eq!(
            h.legacy,
            vec![
                finding_id("pdf-revisions", "k1"),
                finding_id("revisions", "k1")
            ]
        );
        assert!(v
            .iter()
            .any(|d| d.rule == "pdf-revisions" && d.docs == vec![2]));
    }
}
