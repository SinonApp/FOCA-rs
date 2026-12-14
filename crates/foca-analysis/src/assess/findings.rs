//! Findings: generation rules with severity, MITRE mapping and provenance; stable ids
//! (hash of rule and object) so triage survives a rescan; project risk.

use std::collections::{BTreeMap, BTreeSet};

use foca_core::api::{Finding, FindingProvenance, FindingRel, Pattern, Person, Secret, Software};
use foca_core::{FindingConfidence, FindingStatus, FindingSurface, Severity};
use serde::{Deserialize, Serialize};

pub use super::draft::{finding_id, ru_n, ru_one};
use crate::assess::draft::Draft;
pub use crate::assess::draft::{band_cvss, cvss_band};
use crate::{DocFacts, OsInfo, PrevState};

/// A secret together with the context used as evidence.
#[derive(Debug, Clone)]
pub struct SecretRec {
    pub secret: Secret,
    pub title: String,
    pub context: String,
}

/// Software data older than this many years is considered historic and its EOL severity is
/// lowered.
pub const HISTORIC_YEARS: i32 = 3;

fn year_of(s: &str) -> Option<i32> {
    s.get(..4)
        .and_then(|y| y.parse().ok())
        .filter(|y| *y > 1980)
}

/// For documents served from a web archive (Wayback, arquivo.pt, archive.today), returns the
/// capture year if it is known.
fn archive_capture(url: &str) -> Option<Option<i32>> {
    let u = url.to_ascii_lowercase();
    for m in ["web.archive.org/web/", "arquivo.pt/wayback/", "/wayback/"] {
        if let Some(i) = u.find(m) {
            return Some(year_of(&u[i + m.len()..]));
        }
    }
    if u.contains("archive.today/") || u.contains("archive.ph/") || u.contains("archive.is/") {
        return Some(None);
    }
    None
}

/// If every document of a finding is historic (from a web archive or older than
/// [`HISTORIC_YEARS`]), returns the year of the most recent data: the document date, otherwise
/// the archive capture year.
fn historic_year(docs: &[&DocFacts], now: &str) -> Option<i32> {
    let now_y = year_of(now)?;
    let mut newest: Option<i32> = None;
    for d in docs {
        let y = d
            .modified
            .as_deref()
            .and_then(year_of)
            .max(d.created.as_deref().and_then(year_of));
        let arch = d.url.as_deref().and_then(archive_capture);
        let old = y.is_some_and(|y| y <= now_y - HISTORIC_YEARS);
        if arch.is_none() && !old {
            return None;
        }
        let yy = y.or(arch.flatten());
        newest = match (newest, yy) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
    }
    newest.or(Some(now_y))
}

fn sev_down(s: Severity) -> Severity {
    match s {
        Severity::Critical => Severity::High,
        Severity::High => Severity::Medium,
        Severity::Medium => Severity::Low,
        _ => Severity::Info,
    }
}

/// Lowers the severity of findings based on historic data by one level and notes it in the
/// evidence.
fn mark_historic(f: &mut Draft, docs: &[&DocFacts], now: &str) {
    if let Some(y) = historic_year(docs, now) {
        f.sev = sev_down(f.sev);
        f.evidence.push_str(&format!(
            "\nИсторические данные ({y}): документы из веб-архива или старше {HISTORIC_YEARS} лет, важность понижена"
        ));
    }
}

/// Input for the finding rules.
pub struct Ctx<'a> {
    pub docs: &'a [DocFacts],
    pub people: &'a [Person],
    pub software: &'a [Software],
    pub os: &'a [OsInfo],
    pub secrets: &'a [SecretRec],
    pub patterns: &'a [Pattern],
    pub now: &'a str,
    pub prev: &'a PrevState,
}

/// Builds a software label without repeating the version: `Acrobat Distiller 5.0.5` +
/// `5.0.5` → `Acrobat Distiller 5.0.5`; `Microsoft Word 2010` + `14` →
/// `Microsoft Word 2010 (14)`.
pub fn sw_label(name: &str, ver: &str) -> String {
    if ver.is_empty() || name.contains(ver) {
        name.to_string()
    } else {
        format!("{name} ({ver})")
    }
}

/// One software version of a product family with the documents made by it.
type VersionDocs<'a> = (&'a Software, Vec<&'a DocFacts>);

/// Object key of the end-of-life finding of a software entry: its product family (Microsoft
/// Office for every Office application, else the first CPE product, else the name without the
/// version), so all versions of one product share one finding.
pub fn eol_software_key(s: &Software) -> String {
    if s.cpe.iter().any(|c| c == "microsoft:office") {
        return "family:microsoft:office".into();
    }
    match s.cpe.first() {
        Some(c) => format!("family:{c}"),
        None => format!("family:{}", family_label(s).to_lowercase()),
    }
}

/// Display name of a product family: `Microsoft Office`, else the name without the version.
fn family_label(s: &Software) -> String {
    if s.cpe.iter().any(|c| c == "microsoft:office") {
        return "Microsoft Office".into();
    }
    let n = if s.ver.is_empty() {
        s.name.as_str()
    } else {
        s.name.split(s.ver.as_str()).next().unwrap_or(&s.name)
    };
    let n = n.trim().trim_end_matches(['(', '-', ',']).trim();
    if n.is_empty() {
        s.name.clone()
    } else {
        n.to_string()
    }
}

fn secret_rule(rule: &str) -> &'static str {
    match rule {
        "rdp_password_51" => "rdp-password",
        "ica_clearpassword" => "ica-password",
        _ => "secret",
    }
}

/// Returns the id of the finding produced by a secret (`doc_key` is the document key).
pub fn secret_finding_id(s: &Secret, doc_key: &str) -> u64 {
    if s.kind == "host" {
        finding_id("internal-addresses", doc_key)
    } else {
        finding_id(
            secret_rule(&s.rule),
            &format!("{doc_key}|{}|{}", s.rule, s.value.expose()),
        )
    }
}

fn uniq<T: Ord + Clone>(v: impl IntoIterator<Item = T>) -> Vec<T> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for x in v {
        if seen.insert(x.clone()) {
            out.push(x);
        }
    }
    out
}

fn top_people(docs: &[&DocFacts], n: usize) -> Vec<String> {
    let mut c: BTreeMap<&str, usize> = BTreeMap::new();
    for d in docs {
        for p in &d.people {
            *c.entry(p.as_str()).or_default() += 1;
        }
    }
    let mut v: Vec<(&str, usize)> = c.into_iter().collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    v.into_iter().take(n).map(|(s, _)| s.to_string()).collect()
}

const SENSITIVE_SHEETS: &[&str] = &[
    "парол",
    "password",
    "зарплат",
    "salary",
    "secret",
    "секрет",
    "логін",
    "логин",
    "login",
    "доступ",
    "access",
    "кадр",
    "персонал",
    "hr",
];

/// Builds the findings. Also returns the ids of stored findings that a joined finding replaced
/// (see [`Draft::legacy`]): the store deletes them instead of marking them fixed.
pub fn build(ctx: &Ctx) -> (Vec<Finding>, Vec<u64>, Vec<(u64, u64)>) {
    let an: Vec<&DocFacts> = ctx.docs.iter().filter(|d| d.analyzed).collect();
    let by_id: BTreeMap<u64, &DocFacts> = an.iter().map(|d| (d.id, *d)).collect();
    let mut drafts: Vec<Draft> = Vec::new();

    // Secrets.
    let mut host_secrets: BTreeMap<u64, Vec<&SecretRec>> = BTreeMap::new();
    for s in ctx.secrets {
        let Some(d) = by_id.get(&s.secret.doc) else {
            continue;
        };
        if s.secret.kind == "host" {
            host_secrets.entry(d.id).or_default().push(s);
            continue;
        }
        let (rule, title, sev, rec): (&'static str, String, Severity, &'static str) =
            match s.secret.rule.as_str() {
                "rdp_password_51" => (
                    "rdp-password",
                    format!("RDP-файл с сохранённым паролем ({})", d.name),
                    Severity::High,
                    "Удалить файл с сайта; сменить пароль учётной записи из файла; запретить сохранение паролей в RDP-клиенте групповой политикой.",
                ),
                "ica_clearpassword" => (
                    "ica-password",
                    format!("ICA-файл с паролем в открытом виде ({})", d.name),
                    Severity::Critical,
                    "Немедленно сменить пароль, удалить файл с сайта, запретить ClearPassword в конфигурации Citrix StoreFront.",
                ),
                _ => (
                    "secret",
                    s.title.clone(),
                    s.secret.sev,
                    "Немедленно сменить (отозвать) секрет, удалить документ с сайта и из кэшей поисковиков, проверить журналы использования.",
                ),
            };
        let mut f = Draft::new(
            rule,
            format!("{}|{}|{}", d.key, s.secret.rule, s.secret.value.expose()),
            title,
            sev,
        );
        f.source = "Секреты в документах";
        f.module = "secrets";
        f.mitre = "T1552.001 · Unsecured Credentials: Credentials In Files";
        f.cvss = Some(super::draft::band_cvss(sev));
        f.description = format!(
            "В публично доступном документе «{}» найден секрет ({}): {}.",
            d.name, s.title, s.secret.location
        );
        f.recommendation = rec;
        f.evidence = format!("{}:\n{}", s.secret.location, s.context);
        f.docs = vec![d.id];
        f.people = d.people.clone();
        f.pcs = d.pcs.clone();
        if let Some(h) = &s.secret.host {
            if !f.pcs.contains(h) && !h.contains('.') {
                f.pcs.push(h.clone());
            }
        }
        f.fields = vec![s.secret.location.clone()];
        f.tags = vec!["secret"];
        drafts.push(f);
    }
    for (doc, list) in &host_secrets {
        let d = by_id[doc];
        let vals: Vec<String> = uniq(list.iter().map(|s| s.secret.value.expose().to_string()));
        let mut f = Draft::new(
            "internal-addresses",
            d.key.clone(),
            format!(
                "Внутренние адреса и имена хостов в документе ({})",
                vals.len()
            ),
            Severity::Low,
        );
        f.source = "Секреты в документах";
        f.module = "secrets";
        f.mitre = "T1590.005 · Gather Victim Network Information: IP Addresses";
        f.cvss = Some(3.7);
        f.description = format!(
            "Текст или поля документа «{}» раскрывают внутреннюю адресацию сети: {}.",
            d.name,
            vals.join(", ")
        );
        f.recommendation =
            "Удалять технические подробности (адреса, имена серверов) из публикуемых документов.";
        f.evidence = list
            .iter()
            .take(5)
            .map(|s| format!("{}: {}", s.secret.location, s.context))
            .collect::<Vec<_>>()
            .join("\n");
        f.docs = vec![d.id];
        f.people = d.people.clone();
        f.fields = uniq(list.iter().map(|s| s.secret.location.clone()));
        drafts.push(f);
    }

    // RDP/ICA server names.
    for d in an.iter().filter(|d| d.rdp.is_some()) {
        let r = d.rdp.clone().unwrap_or_default();
        let mut f = Draft::new(
            "remote-file",
            d.key.clone(),
            format!("Параметры удалённого доступа раскрыты в файле {}", d.name),
            Severity::Low,
        );
        f.mitre = "T1590.002 · Gather Victim Network Information: DNS";
        f.cvss = Some(3.7);
        f.description = "Опубликованный файл подключения (RDP/ICA) содержит адрес сервера, шлюз и имя пользователя по умолчанию.".into();
        f.recommendation = "Удалить файл с сайта, не публиковать служебные файлы конфигурации.";
        f.evidence = format!(
            "full address: {}\nusername: {}\ngateway: {}",
            r.full_address, r.username, r.gateway
        );
        f.docs = vec![d.id];
        f.people = d.people.clone();
        f.pcs = d.servers.clone();
        f.fields = vec![
            "full address".into(),
            "username".into(),
            "gatewayhostname".into(),
        ];
        drafts.push(f);
    }

    // Internal paths.
    let pd: Vec<&DocFacts> = an.iter().copied().filter(|d| !d.paths.is_empty()).collect();
    if !pd.is_empty() {
        let paths: Vec<String> = uniq(pd.iter().flat_map(|d| d.paths.iter().cloned()));
        let mut f = Draft::new(
            "internal-paths",
            "project",
            format!(
                "Внутренние пути и логины в метаданных {}",
                ru_n(pd.len(), "документа", "документов", "документов")
            ),
            Severity::Low,
        );
        f.mitre = "T1592 · Gather Victim Host Information";
        f.cvss = Some(3.7);
        f.description = format!(
            "Пути шаблонов, вложений и ссылок в {} раскрывают логины сотрудников и структуру файловых ресурсов.",
            ru_n(pd.len(), "документе", "документах", "документах")
        );
        f.recommendation = "Очищать метаданные перед публикацией (Инспектор документов, exiftool), внедрить проверку в процесс публикации.";
        f.evidence = paths.iter().take(6).cloned().collect::<Vec<_>>().join("\n");
        f.docs = pd.iter().map(|d| d.id).collect();
        f.people = top_people(&pd, 5);
        f.pcs = uniq(pd.iter().flat_map(|d| d.servers.iter().cloned()))
            .into_iter()
            .take(5)
            .collect();
        f.fields = vec!["paths".into()];
        drafts.push(f);
    }

    // Computer names.
    let cd: Vec<&DocFacts> = an.iter().copied().filter(|d| !d.pcs.is_empty()).collect();
    if !cd.is_empty() {
        let names: Vec<String> = uniq(cd.iter().flat_map(|d| d.pcs.iter().cloned()));
        let mut f = Draft::new(
            "internal-pcs",
            "project",
            format!(
                "Имена {} и серверов внутренней сети",
                ru_n(names.len(), "компьютера", "компьютеров", "компьютеров")
            ),
            Severity::Low,
        );
        f.mitre = "T1590 · Gather Victim Network Information";
        f.cvss = Some(3.1);
        f.description = "Метаданные документов раскрывают NetBIOS-имена рабочих станций и серверов, что помогает спланировать атаку внутри сети.".into();
        f.recommendation = "Очищать метаданные перед публикацией; не использовать в именах ПК отдел и ФИО сотрудника.";
        f.evidence = names
            .iter()
            .take(10)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        f.docs = cd.iter().map(|d| d.id).collect();
        f.pcs = names;
        f.people = top_people(&cd, 5);
        drafts.push(f);
    }

    // Outdated software: one finding per product family with a line per version.
    let mut families: Vec<(String, Vec<VersionDocs>)> = Vec::new();
    for s in ctx.software.iter().filter(|s| s.eol) {
        let docs: Vec<&DocFacts> = an
            .iter()
            .copied()
            .filter(|d| d.software.contains(&s.id))
            .collect();
        if docs.is_empty() {
            continue;
        }
        let fam = eol_software_key(s);
        match families.iter_mut().find(|(k, _)| *k == fam) {
            Some((_, v)) => v.push((s, docs)),
            None => families.push((fam, vec![(s, docs)])),
        }
    }
    for (fam, mut versions) in families {
        versions.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then(a.0.name.cmp(&b.0.name)));
        let mut docs: Vec<&DocFacts> = Vec::new();
        for d in versions.iter().flat_map(|(_, d)| d.iter().copied()) {
            if !docs.iter().any(|x| x.id == d.id) {
                docs.push(d);
            }
        }
        let label = if versions.len() == 1 {
            versions[0].0.name.clone()
        } else {
            family_label(versions[0].0)
        };
        let shown = if versions.len() == 1 {
            sw_label(&versions[0].0.name, &versions[0].0.ver)
        } else {
            label.clone()
        };
        let since = match (versions.len(), versions[0].0.eol_date.as_deref()) {
            (1, Some(d)) => format!(", поддержка завершена {d}"),
            _ => ", снято с поддержки".into(),
        };
        let pol = crate::policy::SeverityPolicy::builtin();
        let is_server = versions.iter().any(|(s, _)| s.side == "server");
        let eol_sev = if is_server {
            pol.exposure.eol_server_sev
        } else {
            pol.exposure.eol_workstation_sev
        };
        let mut f = Draft::new(
            "eol-software",
            fam,
            format!(
                "{} (EOL) у {}",
                label,
                ru_n(docs.len(), "документа", "документов", "документов")
            ),
            eol_sev,
        );
        f.category = "sw";
        f.surface = if is_server {
            FindingSurface::Server
        } else {
            FindingSurface::Workstation
        };
        f.confidence = FindingConfidence::Likely;
        f.source = "ПО → EOL";
        f.module = "analysis";
        f.mitre = "T1203 · Exploitation for Client Execution";
        f.description = format!(
            "{} {} в {}{}. Это указывает на рабочие места с уязвимым ПО, пригодные для фишинга с вредоносными вложениями.",
            ru_n(docs.len(), "документ", "документа", "документов"),
            if ru_one(docs.len()) { "создан" } else { "созданы" },
            shown,
            since
        );
        f.recommendation = "Обновить ПО до поддерживаемой версии и централизованно контролировать версии офисного ПО.";
        f.evidence = if versions.len() == 1 {
            format!("Сигнатура: {shown}\nДокументов: {}", docs.len())
        } else {
            versions
                .iter()
                .map(|(s, d)| match s.eol_date.as_deref() {
                    Some(e) => format!(
                        "{}: документов {}, поддержка завершена {e}",
                        sw_label(&s.name, &s.ver),
                        d.len()
                    ),
                    None => format!(
                        "{}: документов {}, снято с поддержки",
                        sw_label(&s.name, &s.ver),
                        d.len()
                    ),
                })
                .collect::<Vec<_>>()
                .join("\n")
        };
        f.docs = docs.iter().map(|d| d.id).collect();
        f.people = top_people(&docs, 3);
        f.tags = vec!["outdated"];
        f.fields = vec!["application".into(), "producer".into()];
        f.legacy = versions
            .iter()
            .map(|(s, _)| finding_id("eol-software", &s.id))
            .collect();
        mark_historic(&mut f, &docs, ctx.now);
        drafts.push(f);
    }
    for o in ctx.os.iter().filter(|o| o.eol) {
        let docs: Vec<&DocFacts> = an
            .iter()
            .copied()
            .filter(|d| d.os.as_deref() == Some(o.id.as_str()))
            .collect();
        if docs.is_empty() {
            continue;
        }
        let mut f = Draft::new(
            "eol-os",
            o.id.clone(),
            format!(
                "Устаревшая ОС {} у {}",
                o.name,
                ru_n(docs.len(), "документа", "документов", "документов")
            ),
            crate::policy::SeverityPolicy::builtin().exposure.eol_os_sev,
        );
        f.category = "sw";
        f.surface = FindingSurface::Workstation;
        f.confidence = FindingConfidence::Likely;
        f.source = "ПО → EOL";
        f.module = "analysis";
        f.mitre = "T1592.002 · Gather Victim Host Information: Software";
        f.description = format!(
            "Метаданные {} указывают, что {} в {}: ОС без обновлений безопасности.",
            ru_n(docs.len(), "документа", "документов", "документов"),
            if ru_one(docs.len()) {
                "он создан"
            } else {
                "они созданы"
            },
            o.name
        );
        f.recommendation =
            "Вывести из эксплуатации или изолировать рабочие места с неподдерживаемой ОС.";
        f.evidence = format!("ОС: {}\nДокументов: {}", o.name, docs.len());
        f.docs = docs.iter().map(|d| d.id).collect();
        f.people = top_people(&docs, 3);
        f.tags = vec!["outdated"];
        f.fields = vec!["os".into()];
        mark_historic(&mut f, &docs, ctx.now);
        drafts.push(f);
    }

    // Per-document findings.
    let mut gps_docs: Vec<&DocFacts> = Vec::new();
    for d in &an {
        if !d.revisions.is_empty() {
            let dels: Vec<_> = d.revisions.iter().filter(|r| r.kind == "del").collect();
            let changes = d.revisions.iter().filter(|r| r.kind != "com").count();
            let coms = d.revisions.len() - changes;
            let pol = &crate::policy::SeverityPolicy::builtin().forensics;
            let (sev, title) = if changes > 0 {
                (
                    pol.revisions_changes_sev,
                    format!("Исправления и удалённый текст сохранены в {}", d.name),
                )
            } else {
                (
                    pol.revisions_comments_sev,
                    format!("Комментарии рецензентов сохранены в {}", d.name),
                )
            };
            let mut f = Draft::new("revisions", d.key.clone(), title, sev);
            f.mitre = "T1213 · Data from Information Repositories";
            f.cvss = Some(if changes > 0 { 4.3 } else { 3.1 });
            f.description = if changes > 0 {
                format!(
                    "В документе сохранены режим рецензирования ({}, из них {}) и {}: видны прежние формулировки и внутренняя переписка.",
                    ru_n(changes, "исправление", "исправления", "исправлений"),
                    ru_n(dels.len(), "удаление", "удаления", "удалений"),
                    ru_n(coms, "комментарий", "комментария", "комментариев")
                )
            } else {
                format!(
                    "В документе сохранены комментарии рецензентов ({}): видна внутренняя переписка.",
                    ru_n(coms, "комментарий", "комментария", "комментариев")
                )
            };
            f.recommendation = "Принимать все исправления и удалять комментарии перед публикацией; для внешних документов использовать PDF.";
            f.evidence = d
                .revisions
                .iter()
                .take(4)
                .map(|r| {
                    format!(
                        "{} {}{}: «{}»",
                        match r.kind.as_str() {
                            "del" => "удалено",
                            "ins" => "вставлено",
                            _ => "комментарий",
                        },
                        r.who.as_deref().unwrap_or("?"),
                        r.at.as_deref()
                            .map(|a| format!(", {a}"))
                            .unwrap_or_default(),
                        r.text
                    )
                })
                .collect::<Vec<_>>()
                .join("\n");
            f.docs = vec![d.id];
            f.people = d.revision_people.clone();
            f.fields = vec!["revisions".into(), "comments".into()];
            drafts.push(f);
        }
        // a PDF whose older revisions hold nothing different (empty Word increments,
        // converters, LTV data) keeps the revision count as a document fact only
        if (d.incremental > 0 || !d.old_versions.is_empty()) && (!d.is_pdf || d.revisions_differ) {
            let sev = if d.old_versions.is_empty() {
                Severity::Info
            } else {
                Severity::Low
            };
            let mut f = Draft::new(
                "pdf-revisions",
                d.key.clone(),
                if d.is_pdf {
                    format!("Старые ревизии PDF сохранены в {}", d.name)
                } else {
                    format!("Предыдущие версии метаданных сохранены в {}", d.name)
                },
                sev,
            );
            f.mitre = "T1213 · Data from Information Repositories";
            f.description = if d.is_pdf {
                format!(
                    "PDF сохранён инкрементально ({} обновл.), предыдущие версии метаданных и содержимого можно восстановить.",
                    d.incremental.max(d.old_versions.len() as u32)
                )
            } else {
                format!(
                    "Документ хранит историю сохранений ({}): прежние авторы и пути к файлам.",
                    ru_n(d.old_versions.len(), "версия", "версии", "версий")
                )
            };
            f.recommendation = "Пересохранять PDF полностью («Сохранить как» с оптимизацией) или очищать скрытые данные перед публикацией.";
            f.evidence = d.old_versions.join("\n");
            f.docs = vec![d.id];
            f.people = d.people.clone();
            f.fields = vec!["incremental_updates".into(), "old_versions".into()];
            drafts.push(f);
        }
        if d.gps.is_some() {
            gps_docs.push(d);
        }
        if d.thumb_diff {
            let mut f = Draft::new(
                "thumbnail",
                d.key.clone(),
                format!("Миниатюра EXIF может отличаться от фото ({})", d.name),
                Severity::Medium,
            );
            f.mitre = "T1591 · Gather Victim Org Information";
            f.cvss = Some(5.3);
            f.description = "Фото отредактировано в графическом редакторе, но встроенная миниатюра EXIF сохранена: она может показывать исходный (необрезанный, незамазанный) кадр.".into();
            f.recommendation =
                "Удалять EXIF и миниатюры перед публикацией; сравнить миниатюру с изображением.";
            f.evidence = format!(
                "{}\nПО: {}",
                d.camera.as_deref().unwrap_or("камера неизвестна"),
                d.software.join(", ")
            );
            f.docs = vec![d.id];
            f.people = d.people.clone();
            f.fields = vec!["thumbnail".into()];
            drafts.push(f);
        }
        if d.has_macros {
            let sev = crate::policy::SeverityPolicy::builtin()
                .forensics
                .macros_sev;
            let mut f = Draft::new(
                "macros",
                d.key.clone(),
                format!("Документ с макросами VBA: {}", d.name),
                sev,
            );
            f.mitre = "T1059.005 · Command and Scripting Interpreter: Visual Basic";
            f.cvss = Some(super::draft::band_cvss(sev));
            f.description = "Опубликованный документ содержит проект VBA: исходный код макросов раскрывает внутреннюю логику, пути и иногда учётные данные; такие файлы приучают пользователей включать макросы.".into();
            f.recommendation =
                "Не публиковать документы с макросами; проверить код макросов на секреты и пути.";
            f.evidence = if d.macros.is_empty() {
                "vbaProject.bin".into()
            } else {
                format!("Модули: {}", d.macros.join(", "))
            };
            f.docs = vec![d.id];
            f.people = d.people.clone();
            f.fields = vec!["has_macros".into()];
            drafts.push(f);
        }
        if !d.hidden_sheets.is_empty() {
            let pol = &crate::policy::SeverityPolicy::builtin().forensics;
            let sensitive = d.hidden_sheets.iter().any(|s| {
                let l = s.to_lowercase();
                SENSITIVE_SHEETS.iter().any(|k| l.contains(k))
            });
            let mut f = Draft::new(
                "hidden-sheets",
                d.key.clone(),
                format!("Скрытые листы в {}: {}", d.name, d.hidden_sheets.join(", ")),
                if sensitive {
                    pol.hidden_sheets_sensitive_sev
                } else {
                    pol.hidden_sheets_default_sev
                },
            );
            f.mitre = "T1213 · Data from Information Repositories";
            f.description = "Книга содержит скрытые листы: они не видны при просмотре, но доступны любому, кто откроет файл.".into();
            f.recommendation = "Удалять служебные листы перед публикацией, а не скрывать их.";
            f.evidence = d.hidden_sheets.join("\n");
            f.docs = vec![d.id];
            f.people = d.people.clone();
            f.fields = vec!["hidden_sheets".into()];
            drafts.push(f);
        }
        if d.has_js {
            let mut f = Draft::new(
                "pdf-javascript",
                d.key.clone(),
                format!("PDF содержит JavaScript: {}", d.name),
                Severity::Medium,
            );
            f.mitre = "T1204.002 · User Execution: Malicious File";
            f.description = "В PDF есть действия JavaScript. В опубликованном документе компании это нетипично и может указывать на компрометацию или трекинг.".into();
            f.recommendation = "Проверить сценарий, пересоздать документ без JavaScript.";
            f.docs = vec![d.id];
            f.fields = vec!["has_javascript".into()];
            drafts.push(f);
        }
    }
    if !gps_docs.is_empty() {
        let mut f = Draft::new(
            "gps",
            "project",
            format!("GPS-координаты в {} фото", gps_docs.len()),
            Severity::Medium,
        );
        f.source = "EXIF";
        f.mitre = "T1591.001 · Gather Victim Org Information: Determine Physical Locations";
        f.cvss = Some(4.3);
        f.description = "Опубликованные фото содержат координаты съёмки и модель устройства: раскрываются расположение объектов и устройства сотрудников.".into();
        f.recommendation = "Удалять EXIF перед публикацией, настроить CMS на автоматическую очистку метаданных изображений.";
        f.evidence = gps_docs
            .iter()
            .take(5)
            .map(|d| {
                let (la, lo) = d.gps.unwrap_or((0.0, 0.0));
                format!(
                    "{}: {la:.5}, {lo:.5} · {}",
                    d.name,
                    d.camera.as_deref().unwrap_or("-")
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        f.docs = gps_docs.iter().map(|d| d.id).collect();
        f.people = top_people(&gps_docs, 3);
        f.fields = vec!["gps".into()];
        drafts.push(f);
    }

    // People.
    // Only authors and editors from document metadata: people named in the text (cited
    // authors, signatories) are not accounts of the organisation. Their logins are built from the
    // name by the usual patterns and stay labelled as likely, never as exposed.
    let humans: Vec<&Person> = ctx
        .people
        .iter()
        .filter(|p| !p.service && p.src_kind != "text")
        .collect();
    let exp_pol = &crate::policy::SeverityPolicy::builtin().exposure;
    if humans.len() >= exp_pol.mass_names_min_people {
        let mut f = Draft::new(
            "mass-names",
            "project",
            format!(
                "Раскрыты имена {} в метаданных документов",
                ru_n(humans.len(), "сотрудника", "сотрудников", "сотрудников")
            ),
            exp_pol.mass_names_sev,
        );
        f.category = "people";
        f.source = "Люди и e-mail";
        f.module = "analysis";
        f.mitre = "T1589.003 · Gather Victim Identity Information: Employee Names";
        f.description = format!(
            "Поля автора и редактора документов раскрывают имена {}. Логины в списке построены из имени по типовым шаблонам и не подтверждены. Это основа для целевого фишинга и подбора паролей.",
            ru_n(humans.len(), "сотрудника", "сотрудников", "сотрудников")
        );
        f.recommendation = "Очищать поля Author/LastModifiedBy при публикации; задать нейтральное имя автора в шаблонах.";
        f.evidence = humans
            .iter()
            .take(8)
            .map(|p| format!("{} · вероятный логин: {}", p.name, p.login))
            .collect::<Vec<_>>()
            .join("\n");
        f.people = humans.iter().take(20).map(|p| p.login.clone()).collect();
        drafts.push(f);
    }
    // Shared accounts only: organisation names, abbreviations and numbers are no accounts.
    let svc: Vec<&Person> = ctx
        .people
        .iter()
        .filter(|p| p.service && crate::people::is_shared_account(&p.name))
        .collect();
    if !svc.is_empty() {
        let mut f = Draft::new(
            "service-accounts",
            "project",
            format!(
                "Служебные учётные записи в метаданных: {}",
                svc.iter()
                    .map(|p| p.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Severity::Info,
        );
        f.category = "people";
        f.source = "Люди и e-mail";
        f.module = "analysis";
        f.mitre = "T1087 · Account Discovery";
        f.description = "Документы созданы под общими учётными записями (Administrator, User…): возможна работа с правами администратора и общие пароли.".into();
        f.recommendation = "Работать под персональными учётными записями без прав администратора.";
        f.evidence = svc
            .iter()
            .map(|p| format!("{} · документов: {}", p.name, p.docs))
            .collect::<Vec<_>>()
            .join("\n");
        f.people = svc.iter().map(|p| p.login.clone()).collect();
        drafts.push(f);
    }
    if let Some(p) = ctx.patterns.first().filter(|p| p.conf >= 60 && p.n >= 2) {
        let mut f = Draft::new(
            "email-pattern",
            p.domain.clone(),
            format!(
                "Определён шаблон корпоративных e-mail: {}@{}",
                p.p, p.domain
            ),
            Severity::Info,
        );
        f.category = "people";
        f.source = "Люди и e-mail";
        f.module = "analysis";
        f.mitre = "T1589.002 · Gather Victim Identity Information: Email Addresses";
        f.description = format!(
            "По {} из документов определён шаблон {}@{} (уверенность {}%). Это упрощает подготовку целевого фишинга.",
            ru_n(p.n as usize, "адресу", "адресам", "адресам"),
            p.p,
            p.domain,
            p.conf
        );
        f.recommendation = "Учесть в программе обучения сотрудников; включить DMARC p=reject и защиту от спуфинга.";
        f.evidence = format!("Пример: {}", p.ex);
        f.host = Some(p.domain.clone());
        drafts.push(f);
    }

    let joinable = crate::forensic::drafts(&an, &mut drafts);
    super::grouped::scans(&an, &mut drafts);
    super::grouped::signers(&an, &mut drafts);
    super::grouped::pii(&an, &mut drafts);
    super::grouped::links(&joinable.links, &mut drafts);
    super::grouped::meetings(&joinable.meetings, &mut drafts);
    super::grouped::unlicensed(&an, &mut drafts);
    super::people_text::drafts(ctx.people, &mut drafts);
    super::grouped::join_revisions(&mut drafts);
    super::grouped::group_project_noise(&mut drafts, &by_id);

    finalize(drafts, ctx, &by_id)
}

fn finalize(
    drafts: Vec<Draft>,
    ctx: &Ctx,
    by_id: &BTreeMap<u64, &DocFacts>,
) -> (Vec<Finding>, Vec<u64>, Vec<(u64, u64)>) {
    let mut out: Vec<Finding> = Vec::new();
    let mut replaced: Vec<u64> = Vec::new();
    let mut aliases: Vec<(u64, u64)> = Vec::new();
    for d in drafts {
        let id = finding_id(d.rule, &d.key);
        if out.iter().any(|f| f.id == id) {
            continue;
        }
        // A joined finding takes over the triage of its stored predecessors.
        let stored: Vec<u64> = d
            .legacy
            .iter()
            .copied()
            .filter(|l| *l != id && ctx.prev.findings.contains_key(l))
            .collect();
        let inherited = if ctx.prev.findings.contains_key(&id) {
            None
        } else {
            merged_triage(stored.iter().filter_map(|l| ctx.prev.findings.get(l)))
        };
        for l in stored {
            if !aliases.iter().any(|(old, _)| *old == l) {
                aliases.push((l, id));
            }
            if !replaced.contains(&l) {
                replaced.push(l);
            }
        }
        // Every rule's severity label matches its CVSS band (one mapping, checked by every
        // analysis test in debug builds).
        debug_assert!(
            d.cvss.is_none_or(|c| super::draft::cvss_band(c) == d.sev),
            "{}: severity {:?} does not match CVSS {:?}",
            d.rule,
            d.sev,
            d.cvss
        );
        let doc = d.docs.first().copied();
        let dfacts = doc.and_then(|i| by_id.get(&i));
        let host = d
            .host
            .clone()
            .or_else(|| dfacts.map(|x| x.host.clone()).filter(|h| !h.is_empty()))
            .unwrap_or_else(|| "-".into());
        let first_doc_scan = d
            .docs
            .iter()
            .filter_map(|i| by_id.get(i).and_then(|x| x.first_scan.clone()))
            .min();
        let mut f = Finding {
            id,
            title: d.title,
            sev: d.sev,
            status: FindingStatus::New,
            host,
            category: d.category.into(),
            confidence: d.confidence,
            surface: d.surface,
            source: d.source.into(),
            module: d.module.into(),
            active: false,
            time: ctx.now.to_string(),
            // A finding first seen now belongs to the running scan; a re-analysis outside a scan
            // falls back to the scan that brought its earliest document.
            first_scan: ctx.prev.scan_id.clone().or(first_doc_scan),
            fixed_scan: None,
            tags: d.tags.iter().map(|s| s.to_string()).collect(),
            cve: vec![],
            cvss: d.cvss,
            mitre: d.mitre.into(),
            description: d.description,
            recommendation: d.recommendation.into(),
            evidence: d.evidence,
            request: String::new(),
            url: dfacts.and_then(|x| x.url.clone()),
            doc,
            notes: vec![],
            photos: vec![],
            rel: FindingRel {
                people: uniq(d.people),
                pcs: uniq(d.pcs),
                docs: d.docs.clone(),
            },
            provenance: FindingProvenance {
                rule: d.rule.into(),
                fields: d.fields,
                docs: d.docs,
            },
        };
        if let Some(p) = ctx.prev.findings.get(&id).or(inherited.as_ref()) {
            f.status = match p.status {
                // Seen again, so the fix did not hold.
                FindingStatus::Fixed => FindingStatus::New,
                s => s,
            };
            if let Some(s) = p.sev {
                f.sev = s;
            }
            f.notes = p.notes.clone();
            f.photos = p.photos.clone();
            for t in &p.tags {
                if !f.tags.contains(t) {
                    f.tags.push(t.clone());
                }
            }
            if p.first_scan.is_some() {
                f.first_scan = p.first_scan.clone();
            }
            if let Some(t) = &p.time {
                f.time = t.clone();
            }
        }
        out.push(f);
    }
    let doc_list: Vec<DocFacts> = by_id.values().map(|d| (*d).clone()).collect();
    for id in super::grouped::merge_docx_pdf_findings(&mut out, &doc_list, &ctx.prev.findings) {
        if !replaced.contains(&id) {
            replaced.push(id);
        }
    }
    out.sort_by(|a, b| a.sev.cmp(&b.sev).then(a.title.cmp(&b.title)));
    // a predecessor that is itself produced again (same id) is not replaced
    replaced.retain(|l| !out.iter().any(|f| f.id == *l));
    aliases.retain(|(l, _)| replaced.contains(l));
    (out, replaced, aliases)
}

/// Triage of several predecessors joined into one finding: notes, photos and tags are kept
/// together, a single triaged status overrides `New` (only conflicting non-`New` statuses reset to
/// `New`), a severity override stays only when every predecessor agrees, and the earliest first
/// scan and time are kept.
fn merged_triage<'a>(
    mut it: impl Iterator<Item = &'a crate::PrevFinding>,
) -> Option<crate::PrevFinding> {
    let mut m = it.next()?.clone();
    let mut conflict = false;
    for p in it {
        if !conflict && p.status != FindingStatus::New {
            if m.status == FindingStatus::New {
                m.status = p.status;
            } else if p.status != m.status {
                m.status = FindingStatus::New;
                conflict = true;
            }
        }
        if p.sev != m.sev {
            m.sev = None;
        }
        for n in &p.notes {
            if !m.notes.contains(n) {
                m.notes.push(n.clone());
            }
        }
        for x in &p.photos {
            if !m.photos.contains(x) {
                m.photos.push(x.clone());
            }
        }
        for t in &p.tags {
            if !m.tags.contains(t) {
                m.tags.push(t.clone());
            }
        }
        m.first_scan = match (m.first_scan.take(), p.first_scan.clone()) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        m.time = match (m.time.take(), p.time.clone()) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
    }
    Some(m)
}

/// Project risk level.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    /// No data yet (no scans or documents).
    #[default]
    None,
    Low,
    Medium,
    High,
    Critical,
}

impl RiskLevel {
    pub fn label_ru(self) -> &'static str {
        match self {
            RiskLevel::None => "нет данных",
            RiskLevel::Low => "низкий",
            RiskLevel::Medium => "средний",
            RiskLevel::High => "высокий",
            RiskLevel::Critical => "критический",
        }
    }
}

/// Project risk; uses the same rule as `F.sel.risk()` in the UI.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Risk {
    pub score: Option<u8>,
    pub level: RiskLevel,
}

/// Tag of findings about hosts outside the project scope (e.g. third-party data on a shared
/// address). Such findings are environment context: shown, but not counted in the risk score.
pub const OUT_OF_SCOPE_TAG: &str = "out_of_scope";

/// Categories of document and metadata exposure (no live service of the target involved).
pub const EXPOSURE_CATEGORIES: &[&str] = &["docs", "people", "sw"];

/// Highest score without any critical finding.
pub const RISK_CAP_NO_CRITICAL: u8 = 89;
/// Highest score when every counted finding is document or metadata exposure.
pub const RISK_CAP_EXPOSURE_ONLY: u8 = 75;
/// Highest score when every counted finding comes from workstation metadata or heuristics.
pub const RISK_CAP_WORKSTATION_ONLY: u8 = 49;

fn sev_weight(s: Severity) -> f64 {
    match s {
        Severity::Critical => 0.25,
        Severity::High => 0.12,
        Severity::Medium => 0.05,
        Severity::Low => 0.02,
        Severity::Info => 0.0,
    }
}

/// Risk weight multiplier for finding confidence.
pub fn confidence_multiplier(c: FindingConfidence) -> f64 {
    match c {
        FindingConfidence::Confirmed => 1.0,
        FindingConfidence::Likely => 0.6,
        FindingConfidence::Heuristic => 0.25,
    }
}

/// Risk weight multiplier for target attack surface.
pub fn surface_multiplier(s: FindingSurface) -> f64 {
    match s {
        FindingSurface::Server
        | FindingSurface::Document
        | FindingSurface::Dns
        | FindingSurface::Cloud => 1.0,
        FindingSurface::Workstation => 0.25,
    }
}

/// Whether a finding counts as a perimeter-level Critical trigger (confirmed/likely server/doc/dns/cloud defect).
pub fn is_perimeter_critical(
    sev: Severity,
    confidence: FindingConfidence,
    surface: FindingSurface,
) -> bool {
    sev == Severity::Critical
        && surface != FindingSurface::Workstation
        && confidence != FindingConfidence::Heuristic
}

fn is_workstation_or_heuristic(confidence: FindingConfidence, surface: FindingSurface) -> bool {
    surface == FindingSurface::Workstation || confidence == FindingConfidence::Heuristic
}

/// Project risk score (`docs/user/risk-score.md`; same rule as `FOCA_RULES.riskScore` in
/// `ui/js/sel.js` and `rules::risk_score` of the engine):
///
/// * counted: live findings (not false positives, not fixed) without [`OUT_OF_SCOPE_TAG`];
/// * weights: critical .25, high .12, medium .05, low .02, info 0, scaled by confidence and surface;
/// * within one category the k-th non-critical (or workstation/heuristic) finding counts `w / k`,
///   so many findings of one kind saturate slowly; confirmed/likely perimeter criticals count in full;
/// * `score = round(100·(1 − Π(1 − wᵢ)))`, capped at [`RISK_CAP_NO_CRITICAL`] without a
///   perimeter critical finding, at [`RISK_CAP_EXPOSURE_ONLY`] when moreover every counted finding is
///   document or metadata exposure, and at [`RISK_CAP_WORKSTATION_ONLY`] when every counted finding
///   is workstation metadata or heuristic;
/// * levels: ≥ 90 (with a perimeter critical) critical, ≥ 70 high, ≥ 40 medium, otherwise low;
///   `has_data = false` yields "no data".
pub fn risk(findings: &[Finding], has_data: bool) -> Risk {
    if !has_data {
        return Risk::default();
    }
    let active: Vec<&Finding> = findings
        .iter()
        .filter(|f| {
            !matches!(
                f.status,
                FindingStatus::FalsePositive | FindingStatus::Fixed
            ) && !f.tags.iter().any(|t| t == OUT_OF_SCOPE_TAG)
        })
        .collect();
    let has_crit = active
        .iter()
        .any(|f| is_perimeter_critical(f.sev, f.confidence, f.surface));
    let items: Vec<RiskItem> = active
        .iter()
        .map(|f| RiskItem {
            sev: f.sev,
            category: f.category.clone(),
            exposure: is_exposure(&f.category, &f.tags),
            confidence: f.confidence,
            surface: f.surface,
        })
        .collect();
    let score = risk_score_of(&items);
    let level = match score {
        90..=100 if has_crit => RiskLevel::Critical,
        70..=100 => RiskLevel::High,
        40..=69 => RiskLevel::Medium,
        _ => RiskLevel::Low,
    };
    Risk {
        score: Some(score),
        level,
    }
}

/// Whether a finding is document or metadata exposure (see [`risk`]).
pub fn is_exposure(category: &str, tags: &[String]) -> bool {
    EXPOSURE_CATEGORIES.contains(&category)
        && !(category == "sw" && tags.iter().any(|t| t == "site" || t == "server"))
}

/// One counted finding of the risk score.
#[derive(Debug, Clone, PartialEq)]
pub struct RiskItem {
    pub sev: Severity,
    pub category: String,
    pub exposure: bool,
    pub confidence: FindingConfidence,
    pub surface: FindingSurface,
}

fn effective_weight(it: &RiskItem) -> f64 {
    sev_weight(it.sev) * confidence_multiplier(it.confidence) * surface_multiplier(it.surface)
}

/// The score of counted findings (see [`risk`]).
pub fn risk_score_of(items: &[RiskItem]) -> u8 {
    let mut sorted: Vec<&RiskItem> = items.iter().filter(|i| effective_weight(i) > 0.0).collect();
    sorted.sort_by(|a, b| effective_weight(b).total_cmp(&effective_weight(a)));
    let mut seen: std::collections::HashMap<&str, u32> = std::collections::HashMap::new();
    let mut p = 1.0f64;
    for it in &sorted {
        let base_w = effective_weight(it);
        let w = if is_perimeter_critical(it.sev, it.confidence, it.surface) {
            base_w
        } else {
            let k = seen.entry(it.category.as_str()).or_insert(0);
            *k += 1;
            base_w / f64::from(*k)
        };
        p *= 1.0 - w;
    }
    let mut score = (100.0 * (1.0 - p)).round().clamp(0.0, 100.0) as u8;
    if !sorted.is_empty()
        && sorted
            .iter()
            .all(|i| is_workstation_or_heuristic(i.confidence, i.surface))
    {
        return score.min(RISK_CAP_WORKSTATION_ONLY);
    }
    if !sorted
        .iter()
        .any(|i| is_perimeter_critical(i.sev, i.confidence, i.surface))
    {
        let exposure_only = sorted.iter().all(|i| i.exposure);
        score = score.min(if exposure_only {
            RISK_CAP_EXPOSURE_ONLY
        } else {
            RISK_CAP_NO_CRITICAL
        });
    }
    score
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(sev: Severity, status: FindingStatus) -> Finding {
        Finding {
            id: 1,
            title: String::new(),
            sev,
            status,
            host: "-".into(),
            category: "docs".into(),
            confidence: FindingConfidence::Confirmed,
            surface: FindingSurface::Server,
            source: String::new(),
            module: String::new(),
            active: false,
            time: String::new(),
            first_scan: None,
            fixed_scan: None,
            tags: vec![],
            cve: vec![],
            cvss: None,
            mitre: String::new(),
            description: String::new(),
            recommendation: String::new(),
            evidence: String::new(),
            request: String::new(),
            url: None,
            doc: None,
            notes: vec![],
            photos: vec![],
            rel: FindingRel::default(),
            provenance: FindingProvenance::default(),
        }
    }

    #[test]
    fn risk_rules() {
        assert_eq!(risk(&[], false).level, RiskLevel::None);
        assert_eq!(
            risk(&[], true),
            Risk {
                score: Some(0),
                level: RiskLevel::Low
            }
        );
        let one = risk(&[f(Severity::Critical, FindingStatus::New)], true);
        assert_eq!(one.score, Some(25));
        // False positives and fixed findings do not count.
        let r = risk(
            &[
                f(Severity::Critical, FindingStatus::FalsePositive),
                f(Severity::Critical, FindingStatus::Fixed),
                f(Severity::Low, FindingStatus::Accepted),
            ],
            true,
        );
        assert_eq!(r.score, Some(2));
        // Out-of-scope context does not raise the scope risk.
        let mut oos = f(Severity::Critical, FindingStatus::New);
        oos.tags.push(OUT_OF_SCOPE_TAG.into());
        assert_eq!(risk(&[oos], true).score, Some(0));
        let many: Vec<Finding> = (0..8)
            .map(|_| f(Severity::Critical, FindingStatus::Confirmed))
            .collect();
        assert_eq!(risk(&many, true).level, RiskLevel::Critical);
        // Metadata-only exposure never reaches the top: the beta.4 phone report (39 high,
        // 56 medium, 59 low and 191 info findings in document categories).
        let mut meta: Vec<Finding> = Vec::new();
        for (n, sev, cat) in [
            (20, Severity::High, "docs"),
            (12, Severity::High, "people"),
            (7, Severity::High, "sw"),
            (30, Severity::Medium, "docs"),
            (26, Severity::Medium, "sw"),
            (59, Severity::Low, "docs"),
            (191, Severity::Info, "docs"),
        ] {
            for _ in 0..n {
                let mut x = f(sev, FindingStatus::New);
                x.category = cat.into();
                meta.push(x);
            }
        }
        // 100 with the plain product formula; 72 (High) now, under the exposure cap.
        assert_eq!(risk(&meta, true).score, Some(72));
        let mut more = meta.clone();
        more.extend(meta.iter().filter(|f| f.category == "people").cloned());
        more.extend((0..40).map(|_| {
            let mut x = f(Severity::High, FindingStatus::New);
            x.category = "people".into();
            x
        }));
        assert_eq!(risk(&more, true).score, Some(RISK_CAP_EXPOSURE_ONLY));
        // The same plus one web finding: no longer exposure-only, still no critical.
        let mut web = f(Severity::High, FindingStatus::New);
        web.category = "web".into();
        meta.push(web);
        let r = risk(&meta, true).score.unwrap();
        assert!(
            r > RISK_CAP_EXPOSURE_ONLY && r <= RISK_CAP_NO_CRITICAL,
            "{r}"
        );
        // Repeats of one kind saturate slowly: 30 high docs findings stay medium.
        let docs: Vec<Finding> = (0..30)
            .map(|_| f(Severity::High, FindingStatus::New))
            .collect();
        assert!(risk(&docs, true).score.unwrap() < 50);
        let some: Vec<Finding> = (0..4)
            .map(|_| f(Severity::Critical, FindingStatus::New))
            .collect();
        assert_eq!(risk(&some, true).level, RiskLevel::Medium);
        assert_eq!(RiskLevel::High.label_ru(), "высокий");
        assert_ne!(finding_id("macros", "a"), finding_id("macros", "b"));
        assert_eq!(finding_id("macros", "a"), finding_id("macros", "a"));
    }

    #[test]
    fn workstation_and_heuristic_findings_do_not_inflate_perimeter_risk() {
        let mut ws_crit = f(Severity::Critical, FindingStatus::New);
        ws_crit.category = "sw".into();
        ws_crit.surface = FindingSurface::Workstation;
        ws_crit.confidence = FindingConfidence::Confirmed;

        let mut ws_high = f(Severity::High, FindingStatus::New);
        ws_high.category = "sw".into();
        ws_high.surface = FindingSurface::Workstation;
        ws_high.confidence = FindingConfidence::Likely;

        let mut heur_high = f(Severity::High, FindingStatus::New);
        heur_high.category = "hosts".into();
        heur_high.surface = FindingSurface::Server;
        heur_high.confidence = FindingConfidence::Heuristic;

        let mut ws_flood = vec![ws_crit];
        ws_flood.extend((0..30).map(|_| ws_high.clone()));
        ws_flood.extend((0..15).map(|_| heur_high.clone()));

        let r = risk(&ws_flood, true);
        assert!(
            matches!(r.level, RiskLevel::Low | RiskLevel::Medium),
            "workstation/heuristic flood must stay below High/Critical, got {r:?}"
        );
        assert!(
            r.score.unwrap() < 70,
            "workstation/heuristic flood score {} must stay below 70",
            r.score.unwrap()
        );

        let mut srv_crit = f(Severity::Critical, FindingStatus::New);
        srv_crit.category = "web".into();
        srv_crit.surface = FindingSurface::Server;
        srv_crit.confidence = FindingConfidence::Confirmed;
        assert_eq!(risk(&[srv_crit], true).score, Some(25));
    }
}

#[cfg(test)]
mod plural_tests {
    use super::*;

    #[test]
    fn ru_plural_and_sw_label() {
        let d = |n| ru_n(n, "документ", "документа", "документов");
        assert_eq!(
            [d(1), d(2), d(5), d(11), d(21), d(22), d(112)],
            [
                "1 документ",
                "2 документа",
                "5 документов",
                "11 документов",
                "21 документ",
                "22 документа",
                "112 документов"
            ]
        );
        assert_eq!(
            sw_label("Acrobat Distiller 5.0.5", "5.0.5"),
            "Acrobat Distiller 5.0.5"
        );
        assert_eq!(
            sw_label("Microsoft Word 2010", "14"),
            "Microsoft Word 2010 (14)"
        );
    }

    #[test]
    fn merged_triage_keeps_single_triaged_status_and_resets_conflict() {
        let prev = |status: FindingStatus, note: &str| crate::PrevFinding {
            status,
            sev: None,
            notes: vec![foca_core::api::Note {
                who: String::new(),
                time: String::new(),
                text: note.into(),
            }],
            photos: vec![],
            tags: vec![],
            first_scan: None,
            fixed_scan: None,
            time: None,
        };
        let a = prev(FindingStatus::New, "n1");
        let b = prev(FindingStatus::Confirmed, "n2");
        let c = prev(FindingStatus::FalsePositive, "n3");

        let keep = merged_triage([&a, &b].into_iter()).unwrap();
        assert_eq!(keep.status, FindingStatus::Confirmed);
        let texts: Vec<&str> = keep.notes.iter().map(|n| n.text.as_str()).collect();
        assert_eq!(texts, vec!["n1", "n2"]);

        let keep_rev = merged_triage([&b, &a].into_iter()).unwrap();
        assert_eq!(keep_rev.status, FindingStatus::Confirmed);

        let reset = merged_triage([&b, &c].into_iter()).unwrap();
        assert_eq!(reset.status, FindingStatus::New);

        let stay_reset = merged_triage([&b, &c, &b].into_iter()).unwrap();
        assert_eq!(stay_reset.status, FindingStatus::New);
    }
}
