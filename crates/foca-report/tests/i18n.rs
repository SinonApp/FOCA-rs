//! Report integration tests: English/Ukrainian localization and local time display.

mod common;

use common::*;

/// Infrastructure finding texts are translated by rule (`infra.<code>`) and the shared templates.
#[test]
fn infra_findings_translated() {
    let mut s = fixture().snap.clone();
    let mut f = s.findings[0].clone();
    f.id = 999_001;
    f.title = "Просроченный TLS-сертификат на portal.contoso.example:443".into();
    f.description = "Обнаружено при проверке portal.contoso.example:443: expired 3 days ago".into();
    f.recommendation =
        "Продлить сертификат до истечения срока и настроить автоматическое продление (ACME)."
            .into();
    f.provenance.rule = "infra.cert_expired".into();
    f.sev = foca_core::Severity::High;
    s.findings.push(f);
    let en = text(&build(
        &s,
        &ReportOptions {
            lang: Lang::En,
            ..opts(ReportFormat::Html)
        },
    ));
    assert!(en.contains("Expired TLS certificate on portal.contoso.example:443"));
    assert!(en.contains("Found when checking portal.contoso.example:443: expired 3 days ago"));
    assert!(en.contains("automatic renewal (ACME)"));
    let uk = text(&build(
        &s,
        &ReportOptions {
            lang: Lang::Uk,
            ..opts(ReportFormat::Html)
        },
    ));
    assert!(uk.contains("Прострочений TLS-сертифікат на portal.contoso.example:443"));
}

/// EN/UK reports translate finding texts (analysis, secrets, recon, ports, mail, fuzz):
/// once project data is stripped, EN has no Cyrillic and UK has no Russian letters or words.
#[test]
fn en_uk_reports_localized() {
    let mut snap = fixture().snap.clone();
    net_findings(&mut snap);
    // Project data (file names, people, hosts, software, client, …) stays as is; strip it.
    let mut data: Vec<String> = vec![
        snap.project.name.clone(),
        snap.project.client.clone(),
        "ТОВ «Кібер Аудит»".into(),
    ];
    let v = serde_json::to_value(&snap).unwrap();
    fn walk(v: &Value, key: &str, out: &mut Vec<String>) {
        match v {
            Value::String(s)
                if ![
                    "description",
                    "recommendation",
                    "evidence",
                    "source",
                    "tags",
                    "category",
                    "role",
                ]
                .contains(&key) =>
            {
                out.push(s.clone())
            }
            Value::Array(a) => a.iter().for_each(|x| walk(x, key, out)),
            Value::Object(o) => o
                .iter()
                .filter(|(k, _)| k.as_str() != "findings")
                .for_each(|(k, x)| walk(x, k, out)),
            _ => {}
        }
    }
    walk(&v, "", &mut data);
    // Secret locations (document fields) are data.
    for f in &snap.findings {
        data.extend(f.provenance.fields.iter().cloned());
        data.extend(
            f.provenance
                .fields
                .iter()
                .map(|x| x.trim_start_matches("поле ").to_string()),
        );
        if f.provenance.rule == "hidden-sheets" {
            let sheets = f.title.split_once(": ").map(|(_, b)| b).unwrap_or("");
            data.extend(sheets.split(", ").map(str::to_string));
        }
    }
    let cyr = |c: char| ('\u{400}'..='\u{4ff}').contains(&c);
    data.retain(|s| s.chars().count() >= 3 && s.chars().any(cyr));
    data.sort_by_key(|s| std::cmp::Reverse(s.len()));
    for (lang, fmt) in [
        (Lang::En, ReportFormat::Html),
        (Lang::En, ReportFormat::Md),
        (Lang::Uk, ReportFormat::Html),
    ] {
        let a = build(&snap, &ReportOptions { lang, ..opts(fmt) });
        // Evidence is quoted from documents (data); its labels are covered by `ftext::tests`.
        let mut t = String::new();
        let mut in_ev = false;
        for l in text(&a).lines() {
            let open = l.contains("<pre class=\"ev\">") || l.trim_start().starts_with("```");
            if open && !in_ev {
                in_ev = !(l.contains("</pre>") || (l.matches("```").count() > 1));
                continue;
            }
            if in_ev {
                in_ev = !(l.contains("</pre>") || l.trim_start().starts_with("```"));
                continue;
            }
            t.push_str(l);
            t.push('\n');
        }
        for d in &data {
            for form in [
                d.clone(),
                foca_report::safe::html(d),
                foca_report::safe::md(d),
            ] {
                t = t.replace(&form, " ");
            }
        }
        let bad: Vec<&str> = t
            .lines()
            .filter(|l| match lang {
                Lang::En => l.chars().any(cyr),
                _ => {
                    l.chars().any(|c| "ыэъёЫЭЪЁ".contains(c))
                        || [
                            " и ",
                            " что ",
                            " или ",
                            " это ",
                            " документов",
                            " сотрудников",
                            " быть ",
                            " есть ",
                            "Удалить",
                            "Обновить",
                        ]
                        .iter()
                        .any(|w| l.contains(w))
                }
            })
            .collect();
        assert!(
            bad.is_empty(),
            "{lang:?} {fmt:?}: {} lines with Russian text, e.g.:\n{}",
            bad.len(),
            bad.iter().take(12).copied().collect::<Vec<_>>().join("\n")
        );
    }
}

/// All report times are device local time: the log (UTC with zone) is converted to the zone
/// of `now`, and the zone is printed on the cover, so log and first-seen times agree.
#[test]
fn log_times_in_device_local_zone() {
    let s = fixture().snap.clone();
    let log = vec![RequestEntry {
        time: "2026-11-20T09:27:00Z".into(),
        module: "crawler".into(),
        method: "GET".into(),
        url: "https://contoso.example/".into(),
        host: "contoso.example".into(),
        active: true,
        ..Default::default()
    }];
    let now = NOW.to_offset(time::macros::offset!(+2));
    let o = ReportOptions {
        lang: Lang::Uk,
        ..opts(ReportFormat::Html)
    };
    let h = text(&build_report_with_log(&s, &log, &o, now));
    assert!(
        h.contains("20.11.2026 11:27") && !h.contains("09:27"),
        "log in local time"
    );
    assert!(h.contains("<dt>Часовий пояс (час пристрою)</dt><dd>UTC+2</dd>"));
    let md = text(&build_report_with_log(
        &s,
        &log,
        &ReportOptions {
            lang: Lang::Uk,
            ..opts(ReportFormat::Md)
        },
        now,
    ));
    assert!(
        md.contains("UTC") && md.contains("11:27") && !md.contains("09:27"),
        "{md}"
    );
    let j = text(&build_report_with_log(
        &s,
        &log,
        &opts(ReportFormat::Json),
        now,
    ));
    assert!(
        j.contains("\"generated_at\": \"2026-11-20T14:00:00+02:00\""),
        "generated_at with zone"
    );
}

/// The request log in UK/EN reports contains no Russian strings from the core (network
/// errors, banner retries, filtered timeouts, NS zone labels, …).
#[test]
fn log_errors_localized_uk_en() {
    let s = fixture().snap.clone();
    let e = |url: &str, err: Option<&str>| RequestEntry {
        time: "2026-11-20T09:27:00Z".into(),
        module: "ports".into(),
        method: "TCP".into(),
        url: url.into(),
        host: "contoso.example".into(),
        active: true,
        error: err.map(str::to_string),
        ..Default::default()
    };
    let log = vec![
        e(
            "https://contoso.example/",
            Some("network: сеть: Connection refused (os error 111)"),
        ),
        e("tcp://contoso.example:8888 (повтор для баннера)", None),
        e(
            "tcp://contoso.example:22",
            Some("timeout: нет ответа (фильтр)"),
        ),
        e("tcp://contoso.example:25", Some("timeout: таймаут")),
        e(
            "dns+tcp://ns1.example.net:53/contoso.example/AXFR#ns-зоны-цели",
            Some("network: сеть: трансфер отклонён: Query Refused"),
        ),
        e(
            "https://contoso.example/big",
            Some("too_large: превышен лимит размера 3145728 байт"),
        ),
        e(
            "https://contoso.example/x",
            Some("recon: нет ответа за отведённое время"),
        ),
    ];
    let section = |h: &str| {
        let a = h.find("id=\"log\"").expect("log section");
        h[a..a + h[a..].find("</section>").unwrap()].to_string()
    };
    let uk = section(&text(&build_report_with_log(
        &s,
        &log,
        &ReportOptions {
            lang: Lang::Uk,
            ..opts(ReportFormat::Html)
        },
        NOW,
    )));
    let bad: Vec<char> = uk.chars().filter(|c| "ыэъёЫЭЪЁ".contains(*c)).collect();
    assert!(
        bad.is_empty(),
        "Russian letters in the UK log: {bad:?}\n{uk}"
    );
    for w in [
        "сеть",
        "повтор для баннера",
        "нет ответа",
        "превышен",
        "зоны",
    ] {
        assert!(!uk.contains(w), "{w}");
    }
    assert!(uk.contains("refused: мережа: Connection refused") && uk.contains("#ns-зони-цілі"));
    let en = section(&text(&build_report_with_log(
        &s,
        &log,
        &ReportOptions {
            lang: Lang::En,
            ..opts(ReportFormat::Html)
        },
        NOW,
    )));
    assert!(
        !en.chars()
            .any(|c| matches!(c, 'а'..='я' | 'А'..='Я' | 'ё' | 'і' | 'ї' | 'є')),
        "{en}"
    );
    assert!(
        en.contains("refused: network: Connection refused")
            && en.contains("(banner retry)")
            && en.contains("too_large: size limit of 3145728 bytes exceeded")
    );
}

/// Request log errors stored as Russian text by the network layer (rows of a real phone export).
const RU_LOG_ERRORS: &[(&str, &str)] = &[
    ("too_large: превышен лимит размера 256 байт", "too_large"),
    ("timeout: таймаут", "timeout"),
    (
        "limit: сервис уже ответил 429 в этом скане, запрос не отправлен",
        "limit",
    ),
    ("network: сеть: трансфер отклонён: Query Refused", "network"),
    (
        "network: сеть: error sending request for url (https://contoso.example/)",
        "network",
    ),
    (
        "out_of_scope: вне скоупа: mta-sts.example.com (нет в целях или в исключениях)",
        "out_of_scope",
    ),
];

/// Russian-only letters and words of the network error texts; none may reach a UK export.
const RU_MARKERS: &[&str] = &[
    "ы",
    "э",
    "ъ",
    "ё",
    "сеть",
    "таймаут",
    "превышен",
    "лимит размера",
    "сервис",
    "ответил",
    "отклонён",
    "вне скоупа",
    "нет в целях",
    "исключениях",
];

/// The CSV log export writes `error` as `<code>: <detail>` in the export language.
#[test]
fn log_export_errors_in_export_language() {
    let s = fixture().snap.clone();
    let log: Vec<RequestEntry> = RU_LOG_ERRORS
        .iter()
        .map(|(err, _)| RequestEntry {
            time: "2026-11-26T21:55:00Z".into(),
            module: "mail".into(),
            method: "GET".into(),
            url: "https://contoso.example/".into(),
            host: "contoso.example".into(),
            error: Some(err.to_string()),
            ..Default::default()
        })
        .collect();
    for lang in [Lang::En, Lang::Uk] {
        let a = export_with_log(
            &s,
            &log,
            ExportKind::Log,
            ExportFormat::Csv,
            &ExportOptions {
                lang,
                bom: false,
                ..Default::default()
            },
        );
        let csv = String::from_utf8(a.bytes).unwrap();
        let mut lines = csv.lines();
        let header: Vec<&str> = lines.next().unwrap().split(',').collect();
        let col = header
            .iter()
            .position(|h| *h == "error")
            .expect("error column");
        // The error is the last column; a cell with a comma is quoted.
        let errors: Vec<&str> = lines
            .map(|l| match l.strip_suffix('"') {
                Some(q) => &q[q.rfind(",\"").unwrap() + 2..],
                None => l.rsplit(',').next().unwrap(),
            })
            .collect();
        assert_eq!(col, header.len() - 1, "{csv}");
        assert_eq!(errors.len(), RU_LOG_ERRORS.len(), "{csv}");
        for (cell, (raw, code)) in errors.iter().zip(RU_LOG_ERRORS) {
            assert!(
                *cell == *code || cell.starts_with(&format!("{code}: ")),
                "{lang:?} {raw} -> {cell}"
            );
            if lang == Lang::En {
                assert!(
                    !cell
                        .chars()
                        .any(|c| matches!(c, 'а'..='я' | 'А'..='Я' | 'ё' | 'і' | 'ї' | 'є')),
                    "{raw} -> {cell}"
                );
            } else {
                for w in RU_MARKERS {
                    assert!(!cell.contains(w), "{w}: {raw} -> {cell}");
                }
            }
        }
        if lang == Lang::En {
            assert!(
                csv.contains("too_large: size limit of 256 bytes exceeded"),
                "{csv}"
            );
            assert!(
                csv.contains("network: transfer refused: Query Refused"),
                "{csv}"
            );
            assert!(
                csv.contains(
                    "out_of_scope: mta-sts.example.com (not among the targets or excluded)"
                ),
                "{csv}"
            );
            assert!(
                csv.contains("limit: the service already answered 429"),
                "{csv}"
            );
        } else {
            assert!(csv.contains("timeout: тайм-аут"), "{csv}");
            assert!(
                csv.contains("network: мережа: трансфер відхилено: Query Refused"),
                "{csv}"
            );
        }
    }
}

/// A project with a scope-blocked MTA-STS fetch (finding and log row stored by an older core),
/// missing security headers and a camera from EXIF renders without Russian in EN and UK.
#[test]
fn scope_blocked_mail_headers_and_camera_localized() {
    use foca_report::svg::timeline::{Lane, Timeline, TimelineEvent};
    use foca_report::svg::Visuals;
    let mut s = fixture().snap.clone();
    let oos = "вне скоупа: mta-sts.contoso.example (нет в целях или в исключениях)";
    let mut f = s.findings[0].clone();
    f.id = 999_101;
    f.title = "Запись MTA-STS есть, но файл политики недоступен".into();
    f.description = oos.into();
    f.evidence = String::new();
    f.provenance.rule = "mail-mta_sts_policy_unreachable".into();
    s.findings.push(f);
    let mut h = s.findings[0].clone();
    h.id = 999_102;
    h.evidence = "URL: https://contoso.example/\nStrict-Transport-Security: (нет)\nContent-Security-Policy: есть\nX-Frame-Options: (нет)".into();
    s.findings.push(h);
    s.software.push(foca_core::api::Software {
        id: "sony".into(),
        name: "Sony (камера)".into(),
        kind: "camera".into(),
        docs: 1,
        ..Default::default()
    });
    let vis = Visuals {
        timeline: Timeline {
            events: vec![TimelineEvent {
                lane: Lane::Software,
                year: 2024,
                label: "Sony (камера)".into(),
            }],
        },
        ..Visuals::default()
    };
    let log = vec![RequestEntry {
        time: "2026-11-26T21:55:00Z".into(),
        module: "mail".into(),
        method: "GET".into(),
        url: "https://mta-sts.contoso.example/.well-known/mta-sts.txt".into(),
        host: "mta-sts.contoso.example".into(),
        blocked: true,
        error: Some(format!("out_of_scope: {oos}")),
        ..Default::default()
    }];
    for lang in [Lang::En, Lang::Uk] {
        for fmt in [ReportFormat::Md, ReportFormat::Html] {
            let r = text(&foca_report::build_report_with_visuals(
                &s,
                &log,
                &vis,
                &ReportOptions { lang, ..opts(fmt) },
                NOW,
            ));
            for w in [
                "(нет)",
                ": есть",
                "вне скоупа",
                "нет в целях",
                "исключениях",
                "Цифровая",
                "неизвестна",
                "файл политики",
            ] {
                assert!(!r.contains(w), "{lang:?} {fmt:?}: {w}");
            }
            if lang == Lang::En {
                assert!(!r.contains("(камера)"), "{fmt:?}");
                assert!(r.contains("mta-sts.contoso.example (not among the targets or excluded)"));
                assert!(r.contains("Strict-Transport-Security: (none)"), "{fmt:?}");
                assert!(r.contains("Sony (camera)"), "{fmt:?}");
            } else {
                assert!(r.contains("немає серед цілей або у винятках"), "{fmt:?}");
                assert!(r.contains("Strict-Transport-Security: (немає)"), "{fmt:?}");
            }
        }
    }
}

#[test]
fn english_report_date_and_no_evidence_repeating_description() {
    let mut s = fixture().snap.clone();
    let f = &mut s.findings[0];
    f.description = "Header Strict-Transport-Security is missing.".into();
    f.evidence = f.description.clone();
    f.url = Some("https://www.example.com/".into());
    let en = text(&build(
        &s,
        &ReportOptions {
            lang: Lang::En,
            ..opts(ReportFormat::Md)
        },
    ));
    assert!(en.contains("20 Nov 2026"), "EN date not localized");
    assert!(
        !en.contains("20.11.2026 ("),
        "EN report keeps DD.MM.YYYY date"
    );
    let ru = text(&build(&s, &opts(ReportFormat::Md)));
    assert!(ru.contains("20.11.2026"));
    let card = ru
        .split("### ")
        .find(|c| c.contains("Strict-Transport-Security"))
        .unwrap();
    assert_eq!(
        card.matches("Strict-Transport-Security is missing").count(),
        1,
        "{card}"
    );
    assert!(card.contains("https://www.example.com/"));
}

/// The executive summary lists known CVEs per product (offline NVD table) in every format and
/// language: document software with its side and last document, unversioned products as a count.
#[test]
fn cve_summary_per_product_in_reports() {
    use foca_core::api::{CveRef, CveSummary, Software};
    let mut s = fixture().snap.clone();
    s.software.push(Software {
        id: "tcpdf".into(),
        name: "TCPDF".into(),
        ver: "6.2.13".into(),
        kind: "pdf".into(),
        docs: 2,
        side: "server".into(),
        last_doc: Some("2026-05-01".into()),
        cve_sum: Some(CveSummary {
            product: "tecnick:tcpdf".into(),
            version: "6.2.13".into(),
            version_known: true,
            matched: 12,
            known: 19,
            critical: 1,
            medium: 1,
            max_cvss: Some(9.8),
            kev: 1,
            max_epss: Some(0.5),
            // 12 matched: the report lists the top 10 and the total
            cves: (1..=12)
                .map(|i| CveRef {
                    id: format!("CVE-2099-{i:04}"),
                    cvss: Some(if i == 1 { 9.8 } else { 5.0 }),
                    kev: i == 1,
                    epss: Some(0.5),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        }),
        ..Default::default()
    });
    s.software.push(Software {
        id: "acro".into(),
        name: "Adobe Acrobat".into(),
        kind: "pdf".into(),
        docs: 1,
        side: "workstation".into(),
        cve_sum: Some(CveSummary {
            product: "adobe:acrobat".into(),
            known: 40,
            ..Default::default()
        }),
        ..Default::default()
    });
    for (lang, head, side, unknown) in [
        (
            Lang::En,
            "Known CVEs per product (NVD)",
            "site server",
            "40 (version not determined)",
        ),
        (
            Lang::Uk,
            "Відомі CVE за продуктами (NVD)",
            "сервер сайту",
            "40 (версію не визначено)",
        ),
        (
            Lang::Ru,
            "Известные CVE по продуктам (NVD)",
            "сервер сайта",
            "40 (версия не определена)",
        ),
    ] {
        for fmt in [ReportFormat::Md, ReportFormat::Html] {
            let r = text(&foca_report::build_report(
                &s,
                &ReportOptions { lang, ..opts(fmt) },
                NOW,
            ));
            assert!(r.contains(head), "{lang:?} {fmt:?}");
            assert!(r.contains(side), "{lang:?} {fmt:?}");
            assert!(r.contains("1/0/1/0 · KEV 1"), "{lang:?} {fmt:?}");
            assert!(r.contains("9.8 · EPSS 0.50"), "{lang:?} {fmt:?}");
            assert!(r.contains("01.05.2026"), "{lang:?} {fmt:?}");
            assert!(r.contains("CVE-2099-0001"), "{lang:?} {fmt:?}");
            assert!(r.contains("CVE-2099-0010 (10/12)"), "{lang:?} {fmt:?}");
            assert!(!r.contains("CVE-2099-0011"), "{lang:?} {fmt:?}");
            assert!(r.contains(unknown), "{lang:?} {fmt:?}");
        }
    }
}

/// Regression guard for S3-06: EN/UK/RU findings (including netmap, calibrate, ports, tls/audit,
/// infra.dns_private_ip, mta_sts_policy_unreachable) leave zero untranslated RU/EN prose, and the
/// report reference guide renders localized 5-field guidance in HTML, MD, and DOCX.
#[test]
fn findings_s3_i18n_and_reference_guide_localized() {
    use foca_analysis::infra::{self, InfraFinding};
    use foca_core::{FindingSurface, Severity};
    use foca_report::svg::netmap::{NetKind, NetMap, NetNode};
    use foca_report::svg::Visuals;
    use std::io::Read as _;

    let mut s = fixture().snap.clone();
    // 1. Canonical RU TLS/infra + infra.dns_private_ip findings
    for (i, (code, detail)) in [
        (
            "tls_no_ocsp_stapling",
            "сервер не прикладывает OCSP-ответ (OCSP stapling)",
        ),
        ("tls_no_alpn", "протокол ALPN не согласован (нет HTTP/2)"),
        (
            "cert_hostname_mismatch",
            "app.contoso.example не указан в [*.other.example]",
        ),
        ("cert_expired", "истёк 3 дн. назад"),
    ]
    .into_iter()
    .enumerate()
    {
        let mut nf = infra::finding(InfraFinding {
            code,
            sev: Severity::Info,
            host: "app.contoso.example",
            object: "app.contoso.example:443",
            detail,
            evidence: String::new(),
            module: "tls",
            active: true,
            time: "2026-11-26T21:55:00Z",
            scan: Some("scan1"),
            url: None,
            tags: vec![],
        });
        nf.id = 998_100 + i as u64;
        s.findings.push(nf);
    }
    let mut priv_dns = infra::finding(InfraFinding {
        code: "dns_private_ip",
        sev: Severity::Low,
        host: "intranet.contoso.example",
        object: "intranet.contoso.example",
        detail: "10.0.1.5",
        evidence: "intranet.contoso.example -> 10.0.1.5".into(),
        module: "dns",
        active: false,
        time: "2026-11-26T21:55:00Z",
        scan: Some("scan1"),
        url: Some("dns://intranet.contoso.example".into()),
        tags: vec!["internal".into()],
    });
    priv_dns.id = 998_150;
    s.findings.push(priv_dns);

    // 2. Ports findings with confirmed protocol text, auth extra, POP3/IMAP/PPTP, cPanel/WHM
    let mut p_pop3 = s.findings[0].clone();
    p_pop3.id = 998_200;
    p_pop3.title = "Открытый сервис POP3 из интернета: mail.contoso.example:110".into();
    p_pop3.description = "Порт 110/tcp (POP3) на mail.contoso.example (198.51.100.10) принимает соединения из интернета, протокол подтверждён ответом сервиса. POP3 без TLS передаёт логин, пароль и письма открытым текстом. Сервис требует авторизацию: риск перебора паролей и уязвимостей.".into();
    p_pop3.recommendation =
        "Отключите открытый POP3 (110/tcp) или переведите на POP3S (995/tcp) / StartTLS.".into();
    p_pop3.evidence = "mail.contoso.example:110 открыт (pop3)".into();
    p_pop3.provenance.rule = "ports-exposed".into();
    p_pop3.surface = FindingSurface::Server;
    s.findings.push(p_pop3);

    let mut p_admin = s.findings[0].clone();
    p_admin.id = 998_201;
    p_admin.title = "Панель администрирования cPanel из интернета: cp.contoso.example:2083".into();
    p_admin.description = "На cp.contoso.example:2083 (198.51.100.11) отвечает cPanel, интерфейс управления инфраструктурой доступен из интернета: перебор паролей, уязвимости панели, полный контроль при компрометации.".into();
    p_admin.recommendation = "Уберите панель из интернета: доступ только из VPN/сети управления, MFA, актуальные обновления.".into();
    p_admin.provenance.rule = "ports-admin".into();
    s.findings.push(p_admin);

    // 3. calibrate sw.office_outdated lines with EOL date & without EOL date
    let mut off = s.findings[0].clone();
    off.id = 998_300;
    off.title = "Устаревший Microsoft Office на рабочих станциях: версий 2".into();
    off.description = "Microsoft Office Word 2010: документов 3, последний 2024-05-01, поддержка завершена 2020-10-13.\nMicrosoft Office Excel 2013: документов 1, последний 2024-02-01, снято с поддержки.".into();
    off.recommendation = "Обновить Microsoft Office до поддерживаемой версии и включить централизованное обновление; учитывать при оценке фишинговых рисков.".into();
    off.provenance.rule = "sw.office_outdated".into();
    s.findings.push(off);

    // 4. mta_sts_policy_unreachable parse error
    let mut mta = s.findings[0].clone();
    mta.id = 998_400;
    mta.title = "Запись MTA-STS есть, но файл политики недоступен".into();
    mta.description = "разбор ответа: некорректная политика MTA-STS".into();
    mta.provenance.rule = "mail-mta_sts_policy_unreachable".into();
    s.findings.push(mta);

    // 5. Multi-host cert-grouped infra finding (`portmerge`) & host_role_exposed detail
    let mut pm = infra::finding(InfraFinding {
        code: "cert_expired",
        sev: Severity::High,
        host: "a.contoso.example",
        object: "a.contoso.example:443",
        detail: "истёк 5 дн. назад",
        evidence: String::new(),
        module: "tls",
        active: true,
        time: "2026-11-26T21:55:00Z",
        scan: Some("scan1"),
        url: None,
        tags: vec![],
    });
    pm.id = 998_410;
    pm.description
        .push_str("\nЗатронутые хосты (2): a.contoso.example, b.contoso.example");
    s.findings.push(pm);

    let mut role_f = infra::finding(InfraFinding {
        code: "host_role_exposed",
        sev: Severity::Medium,
        host: "panel.contoso.example",
        object: "panel.contoso.example",
        detail: "роли: admin, auth",
        evidence: String::new(),
        module: "roles",
        active: true,
        time: "2026-11-26T21:55:00Z",
        scan: Some("scan1"),
        url: None,
        tags: vec![],
    });
    role_f.id = 998_420;
    s.findings.push(role_f);

    // 6. Paired DOCX+PDF finding (`merge_docx_pdf_findings`) with parenthesized title
    let mut d1 = s.docs[0].clone();
    d1.id = 998_901;
    d1.name = "notice.docx".into();
    let mut d2 = s.docs[0].clone();
    d2.id = 998_902;
    d2.name = "notice.pdf".into();
    s.docs.push(d1);
    s.docs.push(d2);
    let mut pair_a = s.findings[0].clone();
    pair_a.id = 998_430;
    pair_a.status = foca_core::FindingStatus::New;
    pair_a.tags.clear();
    pair_a.doc = Some(998_901);
    pair_a.provenance.rule = "doc.bad_redaction".into();
    pair_a.provenance.docs = vec![998_901];
    pair_a.rel.docs = vec![998_901];
    pair_a.title = "Невидимый текст под белой заливкой (notice.docx)".into();
    let mut pair_b = pair_a.clone();
    pair_b.id = 998_431;
    pair_b.status = foca_core::FindingStatus::New;
    pair_b.doc = Some(998_902);
    pair_b.provenance.docs = vec![998_902];
    pair_b.rel.docs = vec![998_902];
    pair_b.title = "Невидимый текст под белой заливкой (notice.pdf)".into();
    let mut pair_list = vec![pair_a, pair_b];
    let pair_facts = [
        foca_analysis::DocFacts {
            id: 998_901,
            name: "notice.docx".into(),
            analyzed: true,
            ..Default::default()
        },
        foca_analysis::DocFacts {
            id: 998_902,
            name: "notice.pdf".into(),
            analyzed: true,
            ..Default::default()
        },
    ];
    let _ =
        foca_analysis::merge_docx_pdf_findings(&mut pair_list, &pair_facts, &Default::default());
    s.findings.extend(pair_list);

    // 5. netmap unknown domain node
    let vis = Visuals {
        netmap: NetMap {
            nodes: vec![
                NetNode {
                    id: "domain:unknown".into(),
                    label: "Внутренняя сеть (домен не установлен)".into(),
                    kind: NetKind::Domain,
                    role: None,
                    critical: false,
                    parent: None,
                },
                NetNode {
                    id: "srv:db1".into(),
                    label: "db1.internal".into(),
                    kind: NetKind::Server,
                    role: None,
                    critical: false,
                    parent: Some("domain:unknown".into()),
                },
            ],
        },
        ..Visuals::default()
    };

    // RU must not have raw EN audit leftovers.
    let ru_html = text(&foca_report::build_report_with_visuals(
        &s,
        &[],
        &vis,
        &ReportOptions {
            lang: Lang::Ru,
            ..opts(ReportFormat::Html)
        },
        NOW,
    ));
    for bad in [
        "does not staple an OCSP response",
        "no ALPN protocol negotiated",
        "not an MTA-STS policy",
    ] {
        assert!(!ru_html.contains(bad), "RU leaked EN string {bad:?}");
    }
    assert!(ru_html.contains("Справочник по находкам") && ru_html.contains("Ложное срабатывание"));

    // EN must translate all added prose & 5-field guide labels.
    let en_md = text(&foca_report::build_report_with_visuals(
        &s,
        &[],
        &vis,
        &ReportOptions {
            lang: Lang::En,
            ..opts(ReportFormat::Md)
        },
        NOW,
    ));
    let en_html = text(&foca_report::build_report_with_visuals(
        &s,
        &[],
        &vis,
        &ReportOptions {
            lang: Lang::En,
            ..opts(ReportFormat::Html)
        },
        NOW,
    ));
    for body in [&en_md, &en_html] {
        assert!(
            body.contains("Internal network (domain unknown)"),
            "missing translated netmap in EN"
        );
        assert!(
            body.contains("support ended 2020-10-13"),
            "missing calibrate EOL date in EN"
        );
        assert!(
            body.contains("no longer supported"),
            "missing calibrate EOL in EN"
        );
        assert!(
            body.contains("Port 110/tcp (POP3)"),
            "missing POP3 port translation in EN"
        );
        assert!(
            body.contains("does not staple an OCSP response"),
            "missing OCSP translation in EN"
        );
        assert!(
            body.contains("Admin panel cPanel"),
            "missing ports-admin translation in EN"
        );
        assert!(body.contains("private IP"), "missing dns_private_ip in EN");
        assert!(
            body.contains("not an MTA-STS policy"),
            "missing MTA-STS parse error in EN"
        );
        assert!(
            body.contains("Affected hosts (2): a.contoso.example, b.contoso.example"),
            "missing EN portmerge hosts line"
        );
        assert!(
            body.contains("roles: admin, auth"),
            "missing EN host_role_exposed roles"
        );
        assert!(
            body.contains("Invisible text under a white fill (notice.docx + notice.pdf)"),
            "missing EN merged DOCX+PDF title"
        );
        for ru_leak in [
            "поддержка завершена",
            "снято с поддержки",
            "протокол подтверждён",
            "Панель администрирования",
            "некорректная политика",
            "не прикладывает OCSP",
            "внутренний IP-адрес",
            "домен не установлен",
            "Затронутые хосты",
            "Невидимый текст",
            "роли:",
        ] {
            assert!(!body.contains(ru_leak), "EN leaked Russian {ru_leak:?}");
        }
        assert!(
            body.contains("False positive"),
            "missing EN guide 5th field"
        );
    }

    // UK must translate to Ukrainian cleanly.
    let uk_md = text(&foca_report::build_report_with_visuals(
        &s,
        &[],
        &vis,
        &ReportOptions {
            lang: Lang::Uk,
            ..opts(ReportFormat::Md)
        },
        NOW,
    ));
    for ru_leak in [
        "поддержка завершена",
        "снято с поддержки",
        "протокол подтверждён",
        "Панель администрирования",
        "некорректная политика",
        "не прикладывает OCSP",
        "внутренний IP-адрес",
        "домен не установлен",
        "принимает соединения",
        "писем",
        "авторизацию",
        "перебора",
        "Затронутые хосты",
        "Невидимый текст",
        "заливкой",
        "роли:",
    ] {
        assert!(!uk_md.contains(ru_leak), "UK leaked Russian {ru_leak:?}");
    }
    assert!(
        uk_md.contains("Уражені хости (2): a.contoso.example, b.contoso.example"),
        "missing UK portmerge hosts line"
    );
    assert!(
        uk_md.contains("ролі: admin, auth"),
        "missing UK host_role_exposed roles"
    );
    assert!(
        uk_md.contains("Невидимий текст під білою заливкою (notice.docx + notice.pdf)"),
        "missing UK merged DOCX+PDF title"
    );
    assert!(
        uk_md.contains("Внутрішня мережа (домен не встановлено)"),
        "missing UK netmap label"
    );
    assert!(
        uk_md.contains("Хибне спрацювання"),
        "missing UK guide label"
    );

    // DOCX also includes the localized reference guide.
    let en_docx = foca_report::build_report_with_visuals(
        &s,
        &[],
        &vis,
        &ReportOptions {
            lang: Lang::En,
            ..opts(ReportFormat::Docx)
        },
        NOW,
    );
    let mut ar = zip::ZipArchive::new(std::io::Cursor::new(en_docx.bytes)).unwrap();
    let mut xml = String::new();
    ar.by_name("word/document.xml")
        .unwrap()
        .read_to_string(&mut xml)
        .unwrap();
    assert!(xml.contains("False positive"), "missing EN guide in DOCX");
}
