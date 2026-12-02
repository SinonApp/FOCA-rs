//! Report integration tests: HTML report structure and styling.

mod common;

use common::*;

#[test]
fn html_self_contained_structure() {
    let snap = &fixture().snap;
    let a = build(snap, &opts(ReportFormat::Html));
    assert_eq!(a.mime, "text/html; charset=utf-8");
    assert_eq!(a.file_name, "Отчёт_пентест_contoso.example_v1.html");
    let h = text(&a);
    assert_safe_html(&h);
    for s in [
        "<style>",
        "size: A4",
        "Content-Security-Policy",
        "<svg",
        "id=\"summary\"",
        "id=\"scope\"",
        "id=\"findings\"",
        "id=\"fixed\"",
        "id=\"people\"",
        "id=\"infra\"",
        "id=\"docs\"",
        "id=\"log\"",
        "id=\"appx\"",
        "Критический",
        "Письменное разрешение владельца от 01.11.2026",
        "MITRE ATT&amp;CK",
        "Заблокированные скоупом",
        "mail.contoso.example/owa/",
        "Устаревшее ПО",
        "Документы по типам",
        "Топ пользователей",
    ] {
        assert!(h.contains(s), "missing {s:?}");
    }
    // Passive requests to third-party services appear only in the summary, not per line.
    assert!(!h.contains("crt.sh/?q="));
    // Ukrainian and English severity terms.
    let uk = text(&build(
        snap,
        &ReportOptions {
            lang: Lang::Uk,
            ..opts(ReportFormat::Html)
        },
    ));
    assert!(uk.contains("Критичний") && uk.contains("lang=\"uk\"") && uk.contains("Знахідки"));
    assert_safe_html(&uk);
    let en = build(
        snap,
        &ReportOptions {
            lang: Lang::En,
            ..opts(ReportFormat::Html)
        },
    );
    assert_eq!(en.file_name, "Pentest_report_contoso.example_v1.html");
    assert!(text(&en).contains("Critical") && text(&en).contains("Executive summary"));
    // The summary and data templates have no finding cards with evidence.
    for tpl in [Template::Summary, Template::Data] {
        let o = ReportOptions {
            tpl,
            sections: Sections::for_template(tpl),
            ..opts(ReportFormat::Html)
        };
        let h = text(&build(snap, &o));
        assert_safe_html(&h);
        assert!(!h.contains("class=\"finding "), "{tpl:?}");
    }
}

#[test]
fn incomplete_scan_env_renders_warning_in_html_and_md_only_when_incomplete() {
    use foca_core::api::ScanEnv;

    let mut clean_snap = fixture().snap.clone();
    if let Some(last) = clean_snap.scans.last_mut() {
        last.env = Some(ScanEnv {
            egress: "Direct".into(),
            incomplete: false,
            ..Default::default()
        });
    }
    let clean_html = text(&build(&clean_snap, &opts(ReportFormat::Html)));
    let baseline_html = text(&build(&fixture().snap, &opts(ReportFormat::Html)));
    assert_eq!(clean_html, baseline_html);

    let mut inc_snap = fixture().snap.clone();
    if let Some(last) = inc_snap.scans.last_mut() {
        last.env = Some(ScanEnv {
            egress: "v2rayNG".into(),
            proxy_used: true,
            tcp_intercept: true,
            incomplete: true,
            incomplete_sources: vec!["wayback".into(), "otx_url".into()],
            ..Default::default()
        });
    }
    for (lang, needle) in [
        (Lang::Ru, "Неполный снимок сканирования"),
        (Lang::Uk, "Неповний знімок сканування"),
        (Lang::En, "Incomplete scan snapshot"),
    ] {
        let html = text(&build(
            &inc_snap,
            &ReportOptions {
                lang,
                ..opts(ReportFormat::Html)
            },
        ));
        assert!(html.contains(needle), "{lang:?}");
        assert!(html.contains("wayback, otx_url"), "{lang:?}");
        assert!(html.contains("TCP intercept"), "{lang:?}");

        let md = text(&build(
            &inc_snap,
            &ReportOptions {
                lang,
                ..opts(ReportFormat::Md)
            },
        ));
        assert!(md.contains(needle), "{lang:?}");
        assert!(
            md.contains("wayback") && md.contains("otx") && md.contains("TCP intercept"),
            "{lang:?}: {md}"
        );
    }
}

#[test]
fn incomplete_sources_get_a_reason_table_in_the_appendix() {
    use foca_core::api::{IncompleteSource, ScanEnv};

    let why = |id: &str, status: &str, http: Option<u16>| IncompleteSource {
        id: id.into(),
        status: status.into(),
        http,
    };
    let mut snap = fixture().snap.clone();
    let last = snap.scans.last_mut().unwrap();
    last.env = Some(ScanEnv {
        incomplete: true,
        incomplete_sources: ["fuzz", "cc", "startpage", "otx_dns", "recon"]
            .map(String::from)
            .to_vec(),
        incomplete_reasons: vec![
            why("fuzz", "blocked", None),
            why("cc", "error", Some(502)),
            why("startpage", "captcha", None),
            why("otx_dns", "lost", Some(429)),
        ],
        ..Default::default()
    });
    for (lang, rows) in [
        (
            Lang::En,
            [
                "| `fuzz` | stopped: site limited requests |",
                "| `cc` | service unavailable (HTTP 502) |",
                "| `startpage` | captcha |",
                "| `otx_dns` | rate limit (HTTP 429) |",
                "| `recon` | reason not recorded |",
            ],
        ),
        (
            Lang::Uk,
            [
                "| `fuzz` | зупинено: сайт обмежив запити |",
                "| `cc` | сервіс недоступний (HTTP 502) |",
                "| `startpage` | капча |",
                "| `otx_dns` | ліміт запитів (HTTP 429) |",
                "| `recon` | причину не записано |",
            ],
        ),
    ] {
        let o = ReportOptions {
            lang,
            ..opts(ReportFormat::Md)
        };
        let md = text(&build(&snap, &o));
        for r in rows {
            assert!(md.contains(r), "{lang:?}: {r}\n{md}");
        }
        let html = text(&build(
            &snap,
            &ReportOptions {
                lang,
                ..opts(ReportFormat::Html)
            },
        ));
        assert!(html.contains("<span class=\"mono\">cc</span>"), "{lang:?}");
    }
    // A complete scan has no such table.
    let md = text(&build(&fixture().snap, &opts(ReportFormat::Md)));
    assert!(!md.contains("Неполные источники"));
}

// ---------------------------------------------------------------- executive / compliance / lab

#[test]
fn html_styles_warnings_and_lists_custody_in_toc() {
    let snap = &fixture().snap;
    let on = ReportOptions {
        custody: true,
        ..opts(ReportFormat::Html)
    };
    let h = text(&build(snap, &on));
    assert!(h.contains("p.warn {"), "no style for warning paragraphs");
    let toc = h.split("<nav class=\"toc\">").nth(1).unwrap();
    let toc = toc.split("</nav>").next().unwrap();
    assert!(
        toc.contains("href=\"#custody\""),
        "custody missing from ToC"
    );
    assert!(h.contains("<section id=\"custody\">"));
    let off = text(&build(snap, &opts(ReportFormat::Html)));
    assert!(!off.contains("href=\"#custody\""));
}

#[test]
fn html_themes_apply_css_variables_and_print_safe_dark_override() {
    let snap = &fixture().snap;
    for theme in ["editorial", "classic", "slate", "emerald", "dark"] {
        let mut o = ReportOptions::from_ui(&serde_json::json!({
            "fmt": "html",
            "lang": "en",
            "theme": theme,
        }));
        o.sections = Sections::for_template(Template::Full);
        let a = build(snap, &o);
        let h = text(&a);
        assert_safe_html(&h);
        assert!(
            h.contains(&format!("data-theme=\"{theme}\"")),
            "missing data-theme={theme}"
        );
        assert!(
            h.contains(&format!("html[data-theme=\"{theme}\"]")),
            "missing CSS rule for {theme}"
        );
        assert_eq!(a.opts["theme"], theme);
    }
    let dark = text(&build(
        snap,
        &ReportOptions {
            sections: Sections::for_template(Template::Full),
            ..ReportOptions::from_ui(&serde_json::json!({ "fmt": "html", "theme": "dark" }))
        },
    ));
    let print_css = dark.split("@media print").nth(1).unwrap_or("");
    assert!(
        print_css.contains("html[data-theme=\"dark\"]"),
        "missing @media print override for dark theme"
    );
    assert!(
        dark.contains(".badge") && dark.contains("print-color-adjust: exact"),
        "missing print-color-adjust: exact"
    );
}

#[test]
fn html_print_layout_tables_svg_details_and_dedup() {
    use foca_report::svg::{
        Graph, GraphEdge, GraphNode, Heatmap, NetKind, NetMap, NetNode, NodeKind, Visuals,
    };

    let fix = fixture();
    let snap = &fix.snap;

    let vis = Visuals {
        activity: Heatmap {
            hours: (0..24).map(|i| if i == 14 { 9 } else { 1 }).collect(),
            weekdays: vec![5, 5, 5, 5, 5, 2, 1],
            out_of_hours: Some(3),
            tz: Some("UTC+2".into()),
            ..Heatmap::default()
        },
        graph: Graph {
            nodes: vec![
                GraphNode {
                    id: r"printer:\\10.1.40.37\lp1".into(),
                    kind: NodeKind::Printer,
                    label: r"\\10.1.40.37\lp1".into(),
                    critical: false,
                },
                GraphNode {
                    id: r"printer:\\10.1.40.37\LP1\".into(),
                    kind: NodeKind::Printer,
                    label: r"\\10.1.40.37\LP1".into(),
                    critical: true,
                },
            ],
            edges: vec![GraphEdge::default()],
        },
        netmap: NetMap {
            nodes: vec![
                NetNode {
                    id: r"\\10.1.40.37\lp1".into(),
                    parent: None,
                    kind: NetKind::Printer,
                    label: r"\\10.1.40.37\lp1".into(),
                    role: None,
                    critical: false,
                },
                NetNode {
                    id: r"//10.1.40.37/LP1/".into(),
                    parent: None,
                    kind: NetKind::Printer,
                    label: r"\\10.1.40.37\LP1".into(),
                    role: None,
                    critical: true,
                },
            ],
        },
        ..Visuals::default()
    };

    let mut o = ReportOptions::from_ui(&serde_json::json!({
        "fmt": "html",
        "lang": "ru",
        "theme": "editorial",
    }));
    o.sections = Sections::for_template(Template::Full);
    let log: Vec<foca_report::RequestEntry> = Vec::new();
    let art = foca_report::build_report_with_visuals(
        snap,
        &log,
        &vis,
        &o,
        time::OffsetDateTime::UNIX_EPOCH,
    );
    let h = text(&art);

    // 1. body must NOT have overflow-wrap: anywhere
    let css = h
        .split("<style>")
        .nth(1)
        .and_then(|s| s.split("</style>").next())
        .unwrap_or("");
    let body_rule = css
        .lines()
        .find(|l| l.trim_start().starts_with("body {"))
        .unwrap_or("");
    assert!(
        !body_rule.contains("overflow-wrap: anywhere"),
        "body still has overflow-wrap: anywhere: {body_rule}"
    );

    // 2. Fixed table layout + colgroup + nowrap/wrap-url classes
    assert!(
        css.contains("table-layout: fixed"),
        "missing table-layout: fixed"
    );
    assert!(css.contains(".nowrap"), "missing .nowrap class");
    assert!(css.contains(".wrap-url"), "missing .wrap-url class");
    assert!(
        h.contains("<colgroup><col style=\"width:"),
        "tables missing <colgroup>"
    );

    // 3. @media print: .cover dl stability, .viz break-inside: auto, svg max-height: 210mm, details marker hidden
    let print_css = css.split("@media print").nth(1).unwrap_or("");
    assert!(
        print_css.contains(".cover dl"),
        "missing .cover dl in @media print"
    );
    assert!(
        css.contains("break-inside: auto"),
        "missing break-inside: auto on .viz"
    );
    assert!(
        css.contains("max-height: 210mm"),
        "missing max-height: 210mm on svg"
    );
    assert!(
        print_css.contains("details.log-fold summary")
            && print_css.contains("-webkit-details-marker"),
        "missing details summary marker hiding in @media print"
    );

    // 4. Heatmap caption appears once (no duplicate <p class="small muted"> matching SVG text)
    let act_sec = h
        .split("id=\"activity\"")
        .nth(1)
        .and_then(|s| s.split("</section>").next())
        .unwrap_or("");
    assert!(act_sec.contains("UTC+2"));
    assert_eq!(
        act_sec.matches("UTC+2").count(),
        1,
        "heatmap caption duplicated: {act_sec}"
    );

    // 5. Normalized node deduplication in graph & netmap
    let graph_sec = h
        .split("id=\"graph\"")
        .nth(1)
        .and_then(|s| s.split("</section>").next())
        .unwrap_or("");
    assert_eq!(
        graph_sec.matches("10.1.40.37").count(),
        2,
        "duplicate printer node in graph (expect 1 title + 1 label): {graph_sec}"
    );
    let net_sec = h
        .split("id=\"netmap\"")
        .nth(1)
        .and_then(|s| s.split("</section>").next())
        .unwrap_or("");
    assert_eq!(
        net_sec.matches("10.1.40.37").count(),
        2,
        "duplicate printer node in netmap (expect 1 title + 1 label): {net_sec}"
    );
}

#[test]
fn url_and_filename_percent_utf8_decoded_with_valid_href() {
    let mut snap = fixture().snap.clone();
    let enc_url = "https://example.com/%D0%9E%D1%82%D1%87%D1%91%D1%82%202026.pdf";
    snap.docs.push(foca_core::api::Doc {
        id: 999,
        name: "%D0%9E%D1%82%D1%87%D1%91%D1%82%202026.pdf".into(),
        url: enc_url.into(),
        ext: "pdf".into(),
        host: "example.com".into(),
        status: "analyzed".into(),
        ..Default::default()
    });
    let mut o = opts(ReportFormat::Html);
    o.sections = Sections::for_template(Template::Full);
    let h = text(&build(&snap, &o));
    assert!(
        h.contains(&format!("href=\"{enc_url}\"")),
        "clickable href must stay raw valid URL"
    );
    assert!(
        h.contains(">https://example.com/Отчёт 2026.pdf</a>"),
        "displayed link label should decode percent-encoded UTF-8"
    );
    assert!(
        h.contains("Отчёт 2026.pdf<br>"),
        "displayed document name should decode percent-encoded UTF-8"
    );
}
