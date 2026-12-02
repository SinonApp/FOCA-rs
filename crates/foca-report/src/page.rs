//! HTML page shell shared by the full report and the extra templates: the print stylesheet, the
//! Content-Security-Policy and the logo markup (image, company initials or nothing).

use std::fmt::Write as _;

use crate::opts::Logo;
use crate::safe::html as esc;
use crate::Ctx;

pub(crate) const CSS: &str = include_str!("../templates/report.css");
/// CSP as defense in depth: even if something slipped through, the browser would neither run
/// scripts nor load resources.
pub(crate) const CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'";

/// Legal entity forms, skipped when building logo initials.
const ORG_FORMS: &[&str] = &[
    "тов", "тоо", "ооо", "пат", "ат", "прат", "пао", "зао", "оао", "фоп", "чп", "пп", "ип", "llc",
    "ltd", "inc", "gmbh", "corp", "plc", "llp", "ag", "sa", "co",
];

/// Returns logo initials from a company name, skipping quotes and legal forms
/// (`LLC "Cyber Audit"` → `CA`).
pub(crate) fn initials(s: &str) -> String {
    let i: String = s
        .split(|c: char| c.is_whitespace() || c == ',')
        .map(|w| w.trim_matches(|c: char| !c.is_alphanumeric()))
        .filter(|w| !w.is_empty())
        .filter(|w| !ORG_FORMS.contains(&w.trim_end_matches('.').to_lowercase().as_str()))
        .filter_map(|w| w.chars().next())
        .take(2)
        .collect();
    if i.is_empty() {
        "F".into()
    } else {
        i.to_uppercase()
    }
}

/// Markup of the report logo: the image as an embedded `data:` URL, the company initials, or
/// nothing. Shared by the cover and the compact header of the data and standalone templates.
pub(crate) fn logo_html(c: &Ctx) -> String {
    match &c.o.logo {
        Logo::None => String::new(),
        Logo::Initials => format!(
            "<div class=\"initials\" aria-hidden=\"true\">{}</div>",
            esc(&initials(&c.o.company))
        ),
        // The MIME type comes from a whitelisted signature and the base64 alphabet is validated.
        Logo::Image { mime, b64 } => format!(
            "<img src=\"data:{};base64,{}\" alt=\"\">",
            esc(mime),
            esc(b64)
        ),
    }
}

/// Compact header of the data and standalone templates, with the logo on the left when set.
pub(crate) fn head_data(c: &Ctx, h: &mut String, title: &str, sub: &str) {
    let text = format!(
        "<h1>{}</h1><div class=\"muted\">{}</div>",
        esc(title),
        esc(sub)
    );
    let logo = logo_html(c);
    if logo.is_empty() {
        let _ = writeln!(h, "<header class=\"head-data\">{text}</header>");
    } else {
        let _ = writeln!(
            h,
            "<header class=\"head-data with-logo\"><div class=\"logo\">{logo}</div><div>{text}</div></header>"
        );
    }
}

/// Renders an inline SVG radial donut gauge for the risk score (0..100).
pub(crate) fn risk_gauge(score: Option<u8>, lvl: &str) -> String {
    let pct = f64::from(score.unwrap_or(0).min(100));
    let circ = 2.0 * std::f64::consts::PI * 38.0;
    let dash = circ * pct / 100.0;
    let color = match lvl {
        "crit" => "#b91c1c",
        "high" => "#c2410c",
        "mid" => "#d97706",
        "low" => "#059669",
        _ => "#475569",
    };
    let val = score.map_or_else(|| "-".into(), |r| r.to_string());
    format!(
        "<svg class=\"risk-gauge\" viewBox=\"0 0 100 100\" aria-hidden=\"true\">\
         <circle cx=\"50\" cy=\"50\" r=\"38\" fill=\"none\" stroke=\"#e2e8f0\" stroke-width=\"10\"/>\
         <circle cx=\"50\" cy=\"50\" r=\"38\" fill=\"none\" stroke=\"{color}\" stroke-width=\"10\" \
         stroke-dasharray=\"{dash:.1} {circ:.1}\" stroke-linecap=\"round\" transform=\"rotate(-90 50 50)\"/>\
         <text x=\"50\" y=\"52\" text-anchor=\"middle\" font-size=\"22\" font-weight=\"800\" fill=\"#0f172a\">{val}</text>\
         <text x=\"50\" y=\"67\" text-anchor=\"middle\" font-size=\"10\" fill=\"#64748b\">/100</text>\
         </svg>"
    )
}
