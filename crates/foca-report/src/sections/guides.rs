//! Finding reference guide subsection rendered in `appx` across HTML, Markdown, and DOCX.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use foca_analysis::guides::{guide_for_rule, FindingGuide, GuideLabels};

use crate::safe::{html as esc, md as mesc};
use crate::Ctx;

/// Collects unique localized 5-field guides for the findings present in the report,
/// preserving finding order.
pub(crate) fn collect(c: &Ctx) -> Option<(&'static GuideLabels, Vec<&'static FindingGuide>)> {
    if c.main.is_empty() {
        return None;
    }
    let lang = c.o.lang.code();
    let mut seen = BTreeSet::new();
    let mut labels = None;
    let mut out = Vec::new();
    for f in &c.main {
        let (key, l, g) = guide_for_rule(lang, &f.provenance.rule);
        labels.get_or_insert(l);
        if seen.insert(key) {
            out.push(g);
        }
    }
    labels.map(|l| (l, out))
}

/// Renders the 5-field reference guide subsection in HTML.
pub(crate) fn render_html(c: &Ctx, h: &mut String) {
    let Some((l, guides)) = collect(c) else {
        return;
    };
    let _ = writeln!(h, "<h3>{}</h3>", esc(&l.heading));
    for g in guides {
        let _ = writeln!(
            h,
            "<div class=\"card\"><h4>{}</h4><dl class=\"kv\">",
            esc(&g.title)
        );
        for (k, v) in [
            (&l.summary, &g.summary),
            (&l.risk, &g.risk),
            (&l.verify, &g.verify),
            (&l.fix, &g.fix),
            (&l.false_positive, &g.false_positive),
        ] {
            let _ = write!(h, "<dt>{}</dt><dd>{}</dd>", esc(k), esc(v));
        }
        h.push_str("</dl></div>\n");
    }
}

/// Renders the 5-field reference guide subsection in Markdown.
pub(crate) fn render_md(c: &Ctx, o: &mut String) {
    let Some((l, guides)) = collect(c) else {
        return;
    };
    let _ = writeln!(o, "### {}\n", mesc(&l.heading));
    for g in guides {
        let _ = writeln!(o, "#### {}\n", mesc(&g.title));
        for (k, v) in [
            (&l.summary, &g.summary),
            (&l.risk, &g.risk),
            (&l.verify, &g.verify),
            (&l.fix, &g.fix),
            (&l.false_positive, &g.false_positive),
        ] {
            let _ = writeln!(o, "- **{}:** {}", mesc(k), mesc(v));
        }
        o.push('\n');
    }
}
