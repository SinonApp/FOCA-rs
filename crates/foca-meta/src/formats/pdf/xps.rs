//! XML Paper Specification (`.xps` / `.oxps`) container parser: Dublin Core properties
//! (`docProps/core.xml`), page count, and `<Glyphs UnicodeString="...">` text extraction.

use foca_core::{DocFormat, Metadata, PersonRole};

use crate::util::{clean_str, normalize_date, truncate};
use crate::zipx::SafeZip;
use crate::{Ctx, MetaError};

const MAX_PAGES_TEXT: usize = 64;

pub(crate) fn extract(b: &[u8], ctx: &Ctx) -> Result<Metadata, MetaError> {
    crate::guard("xps", || extract_inner(b, ctx))
}

fn extract_inner(b: &[u8], ctx: &Ctx) -> Result<Metadata, MetaError> {
    let mut z = SafeZip::open(b, ctx.max_entries())?;
    let mut meta = Metadata::new(DocFormat::Xps);
    let names: Vec<String> = z.names().to_vec();

    let pages = names
        .iter()
        .filter(|n| n.to_ascii_lowercase().ends_with(".fpage"))
        .count() as u64;
    if pages > 0 {
        meta.stats.insert("pages".into(), pages);
    }

    if let Some(core_name) = names
        .iter()
        .find(|n| n.eq_ignore_ascii_case("docProps/core.xml"))
        .cloned()
    {
        if let Some(raw) = z.read(&core_name, ctx)? {
            if let Ok(xml) = std::str::from_utf8(&raw) {
                if let Ok(root) = crate::xml::parse(xml, ctx.max_xml_depth(), ctx.max_xml_nodes()) {
                    apply_core_props(&mut meta, &root);
                }
            }
        }
    }
    Ok(meta)
}

pub(crate) fn text(b: &[u8], ctx: &Ctx) -> Result<String, MetaError> {
    let mut z = SafeZip::open(b, ctx.max_entries())?;
    let mut page_names: Vec<String> = z
        .names()
        .iter()
        .filter(|n| n.to_ascii_lowercase().ends_with(".fpage"))
        .cloned()
        .collect();
    page_names.sort();
    let mut out = String::new();
    for name in page_names.into_iter().take(MAX_PAGES_TEXT) {
        if out.len() >= 1 << 20 {
            break;
        }
        let Some(raw) = z.read(&name, ctx)? else {
            continue;
        };
        let Ok(xml) = std::str::from_utf8(&raw) else {
            continue;
        };
        let Ok(root) = crate::xml::parse(xml, ctx.max_xml_depth(), ctx.max_xml_nodes()) else {
            continue;
        };
        for g in root.descendants("Glyphs") {
            if let Some(u) = g.attr("UnicodeString") {
                if !u.is_empty() {
                    out.push_str(u);
                    out.push('\n');
                }
            }
        }
    }
    Ok(out)
}

fn apply_core_props(meta: &mut Metadata, root: &crate::xml::Element) {
    let get = |tag: &str| {
        root.descendants(tag)
            .first()
            .and_then(|e| e.text_opt())
            .and_then(|s| clean_str(&s))
    };
    meta.title = get("title").map(|s| truncate(&s, 512));
    meta.subject = get("subject").map(|s| truncate(&s, 512));
    meta.description = get("description").map(|s| truncate(&s, 2048));
    meta.keywords = get("keywords").map(|s| truncate(&s, 1024));
    if let Some(a) = get("creator") {
        let a = truncate(&a, 256);
        meta.add_person(&a, PersonRole::Author, "xps:creator");
        meta.author = Some(a);
    }
    if let Some(l) = get("lastModifiedBy") {
        let l = truncate(&l, 256);
        meta.add_person(&l, PersonRole::LastModifiedBy, "xps:lastModifiedBy");
        meta.last_modified_by = Some(l);
    }
    meta.created = get("created").and_then(|d| normalize_date(&d).or(Some(d)));
    meta.modified = get("modified").and_then(|d| normalize_date(&d).or(Some(d)));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    #[test]
    fn extracts_xps_core_props_and_glyph_text() {
        let mut buf = Vec::new();
        {
            let mut w = zip::ZipWriter::new(std::io::Cursor::new(&mut buf));
            let opt = SimpleFileOptions::default();
            w.start_file("FixedDocumentSequence.fdseq", opt).unwrap();
            w.write_all(b"<FixedDocumentSequence/>").unwrap();
            w.start_file("docProps/core.xml", opt).unwrap();
            w.write_all(
                br#"<?xml version="1.0" encoding="UTF-8"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties"
  xmlns:dc="http://purl.org/dc/elements/1.1/"
  xmlns:dcterms="http://purl.org/dc/terms/">
  <dc:title>Report XPS</dc:title>
  <dc:creator>Alice Example</dc:creator>
  <dcterms:created>2026-11-28T09:00:00Z</dcterms:created>
</cp:coreProperties>"#,
            )
            .unwrap();
            w.start_file("Documents/1/Pages/1.fpage", opt).unwrap();
            w.write_all(
                br#"<FixedPage><Glyphs UnicodeString="Contact: alice@example.org"/></FixedPage>"#,
            )
            .unwrap();
            w.finish().unwrap();
        }
        let m = crate::extract(&buf, Some("doc.xps"), &crate::Limits::default()).unwrap();
        assert_eq!(m.format, DocFormat::Xps);
        assert_eq!(m.title.as_deref(), Some("Report XPS"));
        assert_eq!(m.author.as_deref(), Some("Alice Example"));
        assert_eq!(m.stats.get("pages").copied(), Some(1));
        let t = crate::text(&buf, &crate::Limits::default()).unwrap();
        assert!(t.contains("alice@example.org"));
    }
}
