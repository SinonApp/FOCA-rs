//! OOXML preview outline and style extractor for `.docx` reports.

use std::io::{Cursor, Read as _};

use quick_xml::events::{BytesStart, Event};
use quick_xml::Reader;
use serde::{Deserialize, Serialize};
use zip::ZipArchive;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocxHeading {
    pub level: u8,
    pub title: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DocxStyleInfo {
    pub id: String,
    pub name: String,
    pub color: Option<String>,
    pub size_pt: Option<f32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DocxPreview {
    pub headings: Vec<DocxHeading>,
    pub styles: Vec<DocxStyleInfo>,
    pub has_chart: bool,
    pub has_logo: bool,
    pub table_count: usize,
    pub bytes: usize,
}

fn attr_str(e: &BytesStart<'_>, key: &str) -> Option<String> {
    e.attributes().flatten().find_map(|a| {
        if a.key.as_ref() == key {
            Some(a.value.into_owned())
        } else {
            None
        }
    })
}

fn parse_styles_xml(xml: &str) -> Vec<DocxStyleInfo> {
    let mut r = Reader::from_str(xml);
    let mut out = Vec::new();
    let mut cur: Option<DocxStyleInfo> = None;
    loop {
        match r.read_event() {
            Ok(Event::Start(ref e)) => {
                if e.name().as_ref() == "w:style" {
                    let id = attr_str(e, "w:styleId").unwrap_or_default();
                    cur = Some(DocxStyleInfo {
                        id: id.clone(),
                        name: id,
                        color: None,
                        size_pt: None,
                    });
                }
            }
            Ok(Event::Empty(ref e)) => {
                if let Some(ref mut st) = cur {
                    match e.name().as_ref() {
                        "w:name" => {
                            if let Some(v) = attr_str(e, "w:val") {
                                st.name = v;
                            }
                        }
                        "w:color" => st.color = attr_str(e, "w:val"),
                        "w:sz" => {
                            st.size_pt = attr_str(e, "w:val")
                                .and_then(|v| v.parse::<f32>().ok())
                                .map(|half| half / 2.0);
                        }
                        _ => {}
                    }
                }
            }
            Ok(Event::End(ref e)) if e.name().as_ref() == "w:style" => {
                if let Some(st) = cur.take() {
                    out.push(st);
                }
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
    }
    out
}

fn parse_document_xml(xml: &str) -> (Vec<DocxHeading>, usize) {
    let mut r = Reader::from_str(xml);
    let mut headings = Vec::new();
    let mut table_count = 0usize;
    let mut in_p = false;
    let mut heading_level: Option<u8> = None;
    let mut in_t = false;
    let mut p_text = String::new();
    loop {
        match r.read_event() {
            Ok(Event::Start(ref e)) => match e.name().as_ref() {
                "w:tbl" => table_count += 1,
                "w:p" => {
                    in_p = true;
                    heading_level = None;
                    p_text.clear();
                }
                "w:pStyle" if in_p => {
                    heading_level = match attr_str(e, "w:val").as_deref() {
                        Some("Heading1") => Some(1),
                        Some("Heading2") => Some(2),
                        Some("Heading3") => Some(3),
                        _ => None,
                    };
                }
                "w:t" if in_p => in_t = true,
                _ => {}
            },
            Ok(Event::Empty(ref e)) => {
                if in_p && e.name().as_ref() == "w:pStyle" {
                    heading_level = match attr_str(e, "w:val").as_deref() {
                        Some("Heading1") => Some(1),
                        Some("Heading2") => Some(2),
                        Some("Heading3") => Some(3),
                        _ => None,
                    };
                } else if e.name().as_ref() == "w:tbl" {
                    table_count += 1;
                }
            }
            Ok(Event::Text(ref t)) if in_p && in_t => {
                p_text.push_str(t.as_ref());
            }
            Ok(Event::End(ref e)) => match e.name().as_ref() {
                "w:t" => in_t = false,
                "w:p" => {
                    if let Some(level) = heading_level.take() {
                        let title = p_text.trim();
                        if !title.is_empty() {
                            headings.push(DocxHeading {
                                level,
                                title: title.to_string(),
                            });
                        }
                    }
                    in_p = false;
                    in_t = false;
                }
                _ => {}
            },
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
    }
    (headings, table_count)
}

/// Extracts section headings, defined OOXML styles, table count and embedded media flags from a
/// generated `.docx` archive for the UI preview.
pub fn preview_outline(bytes: &[u8]) -> Option<DocxPreview> {
    let mut ar = ZipArchive::new(Cursor::new(bytes)).ok()?;
    let mut has_chart = false;
    let mut has_logo = false;
    for i in 0..ar.len() {
        if let Ok(f) = ar.by_index(i) {
            if let Ok(name) = f.name() {
                if name == "word/media/chart_sev.png" {
                    has_chart = true;
                } else if name.starts_with("word/media/logo.") {
                    has_logo = true;
                }
            }
        }
    }
    let mut styles_xml = String::new();
    if let Ok(mut f) = ar.by_name("word/styles.xml") {
        let _ = f.read_to_string(&mut styles_xml);
    }
    let mut doc_xml = String::new();
    if let Ok(mut f) = ar.by_name("word/document.xml") {
        let _ = f.read_to_string(&mut doc_xml);
    }
    let styles = parse_styles_xml(&styles_xml);
    let (headings, table_count) = parse_document_xml(&doc_xml);
    Some(DocxPreview {
        headings,
        styles,
        has_chart,
        has_logo,
        table_count,
        bytes: bytes.len(),
    })
}
