//! Turns documents into grayscale page images for OCR: PDF pages (rendered with hayro), raster
//! images (PNG, JPEG, TIFF, WebP, BMP, GIF) and scanned pages embedded in DOCX files.

use std::io::{Cursor, Read};
use std::ops::ControlFlow;

use crate::{Gray, OcrError};

/// Largest page side in pixels after rendering or decoding (A4 at 300 dpi is 2480 x 3508).
pub const MAX_SIDE: u32 = 6000;
/// Embedded images with a shorter side are logos or icons, not scanned pages.
pub const MIN_PAGE_SIDE: u32 = 400;
/// Decoder memory cap for one image.
const MAX_DECODE_ALLOC: u64 = 256 * 1024 * 1024;

/// Kind of document the OCR pipeline accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Pdf,
    Image,
    Docx,
}

/// Classifies a document by magic bytes, then by extension.
pub fn source_of(name: &str, bytes: &[u8]) -> Option<Source> {
    if bytes.starts_with(b"%PDF-") {
        return Some(Source::Pdf);
    }
    let image_magic = bytes.starts_with(b"\x89PNG\r\n\x1a\n")
        || bytes.starts_with(&[0xff, 0xd8, 0xff])
        || (bytes.len() > 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP")
        || bytes.starts_with(b"II*\0")
        || bytes.starts_with(b"MM\0*")
        || bytes.starts_with(b"BM")
        || bytes.starts_with(b"GIF8");
    if image_magic {
        return Some(Source::Image);
    }
    let ext = name
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    if bytes.starts_with(b"PK\x03\x04") && ext == "docx" {
        return Some(Source::Docx);
    }
    None
}

/// Calls `page(index, total, image)` for up to `max_pages` pages of the document; stop early
/// by returning `ControlFlow::Break`. Returns the number of pages the document has.
pub fn for_each_page(
    src: Source,
    bytes: &[u8],
    max_pages: usize,
    dpi: u32,
    page: &mut dyn FnMut(usize, usize, Gray) -> ControlFlow<()>,
) -> Result<usize, OcrError> {
    match src {
        Source::Pdf => pdf_pages(bytes, max_pages, dpi, page),
        Source::Image => {
            if max_pages == 0 {
                return Ok(1);
            }
            let img = decode_image(bytes)?;
            let _ = page(0, 1, img);
            Ok(1)
        }
        Source::Docx => docx_pages(bytes, max_pages, page),
    }
}

fn pdf_pages(
    bytes: &[u8],
    max_pages: usize,
    dpi: u32,
    page: &mut dyn FnMut(usize, usize, Gray) -> ControlFlow<()>,
) -> Result<usize, OcrError> {
    let pdf = load_pdf(bytes)?;
    let total = pdf.pages().len();
    let cache = hayro::RenderCache::new();
    for (i, p) in pdf.pages().iter().enumerate().take(max_pages) {
        let Some(img) = render_page(p, &cache, dpi) else {
            continue;
        };
        if page(i, total, img).is_break() {
            break;
        }
    }
    Ok(total)
}

fn load_pdf(bytes: &[u8]) -> Result<hayro::hayro_syntax::Pdf, OcrError> {
    hayro::hayro_syntax::Pdf::new(bytes.to_vec())
        .map_err(|e| OcrError::Decode(format!("PDF: {e:?}")))
}

/// Renders one page (0-based) of a PDF to grayscale at `dpi`.
pub fn pdf_page(bytes: &[u8], index: usize, dpi: u32) -> Result<Gray, OcrError> {
    let pdf = load_pdf(bytes)?;
    let cache = hayro::RenderCache::new();
    let p = pdf
        .pages()
        .get(index)
        .ok_or_else(|| OcrError::Decode(format!("no page {}", index + 1)))?;
    render_page(p, &cache, dpi).ok_or_else(|| OcrError::Decode("empty page".into()))
}

fn render_page<'a>(
    p: &'a hayro::hayro_syntax::page::Page<'a>,
    cache: &hayro::RenderCache<'a>,
    dpi: u32,
) -> Option<Gray> {
    use hayro::hayro_interpret::InterpreterSettings;
    use hayro::vello_cpu::color::palette::css::WHITE;
    use hayro::{PixmapSettings, RenderSettings};

    let (w, h) = p.render_dimensions();
    if !w.is_finite() || !h.is_finite() || w <= 0.0 || h <= 0.0 {
        return None;
    }
    let mut scale = dpi as f32 / 72.0;
    let side = w.max(h) * scale;
    if side > MAX_SIDE as f32 {
        scale *= MAX_SIDE as f32 / side;
    }
    let pix = hayro::render(
        p,
        cache,
        &InterpreterSettings::default(),
        &RenderSettings::default(),
        &PixmapSettings {
            x_scale: scale,
            y_scale: scale,
            bg_color: WHITE,
        },
    );
    let data = pix.data().iter().map(|px| luma(px.r, px.g, px.b)).collect();
    Some(Gray {
        width: u32::from(pix.width()),
        height: u32::from(pix.height()),
        data,
    })
}

/// ITU-R BT.601 luma of an opaque pixel.
fn luma(r: u8, g: u8, b: u8) -> u8 {
    ((u32::from(r) * 299 + u32::from(g) * 587 + u32::from(b) * 114 + 500) / 1000) as u8
}

/// Decodes a raster image (first frame) to grayscale, scaled down to [`MAX_SIDE`].
pub fn decode_image(bytes: &[u8]) -> Result<Gray, OcrError> {
    let mut reader = image::ImageReader::new(Cursor::new(bytes))
        .with_guessed_format()
        .map_err(|e| OcrError::Decode(e.to_string()))?;
    let mut limits = image::Limits::default();
    limits.max_alloc = Some(MAX_DECODE_ALLOC);
    reader.limits(limits);
    let img = reader
        .decode()
        .map_err(|e| OcrError::Decode(e.to_string()))?;
    let img = if img.width().max(img.height()) > MAX_SIDE {
        img.resize(MAX_SIDE, MAX_SIDE, image::imageops::FilterType::Triangle)
    } else {
        img
    };
    // Transparent areas become white paper, not black.
    let rgba = img.to_rgba8();
    let data = rgba
        .pixels()
        .map(|p| {
            let [r, g, b, a] = p.0;
            let l = u32::from(luma(r, g, b));
            let a = u32::from(a);
            ((l * a + 255 * (255 - a) + 127) / 255) as u8
        })
        .collect();
    Ok(Gray {
        width: rgba.width(),
        height: rgba.height(),
        data,
    })
}

/// Page-sized images from `word/media/` of a DOCX, in file-name order.
fn docx_pages(
    bytes: &[u8],
    max_pages: usize,
    page: &mut dyn FnMut(usize, usize, Gray) -> ControlFlow<()>,
) -> Result<usize, OcrError> {
    if max_pages == 0 {
        return Ok(0);
    }
    let mut zip = zip::ZipArchive::new(Cursor::new(bytes))
        .map_err(|e| OcrError::Decode(format!("DOCX: {e}")))?;
    let mut names: Vec<String> = zip
        .file_names()
        .filter_map(Result::ok)
        .filter(|n| n.starts_with("word/media/"))
        .map(|n| n.into_owned())
        .collect();
    names.sort_by_key(|n| natural_key(n));
    // First pass: check header dimensions only (no full pixel decode or Gray buffering).
    let mut selected = Vec::new();
    for n in names {
        let Ok(f) = zip.by_name(&n) else {
            continue;
        };
        if f.size() > MAX_DECODE_ALLOC {
            continue;
        }
        let mut buf = Vec::new();
        if f.take(MAX_DECODE_ALLOC + 1).read_to_end(&mut buf).is_err()
            || buf.len() as u64 > MAX_DECODE_ALLOC
        {
            continue;
        }
        let Ok(reader) = image::ImageReader::new(Cursor::new(&buf)).with_guessed_format() else {
            continue;
        };
        if let Ok((w, h)) = reader.into_dimensions() {
            if w.min(h) >= MIN_PAGE_SIDE {
                selected.push(n);
                if selected.len() >= max_pages {
                    break;
                }
            }
        }
    }
    // Second pass: decode and stream one Gray page at a time.
    let total = selected.len();
    let mut emitted = 0usize;
    for n in selected {
        let Ok(f) = zip.by_name(&n) else {
            continue;
        };
        let mut buf = Vec::new();
        if f.take(MAX_DECODE_ALLOC + 1).read_to_end(&mut buf).is_err()
            || buf.len() as u64 > MAX_DECODE_ALLOC
        {
            continue;
        }
        if let Ok(img) = decode_image(&buf) {
            if img.width.min(img.height) >= MIN_PAGE_SIDE {
                let idx = emitted;
                emitted += 1;
                if page(idx, total, img).is_break() {
                    break;
                }
            }
        }
    }
    Ok(emitted)
}

/// `image10.png` sorts after `image9.png`.
fn natural_key(name: &str) -> (String, u64) {
    let stem = name.rsplit_once('.').map_or(name, |(s, _)| s);
    let digits: String = stem
        .chars()
        .rev()
        .take_while(char::is_ascii_digit)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    let num = digits.parse().unwrap_or(0);
    (stem[..stem.len() - digits.len()].to_string(), num)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn png_bytes(w: u32, h: u32, f: impl Fn(u32, u32) -> u8) -> Vec<u8> {
        let img = image::GrayImage::from_fn(w, h, |x, y| image::Luma([f(x, y)]));
        let mut out = Cursor::new(Vec::new());
        img.write_to(&mut out, image::ImageFormat::Png).unwrap();
        out.into_inner()
    }

    #[test]
    fn classifies_sources() {
        assert_eq!(source_of("a.pdf", b"%PDF-1.7"), Some(Source::Pdf));
        assert_eq!(
            source_of("x", &png_bytes(2, 2, |_, _| 0)),
            Some(Source::Image)
        );
        assert_eq!(source_of("a.docx", b"PK\x03\x04...."), Some(Source::Docx));
        assert_eq!(source_of("a.xlsx", b"PK\x03\x04...."), None);
        assert_eq!(source_of("a.txt", b"hello"), None);
    }

    #[test]
    fn decodes_png_to_gray() {
        let img = decode_image(&png_bytes(40, 30, |x, _| if x < 20 { 0 } else { 255 })).unwrap();
        assert_eq!((img.width, img.height), (40, 30));
        assert_eq!(img.data[0], 0);
        assert_eq!(img.data[39], 255);
    }

    #[test]
    fn docx_media_pages_skip_small_images_and_sort_naturally() {
        let mut buf = Cursor::new(Vec::new());
        {
            let mut z = zip::ZipWriter::new(&mut buf);
            let opt = zip::write::SimpleFileOptions::default();
            for (name, w, shade) in [
                ("word/media/image10.png", 500u32, 10u8),
                ("word/media/image2.png", 500, 200),
                ("word/media/image1.png", 50, 0),
            ] {
                z.start_file(name, opt).unwrap();
                std::io::Write::write_all(&mut z, &png_bytes(w, w, |_, _| shade)).unwrap();
            }
            z.start_file("word/document.xml", opt).unwrap();
            z.finish().unwrap();
        }
        let bytes = buf.into_inner();
        let mut seen = Vec::new();
        let total = for_each_page(Source::Docx, &bytes, 10, 300, &mut |i, n, img| {
            seen.push((i, n, img.data[0]));
            ControlFlow::Continue(())
        })
        .unwrap();
        assert_eq!(total, 2);
        assert_eq!(seen, vec![(0, 2, 200), (1, 2, 10)]);
    }

    #[test]
    fn pdf_page_renders_at_requested_dpi() {
        // one 72 x 36 pt page with a black rectangle in the left half
        let content = b"0 0 0 rg 0 0 36 36 re f";
        let pdf = minimal_pdf(72, 36, content);
        let mut got = None;
        let total = for_each_page(Source::Pdf, &pdf, 10, 144, &mut |_, _, img| {
            got = Some(img);
            ControlFlow::Break(())
        })
        .unwrap();
        assert_eq!(total, 1);
        let img = got.unwrap();
        assert_eq!((img.width, img.height), (144, 72));
        assert!(img.data[(36 * 144 + 10) as usize] < 50, "left half is dark");
        assert!(
            img.data[(36 * 144 + 130) as usize] > 200,
            "right half is white"
        );
    }

    /// Builds a one-page PDF with a correct xref table.
    pub(crate) fn minimal_pdf(w: u32, h: u32, content: &[u8]) -> Vec<u8> {
        let objs = [
            "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
            "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_string(),
            format!("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {w} {h}] /Contents 4 0 R >>"),
        ];
        let mut out = b"%PDF-1.4\n".to_vec();
        let mut offs = Vec::new();
        for (i, o) in objs.iter().enumerate() {
            offs.push(out.len());
            out.extend_from_slice(format!("{} 0 obj\n{o}\nendobj\n", i + 1).as_bytes());
        }
        offs.push(out.len());
        out.extend_from_slice(
            format!("4 0 obj\n<< /Length {} >>\nstream\n", content.len()).as_bytes(),
        );
        out.extend_from_slice(content);
        out.extend_from_slice(b"\nendstream\nendobj\n");
        let xref = out.len();
        out.extend_from_slice(b"xref\n0 5\n0000000000 65535 f \n");
        for o in offs {
            out.extend_from_slice(format!("{o:010} 00000 n \n").as_bytes());
        }
        out.extend_from_slice(
            format!("trailer\n<< /Size 5 /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n").as_bytes(),
        );
        out
    }
}
