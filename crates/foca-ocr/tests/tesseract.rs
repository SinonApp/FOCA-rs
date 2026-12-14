//! End-to-end OCR of a synthetic page (Cyrillic + Latin) rendered in the test itself.
//!
//! Needs the `tesseract` feature. The recognition tests also need `FOCA_OCR_TESSDATA` pointing at
//! a directory with the pinned `ukr`, `rus` and `eng` models (`scripts/fetch-ocr-models.sh <dir>`):
//! they are `#[ignore]`d so a plain `cargo test` lists them as ignored instead of passing them
//! silently, and run with `-- --include-ignored` (CI), where a missing model directory fails.

/// Shown as an ignored test when the crate is built without the engine, so the gap is visible.
#[cfg(not(feature = "tesseract"))]
#[test]
#[ignore = "OCR integration tests need --features tesseract"]
fn ocr_integration_needs_the_tesseract_feature() {}

#[cfg(feature = "tesseract")]
mod engine {
    use std::io::Cursor;
    use std::path::PathBuf;

    use ab_glyph::{Font, FontRef, PxScale, ScaleFont};
    use foca_ocr::{Gray, OcrError, Recognizer};

    const FONT: &[u8] = include_bytes!("../../../ui/fonts/Inter-Regular.ttf");

    /// Made-up content only.
    const LINES: &[&str] = &[
        "Наказ про ґрунтові роботи на ділянці",
        "Відповідальна особа: Петренко Ганна Олексіївна",
        "Телефон: +380 44 123 45 67",
        "E-mail: hanna.petrenko@example.com",
        "Приказ о проведении работ утверждён",
        "The quick brown fox jumps over the lazy dog",
    ];

    const NEEDS_MODELS: &str = "needs FOCA_OCR_TESSDATA with the ukr, rus and eng models";

    fn tessdata() -> PathBuf {
        let dir = PathBuf::from(
            std::env::var_os("FOCA_OCR_TESSDATA")
                .unwrap_or_else(|| panic!("FOCA_OCR_TESSDATA is not set ({NEEDS_MODELS})")),
        );
        assert_eq!(
            foca_ocr::models::installed_langs(&dir),
            "ukr+rus+eng",
            "{}: {NEEDS_MODELS}",
            dir.display()
        );
        dir
    }

    /// White A5-ish page at 300 dpi with black text lines.
    fn render_page(lines: &[&str]) -> Gray {
        let font = FontRef::try_from_slice(FONT).unwrap();
        let scale = PxScale::from(46.0);
        let sf = font.as_scaled(scale);
        let (w, h) = (1800u32, 140 + lines.len() as u32 * 90);
        let mut data = vec![255u8; (w * h) as usize];
        for (i, line) in lines.iter().enumerate() {
            let mut x = 100.0f32;
            let base = 120.0 + i as f32 * 90.0;
            let mut prev = None;
            for ch in line.chars() {
                let id = font.glyph_id(ch);
                if let Some(p) = prev {
                    x += sf.kern(p, id);
                }
                let g = id.with_scale_and_position(scale, ab_glyph::point(x, base));
                if let Some(o) = font.outline_glyph(g) {
                    let b = o.px_bounds();
                    o.draw(|gx, gy, c| {
                        let (px, py) = (b.min.x as i32 + gx as i32, b.min.y as i32 + gy as i32);
                        if px >= 0 && py >= 0 && (px as u32) < w && (py as u32) < h {
                            let idx = (py as u32 * w + px as u32) as usize;
                            let v = 255.0 * (1.0 - c.clamp(0.0, 1.0));
                            data[idx] = data[idx].min(v as u8);
                        }
                    });
                }
                x += sf.h_advance(id);
                prev = Some(id);
            }
        }
        Gray {
            width: w,
            height: h,
            data,
        }
    }

    fn png(img: &Gray) -> Vec<u8> {
        let g = image::GrayImage::from_raw(img.width, img.height, img.data.clone()).unwrap();
        let mut out = Cursor::new(Vec::new());
        g.write_to(&mut out, image::ImageFormat::Png).unwrap();
        out.into_inner()
    }

    #[test]
    #[ignore = "needs FOCA_OCR_TESSDATA with the ukr, rus and eng models"]
    fn recognizes_a_skewed_synthetic_page_with_cyrillic_and_latin() {
        let dir = tessdata();
        let page = foca_ocr::deskew::rotate(&render_page(LINES), 1.5);
        let mut rec = Recognizer::new(&dir, "ukr+rus+eng").unwrap();
        let mut seen = Vec::new();
        let r = rec
            .recognize_document("page.png", &png(&page), 10, &|| false, &mut |d, t| {
                seen.push((d, t))
            })
            .unwrap();
        assert_eq!((r.pages, r.total_pages), (1, 1));
        assert_eq!(seen, vec![(1, 1)]);
        assert!(r.confidence >= 70, "confidence {}", r.confidence);
        let t = &r.text;
        // "ґ" comes back through the word-list fix: the ukr model only knows "г"
        for want in [
            "ґрунтові",
            "Петренко",
            "Олексіївна",
            "123 45 67",
            "hanna.petrenko@example.com",
            "утверждён",
            "quick brown fox",
        ] {
            assert!(t.contains(want), "missing {want:?} in:\n{t}");
        }
        assert!(r.engine.starts_with("tesseract 5."), "{}", r.engine);
    }

    #[test]
    #[ignore = "needs FOCA_OCR_TESSDATA with the ukr, rus and eng models"]
    fn cancel_stops_recognition() {
        let dir = tessdata();
        let mut rec = Recognizer::new(&dir, "eng").unwrap();
        let err = rec
            .recognize_page(render_page(LINES), 300, &|| true)
            .unwrap_err();
        assert!(matches!(err, OcrError::Cancelled), "{err}");
        // the instance stays usable after a cancelled page
        let (text, _) = rec
            .recognize_page(render_page(&LINES[5..]), 300, &|| false)
            .unwrap();
        assert!(text.contains("lazy dog"), "{text}");
    }

    #[test]
    fn missing_models_fail_cleanly() {
        let dir = std::env::temp_dir().join("foca-ocr-no-models");
        std::fs::create_dir_all(&dir).unwrap();
        assert!(Recognizer::new(&dir, "ukr").is_err());
        assert!(matches!(Recognizer::new(&dir, ""), Err(OcrError::NoModels)));
    }
}
