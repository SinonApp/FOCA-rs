# foca-ocr

↑ [Core Crates](README.md) · [On-device OCR](../ocr.md)

On-device OCR for scans without a text layer. Pure Rust except the optional Tesseract link.

| Module | Purpose |
|---|---|
| `raster.rs` | `source_of` (PDF, image, DOCX), `for_each_page`, `pdf_page` (hayro at 300 dpi, 6000 px cap), `decode_image` (first frame, transparency to white), DOCX `word/media` page images |
| `deskew.rs` | Otsu + projection-profile skew estimate in +-5 degrees, bilinear `rotate`, `deskew` only above 0.3 degrees |
| `text.rs` | `postprocess`: whitespace, hyphenated line breaks, "ґ" from `data/uk-g-stems.txt` |
| `models.rs` | Pinned `tessdata_fast` catalog (`MODELS`), release URLs, manifest lookup, installed languages |
| `tess.rs` | FFI to the Tesseract C API (`cfg(tesseract_linked)`), cancellation through the monitor |
| `lib.rs` | `Gray`, `OcrError`, `Recognizer` (`recognize_page`, `recognize_document`), `engine_available` |
| `build.rs` | With feature `tesseract`: runs `scripts/build-tesseract.sh`, links the static libraries |

## Public API

- `Recognizer::new(datapath, "ukr+rus+eng")`, `recognize_document(name, bytes, max_pages, cancel, progress)` returns `Recognized` (text, pages, total pages, confidence, engine, languages).
- `raster`, `deskew`, `text` and `models` work without the engine.

## Tests

`cargo test -p foca-ocr` (unit tests); `FOCA_OCR_TESSDATA=<dir> cargo test -p foca-ocr --features tesseract` adds the synthetic-page OCR test. The example `ocr_eval` measures single pages.

## Pitfalls

- The `ukr` model has no "ґ": keep the stem list free of words with a "г" homograph.
- Leptonica is built without codecs and its messages are silenced (`setMsgSeverity`); feed raw gray pixels only.
- One `Recognizer` holds about 200 MB; the engine shares one instance and serialises documents.
