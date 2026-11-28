//! Measures the OCR pipeline on single PDF pages or images.
//!
//!   cargo run --release -p foca-ocr --features tesseract --example ocr_eval -- <tessdata> <outdir> <file[:page]>...
//!
//! Writes `<outdir>/<stem>.txt` per input and `<outdir>/_run.json` with milliseconds per page
//! (render + deskew + recognition + post-processing). Pages are 1-based.

use std::path::{Path, PathBuf};
use std::time::Instant;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let tessdata = PathBuf::from(args.next().ok_or("tessdata dir")?);
    let out = PathBuf::from(args.next().ok_or("output dir")?);
    std::fs::create_dir_all(&out)?;
    let langs = foca_ocr::models::installed_langs(&tessdata);
    let mut rec = foca_ocr::Recognizer::new(&tessdata, &langs)?;
    let mut ms = serde_like::Map::default();
    for spec in args {
        let (file, page) = match spec.rsplit_once(':') {
            Some((f, p)) if p.parse::<usize>().is_ok() => (f.to_string(), p.parse::<usize>()?),
            _ => (spec.clone(), 1),
        };
        let bytes = std::fs::read(&file)?;
        let t0 = Instant::now();
        let img = if bytes.starts_with(b"%PDF-") {
            foca_ocr::raster::pdf_page(&bytes, page - 1, foca_ocr::DEFAULT_DPI)?
        } else {
            foca_ocr::raster::decode_image(&bytes)?
        };
        let (text, conf) = rec.recognize_page(img, foca_ocr::DEFAULT_DPI, &|| false)?;
        let el = t0.elapsed().as_millis();
        let stem = Path::new(&file)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("page");
        let name = format!("{stem}_p{page}");
        std::fs::write(out.join(format!("{name}.txt")), &text)?;
        eprintln!("{name}: {el} ms, confidence {conf}%");
        ms.push(name, el);
    }
    std::fs::write(out.join("_run.json"), ms.to_json(&langs))?;
    Ok(())
}

/// Tiny JSON writer to keep the example free of extra dependencies.
mod serde_like {
    #[derive(Default)]
    pub struct Map(Vec<(String, u128)>);
    impl Map {
        pub fn push(&mut self, k: String, v: u128) {
            self.0.push((k, v));
        }
        pub fn to_json(&self, langs: &str) -> String {
            let body: Vec<String> = self
                .0
                .iter()
                .map(|(k, v)| format!("\"{k}\": {v}"))
                .collect();
            format!(
                "{{\"langs\": \"{langs}\", \"ms\": {{{}}}}}\n",
                body.join(", ")
            )
        }
    }
}
