//! On-device OCR for FOCA-rs.
//!
//! - [`raster`]: PDF pages (hayro), raster images and DOCX page images to grayscale pixels.
//! - [`deskew`]: projection-profile skew estimate and rotation (no binarisation: it lowered
//!   entity recall in measurements).
//! - [`text`]: post-processing ("ґ" restore, hyphen joins, whitespace).
//! - [`models`]: the pinned catalog of downloadable Tesseract language models.
//! - [`Recognizer`]: Tesseract 5 (LSTM, `tessdata_fast`) over the pages above. Linked only with
//!   the `tesseract` feature on a supported target; otherwise [`engine_available`] is false.

use std::ops::ControlFlow;
use std::path::Path;

pub mod deskew;
pub mod models;
pub mod raster;
#[cfg(tesseract_linked)]
mod tess;
pub mod text;

pub use raster::Source;

/// Rendering resolution for PDF pages (300 dpi gave the best entity recall).
pub const DEFAULT_DPI: u32 = 300;

/// 8-bit grayscale image, row-major, `width * height` bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gray {
    pub width: u32,
    pub height: u32,
    pub data: Vec<u8>,
}

/// OCR failure.
#[derive(Debug, thiserror::Error)]
pub enum OcrError {
    #[error("OCR engine is not part of this build")]
    Unavailable,
    #[error("no OCR language model installed")]
    NoModels,
    #[error("unsupported document type")]
    Unsupported,
    #[error("cannot decode document: {0}")]
    Decode(String),
    #[error("image too large")]
    TooLarge,
    #[error("cancelled")]
    Cancelled,
    #[error("OCR engine error: {0}")]
    Engine(String),
}

/// Result of recognising one document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recognized {
    /// Post-processed text, pages separated by an empty line.
    pub text: String,
    /// Pages recognised.
    pub pages: u32,
    /// Pages the document has (may exceed `pages` because of the page limit).
    pub total_pages: u32,
    /// Mean word confidence (0-100), weighted by page text length.
    pub confidence: u8,
    /// `tesseract <version>`.
    pub engine: String,
    /// `+`-joined language codes used.
    pub langs: String,
}

/// Whether the Tesseract engine is linked into this build.
pub fn engine_available() -> bool {
    cfg!(tesseract_linked)
}

/// Engine name with version, `None` without the engine.
pub fn engine_version() -> Option<String> {
    #[cfg(tesseract_linked)]
    {
        Some(format!("tesseract {}", tess::version()))
    }
    #[cfg(not(tesseract_linked))]
    {
        None
    }
}

/// A loaded Tesseract instance bound to one model directory and language set.
pub struct Recognizer {
    langs: String,
    #[cfg(tesseract_linked)]
    tess: tess::Tesseract,
}

impl Recognizer {
    /// Loads the given `+`-joined languages from `datapath` (`<lang>.traineddata` files).
    pub fn new(datapath: &Path, langs: &str) -> Result<Self, OcrError> {
        if langs.is_empty() {
            return Err(OcrError::NoModels);
        }
        #[cfg(tesseract_linked)]
        {
            Ok(Self {
                langs: langs.to_string(),
                tess: tess::Tesseract::new(datapath, langs)?,
            })
        }
        #[cfg(not(tesseract_linked))]
        {
            let _ = datapath;
            Err(OcrError::Unavailable)
        }
    }

    /// Language set this instance was loaded with.
    pub fn langs(&self) -> &str {
        &self.langs
    }

    /// Recognises one page image (deskewed first) and returns post-processed text and the mean
    /// confidence.
    pub fn recognize_page(
        &mut self,
        img: Gray,
        ppi: u32,
        cancel: &dyn Fn() -> bool,
    ) -> Result<(String, u8), OcrError> {
        let expected = (img.width as usize).checked_mul(img.height as usize);
        if img.width == 0 || img.height == 0 || expected != Some(img.data.len()) {
            return Err(OcrError::Decode(format!(
                "invalid grayscale buffer: {}x{} != {} bytes",
                img.width,
                img.height,
                img.data.len()
            )));
        }
        let (img, _) = deskew::deskew(img);
        #[cfg(tesseract_linked)]
        {
            let (raw, conf) = self.tess.recognize(&img, ppi, cancel)?;
            Ok((text::postprocess(&raw), conf))
        }
        #[cfg(not(tesseract_linked))]
        {
            let _ = (img, ppi, cancel);
            Err(OcrError::Unavailable)
        }
    }

    /// Recognises up to `max_pages` pages of a document. `progress(done, total)` runs after each
    /// page; `cancel` stops between pages and inside Tesseract.
    pub fn recognize_document(
        &mut self,
        name: &str,
        bytes: &[u8],
        max_pages: usize,
        cancel: &dyn Fn() -> bool,
        progress: &mut dyn FnMut(usize, usize),
    ) -> Result<Recognized, OcrError> {
        let src = raster::source_of(name, bytes).ok_or(OcrError::Unsupported)?;
        let mut parts: Vec<(String, u8)> = Vec::new();
        let mut failure = None;
        let mut on_page = |i: usize, total: usize, img: Gray| {
            if cancel() {
                failure = Some(OcrError::Cancelled);
                return ControlFlow::Break(());
            }
            // Images carry no reliable resolution; Tesseract estimates it from glyph sizes.
            let ppi = if src == Source::Pdf { DEFAULT_DPI } else { 0 };
            match self.recognize_page(img, ppi, cancel) {
                Ok(p) => parts.push(p),
                Err(e) => {
                    failure = Some(e);
                    return ControlFlow::Break(());
                }
            }
            progress(i + 1, total.min(max_pages));
            ControlFlow::Continue(())
        };
        let total = raster::for_each_page(src, bytes, max_pages, DEFAULT_DPI, &mut on_page)?;
        if let Some(e) = failure {
            return Err(e);
        }
        let weight: u64 = parts.iter().map(|(t, _)| t.len() as u64).sum();
        let confidence = parts
            .iter()
            .map(|(t, c)| t.len() as u64 * u64::from(*c))
            .sum::<u64>()
            .checked_div(weight)
            .unwrap_or(0) as u8;
        let text = parts
            .iter()
            .map(|(t, _)| t.as_str())
            .filter(|t| !t.is_empty())
            .collect::<Vec<_>>()
            .join("\n\n");
        Ok(Recognized {
            text,
            pages: parts.len() as u32,
            total_pages: total as u32,
            confidence,
            engine: engine_version().unwrap_or_default(),
            langs: self.langs.clone(),
        })
    }
}
