//! Optional on-device OCR (disabled until language models are installed).
//!
//! Recognition runs in Rust: [`foca_ocr`] renders scanned PDF pages (300 dpi), raster images and
//! DOCX page images, deskews them and feeds Tesseract 5 (`tessdata_fast` models downloaded on
//! demand, see [`crate::services::ocr_models`]). No document leaves the device. The
//! [`OcrProvider`] trait stays as the seam for tests.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde_json::Value;

/// Maximum recognized text kept per document (matches the 64 KiB FTS5 indexing cap).
pub const MAX_OCR_TEXT_BYTES: usize = 64 * 1024;
/// Minimum existing text length (trimmed chars) above which a document is considered to already
/// have a text layer and OCR is skipped.
pub const MIN_EXISTING_TEXT_CHARS: usize = 40;

/// Metadata field keys that mark text recognised by OCR (read by the analysis).
pub const FIELD_ENGINE: &str = "ocr.engine";
pub const FIELD_CONFIDENCE: &str = "ocr.confidence";
pub const FIELD_PAGES: &str = "ocr.pages";
pub const FIELD_LANGS: &str = "ocr.langs";

/// Request passed to [`OcrProvider::recognize`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OcrRequest {
    pub name: String,
    pub mime: String,
    pub max_pages: u32,
}

/// Recognized text returned by [`OcrProvider::recognize`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OcrResult {
    pub text: String,
    pub pages: u32,
    pub engine: String,
    /// Mean word confidence, 0-100.
    pub confidence: u8,
    /// `+`-joined language codes.
    pub langs: String,
}

/// Cancellation and progress hooks for one recognition.
pub struct OcrControl<'a> {
    pub cancel: &'a dyn Fn() -> bool,
    /// `(pages done, pages planned)`.
    pub progress: &'a dyn Fn(u32, u32),
}

/// OCR implementation (built-in Tesseract; mockable in tests).
pub trait OcrProvider: Send + Sync {
    /// Whether recognition can run now (engine linked and models installed).
    fn ready(&self) -> bool {
        true
    }
    fn recognize(
        &self,
        req: &OcrRequest,
        bytes: &[u8],
        ctl: &OcrControl<'_>,
    ) -> Result<OcrResult, String>;
}

/// Effective `settings.ocr` configuration (`enabled: false` by default).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OcrSettings {
    pub enabled: bool,
    pub max_pages: u32,
    pub max_mb: u64,
}

impl Default for OcrSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            max_pages: 10,
            max_mb: 15,
        }
    }
}

impl OcrSettings {
    pub fn from_settings(settings: &Value) -> Self {
        let ocr = settings.get("ocr").unwrap_or(&Value::Null);
        let enabled = ocr.get("enabled").and_then(Value::as_bool).unwrap_or(false);
        let max_pages = ocr
            .get("max_pages")
            .and_then(Value::as_u64)
            .unwrap_or(10)
            .max(1);
        // Any page count and size from 1 up are honoured (the UI warns above its recommended
        // range); the recognized text itself stays capped at MAX_OCR_TEXT_BYTES.
        let max_pages = u32::try_from(max_pages).unwrap_or(u32::MAX);
        let max_mb = ocr
            .get("max_mb")
            .and_then(Value::as_u64)
            .unwrap_or(15)
            .max(1);
        Self {
            enabled,
            max_pages,
            max_mb,
        }
    }
}

/// Model directory inside the app data directory.
pub fn model_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("ocr").join("tessdata")
}

/// Built-in provider: Tesseract over the models in [`model_dir`]. One instance is kept loaded
/// and shared, so documents are recognised one at a time (each instance holds ~200 MB).
pub struct TesseractOcr {
    dir: PathBuf,
    loaded: Mutex<Option<foca_ocr::Recognizer>>,
}

impl TesseractOcr {
    pub fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            loaded: Mutex::new(None),
        }
    }
}

impl OcrProvider for TesseractOcr {
    fn ready(&self) -> bool {
        foca_ocr::engine_available() && !foca_ocr::models::installed(&self.dir).is_empty()
    }

    fn recognize(
        &self,
        req: &OcrRequest,
        bytes: &[u8],
        ctl: &OcrControl<'_>,
    ) -> Result<OcrResult, String> {
        let langs = foca_ocr::models::installed_langs(&self.dir);
        let mut slot = self.loaded.lock().unwrap_or_else(|p| p.into_inner());
        if slot.as_ref().is_none_or(|r| r.langs() != langs) {
            *slot = None;
            *slot = Some(foca_ocr::Recognizer::new(&self.dir, &langs).map_err(|e| e.to_string())?);
        }
        let Some(rec) = slot.as_mut() else {
            return Err(foca_ocr::OcrError::NoModels.to_string());
        };
        let mut progress = |done: usize, total: usize| (ctl.progress)(done as u32, total as u32);
        let r = rec
            .recognize_document(
                &req.name,
                bytes,
                req.max_pages as usize,
                ctl.cancel,
                &mut progress,
            )
            .map_err(|e| e.to_string())?;
        Ok(OcrResult {
            text: r.text,
            pages: r.pages,
            engine: r.engine,
            confidence: r.confidence,
            langs: r.langs,
        })
    }
}

/// Returns the OCR-eligible MIME type if `bytes` or `name` is a PDF, raster image or DOCX.
pub fn detect_ocr_mime(name: &str, bytes: &[u8]) -> Option<&'static str> {
    match foca_ocr::raster::source_of(name, bytes)? {
        foca_ocr::Source::Pdf => Some("application/pdf"),
        foca_ocr::Source::Docx => {
            Some("application/vnd.openxmlformats-officedocument.wordprocessingml.document")
        }
        foca_ocr::Source::Image => Some("image/*"),
    }
}

/// Truncates a UTF-8 string to at most `max_bytes` on a valid character boundary.
pub fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

/// Text recognised in one document plus where it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OcrOutcome {
    pub text: String,
    pub confidence: u8,
    pub pages: u32,
    pub engine: String,
    pub langs: String,
}

impl OcrOutcome {
    /// Records the OCR source in the document metadata: findings from this text say so.
    pub fn mark(&self, m: &mut foca_core::Metadata) {
        m.fields.insert(FIELD_ENGINE.into(), self.engine.clone());
        m.fields
            .insert(FIELD_CONFIDENCE.into(), self.confidence.to_string());
        m.fields.insert(FIELD_PAGES.into(), self.pages.to_string());
        m.fields.insert(FIELD_LANGS.into(), self.langs.clone());
    }
}

/// Callback hooks of an [`OcrJob`].
pub type CancelFn = Arc<dyn Fn() -> bool + Send + Sync>;
/// `(document name, pages done, pages planned)`.
pub type ProgressFn = Arc<dyn Fn(&str, u32, u32) + Send + Sync>;
/// Called once per document that looks like a scan while no model is installed.
pub type NeededFn = Arc<dyn Fn(&str) + Send + Sync>;

/// Settings, provider and hooks for OCR inside one import, scan or tool run.
#[derive(Clone)]
pub struct OcrJob {
    pub cfg: OcrSettings,
    pub provider: Option<Arc<dyn OcrProvider>>,
    pub cancel: CancelFn,
    pub progress: ProgressFn,
    pub needed: NeededFn,
}

impl OcrJob {
    /// A job without hooks (tests, one-off tools).
    pub fn plain(cfg: OcrSettings, provider: Option<Arc<dyn OcrProvider>>) -> Self {
        Self {
            cfg,
            provider,
            cancel: Arc::new(|| false),
            progress: Arc::new(|_, _, _| {}),
            needed: Arc::new(|_| {}),
        }
    }

    /// Runs OCR when the document qualifies; replaces `text` and marks `meta` on success.
    pub fn apply(
        &self,
        name: &str,
        bytes: &[u8],
        meta: &mut foca_core::Metadata,
        text: &mut Option<String>,
    ) {
        if let Some(o) = maybe_ocr(self, name, bytes, text.as_deref()) {
            o.mark(meta);
            *text = Some(o.text);
        }
    }
}

/// Runs on-device OCR when enabled and the document lacks an existing text layer.
///
/// Recognized text is never written to logs; the caller passes the returned text through
/// `foca_analysis::pii::sanitize` / `ProjectDb::set_analyzed` before storage or FTS5 indexing.
pub fn maybe_ocr(
    job: &OcrJob,
    name: &str,
    bytes: &[u8],
    existing_text: Option<&str>,
) -> Option<OcrOutcome> {
    let cfg = &job.cfg;
    let max_bytes = (cfg.max_mb as usize).saturating_mul(1024 * 1024);
    if bytes.is_empty() || bytes.len() > max_bytes {
        return None;
    }
    if existing_text.is_some_and(|t| t.trim().chars().count() >= MIN_EXISTING_TEXT_CHARS) {
        return None;
    }
    let mime = detect_ocr_mime(name, bytes)?;
    let prov = job.provider.as_deref();
    if !prov.is_some_and(OcrProvider::ready) {
        (job.needed)(name);
        return None;
    }
    if !cfg.enabled {
        return None;
    }
    let prov = prov?;
    let req = OcrRequest {
        name: name.to_string(),
        mime: mime.to_string(),
        max_pages: cfg.max_pages,
    };
    let progress = |done: u32, total: u32| (job.progress)(name, done, total);
    let ctl = OcrControl {
        cancel: &*job.cancel,
        progress: &progress,
    };
    match prov.recognize(&req, bytes, &ctl) {
        Ok(res) => {
            let trimmed = res.text.trim();
            if trimmed.is_empty() {
                return None;
            }
            let capped = truncate_utf8(trimmed, MAX_OCR_TEXT_BYTES);
            tracing::debug!(
                target: "foca::ocr",
                "OCR ({}) {}: {} стр., {} байт, {}%",
                res.engine,
                name,
                res.pages,
                capped.len(),
                res.confidence
            );
            Some(OcrOutcome {
                text: capped,
                confidence: res.confidence,
                pages: res.pages,
                engine: res.engine,
                langs: res.langs,
            })
        }
        Err(e) => {
            tracing::warn!(target: "foca::ocr", "OCR пропущен для {name}: {e}");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountOcr(AtomicUsize, bool);

    impl OcrProvider for CountOcr {
        fn ready(&self) -> bool {
            self.1
        }
        fn recognize(
            &self,
            req: &OcrRequest,
            _bytes: &[u8],
            ctl: &OcrControl<'_>,
        ) -> Result<OcrResult, String> {
            self.0.fetch_add(1, Ordering::SeqCst);
            (ctl.progress)(1, 1);
            Ok(OcrResult {
                text: format!("recognized from {} ({})", req.mime, req.max_pages),
                pages: 1,
                engine: "mock".into(),
                confidence: 87,
                langs: "ukr".into(),
            })
        }
    }

    #[test]
    fn disabled_by_default_and_gates_size_mime_and_existing_text() {
        let def = OcrSettings::from_settings(&serde_json::json!({}));
        assert!(!def.enabled);
        assert_eq!(def.max_pages, 10);
        assert_eq!(def.max_mb, 15);
        // values above the old 50-page / 50 MB caps are kept as typed
        let big = OcrSettings::from_settings(
            &serde_json::json!({ "ocr": { "max_pages": 400, "max_mb": 300 } }),
        );
        assert_eq!((big.max_pages, big.max_mb), (400, 300));

        let prov = Arc::new(CountOcr(AtomicUsize::new(0), true));
        let pdf = b"%PDF-1.4 scan bytes";

        // 1. Disabled by default -> never calls provider.
        let off = OcrJob::plain(def, Some(prov.clone()));
        assert_eq!(maybe_ocr(&off, "scan.pdf", pdf, None), None);
        assert_eq!(prov.0.load(Ordering::SeqCst), 0);

        // 2. Enabled, but existing text layer >= 40 chars -> skipped.
        let on = OcrJob::plain(
            OcrSettings {
                enabled: true,
                max_pages: 5,
                max_mb: 1,
            },
            Some(prov.clone()),
        );
        let long_text = "Достатньо довгий текстовий шар документа PDF, який не потребує OCR.";
        assert_eq!(maybe_ocr(&on, "scan.pdf", pdf, Some(long_text)), None);
        assert_eq!(prov.0.load(Ordering::SeqCst), 0);

        // 3. Enabled, non-image/non-PDF file -> skipped.
        assert_eq!(maybe_ocr(&on, "a.xlsx", b"PK\x03\x04", None), None);
        assert_eq!(prov.0.load(Ordering::SeqCst), 0);

        // 4. Enabled, scanned PDF without text -> invokes provider and marks metadata.
        let mut meta = foca_core::Metadata::default();
        let mut text = Some("   ".to_string());
        on.apply("scan.pdf", pdf, &mut meta, &mut text);
        assert_eq!(text.as_deref(), Some("recognized from application/pdf (5)"));
        assert_eq!(meta.fields[FIELD_CONFIDENCE], "87");
        assert_eq!(meta.fields[FIELD_ENGINE], "mock");
        assert_eq!(prov.0.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn missing_models_ask_for_a_download_instead_of_running() {
        let prov = Arc::new(CountOcr(AtomicUsize::new(0), false));
        let asked = Arc::new(Mutex::new(Vec::<String>::new()));
        let a2 = asked.clone();
        let mut job = OcrJob::plain(
            OcrSettings {
                enabled: true,
                ..OcrSettings::default()
            },
            Some(prov.clone()),
        );
        job.needed = Arc::new(move |n| a2.lock().unwrap().push(n.to_string()));
        assert_eq!(maybe_ocr(&job, "scan.pdf", b"%PDF-1.4", None), None);
        assert_eq!(prov.0.load(Ordering::SeqCst), 0);
        // a document with a text layer is not a scan: no prompt
        let text = "x".repeat(60);
        assert_eq!(maybe_ocr(&job, "b.pdf", b"%PDF-1.4", Some(&text)), None);
        assert_eq!(*asked.lock().unwrap(), vec!["scan.pdf".to_string()]);
    }

    #[test]
    fn truncate_utf8_respects_cyrillic_char_boundaries() {
        let s = "ІПНїєґ";
        let t = truncate_utf8(s, 5);
        assert_eq!(t, "ІП");
    }
}
