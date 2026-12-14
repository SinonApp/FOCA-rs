//! Optional on-device ONNX NER model pack (`tract-onnx`): verification, installation, and status.
//!
//! Files are verified against pinned SHA-256 hashes and exact byte sizes from
//! [`foca_analysis::identity::textpeople::onnx_ner::FILES`] and written atomically via `.part`
//! rename so a half-written model is never loaded.

use std::path::Path;

use foca_analysis::textpeople::onnx_ner::{self, NerFile};
use serde_json::{json, Value};

/// Why a NER model file was rejected or could not be installed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NerModelError {
    HashMismatch(&'static str),
    Io(String),
}

impl NerModelError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::HashMismatch(_) => "hash_mismatch",
            Self::Io(_) => "io",
        }
    }
}

impl std::fmt::Display for NerModelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HashMismatch(name) => write!(f, "SHA-256 mismatch for {name}"),
            Self::Io(e) => write!(f, "NER model I/O error: {e}"),
        }
    }
}

/// Verifies downloaded bytes against the pinned SHA-256 and exact length, then atomically writes.
pub fn install_file(dir: &Path, file: &NerFile, bytes: &[u8]) -> Result<(), NerModelError> {
    if bytes.len() as u64 != file.bytes
        || crate::util::hex(&crate::util::sha256(bytes)) != file.sha256
    {
        return Err(NerModelError::HashMismatch(file.local_name));
    }
    std::fs::create_dir_all(dir).map_err(|e| NerModelError::Io(e.to_string()))?;
    let dst = dir.join(file.local_name);
    let tmp = dst.with_extension("part");
    std::fs::write(&tmp, bytes).map_err(|e| NerModelError::Io(e.to_string()))?;
    std::fs::rename(&tmp, &dst).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        NerModelError::Io(e.to_string())
    })
}

/// Removes all installed ONNX NER files (missing files are ignored).
pub fn remove_all(dir: &Path) -> Result<(), NerModelError> {
    for f in onnx_ner::FILES {
        match std::fs::remove_file(dir.join(f.local_name)) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(NerModelError::Io(e.to_string())),
        }
    }
    Ok(())
}

/// `ner_status` payload.
pub fn status_json(dir: &Path, enabled: bool) -> Value {
    let installed = onnx_ner::is_installed(dir);
    let active = enabled && installed && onnx_ner::is_active();
    json!({
        "engine": "tract-onnx",
        "model_id": onnx_ner::MODEL_ID,
        "bytes": onnx_ner::TOTAL_BYTES,
        "installed": installed,
        "enabled": enabled && installed,
        "active": active,
        "ready": installed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_verifies_sha256_and_size_and_removes_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let bytes = b"dummy onnx payload".to_vec();
        let sha: &'static str =
            Box::leak(crate::util::hex(&crate::util::sha256(&bytes)).into_boxed_str());
        let file = NerFile {
            local_name: "test.onnx",
            remote_path: "test.onnx",
            bytes: bytes.len() as u64,
            sha256: sha,
        };
        assert_eq!(
            install_file(dir.path(), &file, b"tampered"),
            Err(NerModelError::HashMismatch("test.onnx"))
        );
        assert!(!dir.path().join("test.onnx").exists());
        install_file(dir.path(), &file, &bytes).unwrap();
        assert_eq!(std::fs::read(dir.path().join("test.onnx")).unwrap(), bytes);
    }

    #[test]
    fn status_reports_not_installed_on_empty_dir() {
        let dir = tempfile::tempdir().unwrap();
        let st = status_json(dir.path(), false);
        assert_eq!(st["engine"], "tract-onnx");
        assert_eq!(st["installed"], false);
        assert_eq!(st["ready"], false);
        assert_eq!(st["enabled"], false);
        assert_eq!(st["bytes"], onnx_ner::TOTAL_BYTES);
    }
}
