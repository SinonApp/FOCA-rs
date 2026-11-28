//! OCR language models on demand: verification and installation.
//!
//! A download is accepted only when (1) the `SHA256SUMS` manifest carries a valid Ed25519
//! signature by the release key over `foca_ocr::models::SIG_DOMAIN` + manifest, (2) the
//! manifest lists the SHA-256 pinned in [`foca_ocr::models::MODELS`] for the file, and (3) the
//! downloaded bytes hash to that value. Files are written next to the target and renamed, so a
//! half-written model is never loaded.

use std::path::Path;

use foca_ocr::models::{self, Model};
use serde_json::{json, Value};

/// Why a model was rejected or not installed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModelError {
    UnknownLang,
    BadSignature,
    PinMismatch,
    HashMismatch,
    Io(String),
}

impl ModelError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::UnknownLang => "bad_args",
            Self::BadSignature => "bad_signature",
            Self::PinMismatch => "pin_mismatch",
            Self::HashMismatch => "hash_mismatch",
            Self::Io(_) => "io",
        }
    }
}

impl std::fmt::Display for ModelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownLang => write!(f, "Неизвестный язык OCR"),
            Self::BadSignature => write!(f, "Подпись списка моделей OCR не прошла проверку"),
            Self::PinMismatch => {
                write!(f, "Хеш модели OCR не совпадает с закреплённым в приложении")
            }
            Self::HashMismatch => write!(f, "Скачанная модель OCR повреждена (SHA-256)"),
            Self::Io(e) => write!(f, "Запись модели OCR: {e}"),
        }
    }
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

/// Checks the manifest signature (hex-encoded 64-byte Ed25519 signature).
pub fn verify_manifest(manifest: &str, sig_hex: &str, pubkey: &[u8; 32]) -> Result<(), ModelError> {
    let sig = hex_decode(sig_hex).ok_or(ModelError::BadSignature)?;
    let mut msg = models::SIG_DOMAIN.to_vec();
    msg.extend_from_slice(manifest.as_bytes());
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, pubkey)
        .verify(&msg, &sig)
        .map_err(|_| ModelError::BadSignature)
}

/// Verifies a downloaded model against a verified manifest and the pinned hash, then installs it.
pub fn install(dir: &Path, model: &Model, manifest: &str, bytes: &[u8]) -> Result<(), ModelError> {
    if models::manifest_hash(manifest, model.file) != Some(model.sha256) {
        return Err(ModelError::PinMismatch);
    }
    if crate::util::hex(&crate::util::sha256(bytes)) != model.sha256
        || bytes.len() as u64 != model.bytes
    {
        return Err(ModelError::HashMismatch);
    }
    std::fs::create_dir_all(dir).map_err(|e| ModelError::Io(e.to_string()))?;
    let dst = models::path_in(dir, model);
    let tmp = dst.with_extension("part");
    std::fs::write(&tmp, bytes).map_err(|e| ModelError::Io(e.to_string()))?;
    std::fs::rename(&tmp, &dst).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        ModelError::Io(e.to_string())
    })
}

/// Removes an installed model (missing is fine).
pub fn remove(dir: &Path, model: &Model) -> Result<(), ModelError> {
    match std::fs::remove_file(models::path_in(dir, model)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(ModelError::Io(e.to_string())),
    }
}

/// `ocr_status` payload.
pub fn status_json(dir: &Path, enabled: bool) -> Value {
    let installed = models::installed(dir);
    let langs: Vec<Value> = models::MODELS
        .iter()
        .map(|m| {
            json!({
                "lang": m.lang,
                "file": m.file,
                "bytes": m.bytes,
                "sha256": m.sha256,
                "installed": installed.iter().any(|i| i.lang == m.lang),
            })
        })
        .collect();
    json!({
        "engine_available": foca_ocr::engine_available(),
        "engine": foca_ocr::engine_version(),
        "enabled": enabled,
        "ready": foca_ocr::engine_available() && !installed.is_empty(),
        "installed_langs": models::installed_langs(dir),
        "langs": langs,
        "release": models::RELEASE_TAG,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    fn key() -> (Ed25519KeyPair, [u8; 32]) {
        let kp = Ed25519KeyPair::from_seed_unchecked(&[7u8; 32]).unwrap();
        let mut pk = [0u8; 32];
        pk.copy_from_slice(kp.public_key().as_ref());
        (kp, pk)
    }

    fn sign(kp: &Ed25519KeyPair, manifest: &str) -> String {
        let mut msg = models::SIG_DOMAIN.to_vec();
        msg.extend_from_slice(manifest.as_bytes());
        crate::util::hex(kp.sign(&msg).as_ref())
    }

    #[test]
    fn manifest_signature_uses_the_ocr_domain() {
        let (kp, pk) = key();
        let manifest = "aa  ukr.traineddata\n";
        let sig = sign(&kp, manifest);
        assert_eq!(verify_manifest(manifest, &sig, &pk), Ok(()));
        // tampered manifest, garbage, and a signature over the bare manifest all fail
        assert_eq!(
            verify_manifest("bb  ukr.traineddata\n", &sig, &pk),
            Err(ModelError::BadSignature)
        );
        assert_eq!(
            verify_manifest(manifest, "zz", &pk),
            Err(ModelError::BadSignature)
        );
        let bare = crate::util::hex(kp.sign(manifest.as_bytes()).as_ref());
        assert_eq!(
            verify_manifest(manifest, &bare, &pk),
            Err(ModelError::BadSignature)
        );
    }

    /// The published `ocr-models-v1` manifest (built from the pinned hashes) and its signature
    /// by the release key (Ed25519 is deterministic, so the value is fixed).
    #[test]
    fn official_manifest_signature_verifies() {
        let manifest: String = models::MODELS
            .iter()
            .map(|m| format!("{}  {}\n", m.sha256, m.file))
            .collect();
        let sig = "e9c9cc20c347ea2a71ea19b49ef29200a9545f36ac6d4815a2df038a71919a80\
                   63da6f775e718328f978141939ce70d43fa3ca4f6d1778df12ef03ae8633c701";
        let pk = crate::services::sigbundle::official_pubkey_bytes();
        assert_eq!(verify_manifest(&manifest, sig, &pk), Ok(()));
        for m in models::MODELS {
            assert_eq!(models::manifest_hash(&manifest, m.file), Some(m.sha256));
        }
    }

    #[test]
    fn install_checks_pin_and_hash() {
        let dir = tempfile::tempdir().unwrap();
        let bytes = b"model bytes".to_vec();
        let sha: &'static str =
            Box::leak(crate::util::hex(&crate::util::sha256(&bytes)).into_boxed_str());
        let model = Model {
            lang: "tst",
            file: "tst.traineddata",
            bytes: bytes.len() as u64,
            sha256: sha,
        };
        let good = format!("{sha}  tst.traineddata\n");
        // manifest lists another hash than the one pinned in code
        let other = format!("{}  tst.traineddata\n", "0".repeat(64));
        assert_eq!(
            install(dir.path(), &model, &other, &bytes),
            Err(ModelError::PinMismatch)
        );
        assert_eq!(
            install(dir.path(), &model, &good, b"tampered"),
            Err(ModelError::HashMismatch)
        );
        assert!(!dir.path().join("tst.traineddata").exists());
        install(dir.path(), &model, &good, &bytes).unwrap();
        assert_eq!(
            std::fs::read(dir.path().join("tst.traineddata")).unwrap(),
            bytes
        );
        remove(dir.path(), &model).unwrap();
        remove(dir.path(), &model).unwrap();
        assert!(!dir.path().join("tst.traineddata").exists());
    }

    #[test]
    fn status_lists_catalog_with_sizes() {
        let dir = tempfile::tempdir().unwrap();
        let st = status_json(dir.path(), false);
        assert_eq!(st["langs"].as_array().unwrap().len(), models::MODELS.len());
        assert_eq!(st["langs"][0]["lang"], "ukr");
        assert_eq!(st["langs"][0]["installed"], false);
        assert_eq!(st["ready"], false);
        assert_eq!(st["installed_langs"], "");
    }
}
