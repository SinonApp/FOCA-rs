//! Catalog of the Tesseract language models the app can download.
//!
//! Files are `tessdata_fast` models (Apache-2.0, tag 4.1.0) republished unchanged as assets of
//! the `ocr-models-v1` GitHub release, next to a `SHA256SUMS` manifest and its Ed25519 signature
//! (`SHA256SUMS.sig`, message = [`SIG_DOMAIN`] + manifest bytes). The app checks the signature
//! and the SHA-256 pinned here when it installs a model, and [`installed`] checks the SHA-256 of
//! the file again before a model is used.

use std::path::{Path, PathBuf};

/// One downloadable language model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Model {
    /// Tesseract language code (`ukr`).
    pub lang: &'static str,
    /// Asset and on-disk file name.
    pub file: &'static str,
    /// Exact size in bytes.
    pub bytes: u64,
    /// Lower-case hex SHA-256 of the file.
    pub sha256: &'static str,
}

/// Release tag holding the models.
pub const RELEASE_TAG: &str = "ocr-models-v1";
/// Download base of the release assets.
pub const RELEASE_BASE: &str =
    "https://github.com/SinonApp/FOCA-rs/releases/download/ocr-models-v1";
/// Manifest asset name (`<sha256>  <file>` lines).
pub const MANIFEST: &str = "SHA256SUMS";
/// Detached Ed25519 signature of the manifest (64 raw bytes, hex encoded).
pub const MANIFEST_SIG: &str = "SHA256SUMS.sig";
/// Domain separation prefix of the signed message.
pub const SIG_DOMAIN: &[u8] = b"FOCA-rs OCR models v1\n";

/// Models in recognition priority order (the first installed one leads the language set).
pub const MODELS: &[Model] = &[
    Model {
        lang: "ukr",
        file: "ukr.traineddata",
        bytes: 3_825_102,
        sha256: "d59e53e2bded32f4445f124b4b00240fcac7e8044c003ab822ccb94f0b3db59b",
    },
    Model {
        lang: "rus",
        file: "rus.traineddata",
        bytes: 3_861_738,
        sha256: "e16e5e036cce1d9ec2b00063cf8b54472625b9e14d893a169e2b0dedeb4df225",
    },
    Model {
        lang: "eng",
        file: "eng.traineddata",
        bytes: 4_113_088,
        sha256: "7d4322bd2a7749724879683fc3912cb542f19906c83bcc1a52132556427170b2",
    },
];

/// Looks a model up by language code.
pub fn find(lang: &str) -> Option<&'static Model> {
    MODELS.iter().find(|m| m.lang == lang)
}

/// Path of a model inside a model directory.
pub fn path_in(dir: &Path, m: &Model) -> PathBuf {
    dir.join(m.file)
}

/// Models present in `dir` with the expected size and SHA-256. A file changed after install
/// (corrupted, replaced) is never handed to Tesseract.
pub fn installed(dir: &Path) -> Vec<&'static Model> {
    MODELS.iter().filter(|m| usable(dir, m)).collect()
}

/// Whether the file of `m` in `dir` has the pinned size and SHA-256. The hash of a file is
/// computed once per size and modification time, so status checks do not reread megabytes.
fn usable(dir: &Path, m: &Model) -> bool {
    use std::collections::HashMap;
    use std::sync::Mutex;
    use std::time::SystemTime;
    type Seen = HashMap<PathBuf, (Option<SystemTime>, bool)>;
    static SEEN: Mutex<Option<Seen>> = Mutex::new(None);
    let path = path_in(dir, m);
    let Ok(md) = std::fs::metadata(&path) else {
        return false;
    };
    if !md.is_file() || md.len() != m.bytes {
        return false;
    }
    let mtime = md.modified().ok();
    let mut g = SEEN.lock().unwrap_or_else(|e| e.into_inner());
    let seen = g.get_or_insert_with(HashMap::new);
    if let Some((t, ok)) = seen.get(&path) {
        if *t == mtime && mtime.is_some() {
            return *ok;
        }
    }
    let ok = file_sha256(&path).is_some_and(|h| h == m.sha256);
    seen.insert(path, (mtime, ok));
    ok
}

/// Lower-case hex SHA-256 of a file, read in chunks.
fn file_sha256(path: &Path) -> Option<String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let mut f = std::fs::File::open(path).ok()?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Some(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// `+`-joined language set of the installed models (`ukr+rus+eng`), empty when none.
pub fn installed_langs(dir: &Path) -> String {
    installed(dir)
        .iter()
        .map(|m| m.lang)
        .collect::<Vec<_>>()
        .join("+")
}

/// SHA-256 listed for `file` in a `SHA256SUMS` manifest.
pub fn manifest_hash<'a>(manifest: &'a str, file: &str) -> Option<&'a str> {
    manifest.lines().find_map(|l| {
        let (hash, name) = l.split_once(char::is_whitespace)?;
        (name.trim().trim_start_matches('*') == file).then_some(hash.trim())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_is_used_only_with_the_pinned_hash() {
        let dir = tempfile::tempdir().unwrap();
        let m = Model {
            lang: "tst",
            file: "tst.traineddata",
            bytes: 5,
            // SHA-256 of "hello"
            sha256: "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
        };
        assert!(!usable(dir.path(), &m), "no file");
        std::fs::write(path_in(dir.path(), &m), b"hellp").unwrap();
        assert!(!usable(dir.path(), &m), "same size, other content");
        let other = tempfile::tempdir().unwrap();
        std::fs::write(path_in(other.path(), &m), b"hello").unwrap();
        assert!(usable(other.path(), &m));
        assert!(installed(dir.path()).is_empty());
    }

    #[test]
    fn catalog_and_manifest_lookup() {
        assert_eq!(find("rus").unwrap().file, "rus.traineddata");
        assert!(find("deu").is_none());
        let m = "abc  ukr.traineddata\ndef *eng.traineddata\n";
        assert_eq!(manifest_hash(m, "ukr.traineddata"), Some("abc"));
        assert_eq!(manifest_hash(m, "eng.traineddata"), Some("def"));
        assert_eq!(manifest_hash(m, "rus.traineddata"), None);
        for m in MODELS {
            assert_eq!(m.sha256.len(), 64);
            assert!(m
                .sha256
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
        }
    }

    #[test]
    fn installed_needs_exact_size_and_hash() {
        let dir = std::env::temp_dir().join(format!("foca-ocr-models-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("eng.traineddata"), vec![0u8; 4_113_088]).unwrap();
        std::fs::write(dir.join("ukr.traineddata"), b"short").unwrap();
        assert_eq!(installed_langs(&dir), "", "right size, wrong content");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
