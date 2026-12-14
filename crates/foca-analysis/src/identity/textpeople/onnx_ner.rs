//! Optional on-device ONNX NER engine (`tract-onnx`, pure Rust, zero C++ dependencies).
//!
//! Model: `Davlan/distilbert-base-multilingual-cased-ner-hrl` (INT8 quantized ONNX, 135.1 MB)
//! downloaded on demand by the user in Settings into `<data_dir>/models/ner-distilbert-int8/`.
//!
//! Architecture:
//! * Pure-Rust WordPiece tokenizer over `vocab.txt` (zero external tokenizer C deps).
//! * Used strictly as a **Hybrid enhancer for Latin-script lines** (`en`/`de`/`fr`/`es`/`it`/`pl`):
//!   Cyrillic lines continue using our deterministic Variant 1 Slavic engine (`100% F1`).
//! * When the model is not installed or disabled in Settings, every call is a zero-cost no-op.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, RwLock};

use tract_onnx::prelude::*;

/// Pinned file descriptor for the downloadable ONNX NER model pack.
#[derive(Debug, Clone, Copy)]
pub struct NerFile {
    pub local_name: &'static str,
    pub remote_path: &'static str,
    pub bytes: u64,
    pub sha256: &'static str,
}

pub const MODEL_ID: &str = "distilbert-multi-ner-int8";
pub const MODEL_DIR_NAME: &str = "ner-distilbert-int8";
pub const DEFAULT_BASE_URL: &str =
    "https://huggingface.co/Xenova/distilbert-base-multilingual-cased-ner-hrl/resolve/main";

pub const MODEL_FILE: NerFile = NerFile {
    local_name: "model_int8.onnx",
    remote_path: "onnx/model_int8.onnx",
    bytes: 135_115_720,
    sha256: "92977e4b2335a2ee2fb95225e32fd0743a608091856b245c27d9001772023b06",
};

pub const VOCAB_FILE: NerFile = NerFile {
    local_name: "vocab.txt",
    remote_path: "vocab.txt",
    bytes: 995_526,
    sha256: "fe0fda7c425b48c516fc8f160d594c8022a0808447475c1a7c6d6479763f310c",
};

pub const FILES: &[NerFile] = &[VOCAB_FILE, MODEL_FILE];

/// Total size of the downloadable ONNX NER pack in bytes (~136.1 MB).
pub const TOTAL_BYTES: u64 = MODEL_FILE.bytes + VOCAB_FILE.bytes;

/// DistilBERT NER label IDs (`Davlan/distilbert-base-multilingual-cased-ner-hrl`).
const LABEL_B_PER: usize = 3;
const LABEL_I_PER: usize = 4;
const FIXED_SEQ_LEN: usize = 128;

/// Returns `true` when both `model_int8.onnx` and `vocab.txt` exist in `dir`.
pub fn is_installed(dir: &Path) -> bool {
    FILES.iter().all(|f| {
        std::fs::metadata(dir.join(f.local_name))
            .map(|m| m.len() == f.bytes)
            .unwrap_or(false)
    })
}

/// Pure-Rust cased WordPiece tokenizer compatible with `bert-base-multilingual-cased` / `distilbert`.
pub struct WordPiece {
    vocab: HashMap<String, i64>,
    cls_id: i64,
    sep_id: i64,
    unk_id: i64,
}

impl WordPiece {
    pub fn from_file(path: &Path) -> Result<Self, String> {
        let raw = std::fs::read_to_string(path).map_err(|e| format!("read vocab: {e}"))?;
        Ok(Self::from_vocab_str(&raw))
    }

    pub fn from_vocab_str(raw: &str) -> Self {
        let mut vocab = HashMap::with_capacity(120_000);
        for (idx, line) in raw.lines().enumerate() {
            let tok = line.trim_end_matches('\r');
            if !tok.is_empty() {
                vocab.insert(tok.to_string(), idx as i64);
            }
        }
        let cls_id = *vocab.get("[CLS]").unwrap_or(&101);
        let sep_id = *vocab.get("[SEP]").unwrap_or(&102);
        let unk_id = *vocab.get("[UNK]").unwrap_or(&100);
        Self {
            vocab,
            cls_id,
            sep_id,
            unk_id,
        }
    }

    /// Encodes `text` into `(input_ids, attention_mask, byte_offsets)` with `[CLS]` / `[SEP]`.
    pub fn encode(&self, text: &str) -> (Vec<i64>, Vec<i64>, Vec<(usize, usize)>) {
        let mut ids = Vec::with_capacity(64);
        let mut offsets = Vec::with_capacity(64);
        ids.push(self.cls_id);
        offsets.push((0, 0));

        for (ws, we) in basic_split(text) {
            if ids.len() >= FIXED_SEQ_LEN - 1 {
                break;
            }
            let word = &text[ws..we];
            if word.chars().count() > 100 {
                ids.push(self.unk_id);
                offsets.push((ws, we));
                continue;
            }
            let mut sub_ids: Vec<(i64, usize, usize)> = Vec::new();
            let mut start = 0usize;
            let mut is_bad = false;
            while start < word.len() {
                let mut end = word.len();
                let mut found: Option<i64> = None;
                while start < end {
                    let piece = &word[start..end];
                    let key = if start == 0 {
                        piece.to_string()
                    } else {
                        format!("##{piece}")
                    };
                    if let Some(&id) = self.vocab.get(&key) {
                        found = Some(id);
                        break;
                    }
                    // Step back one UTF-8 character.
                    let prev_char_len = piece.chars().next_back().map(char::len_utf8).unwrap_or(1);
                    end -= prev_char_len;
                }
                if let Some(id) = found {
                    sub_ids.push((id, ws + start, ws + end));
                    start = end;
                } else {
                    is_bad = true;
                    break;
                }
            }
            if is_bad {
                ids.push(self.unk_id);
                offsets.push((ws, we));
            } else {
                for (id, s, e) in sub_ids {
                    if ids.len() >= FIXED_SEQ_LEN - 1 {
                        break;
                    }
                    ids.push(id);
                    offsets.push((s, e));
                }
            }
        }

        ids.push(self.sep_id);
        offsets.push((0, 0));
        let mask = vec![1i64; ids.len()];
        (ids, mask, offsets)
    }
}

/// Basic BERT pre-tokenization: splits on whitespace and isolates ASCII/Unicode punctuation.
fn basic_split(text: &str) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let mut start: Option<usize> = None;
    for (i, c) in text.char_indices() {
        if c.is_whitespace() {
            if let Some(s) = start.take() {
                spans.push((s, i));
            }
        } else if is_bert_punct(c) {
            if let Some(s) = start.take() {
                spans.push((s, i));
            }
            spans.push((i, i + c.len_utf8()));
        } else if start.is_none() {
            start = Some(i);
        }
    }
    if let Some(s) = start {
        spans.push((s, text.len()));
    }
    spans
}

fn is_bert_punct(c: char) -> bool {
    let cp = c as u32;
    (33..=47).contains(&cp)
        || (58..=64).contains(&cp)
        || (91..=96).contains(&cp)
        || (123..=126).contains(&cp)
        || matches!(c, '—' | '–' | '«' | '»' | '“' | '”' | '’' | '•')
}

type RunnableNerModel = Arc<TypedSimplePlan>;

/// Model data resolver that refuses every ONNX `external_data` reference.
///
/// The pinned NER model is a single self-contained file, so a tensor that points at an
/// external `location` can only come from a tampered or foreign file. Refusing it here keeps
/// model loading from reading any path on disk besides the verified model itself, on top of
/// the upstream check that keeps `location` inside the model directory.
struct NoExternalData;

impl tract_onnx::data_resolver::ModelDataResolver for NoExternalData {
    fn read_bytes_from_path(
        &self,
        _buf: &mut Vec<u8>,
        p: &Path,
        _offset: usize,
        _length: Option<usize>,
    ) -> TractResult<()> {
        Err(TractError::msg(format!(
            "external tensor data is not allowed (path {p:?})"
        )))
    }

    fn read_external(
        &self,
        _buf: &mut Vec<u8>,
        _model_dir: &str,
        location: &str,
        _offset: usize,
        _length: Option<usize>,
    ) -> TractResult<()> {
        Err(TractError::msg(format!(
            "external tensor data is not allowed (location {location:?})"
        )))
    }
}

/// ONNX front end used for the NER model: upstream defaults with external data disabled.
fn ner_onnx() -> tract_onnx::Onnx {
    let mut onnx = tract_onnx::onnx();
    onnx.provider = Arc::new(NoExternalData);
    onnx
}

/// Loaded `tract-onnx` DistilBERT NER session.
pub struct OnnxNerEngine {
    tokenizer: WordPiece,
    model: RunnableNerModel,
    dir: PathBuf,
}

fn verify_file_sha256(path: &Path, expected: &str) -> Result<(), String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let mut f = std::fs::File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| format!("read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let got: String = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    if !got.eq_ignore_ascii_case(expected) {
        return Err(format!(
            "sha256 mismatch for {}: expected {expected}, got {got}",
            path.display()
        ));
    }
    Ok(())
}

impl OnnxNerEngine {
    pub fn load(dir: &Path) -> Result<Self, String> {
        let vocab_path = dir.join(VOCAB_FILE.local_name);
        let model_path = dir.join(MODEL_FILE.local_name);
        verify_file_sha256(&vocab_path, VOCAB_FILE.sha256)?;
        verify_file_sha256(&model_path, MODEL_FILE.sha256)?;
        let tokenizer = WordPiece::from_file(&vocab_path)?;
        let raw = ner_onnx()
            .model_for_path(&model_path)
            .map_err(|e| format!("load onnx: {e}"))?;
        let subs = HashMap::from([
            (raw.symbols.sym("batch_size"), TDim::from(1)),
            (
                raw.symbols.sym("sequence_length"),
                TDim::from(FIXED_SEQ_LEN as i64),
            ),
        ]);
        let model = raw
            .into_typed()
            .map_err(|e| format!("type onnx: {e:?}"))?
            .set_symbols(&subs)
            .map_err(|e| format!("bind onnx symbols: {e:?}"))?
            .into_optimized()
            .map_err(|e| format!("optimize onnx: {e:?}"))?
            .into_runnable()
            .map_err(|e| format!("prepare onnx runnable: {e:?}"))?;
        Ok(Self {
            tokenizer,
            model,
            dir: dir.to_path_buf(),
        })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Extracts `(normalized_name, byte_start, byte_end)` for `PER` spans in one text chunk.
    pub fn extract_people(&self, text: &str) -> Vec<(String, usize, usize)> {
        self.extract_people_checked(text).unwrap_or_default()
    }

    /// Returns `None` on inference failure so callers can fall back to rule-based extraction.
    pub fn extract_people_checked(&self, text: &str) -> Option<Vec<(String, usize, usize)>> {
        if text.trim().is_empty() {
            return Some(Vec::new());
        }
        let (mut ids, mut mask, mut offsets) = self.tokenizer.encode(text);
        if ids.len() <= 2 {
            return Some(Vec::new());
        }
        ids.resize(FIXED_SEQ_LEN, 0);
        mask.resize(FIXED_SEQ_LEN, 0);
        offsets.resize(FIXED_SEQ_LEN, (0, 0));
        let seq_len = FIXED_SEQ_LEN;
        let ids_t = tract_ndarray::Array2::from_shape_vec((1, seq_len), ids).ok()?;
        let mask_t = tract_ndarray::Array2::from_shape_vec((1, seq_len), mask).ok()?;
        let outputs = match self.model.run(tvec!(
            Tensor::from(ids_t).into(),
            Tensor::from(mask_t).into()
        )) {
            Ok(o) => o,
            Err(e) => {
                #[cfg(test)]
                eprintln!("tract-onnx run error: {e:?}");
                let _ = e;
                return None;
            }
        };
        let first = outputs.first()?;
        let logits = first.to_plain_array_view::<f32>().ok()?;
        let shape = logits.shape();
        if shape.len() != 3 || shape[1] != seq_len || shape[2] < 5 {
            return None;
        }
        let num_labels = shape[2];

        let mut out: Vec<(String, usize, usize)> = Vec::new();
        let mut cur: Option<(usize, usize)> = None;
        for (i, &(s, e)) in offsets.iter().enumerate() {
            if s == 0 && e == 0 {
                continue;
            }
            let mut best_lbl = 0usize;
            let mut best_val = f32::NEG_INFINITY;
            for l in 0..num_labels {
                let v = logits[[0, i, l]];
                if v > best_val {
                    best_val = v;
                    best_lbl = l;
                }
            }
            match best_lbl {
                LABEL_B_PER => {
                    if let Some((cs, ce)) = cur {
                        if s == ce {
                            cur = Some((cs, e));
                        } else {
                            push_span(text, cs, ce, &mut out);
                            cur = Some((s, e));
                        }
                    } else {
                        cur = Some((s, e));
                    }
                }
                LABEL_I_PER => {
                    if let Some((cs, _)) = cur {
                        cur = Some((cs, e));
                    } else {
                        cur = Some((s, e));
                    }
                }
                _ => {
                    if let Some((cs, ce)) = cur.take() {
                        push_span(text, cs, ce, &mut out);
                    }
                }
            }
        }
        if let Some((cs, ce)) = cur {
            push_span(text, cs, ce, &mut out);
        }
        Some(out)
    }
}

fn push_span(text: &str, s: usize, e: usize, out: &mut Vec<(String, usize, usize)>) {
    let Some(slice) = text.get(s..e) else {
        return;
    };
    let trimmed = slice.trim_matches(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                ',' | '.' | ';' | ':' | '(' | ')' | '"' | '\'' | '—' | '–' | '-'
            )
    });
    if trimmed.is_empty() {
        return;
    }
    let normalized = if let Some((a, b)) = trimmed.split_once(',') {
        let a = a.trim();
        let b = b.trim();
        if !a.is_empty() && !b.is_empty() && !b.contains(',') {
            format!("{b} {a}")
        } else {
            trimmed.split_whitespace().collect::<Vec<_>>().join(" ")
        }
    } else {
        trimmed.split_whitespace().collect::<Vec<_>>().join(" ")
    };
    // Require at least 2 words (matching FOCA's person-name definition) and title-case ALL-CAPS surnames.
    let words: Vec<&str> = normalized.split_whitespace().collect();
    if words.len() < 2 {
        return;
    }
    let display = words
        .into_iter()
        .map(|w| {
            if w.chars().count() >= 3 && w.chars().all(|c| !c.is_lowercase()) {
                super::morph::title_case(w)
            } else {
                w.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join(" ");
    if !out.iter().any(|(n, _, _)| n.eq_ignore_ascii_case(&display)) {
        out.push((display, s, e));
    }
}

static GLOBAL_NER: OnceLock<RwLock<Option<Arc<OnnxNerEngine>>>> = OnceLock::new();

fn slot() -> &'static RwLock<Option<Arc<OnnxNerEngine>>> {
    GLOBAL_NER.get_or_init(|| RwLock::new(None))
}

/// Configures (or disables) the optional global ONNX NER engine used by `textpeople::scan`.
/// Safe to call repeatedly when the user toggles Settings or downloads/removes the model.
pub fn configure(dir: Option<&Path>) -> Result<bool, String> {
    match dir {
        None => {
            let mut guard = slot()
                .write()
                .map_err(|_| "ner lock poisoned".to_string())?;
            *guard = None;
            Ok(false)
        }
        Some(d) => {
            {
                let guard = slot().read().map_err(|_| "ner lock poisoned".to_string())?;
                if let Some(existing) = guard.as_ref() {
                    if existing.dir() == d && is_installed(d) {
                        return Ok(true);
                    }
                }
            }
            if !is_installed(d) {
                let mut guard = slot()
                    .write()
                    .map_err(|_| "ner lock poisoned".to_string())?;
                *guard = None;
                return Ok(false);
            }
            // Load and verify the 135 MB model outside the global RwLock so readers never block.
            let engine = Arc::new(OnnxNerEngine::load(d)?);
            let mut guard = slot()
                .write()
                .map_err(|_| "ner lock poisoned".to_string())?;
            *guard = Some(engine);
            Ok(true)
        }
    }
}

/// Returns `true` if the optional ONNX NER engine is currently loaded and active.
pub fn is_active() -> bool {
    slot()
        .read()
        .ok()
        .and_then(|g| g.as_ref().map(|_| true))
        .unwrap_or(false)
}

/// Runs the active ONNX NER engine on a Latin-script line (if loaded).
pub(crate) fn find_latin_line(line: &str) -> Option<Vec<(String, usize, usize)>> {
    let eng = slot().read().ok()?.clone()?;
    eng.extract_people_checked(line)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ONNX model whose only initializer stores its four f32 values in the external file
    /// `location`, the way large exported models split weights out of the protobuf.
    fn model_with_external_weights(location: &str) -> tract_onnx::pb::ModelProto {
        use tract_onnx::pb;
        let weights = pb::TensorProto {
            name: "w".into(),
            dims: vec![4],
            data_type: pb::tensor_proto::DataType::Float as i32,
            data_location: Some(pb::tensor_proto::DataLocation::External as i32),
            external_data: vec![pb::StringStringEntryProto {
                key: "location".into(),
                value: location.into(),
            }],
            ..Default::default()
        };
        pb::ModelProto {
            ir_version: 8,
            opset_import: vec![pb::OperatorSetIdProto {
                domain: String::new(),
                version: 13,
            }],
            graph: Some(pb::GraphProto {
                name: "g".into(),
                initializer: vec![weights],
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    fn scratch_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("foca-ner-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("model")).unwrap();
        std::fs::write(dir.join("model/weights.bin"), [0u8; 16]).unwrap();
        std::fs::write(dir.join("outside.bin"), [0u8; 16]).unwrap();
        dir
    }

    #[test]
    fn ner_model_loading_refuses_external_tensor_data() {
        let dir = scratch_dir("extdata");
        let model_dir = dir.join("model");
        let model_dir = model_dir.to_str().unwrap();

        // Control: the stock front end really reads the in-directory file, so the fixture
        // exercises the external-data path.
        let inside = model_with_external_weights("weights.bin");
        assert!(tract_onnx::onnx().parse(&inside, Some(model_dir)).is_ok());

        for location in ["weights.bin", "../outside.bin", "/etc/hostname"] {
            let proto = model_with_external_weights(location);
            let err = ner_onnx()
                .parse(&proto, Some(model_dir))
                .err()
                .unwrap_or_else(|| panic!("external data {location:?} must be refused"));
            assert!(
                format!("{err:?}").contains("external tensor data is not allowed"),
                "{location}: {err:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wordpiece_splits_words_subwords_and_offsets() {
        let wp = WordPiece::from_vocab_str("[PAD]\n[UNK]\n[CLS]\n[SEP]\nDr\n.\nJane\nSmi\n##th\n");
        let text = "Dr. Jane Smith";
        let (ids, mask, offs) = wp.encode(text);
        assert_eq!(ids.len(), mask.len());
        assert_eq!(ids.len(), offs.len());
        // [CLS], Dr, ., Jane, Smi, ##th, [SEP]
        assert_eq!(ids, vec![2, 4, 5, 6, 7, 8, 3]);
        assert_eq!(&text[offs[3].0..offs[3].1], "Jane");
        assert_eq!(&text[offs[4].0..offs[5].1], "Smith");
    }

    #[test]
    fn real_tract_onnx_inference_if_bench_model_present() {
        let dir = Path::new("../../progress/ner_bench/onnx_model");
        if !is_installed(dir) {
            return;
        }
        let eng = OnnxNerEngine::load(dir).expect("tract-onnx must load model_int8.onnx");
        let hits = eng.extract_people(
            "Fisheries and Oceans Canada — Pacific Region Stock Assessment. \
             Sampling sites included Juan de Fuca, Bella Coola, Charlotte Sound, and Fraser Canyon. \
             Report prepared by Dr. Jane Smith and Hector Tello.",
        );
        let names: Vec<&str> = hits.iter().map(|(n, _, _)| n.as_str()).collect();
        assert!(names.contains(&"Jane Smith"), "got {names:?}");
        assert!(names.contains(&"Hector Tello"), "got {names:?}");
        assert!(!names.contains(&"Juan de Fuca"), "FP in {names:?}");
        assert!(!names.contains(&"Bella Coola"), "FP in {names:?}");
        assert!(!names.contains(&"Fraser Canyon"), "FP in {names:?}");
    }
}
