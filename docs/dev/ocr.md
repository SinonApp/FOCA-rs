# On-device OCR (Tesseract)

Scans without a text layer (PDF pages, images, DOCX files that hold only page pictures) are read
by Tesseract 5 inside the app library. The same code ships in the `foss` and `play` builds.

## Layout

| Piece | Where |
|---|---|
| Native build recipe | [`scripts/build-tesseract.sh`](../../scripts/build-tesseract.sh) |
| Rust wrapper, rasteriser, deskew, text fixes, model catalog | [`crates/foca-ocr`](../../crates/foca-ocr/) |
| Engine provider, `OcrJob`, metadata marks | [`crates/foca-engine/src/services/ocr.rs`](../../crates/foca-engine/src/services/ocr.rs) |
| Model download and verification | [`crates/foca-engine/src/services/ocr_models.rs`](../../crates/foca-engine/src/services/ocr_models.rs), commands in `cmds/extensions.rs` |
| Settings screen | `/settings/signatures` in [`ui/screens/settings.js`](../../ui/screens/settings.js) |

## Native build

`foca-ocr` has a `tesseract` feature. With it, `build.rs` runs `scripts/build-tesseract.sh
<target> <prefix>`, which downloads Leptonica 1.87.0 and Tesseract 5.5.5 (SHA-256 pinned in the
script), configures them with CMake and builds static libraries:

- Leptonica without image codecs (no zlib, PNG, JPEG, TIFF, WebP, GIF, OpenJPEG): the app hands
  Tesseract raw 8-bit gray pixels.
- Tesseract without training tools, legacy engine, OpenMP, OpenCL, curl, libarchive and TIFF.
- Android: NDK toolchain file, API 24, `c++_static` (linked into `libfoca_rs_lib.so`, no
  `libc++_shared.so` in the APK). The NDK `cpu-features` shim is dropped from Tesseract's CMake:
  64-bit targets detect SIMD through `getauxval`/`cpuid`.

Supported targets: `aarch64-linux-android`, `x86_64-linux-android`, `x86_64-unknown-linux-gnu`,
`aarch64-unknown-linux-gnu`. Other targets build without the engine (`ocr_status.engine_available
= false`).

The output is cached in `<cargo target dir>/native/<target>/` with a stamp; delete that directory
to rebuild. `FOCA_OCR_PREFIX=<dir>` uses an existing build, `FOCA_OCR_SRC_DIR=<dir>` takes the
two tarballs from a local directory (offline and F-Droid builds), `FOCA_OCR_JOBS` sets the
parallelism (default 2). Requirements: `cmake` 3.18+, a C/C++ compiler, the NDK for Android.

The app enables the feature only for Android (`src-tauri/Cargo.toml`); the CLI has
`--features tesseract`:

```bash
cargo build -p foca-cli --features tesseract
scripts/fetch-ocr-models.sh ~/tessdata        # ukr, rus, eng with pinned SHA-256
target/debug/foca ocr scan.pdf --ocr-data ~/tessdata --json
target/debug/foca analyze docs/ --ocr-data ~/tessdata
```

## Pipeline

1. `maybe_ocr` gates: document under `max_mb`, extracted text `< 40` characters, a PDF, raster
   image or DOCX. Without an installed model it raises `ocr_needed` (once per run) and stops;
   with `settings.ocr.enabled = false` it stops.
2. `raster`: PDF pages rendered by [hayro](https://github.com/LaurenzV/hayro) (pure Rust,
   Apache-2.0 OR MIT) at 300 dpi, longest side capped at 6000 px; images decoded by `image`
   (first frame); DOCX: `word/media/*` images with a short side of at least 400 px.
3. `deskew`: projection profile over dark pixels (Otsu threshold) in +-5 degrees, rotation only
   above 0.3 degrees. No binarisation: it lowered entity recall in the measurements.
4. Tesseract: `ukr+rus+eng` (installed subset, in that order), OEM LSTM, PSM 3, cancellation via
   the `ETEXT_DESC` monitor; one loaded instance is shared, so documents are recognised one at a
   time. PSM 3 reads pages turned by 90 degrees but not upside-down ones. Tesseract orientation
   detection (OSD) needs the legacy engine, which the build leaves out, plus `osd.traineddata`
   (10.6 MB), so 180-degree pages stay a known gap: a follow-up can retry a low-confidence page
   rotated by 180 degrees and keep the better result.
5. `text::postprocess`: whitespace normalisation, hyphenated line breaks joined, "ґ" restored from
   [`data/uk-g-stems.txt`](../../crates/foca-ocr/data/uk-g-stems.txt) (the `ukr` model has no
   "ґ"; only stems without a "г" homograph are listed).
6. The text replaces the empty text layer and the metadata gets `ocr.engine`, `ocr.confidence`,
   `ocr.pages`, `ocr.langs`; PII findings from such documents carry the tag `ocr` and a note.

## Models and their release

Models are `tessdata_fast` 4.1.0 files, republished as assets of the GitHub release
`ocr-models-v1` with a manifest:

```bash
scripts/fetch-ocr-models.sh dist/ocr-models
scripts/sign-ocr-models.sh /path/to/seed.hex dist/ocr-models   # SHA256SUMS + SHA256SUMS.sig
scripts/sign-ocr-models.sh verify <pubkey-hex> dist/ocr-models
```

The signature is Ed25519 with the release key (the one in `sigbundle::OFFICIAL_ED25519_PUBKEY`)
over `"FOCA-rs OCR models v1\n" + SHA256SUMS`. The app accepts a model only if the signature is
valid, the manifest lists the SHA-256 pinned in `foca_ocr::models::MODELS` and the downloaded
bytes match it. Changing a model means a new release tag and new pins in code.

## Tests

- `cargo test -p foca-ocr`: deskew, "ґ" fix, hyphen joins, rasteriser (PDF, PNG, DOCX).
- `FOCA_OCR_TESSDATA=<dir> cargo test -p foca-ocr --features tesseract`: OCR of a synthetic page
  rendered from text in the test (Cyrillic and Latin, skewed 1.5 degrees), cancellation. Without
  the variable the test passes with a note. CI fetches the pinned models.
- `cargo test -p foca-engine --test data offline_ocr`: a scanned PDF yields OCR text, FTS hits and
  a PII finding tagged `ocr` (mock provider).
- Manifest signature: `services::ocr_models` pins the published signature as a fixture.
