---
trigger: glob
globs: "crates/**/*.rs, src-tauri/**/*.rs, Cargo.toml"
---

# Rust Workspace Rules

- **Default members:** `cargo test` / `cargo build` without `-p` runs `crates/*` only (`src-tauri` is excluded due to `webkit2gtk` / Android).
- **Iterative tests:** During development run targeted crate tests only:
  `cargo nextest run -p <crate> <filter> --status-level fail --final-status-level fail`
- **Formatting & lint (end of task):**
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets -- -D warnings` (or `-p <crate>`)
- **OCR feature tests (`foca-ocr`):**
  - `FOCA_OCR_TESSDATA=<tessdata_dir> cargo test -p foca-ocr --features tesseract`
  - `cargo clippy -p foca-ocr -p foca-cli --features foca-cli/tesseract --all-targets -- -D warnings`
- **Standalone `src-tauri` policy test (no Tauri/WebView needed):**
  - `rustc --edition 2021 --test src-tauri/src/policy.rs -o <out> && <out>`
- **Android build/check:**
  - `cargo check -p foca-rs --target aarch64-linux-android` or `npx tauri android build` (release script: `qa/android-build.sh`).
- **Large `.rs` files (>300 lines):** Never read in full (`sigbundle.rs`, `project.rs`, `plugins.rs`, `infra.rs`, `bridge.rs`, `pdf/mod.rs`, `forensic.rs`, `ports.rs`, `selfupdate.rs`, `CHANGELOG.md`, `AUDIT_3.0_DEEP_REVIEW.md`). Use `tokensave_context` / `tokensave_search` / `tokensave_body` or `tokensave_callers` / `tokensave_impact`.
- **i18n & DTO Invariants:**
  - Never hardcode human-facing RU/EN/UK text in Rust code; return structured i18n keys/codes mapped in `locales/{en,ru,uk}/` and `foca-report/src/ftext.rs`.
  - Keep `#[serde(default)]` on new DTO/finding fields so `upgrade_b4.rs` (`beta4-data.tar.gz`) and stored projects deserialize cleanly.
  - Keep `contract_shape.rs` and `tests/fixtures/demo_shapes.json` in sync whenever `Engine::invoke` payloads change.
  - Keep `Template::Lab` removed; deserialize legacy `"lab"` configs safely to `Template::Technical`.
