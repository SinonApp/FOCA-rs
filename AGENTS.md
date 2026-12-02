# FOCA-rs Agent Constitution

## 1. Executable Verification Commands (Run Before Any Commit)
- Fast Rust unit/integration: `cargo nextest run -p <crate> <test_filter> --status-level fail --final-status-level fail`
- Workspace fmt & clippy (zero warnings): `cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings`
- API/UI contract & upgrade invariants: `cargo nextest run -p foca-engine --test contract_shape --test data --status-level fail --final-status-level fail`
- Standalone Android policy test: `rustc --edition 2021 --test src-tauri/src/policy.rs -o /tmp/policy_test && /tmp/policy_test`
- Frontend & i18n QA gates:
  - `node qa/check-i18n.mjs`
  - `node qa/check-ftext.mjs`
  - `node qa/data-invariants.mjs`
  - `node qa/check-defaults.mjs`
  - `node qa/check-release.mjs`
  - `python qa/check-docs-links.py` (or `python3`)
  - `npm run format:check && npm run lint`
  - `deslop-please --allow .deslop-please.allow`
- Unified gate script: `bash scripts/agent_gate.sh --fast` (per task) / `bash scripts/agent_gate.sh --full` (stage completion); on Windows use `"C:\Program Files\Git\bin\bash.exe"`.

## 2. Architecture Map (High-Level)
- `crates/foca-core`: domain models, findings schema (`confidence`, `surface`), scope, target, lang.
- `crates/foca-meta`: document parsers (PDF/OOXML/OLE/ODF/RTF/media), encoding repair, cleaners.
- `crates/foca-analysis`: pure analysis rules, PII/secrets/NER (`identity/textpeople`), KEV/CVE/VEX, anomalies, risk scoring.
- `crates/foca-store`: per-project SQLite (`.foca`), migrations, request log, resume queue, undo.
- `crates/foca-net`: unified networking (`TcpConnector`), TLS audit, DNS, local HTTP->SOCKS5 bridge.
- `crates/foca-search`: passive sources (Wayback, Common Crawl, crt.sh, crawler, Brave, SearXNG, Startpage) & downloader.
- `crates/foca-recon`: passive recon (favicon hash, tech, JS endpoints/secrets, archives, cloud buckets).
- `crates/foca-fuzz`: web fuzzer, soft-404 autocalibration.
- `crates/foca-ocr`: on-device OCR (Tesseract 5, deskew, post-processing).
- `crates/foca-report`: report generator (HTML/PDF/DOCX/MD), CSS print templates, Diff report.
- `crates/foca-engine`: orchestration, scan lifecycle, retry/retest, `selfupdate.rs`, DTO/commands (`Engine::invoke`).
- `crates/foca-cli`, `ui/`, `locales/{en,ru,uk}/`, Android wrapper (`src-tauri/`, `app.sinon.focars`).
- **Excluded from `default-members`:** `src-tauri` (Android/Tauri bridge, requires `webkit2gtk`/Android).
- Docs map: [docs/INDEX.md](docs/INDEX.md). Scoped rules: `.agents/rules/{rust-workspace,ui-qa-docs,android-net}.md`.

## 3. Non-Negotiable Invariants
- Never hardcode human-facing RU/EN/UK text in Rust; use strict i18n keys verified across `en`, `ru`, `uk`.
- Never break backwards compatibility of `beta4-data.tar.gz` migrations (`upgrade_b4.rs`) or DTO shapes (`contract_shape.rs` / `demo_shapes.json`).
- Red-Green TDD is mandatory for every bugfix: observe failing test output BEFORE editing production code; never delete or weaken existing tests.
- Update ONLY `"passes"` in `.agents/tasks_state.json` after real command verification.
- Prefer `tokensave` (`tokensave_context`, `tokensave_search`, `tokensave_body`, `tokensave_callers`, `tokensave_impact`) over broad grep or reading files >300 lines in full.

## 4. Boundaries
- **ALWAYS:** work on 1 atomic task from `.agents/tasks_state.json`; run `scripts/agent_gate.sh --fast` before committing; update `HANDOFF.md` at session end; make minimal surgical edits.
- **ASK FIRST:** adding new Cargo/npm crates, altering DB schema migrations, changing CI release signing, deleting public API commands.
- **NEVER:** commit secrets/tokens/keys; edit `Cargo.lock` manually; re-introduce `play` Android flavor or `Template::Lab`; bypass `TcpConnector` for network calls.
