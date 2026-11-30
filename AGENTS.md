# FOCA-rs Agent Guide

## Workspace Map (`crates/`, `default-members`)
- `foca-core` — data model (projects, targets, scope, documents, entities, findings, events).
- `foca-meta` — metadata extraction & cleaning (OOXML, ODF, PDF, EXIF, OLE2, SVG, RDP/ICA).
- `foca-analysis` — pure analysis (identity merge, email patterns, hosts, signatures, secrets, risk).
- `foca-store` — per-project SQLite (`.foca`), migrations, request log, resume queue, undo.
- `foca-net` — scoped HTTP client, DNS, CT subdomains, SPF/DMARC, takeover, RDAP, TCP, AXFR.
- `foca-search` — sources (Wayback, Common Crawl, crt.sh, crawler, Brave, SearXNG, Startpage) & downloader.
- `foca-recon` — passive recon (favicon hash, tech, JS endpoints/secrets, archives, cloud buckets).
- `foca-fuzz` — authorized content discovery (forgotten docs/backups, ffuf-style calibration, limits).
- `foca-ocr` — on-device OCR (rasterisation, deskew, Tesseract 5 wrapper, post-processing).
- `foca-report` — exports (HTML, Markdown, CSV, JSON, dictionaries, Maltego CSV/GraphML).
- `foca-engine` — scan engine and command facade (`Engine::invoke`) for Tauri and CLI.
- `foca-cli` — desktop CLI (`foca`) for exercising the core on PC.
- **Excluded from `default-members`:** `src-tauri` (Android/Tauri bridge, requires `webkit2gtk`/Android); plain `cargo test`/`cargo build` without `-p` covers `crates/*` only.

## Navigation & Token Budget
- Prefer `tokensave` (`tokensave_context`, `tokensave_search`, `tokensave_body`, `tokensave_callers`, `tokensave_impact`) over broad grep or reading whole `.rs` files.
- **Never read files >300 lines in full** (`docs/API.md`, `CHANGELOG.md`, `AUDIT_3.0_DEEP_REVIEW.md`, `sigbundle.rs`, `project.rs`, `plugins.rs`, `infra.rs`, `bridge.rs`, `pdf/mod.rs`, `forensic.rs`, `ports.rs`) — use `tokensave_body` or narrow `StartLine..EndLine` slices.
- Docs map: [docs/INDEX.md](docs/INDEX.md).

## Verification & Editing Rules
- During edits, run only targeted tests:
  `cargo nextest run -p <crate> <filter> --status-level fail --final-status-level fail`
- Run full suites only at task completion: `cargo nextest`, `deslop-please`, `cargo clippy --workspace --all-targets -- -D warnings`, `node qa/check-i18n.mjs`, `python3 qa/check-docs-links.py`.
- Make minimal, surgical edits; do not refactor or clean up unrelated code.
