# HANDOFF — FOCA-rs (`devfixes`)

**Date:** 2026-12-06  
**Branch:** `devfixes` (base: `9eea06b`, synced with `origin/devfixes`)  
**Phase:** Stages 1–4 **COMPLETE** (`18/29` tasks = `62.1%`), plus High + key Medium security/stability fixes from `PROVEN_BACKLOG.md` verified with full workspace suite (`1435/1435` tests, `clippy -D warnings`, `deslop-please: ok`, `6979` data invariants, `4502` i18n keys).  
**Next Task:** `S5-01` — Persist per-source scan errors, surface failure badge, and implement Retry Failed Sources (`.agents/tasks_state.json`).

---

## 1. Baseline Status (at `9eea06b`)

All baseline checks passed before any feature edits:
- `cargo nextest run --status-level fail --final-status-level fail`: **1370 passed, 0 failed** (12 skipped)
- `cargo clippy --workspace --all-targets -- -D warnings`: **0 warnings (PASS)**
- `cargo fmt --all -- --check`: **PASS**
- `deslop-please --allow .deslop-please.allow`: **ok (0 new errors; 1 pre-existing allowed: `shallow-module foca_core`)**
- `rustc --edition 2021 --test src-tauri/src/policy.rs`: **13 passed, 0 failed**
- `node qa/check-i18n.mjs`: **ALL GREEN** (0 load-time, 4476 literal, 19 dynamic prefixes, 0 missing, 318 core keys)
- `node qa/check-ftext.mjs`: **ALL GREEN** (1466 vectors)
- `node qa/data-invariants.mjs`: **ALL GREEN** (6974 checks passed, 0 failed)
- `node qa/check-defaults.mjs`: **0 failed**
- `node qa/check-release.mjs`: **0 failed** (`2.0.0-beta.5`)
- `python qa/check-docs-links.py`: **1112 links checked, 0 broken**
- `python qa/gen-licenses.py --check`: **OK** (589 Rust crates, 8 Android libs, 25 data/assets, 13 licenses)
- `npm run format:check` & `npm run lint`: **PASS**

## 2. Harness Files & Invariants Verified

- `AGENTS.md`: condensed to <= 150 lines (constitution, commands, crate map, invariants, boundaries).
- `.agents/rules/`: `rust-workspace.md`, `ui-qa-docs.md`, `android-net.md`.
- `.agents/agents/evaluator.md`: independent read-only Evaluator rubric for stage audits.
- `.agents/tasks_state.json`: 29 atomic tasks (`S1-01`..`S8-02`) across Stages 1–8 (`"passes": false`).
- `scripts/agent_gate.sh`: deterministic `--fast` and `--full` QA gate script.
- Protected invariants inspected: `crates/foca-engine/tests/contract_shape.rs`, `crates/foca-engine/tests/dump_demo_shapes.mjs`, `crates/foca-engine/tests/data/upgrade_b4.rs`.
- Existing ADRs in `docs/adr/`: `0001`–`0012` (confirmed `ADR-0013` is next for Stage 7).

## 3. Open Blockers / Notes

- On Windows, `C:\Windows\System32\bash.exe` invokes WSL; execute shell QA scripts via Git Bash (`"C:\Program Files\Git\bin\bash.exe" scripts/agent_gate.sh --fast`).
- Untracked legacy files (`AUDIT_3.0_DEEP_REVIEW.md`, `SESSION_SUMMARY_BETA5.md`) and `progress/` (ignored) left outside git.
- Concrete Stage 4 targets from real-world report testing:
  1. Reversed login generation on `Surname Given Patronymic` (e.g. `Петренко Олександр Іванович` -> `p.oleksandr` instead of `o.petrenko`; bare patronymic -> Cyrillic login).
  2. `F-22` (`people.text_contacts`, `S4-02`): empty email evidence (`Name: `), bare 7-digit ID treated as phone, unmasked/duplicated phone numbers.
  3. `People` table noise (`S4-03`): commemorative/bibliography names (`Тарас Шевченко`, etc.), metadata junk (`Professional`, bare patronymics), truncated role/dept strings.
  4. Duplicate truncated Zoom `pwd=` link in meeting-passcode findings.

## 4. Session Log

- **Phase 0 (`Initializer`):** Verified baseline (`1370/1370` tests, all static QA green), condensed `AGENTS.md`, added `.agents/rules/android-net.md`, `.agents/agents/evaluator.md`, `.agents/tasks_state.json` (29 tasks), `scripts/agent_gate.sh`, and refreshed `HANDOFF.md`.
- **`S1-01`:** Removed `play` product flavor from `build.gradle.kts`, `.github/workflows/ci.yml`, `qa/android-build.sh`, `qa/check-kotlin.sh`, `README*.md`, and `docs/dev/{android,build,architecture,ocr,README}.md`; verified via `scripts/agent_gate.sh --fast` and `gen-licenses.py --check`.
- **`S1-02`:** Implemented `play -> foss` asset fallback (`find_apk_for_flavor`) in `crates/foca-engine/src/services/selfupdate.rs` with Red-Green unit + integration tests (`21/21` `selfupdate`/`update` tests, `37/37` `contract_shape` + `data`).
- **`S2-01`:** Removed `Template::Lab` across `foca-report`, `foca-engine`, `foca-cli`, `ui/`, `locales/{en,ru,uk}/`, `demo-backend.js`, and QA scenarios while adding `"lab" -> Template::Full` deserialization/draft fallback; `119/119` `foca-report`, `105/105` `foca-engine`, `15/15` `foca-cli`, `6974/6974` `data-invariants`, and `FAST GATE PASSED`.
- **`S2-02`:** Implemented 5 report color themes (`editorial`, `classic`, `slate`, `emerald`, `dark`) via `ReportTheme`, CSS custom properties, `@media print` dark fallback + `print-color-adjust: exact`, theme selector chips in `reports.js`, `demo-backend.js`, and 3 locales; `120/120` `foca-report`, `51/51` `foca-engine` (`contract_shape`, `data`, `reports`), and `FAST GATE PASSED`.
- **`S2-03`:** Implemented backend `report_preview` command + DOCX OOXML outline/styles parser (`preview_docx`), replaced stubbed JS `renderPreview()`/`renderFixedPreview()` with isolated A4 `<iframe>` (HTML/PDF), styled Markdown source view, DOCX section/style preview, updated `api.js`, `demo-backend.js`, `demo_shapes.json`, `contract_shape.rs`, `docs/API.md`, and 3 locales; `52/52` `foca-engine`, `FAST GATE PASSED`.
- **`S2-04`:** Removed `overflow-wrap: anywhere` on `body`, switched tables to `table-layout: fixed` with central `<colgroup>` widths + `.nowrap`/`.wrap-url`, stabilized `.cover dl` in print, set `.viz` `break-inside: auto` + SVG `max-height: 210mm`, hid `<details>` markers in print, eliminated duplicate heatmap caption, and deduplicated graph/netmap nodes via `normalize_node_id`; `121/121` `foca-report`, `FAST GATE PASSED`.
- **`S2-05`:** Repaired CP1251-as-Latin-1 and truncated UTF-16BE Cyrillic (`+0x0400`) PDF metadata strings (`looks_like_cp1251`, `repair_truncated_utf16be_cyrillic` in `foca-meta`), decoded percent-encoded UTF-8 URL/filename labels (`decode_percent_utf8` in `foca-report`, `F.decode`/`fname` in `ui/`) while preserving raw clickable `href`; `212/212` `foca-meta`, `122/122` `foca-report`, `FAST GATE PASSED`.
- **`S2-06`:** Implemented Diff Report generator (`Scan A -> Scan B`) via `DiffSpec`, `ScanDiff`, `ScanDiffSummary`, `compute_diff`, HTML/MD/DOCX rendering, `report_build`/`report_preview` scan validation in `foca-engine`, Diff UI toggle + Scan A/B selectors in `reports.js` & `demo-backend.js`, `docs/API.md`, and 3 locales; `123/123` `foca-report`, `20/20` `foca-engine reports`, `FAST GATE PASSED`.
- **`S3-01`:** Added `FindingConfidence` (`confirmed|likely|heuristic`) + `FindingSurface` (`server|workstation|document|dns|cloud`) with `#[serde(default)]` to `foca-core` (`model::Finding`, `api::Finding`), populated across `foca-analysis`, `foca-engine`, `foca-recon`, and `demo-backend.js`, recalibrated `risk_score_of`/`FOCA_RULES.riskScore` (downweighting & capping workstation/heuristic findings at `49`), synced `ai_summarize.fingerprint`, `demo_shapes.json`, and corpus/report goldens; `343/343` (`core/analysis/report`), `37/37` (`contract_shape` + `data`).
- **`S3-02`:** Implemented NVD `cpeMatch` + curated range verification for CISA KEV (`check_cve_version`, Ghostscript 10.04.0 vs CVE-2017-8291, OS/coarse Windows 10/11 suppression), Mini-OpenVEX (`products/vex.rs` with 4 statuses, 5 justifications, bounded ranges), 4-tier prioritization (`KEV -> EPSS >= 0.1 -> CVSS >= 7.0 -> rest`), Distiller 5.0 vs 11.0 branch separation + contradiction-free `absorb`, Top-5 + `+N` CVE pills in `findings.js`, and Shodan InternetDB versionless CPE downgrade + OpenSSH 9.9 NVD filtering; `38/38` `foca-analysis products`, `16/16` `foca-engine` (`cves`, `intel`, `calibrate`, `insights`).
- **`S3-03`:** Added `/foca-nonexistent-<rand>` (plus trailing `/`) canary helpers + structural DOM hash (`structural_dom_hash`) matching in `foca-fuzz` (`calibrate.rs`, `runner.rs`), HTTP interface marker detection (`LoginForm`, `DirectoryListing`, distinct non-generic `Title`) in `foca-analysis::roles`, and HTTP canary verification module `crates/foca-engine/src/scan/roles.rs` (suppresses SPA catch-alls matching canary, downgrades marker-free hosts to `Info`/`Heuristic`, emits confirmed `Medium+` only on verified interfaces); `6/6` `foca-fuzz calibrate`, `59/59` `foca-fuzz`, `11/11` `foca-engine infra calibrate roles`, `7/7` `foca-analysis roles`, `FAST GATE PASSED`.
- **`S3-04`:** Updated document anomalies (`SAVE_SLACK = 300`, `software_newer_than_document` checking `modified` when `created < modified`), distinguished structural signature/DSS `%%EOF` increments from content edits (`ltv::is_structural_sig_or_dss_tail` + `pdf/mod.rs`), merged matching DOCX+PDF pairs (`merge_docx_pdf_findings` in `grouped.rs` + `findings.rs` + `calibrate.rs`), required OCSP AIA URI before raising `tls_no_ocsp_stapling` (`audit.rs` + `handshake.rs`) and grouped duplicate TLS/cert findings by `sha256` + port (`merge_by_cert_fingerprint` in `portmerge.rs`), excluded Treasury IBAN MFO `820172`/`899998`, EDRPOU findings, and Contact Center/Hotline/ECHR fax numbers in `pii.rs`/`grouped.rs`, and added UUID/SHA-256 exclusion, 80-char keyword proximity, and extended placeholder allowlist in `secrets.rs`; `200/200` `foca-analysis`, `24/24` + `12/12` `foca-net tls`, `12/12` `foca-meta forensics`, `123/123` `foca-report`, `FAST GATE PASSED`.
- **`S3-05`:** Computed `Host.internal` dynamically in `facts.rs` across RFC 1918, RFC 4193, and CGNAT (`100.64.0.0/10`) and emitted `infra.dns_private_ip`, added confirmed `surface=server` port rules for `1723/tcp` (PPTP), cleartext `110` (POP3) / `143` (IMAP), and cPanel/WHM (`2082`/`2083`/`2086`/`2087`), added `split_concatenated_urls` and Teams `pwd=`/`passcode=` extraction in `links.rs`, and normalized/deduplicated `h.tech` in `scan/ports.rs`; `38/38` `foca-engine facts ports`, `14/14` `foca-analysis links portmerge`, `FAST GATE PASSED`.
- **`S3-06`:** Eliminated raw English/untranslated strings in `tls/audit.rs`, `dns/mail.rs` (`mta_sts_policy_unreachable`), `ports.rs` (confirmed/unconfirmed/admin + POP3/IMAP/PPTP), `calibrate.rs` (reordered specific `f678`/`f679` before `f677` + `sw.office_outdated` scope rules), `infra.dns_private_ip`, and `netmap` (`domain:unknown` localized across SVG/MD/report locales), added 5-field `locales/{en,ru,uk}/finding_guides.json` + `foca_analysis::guides` + `foca-report` Reference Guide (`appx`) + UI card guidance, implemented 1-tap rule `finding_bulk_triage` across store/engine/API/demo/UI/contract shapes, and resolved `deslop-please` workspace hygiene (`verparse.rs`, `scan/infra/{mod,roles,helpers}.rs`, `project_fast.rs`); `33/33` `findings` tests, `124/124` `foca-report`, `FAST GATE PASSED`.
- **Stage 3 Full Gate & Audit Fixes (`4b04576`):** Fixed `portmerge.rs`, `grouped.rs`, and `scan/infra/roles.rs` localization defects (`dbbc793`), refined `foca-fuzz/src/calibrate.rs` (`same_catch_all`/`same_page_as`) to require matching HTML tag structure when DOM >= 5 tags (with `same_title_different_dom_is_not_catch_all` regression test, `60/60` `foca-fuzz`), and disabled `sources.ports` in `hosts_parallel.rs::fuzz_env_with` so fuzz tests do not accidentally port-scan host `127.0.0.1` `TOP_100` on Windows; `scripts/agent_gate.sh --full` **FULL GATE PASSED** (`1402/1402` tests, `1532` ftext vectors, `6974` data invariants, `deslop-please: ok`). Independent Evaluator returned **`APPROVE`**.
- **Real 1,088-Doc Corpus Stress Test & Bonus Fixes (`6f0dfbe`, `ca31a75`, `c46cd8a`):**
  - `6f0dfbe`: Fixed UTF-8 char-boundary panic in `links.rs::split_concatenated_urls`.
  - `ca31a75`: Excluded invalid `+3800...` / URL-path numeric IDs from `pii.rs` UA phones and added `+380 XX XXX-XX-XX` format support.
  - `c46cd8a`: Implemented Variant 1 NER in Rust (`Vocab` document-level `R_mid` mid-sentence capitalization + Slavic lowercase inflection stemming, `Registry::is_title_word`, Slavic masculine-role/feminine-patronymic gender check, Latin geo/org/initialism filters, software/OS author filter in `people::is_service`) + single-slash `https:/` URL splitting/parsing in `links.rs`. Production `foca.exe` NER benchmark jumped from `F1 77.6% (16 FP)` to `F1 91.7% (3 FP)`.
- **Optional Downloadable ONNX NER via `tract-onnx` (`a93f2f8`):**
  - User approved adding pure-Rust `tract-onnx = "0.21"` (Apache-2.0/MIT, 0 C++ deps, `licenses.json` 100% GPL-3.0/FOSS clean).
  - Added `crates/foca-analysis/src/identity/textpeople/onnx_ner.rs` (pure-Rust WordPiece tokenizer + `concretize_dims`/`into_optimized` DistilBERT Multilingual INT8 runner; hybrid mode enhances Latin lines while Cyrillic stays on deterministic Variant 1).
  - Added `crates/foca-engine/src/services/ner_models.rs` + `ner_status`/`ner_model_download`/`ner_model_remove` commands (downloads via `TcpConnector`, verifies pinned SHA-256, atomic install), Settings UI block under `/settings/signatures`, `api.js`/`demo-backend.js`, and `locales/{en,ru,uk}/ui/settings.json` (`4502` keys, `0` missing; `39/39` `contract_shape`+`data`; `clippy -D warnings` clean).
