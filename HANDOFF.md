# HANDOFF — FOCA-rs (`devfixes`)

**Date:** 2026-12-07  
**Branch:** `devfixes` (`ahead 5` vs `origin/devfixes` after `32765b1`; clean tracked working tree)  
**Phase:** Roadmap Stages 1–4 **COMPLETE** (`18/29` tasks = `62.1%`), High/Medium security & stability backlog, optional `tract-onnx` NER, data-driven crates/tables (`9fbc2f5`..`32765b1`), and **Zero-Hardcoding & SSVC/OWASP Recalibration** (current `HEAD`) complete & verified (`clippy -D warnings`, `fmt`, `4505` i18n keys, `1564` ftext vectors, `6979` data invariants, `689` Rust crates / `27` data assets 100% FOSS clean).  
**Next Task:** `S5-01` — Persist per-source scan errors, surface failure badge, and implement Retry Failed Sources (`.agents/tasks_state.json`).

---

## 0. Quick Start for Next Agent

### Remaining Roadmap (`11 / 29` tasks in `.agents/tasks_state.json`)
- **Stage 5 — Scan Reliability & Retest (2 tasks):**
  - `S5-01`: Persist per-source scan errors (`429`/`503`/`504`/timeout/block) in scan session state (`foca-store`, `foca-engine`), show failure badge on overview, and add **Retry Failed Sources** (re-query only failed sources).
  - `S5-02`: Targeted **Retest ("Verify Fixes")** on selected/open network/TLS/header/file findings with auto-transition to `Fixed` and direct link to Diff report.
- **Stage 6 — Mobile/Tablet UI & Relationship Graph (3 tasks):**
  - `S6-01`: Unified `PointerEvent` pinch-to-zoom, smooth 1-finger pan, double-tap Fit, and fullscreen graph mode (`ui/screens/insights.js`, `insights.css`, 3 locales).
  - `S6-02`: Graph spacing (`72–90px`, `COLW 238–256`, `>=44px` hitboxes), Semantic Zoom, 1-hop Ego-Graph + Bottom Sheet + Breadcrumbs, and vertical Link Chain stepper on mobile.
  - `S6-03`: Material 3 breakpoints (`600/720/840/1200px`), `min-width: 0` on flex children, fluid `clamp()` typography, and expandable nav rail for Cyrillic labels.
- **Stage 7 — Unified Proxy + VPN + WebView + Kill-Switch (4 tasks — confirm with user whether to include or defer):**
  - `S7-01`: `ADR-0013` (Proxy + VPN + WebView routing & Kill-Switch).
  - `S7-02`: Route all `foca-net` outbound channels through `TcpConnector` (`socks5h://`, zero local DNS leaks).
  - `S7-03`: Local Rust HTTP->SOCKS5 loopback bridge (`127.0.0.1:0`) + Android WebView `ProxyController` (`clearProxyOverride` before `setProxyOverride`, no `.addDirect()`).
  - `S7-04`: VPN-aware `DeviceMonitor.kt` + `policy.rs` Kill-Switch + 4-channel Exit-IP & DNS-leak diagnostics in Settings.
- **Stage 8 — Docs Sync & Final Release Gate (2 tasks):**
  - `S8-01`: Sync `docs/**`, `README*.md`, `CHANGELOG.md`, `HANDOFF.md`, keep `AGENTS.md <= 150` lines.
  - `S8-02`: Full `scripts/agent_gate.sh --full`, independent Evaluator `APPROVE`, and signed `foss-arm64.apk` build/verification.

### New Architectural Invariants Introduced Through Current `HEAD`
- **Declarative severity & grouping policy:** `crates/foca-analysis/signatures/severity_policy.toml` loaded via `crates/foca-analysis/src/assess/policy.rs` (`foca_analysis::policy`). Do NOT re-introduce hardcoded severity thresholds or grouping cutoffs in Rust; update `severity_policy.toml` instead.
- **Externalized wordlists & validators:**
  - National IDs & Luhn/IBAN checksums use `stdnum = "0.2"` + `iban_validation_rs` (`natid.rs`, `pii.rs`).
  - Phone validation uses `rlibphonenumber` exclusively — never add hardcoded operator prefixes or silent region fallbacks.
  - Org/legal-form words (`rigour_names.tsv.gz`), role/free-email domains (`email_lists.tsv.gz`), and technical accounts (`service_accounts.txt`) are loaded via `crates/foca-analysis/src/identity/lists.rs` and auto-updated via `.github/workflows/signatures.yml`; generator tokens come from O(1) `Signatures::tool_tokens()` in `software.rs`.
  - Any new data asset or crate MUST pass `python qa/gen-licenses.py --check` and stay 100% GPL-3.0 / FOSS clean.
- **Grouped findings & triage preservation:** Project-level collapsed findings in `grouped.rs` (`project|phone`, `project|rnokpp_single`, `project|iban_single`, `project|hidden_content`, `project|hidden_sheets`, `project|comments`, `project|pdf_revision_authors`, `project|macros`, `project|meeting_announcement`) and `insights.rs` (`doc.anomaly.*`, `doc.lineage`) preserve `legacy` finding IDs so existing triage/false-positive state survives upgrades.
- **i18n & contracts:** Whenever adding/changing finding titles or API DTOs, update `locales/{en,ru,uk}/findings.json`, regenerate `crates/foca-report/tests/fixtures/ftext_vectors.json` (currently `1564` vectors), and verify `contract_shape`, `data` (`upgrade_b4.rs`), `check-i18n.mjs` (`4505` keys), `check-ftext.mjs`, and `data-invariants.mjs` (`6979` checks).

### Operational & Privacy Guardrails
- **Never commit/push or build APK** without explicit user instruction.
- **Do NOT stage local untracked files:** `.search-before-build/`, `AUDIT_3.0_DEEP_REVIEW.md`, `SESSION_SUMMARY_BETA5.md`, `progress/` (ignored), and generated Tauri Kotlin files under `src-tauri/gen/android/app/src/main/java/app/sinon/focars/{Ipc,Logger,PermissionHelper,Rust,RustWebChromeClient,RustWebView,RustWebViewClient,TauriActivity,WryActivity}.kt` & `proguard-wry.pro`.
- **Synthetic fixtures only:** Keep all tests, comments, and docs strictly anonymized (no real scan names, emails, domains, phones, local machine paths, or AI commit trailers).
- **Windows shell note:** `C:\Windows\System32\bash.exe` invokes WSL; run shell scripts via `"C:\Program Files\Git\bin\bash.exe" scripts/agent_gate.sh --fast`.
- **Unpushed commits on `devfixes` (`ahead 5` vs `origin/devfixes`):** `9fbc2f5`, `9dee35e`, `cf864bb`, `32765b1`, plus current `HEAD` (Zero-Hardcoding & SSVC/OWASP recalibration).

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
- Local working notes (`AUDIT_3.0_DEEP_REVIEW.md`, `SESSION_SUMMARY_BETA5.md`) and `progress/` (ignored) remain outside git.
- All real-world report precision targets (reversed `Surname Given Patronymic` logins, `people.text_contacts` / `rlibphonenumber` phone validation, `People` org/service filtering and Slavic surname/patronymic clustering, and Zoom `pwd=` grouping) are resolved and verified against anonymized synthetic fixtures and a 1,681-document benchmark.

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
- **Data-Driven Refactoring, Version Precision & Cancellable Reextract (`9fbc2f5`..`32765b1`):**
  - `9fbc2f5`: Replaced hardcoded phones/IBAN, CDN ranges, and EOL dates with data-driven crates and tables (`rlibphonenumber`, `iban_validation_rs`, auto-updated signatures).
  - `9dee35e`: Unified patch-level version precision policy and removed hardcoded CVE/KEV tables.
  - `cf864bb`: Improved findings grouping, people normalization, Quick Tools i18n, and refreshed goldens.
  - `32765b1`: Implemented cancellable lock-free analysis/reextract, ETA tracking, live overview banner, and Android FGS notification.
- **Zero-Hardcoding & SSVC/OWASP Recalibration (current `HEAD` on `devfixes`):**
  - **Stage 1:** Fixed Quick Tools -> Host `apex <-> www.` redirect scope (`toolbox.rs`) + TLS CN/error display (`toolbox.js`); removed hardcoded UA mobile codes & silent phone fallbacks (`pii.rs`, `natid.rs`, `contacts.rs`, 100% `rlibphonenumber`); fixed Slavic patronymic/initial/surname merging & filtered text NER orgs from service accounts (`people.rs`, `lib.rs`); anonymized all unit-test/comment fixtures to synthetic examples.
  - **Stage 2:** Added `stdnum = "0.2"` (MIT, 0 CVEs) in `crates/foca-analysis/Cargo.toml` + `licenses.json`, replacing hand-rolled national ID & Luhn/IBAN checksum validators in `natid.rs` and `pii.rs`.
  - **Stage 3:** Externalized hardcoded org/legal-form, role/free-email, and service-account wordlists into auto-updated MIT datasets (`update_rigour.py` -> `rigour_names.tsv.gz`, `update_email_lists.py` -> `email_lists.tsv.gz`, `service_accounts.txt`, O(1) `software.toml` `tool_tokens()`, wired into `.github/workflows/signatures.yml`, `sources.lock.json`, `NOTICE`, and `licenses.json`).
  - **Stage 4:** Added declarative `crates/foca-analysis/signatures/severity_policy.toml` + `assess/policy.rs` (SSVC single-vs-bulk PII threshold `10`, hidden content/removed PDF revision recalibration, workstation vs server EOL, auth-aware `hsts_missing`, and project-level grouping with `legacy` triage preservation across `grouped.rs` and `insights.rs`, plus stored-PII recalibration); synced `locales/{en,ru,uk}/findings.json` (`f729`–`f743`) and `ftext_vectors.json` (`1564` vectors) + refreshed corpus/report goldens.
  - **Stage 5 Verification:** `cargo fmt --all -- --check` PASS; `cargo clippy --workspace --all-targets -- -D warnings` 0 warnings; `226/226` `foca-analysis`, `125/125` `foca-report`, `76/76` `foca-recon`, `206/206` `foca-engine` (`lib`, `contract_shape`, `data`/`upgrade_b4`, `reports`), `13/13` Android `policy.rs`, `check-i18n` (`4505` keys), `check-ftext` (`1564` vectors), `data-invariants` (`6979`), `check-defaults`, `check-release`, `check-docs-links` (`1112`), `gen-licenses.py --check` (`689` Rust crates / `27` data assets), `prettier`, `eslint` ALL GREEN. `--release` benchmark on 1,681 real-world documents: `-19.7%` / `-54.2%` runtime (`63.3` & `109.7` docs/s), `-76.3%` / `-60.4%` findings, `0` false `High`s (`-100%`).
