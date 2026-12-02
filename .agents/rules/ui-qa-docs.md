---
trigger: glob
globs: "ui/**, qa/**, locales/**, docs/**, crates/foca-report/templates/**"
---

# UI, QA, Localization & Docs Rules

- **`docs/API.md` (169 KB, 1,013 lines):** Never open or read in full. Search for the command/section heading (`## ...`) first and read only the relevant line range. See [docs/INDEX.md](../../docs/INDEX.md).
- **Static QA checks (`qa/`):**
  - Syntax & lint: `node --check ui/js/*.js ui/screens/*.js qa/*.mjs`, `npm run format:check`, `npm run lint`
  - Invariants & i18n: `node qa/data-invariants.mjs`, `node qa/check-i18n.mjs`, `node qa/check-ftext.mjs`
  - Config & release: `node qa/check-defaults.mjs`, `node qa/check-release.mjs`, `python qa/gen-licenses.py --check`
  - Docs links: `python qa/check-docs-links.py` (must pass after any `.md` link/file change)
  - Android/Kotlin/JNI: `bash qa/check-kotlin.sh`, `bash qa/check-jni.sh`
- **Full E2E runner:** `qa/run-all.sh` supports `static`, `routes`, `steps`, and `--real` (`qa/real-e2e.sh`).
- **UI architecture:** Vanilla JS without a bundler (see `docs/adr/0002-vanilla-js-ui.md`); never evaluate `F.t(...)` at script load time.
- **3-locale sync (`en`, `ru`, `uk`):** Every UI key, finding catalog rule, finding guide (`locales/{en,ru,uk}/finding_guides.json`), and `core.json` message must exist across all three locales with matching placeholders.
- **Material 3 & Print CSS invariants:**
  - Never put `overflow-wrap: anywhere` on `body` in `report.css`; apply it locally to long URL/path cells while keeping codes/IPs/ports `white-space: nowrap`.
  - Follow Material 3 window size classes (`Compact <600px`, `Medium 600-839px`, `Expanded 840-1199px`, `Large >=1200px`), set `min-width: 0` on text/button flex children, and keep tap targets `>=44x44 CSS px` (`48x48 dp` optimal).
