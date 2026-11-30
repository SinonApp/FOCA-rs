---
trigger: glob
globs: "ui/**, qa/**, locales/**, docs/**"
---

# UI, QA & Docs Rules

- **`docs/API.md` (169 KB, 1,013 lines):** Never open or read in full. Search for the command/section heading (`## ...`) first and read only the relevant line range. See [docs/INDEX.md](../../docs/INDEX.md).
- **Static QA checks (`qa/`):**
  - Syntax & lint: `node --check ui/js/*.js ui/screens/*.js qa/*.mjs`, `npm run format:check`, `npm run lint`
  - Invariants & i18n: `node qa/data-invariants.mjs`, `node qa/check-i18n.mjs`, `node qa/check-ftext.mjs`
  - Config & release: `node qa/check-defaults.mjs`, `node qa/check-release.mjs`, `python3 qa/gen-licenses.py --check`
  - Docs links: `python3 qa/check-docs-links.py` (must pass after any `.md` link/file change)
  - Android/Kotlin/JNI: `bash qa/check-kotlin.sh`, `bash qa/check-jni.sh`
- **Full E2E runner:** `qa/run-all.sh` supports `static`, `routes`, `steps`, and `--real` (`qa/real-e2e.sh`).
- **UI architecture:** Vanilla JS without a bundler (see `docs/adr/0002-vanilla-js-ui.md`); keep translations synced across `locales/`.
