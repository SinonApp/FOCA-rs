#!/usr/bin/env bash
# Deterministic QA verification gate for FOCA-rs.
# Usage:
#   bash scripts/agent_gate.sh --fast   # targeted checks suitable for per-task Stop hooks
#   bash scripts/agent_gate.sh --full   # complete workspace & QA suite for stage completion
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

MODE=${1:---fast}
if [ "$MODE" != "--fast" ] && [ "$MODE" != "--full" ]; then
  echo "Usage: $0 [--fast|--full]" >&2
  exit 2
fi

PY=python3
if ! command -v "$PY" >/dev/null 2>&1 || ! "$PY" --version >/dev/null 2>&1; then
  PY=python
fi

run_policy_test() {
  local tmp_bin
  tmp_bin=$(mktemp "${TMPDIR:-/tmp}/foca_policy_XXXXXX")
  rm -f "$tmp_bin"
  if [ "${OS:-}" = "Windows_NT" ] || uname -s | grep -qiE "mingw|msys|cygwin"; then
    tmp_bin="${tmp_bin}.exe"
  fi
  rustc --edition 2021 --test src-tauri/src/policy.rs -o "$tmp_bin"
  "$tmp_bin"
  rm -f "$tmp_bin"
}

run_ui_static() {
  for f in ui/js/*.js ui/screens/*.js qa/*.mjs qa/tauri-shim.js; do
    [ -f "$f" ] || continue
    node --check "$f"
  done
  npm run -s format:check
  npm run -s lint
  node qa/check-i18n.mjs
  node qa/check-ftext.mjs
  node qa/data-invariants.mjs
  node qa/check-defaults.mjs
  node qa/check-release.mjs
  "$PY" qa/check-docs-links.py
}

echo "== FOCA-rs Agent Gate ($MODE) =="

# Check AGENTS.md line budget (strictly <= 150 lines)
agents_lines=$(wc -l < AGENTS.md | tr -d ' ')
if [ "$agents_lines" -gt 150 ]; then
  echo "FAIL: AGENTS.md has $agents_lines lines (limit: 150)" >&2
  exit 1
fi
echo "OK: AGENTS.md lines = $agents_lines (<= 150)"

cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
run_policy_test

if [ "$MODE" = "--fast" ]; then
  changed=$(git status --porcelain | awk '{print $NF}' || true)
  if echo "$changed" | grep -qE '^(ui/|locales/|docs/|qa/|crates/foca-report/)'; then
    echo "== Fast UI/i18n/docs checks =="
    run_ui_static
  else
    echo "== Fast core invariants =="
    node qa/check-i18n.mjs
    "$PY" qa/check-docs-links.py
  fi
  cargo nextest run -p foca-engine --test contract_shape --test data --status-level fail --final-status-level fail
  echo "FAST GATE PASSED"
  exit 0
fi

echo "== Full Workspace Tests =="
cargo nextest run --status-level fail --final-status-level fail
deslop-please --allow .deslop-please.allow
run_ui_static
"$PY" qa/gen-licenses.py --check
echo "FULL GATE PASSED"
