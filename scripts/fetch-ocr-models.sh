#!/usr/bin/env bash
# Downloads the Tesseract `tessdata_fast` models the app uses (ukr, rus, eng; Apache-2.0, tag
# 4.1.0) into a directory and checks the SHA-256 pinned in crates/foca-ocr/src/models.rs.
#
#   scripts/fetch-ocr-models.sh <dir>
#
# Used by CI for the OCR integration test and by maintainers to prepare the `ocr-models-v1`
# release assets (then run scripts/sign-ocr-models.sh).
set -euo pipefail
dir=${1:?usage: fetch-ocr-models.sh <dir>}
base=https://github.com/tesseract-ocr/tessdata_fast/raw/4.1.0
mkdir -p "$dir"
# One fetcher per directory at a time; downloads land in unpredictable temp names and replace the
# model only after the checksum matched.
exec 9>"$dir/.fetch.lock"
flock 9
part=
trap 'rm -f "$part"' EXIT
while read -r sha file; do
  if [[ ! -f "$dir/$file" ]] || ! echo "$sha  $dir/$file" | sha256sum -c --quiet - 2>/dev/null; then
    part=$(mktemp "$dir/.$file.XXXXXX")
    curl -fsSL --retry 3 -o "$part" "$base/$file"
    echo "$sha  $part" | sha256sum -c --quiet - || { echo "fetch-ocr-models: sha256 mismatch for $file" >&2; exit 1; }
    mv -f "$part" "$dir/$file"
    part=
  fi
  echo "$sha  $dir/$file" | sha256sum -c --quiet -
done <<'EOF'
d59e53e2bded32f4445f124b4b00240fcac7e8044c003ab822ccb94f0b3db59b ukr.traineddata
e16e5e036cce1d9ec2b00063cf8b54472625b9e14d893a169e2b0dedeb4df225 rus.traineddata
7d4322bd2a7749724879683fc3912cb542f19906c83bcc1a52132556427170b2 eng.traineddata
EOF
echo "fetch-ocr-models: ok in $dir"
