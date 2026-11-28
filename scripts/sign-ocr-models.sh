#!/usr/bin/env bash
# Writes and signs the manifest of the OCR model release (`ocr-models-v1`).
#
#   scripts/sign-ocr-models.sh <seed-hex-file> <dir>      # SHA256SUMS + SHA256SUMS.sig
#   scripts/sign-ocr-models.sh verify <pubkey-hex> <dir>  # check an existing signature
#
# The signature is Ed25519 over b"FOCA-rs OCR models v1\n" + SHA256SUMS (domain separation from
# the signature bundles and releases signed with the same key), stored as 128 hex characters.
# The seed never leaves the file; OpenSSL 3 reads it as PKCS#8.
set -euo pipefail
domain=$'FOCA-rs OCR models v1\n'
files=(ukr.traineddata rus.traineddata eng.traineddata)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

hex_to_bin() { # hex string -> file
  local hex=$1 out=$2 esc=""
  for ((i = 0; i < ${#hex}; i += 2)); do esc+="\\x${hex:i:2}"; done
  printf '%b' "$esc" >"$out"
}

if [[ ${1:-} == verify ]]; then
  pub=${2:?pubkey hex}
  dir=${3:?dir}
  hex_to_bin "302a300506032b6570032100$pub" "$tmp/pub.der"
  { printf '%s' "$domain"; cat "$dir/SHA256SUMS"; } >"$tmp/msg"
  hex_to_bin "$(tr -d ' \n' <"$dir/SHA256SUMS.sig")" "$tmp/sig"
  openssl pkeyutl -verify -pubin -keyform DER -inkey "$tmp/pub.der" -rawin -in "$tmp/msg" -sigfile "$tmp/sig"
  (cd "$dir" && sha256sum -c SHA256SUMS)
  exit 0
fi

seed_file=${1:?usage: sign-ocr-models.sh <seed-hex-file> <dir>}
dir=${2:?usage: sign-ocr-models.sh <seed-hex-file> <dir>}
(cd "$dir" && sha256sum "${files[@]}") >"$dir/SHA256SUMS"
seed=$(tr -d ' \n' <"$seed_file")
hex_to_bin "302e020100300506032b657004220420$seed" "$tmp/key.der"
unset seed
{ printf '%s' "$domain"; cat "$dir/SHA256SUMS"; } >"$tmp/msg"
openssl pkeyutl -sign -keyform DER -inkey "$tmp/key.der" -rawin -in "$tmp/msg" -out "$tmp/sig"
od -An -v -tx1 "$tmp/sig" | tr -d ' \n' >"$dir/SHA256SUMS.sig"
echo >>"$dir/SHA256SUMS.sig"
pub=$(openssl pkey -inform DER -in "$tmp/key.der" -pubout -outform DER | od -An -v -tx1 | tr -d ' \n' | tail -c 64)
echo "sign-ocr-models: signed $dir/SHA256SUMS with public key $pub"
