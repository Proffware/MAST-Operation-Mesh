#!/usr/bin/env sh
set -eu

SUMS_FILE=""
SIG_FILE=""
PUBKEY_FILE=""
ART_DIR="."

while [ $# -gt 0 ]; do
  case "$1" in
    --sums) SUMS_FILE="$2"; shift 2 ;;
    --sig) SIG_FILE="$2"; shift 2 ;;
    --pubkey) PUBKEY_FILE="$2"; shift 2 ;;
    --dir) ART_DIR="$2"; shift 2 ;;
    -h|--help)
      echo "Usage: $0 --sums SHA256SUMS.txt --sig SHA256SUMS.txt.sig --pubkey official_release_ed25519.pub --dir ./artifacts"
      exit 0
      ;;
    *) echo "Unknown flag: $1" >&2; exit 2 ;;
  esac
done

if [ -z "${SUMS_FILE}" ] || [ -z "${SIG_FILE}" ] || [ -z "${PUBKEY_FILE}" ]; then
  echo "ERROR: --sums, --sig, and --pubkey are all required (fail-closed)." >&2
  exit 2
fi
for f in "${SUMS_FILE}" "${SIG_FILE}" "${PUBKEY_FILE}"; do
  if [ ! -f "$f" ]; then
    echo "ERROR: Required file missing: $f" >&2
    exit 1
  fi
done

echo "[MAST Verify] Checking Ed25519 signature on ${SUMS_FILE}..."
openssl pkeyutl -verify -pubin -inkey "${PUBKEY_FILE}" -rawin -in "${SUMS_FILE}" -sigfile "${SIG_FILE}" >/dev/null
echo "[MAST Verify] Ed25519 signature VALID."

echo "[MAST Verify] Checking SHA-256 digests in ${ART_DIR}..."
CHECKED=0
while IFS= read -r line; do
  [ -z "${line}" ] && continue
  EXPECTED="$(printf '%s' "${line}" | awk '{print tolower($1)}')"
  NAME="$(printf '%s' "${line}" | awk '{sub(/^\*/, "", $2); print $2}')"
  case "${NAME}" in
    ""|*/*|*..*) echo "ERROR: Unsafe filename in SHA256SUMS: ${NAME}" >&2; exit 1 ;;
  esac
  TARGET="${ART_DIR}/${NAME}"
  if [ ! -f "${TARGET}" ]; then
    echo "ERROR: Missing artifact listed in SHA256SUMS: ${TARGET}" >&2
    exit 1
  fi
  ACTUAL="$(sha256sum "${TARGET}" | awk '{print tolower($1)}')"
  if [ "${EXPECTED}" != "${ACTUAL}" ]; then
    echo "ERROR: SHA-256 mismatch for ${NAME}: expected ${EXPECTED}, got ${ACTUAL}" >&2
    exit 1
  fi
  CHECKED=$((CHECKED + 1))
done < "${SUMS_FILE}"

if [ "${CHECKED}" -eq 0 ]; then
  echo "ERROR: SHA256SUMS.txt contained 0 verifiable entries." >&2
  exit 1
fi
echo "[MAST Verify] ALL ${CHECKED} artifact(s) passed Ed25519 + SHA-256 verification."
