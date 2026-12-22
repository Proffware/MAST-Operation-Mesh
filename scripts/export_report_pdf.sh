#!/usr/bin/env sh
set -eu

IN_HTML=""
OUT_PDF=""

while [ $# -gt 0 ]; do
  case "$1" in
    --input) IN_HTML="$2"; shift 2 ;;
    --output) OUT_PDF="$2"; shift 2 ;;
    -h|--help)
      echo "Usage: $0 --input report.html --output report.pdf"
      exit 0
      ;;
    *) echo "Unknown flag: $1" >&2; exit 2 ;;
  esac
done

if [ -z "${IN_HTML}" ] || [ -z "${OUT_PDF}" ] || [ ! -f "${IN_HTML}" ]; then
  echo "ERROR: Valid --input HTML file and --output PDF path are required." >&2
  exit 2
fi

BROWSER=""
for cand in chromium chromium-browser google-chrome microsoft-edge; do
  if command -v "${cand}" >/dev/null 2>&1; then
    BROWSER="$(command -v "${cand}")"
    break
  fi
done

if [ -z "${BROWSER}" ]; then
  echo "ERROR: No headless Chromium/Chrome/Edge binary found in PATH." >&2
  exit 1
fi

ABS_IN="$(CDPATH= cd -- "$(dirname -- "${IN_HTML}")" && pwd)/$(basename -- "${IN_HTML}")"
"${BROWSER}" --headless --disable-gpu --no-pdf-header-footer --print-to-pdf="${OUT_PDF}" "file://${ABS_IN}"
echo "[MAST Report] PDF exported to ${OUT_PDF}"
