#!/usr/bin/env sh
set -eu

JOIN_URI=""
NODE_ID="$(hostname -s 2>/dev/null || hostname)"
RELEASE_BASE_URL="https://github.com/Proffware/MAST-Operation-Mesh/releases/latest/download"
RELEASE_TAG=""
VERIFY_PUBKEY=""
INSTALL_DIR="/opt/mast-node"
TRANSPORT_MODE="auto"
RELAY_ENDPOINT=""

while [ $# -gt 0 ]; do
  case "$1" in
    --join) JOIN_URI="$2"; shift 2 ;;
    --node-id) NODE_ID="$2"; shift 2 ;;
    --release-base-url) RELEASE_BASE_URL="$2"; shift 2 ;;
    --release-tag) RELEASE_TAG="$2"; shift 2 ;;
    --verify-pubkey) VERIFY_PUBKEY="$2"; shift 2 ;;
    --install-dir) INSTALL_DIR="$2"; shift 2 ;;
    --transport-mode) TRANSPORT_MODE="$2"; shift 2 ;;
    --relay) RELAY_ENDPOINT="$2"; shift 2 ;;
    -h|--help)
      echo "Usage: $0 --join 'mass-join://HOST:PORT/TOKEN/CA_SHA256' [--node-id ID] [--release-tag TAG | --release-base-url HTTPS_URL] [--verify-pubkey PUBKEY_PATH] [--transport-mode auto|direct|tunnel-only] [--relay HOST:PORT]"
      exit 0
      ;;
    *) echo "Unknown flag: $1" >&2; exit 2 ;;
  esac
done

if [ -n "${RELEASE_TAG}" ]; then
  RELEASE_BASE_URL="https://github.com/Proffware/MAST-Operation-Mesh/releases/download/${RELEASE_TAG}"
fi

case "${RELEASE_BASE_URL}" in
  https://*) ;;
  *) echo "ERROR: --release-base-url must use https:// (fail-closed)." >&2; exit 2 ;;
esac

if [ -z "${JOIN_URI}" ]; then
  echo "ERROR: --join 'mass-join://HOST:PORT/TOKEN/CA_SHA256' is required." >&2
  exit 2
fi

case "${JOIN_URI}" in
  mass-join://*/*/*) ;;
  *) echo "ERROR: Join URI must include host, token, and 64-hex ca_sha256 pin." >&2; exit 2 ;;
esac

ARCH="$(uname -m)"
case "${ARCH}" in
  x86_64|amd64) ASSET="mass-backend-linux-x64.tar.gz" ;;
  aarch64|arm64) ASSET="mass-backend-linux-arm64.tar.gz" ;;
  *) echo "ERROR: Unsupported architecture: ${ARCH}" >&2; exit 1 ;;
esac

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

echo "[MAST Install] Downloading ${ASSET} and SHA256SUMS.txt..."
curl -fsSL "${RELEASE_BASE_URL}/${ASSET}" -o "${TMP_DIR}/${ASSET}"
curl -fsSL "${RELEASE_BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt"

if [ -n "${VERIFY_PUBKEY}" ]; then
  if [ ! -f "${VERIFY_PUBKEY}" ]; then
    echo "ERROR: --verify-pubkey file not found: ${VERIFY_PUBKEY}" >&2
    exit 1
  fi
  curl -fsSL "${RELEASE_BASE_URL}/SHA256SUMS.txt.sig" -o "${TMP_DIR}/SHA256SUMS.txt.sig"
  openssl pkeyutl -verify -pubin -inkey "${VERIFY_PUBKEY}" -rawin -in "${TMP_DIR}/SHA256SUMS.txt" -sigfile "${TMP_DIR}/SHA256SUMS.txt.sig" >/dev/null
  echo "[MAST Install] Verified Ed25519 signature on SHA256SUMS.txt."
fi

EXPECTED_SHA="$(awk -v f="${ASSET}" '$2 == f || $2 == "*"f {print $1}' "${TMP_DIR}/SHA256SUMS.txt" | head -n1)"
if [ -z "${EXPECTED_SHA}" ]; then
  echo "ERROR: ${ASSET} not found in SHA256SUMS.txt — aborting (fail-closed)." >&2
  exit 1
fi
ACTUAL_SHA="$(sha256sum "${TMP_DIR}/${ASSET}" | awk '{print $1}')"
if [ "${EXPECTED_SHA}" != "${ACTUAL_SHA}" ]; then
  echo "ERROR: SHA-256 mismatch! Expected ${EXPECTED_SHA}, got ${ACTUAL_SHA}." >&2
  exit 1
fi
echo "[MAST Install] Verified SHA-256: ${ACTUAL_SHA}"

mkdir -p "${INSTALL_DIR}" "${INSTALL_DIR}/certs"
tar -xzf "${TMP_DIR}/${ASSET}" -C "${TMP_DIR}"
NODE_BIN="$(find "${TMP_DIR}" -type f -name 'mass_node' | head -n1)"
if [ -z "${NODE_BIN}" ]; then
  echo "ERROR: mass_node binary missing from archive." >&2
  exit 1
fi
install -m 755 "${NODE_BIN}" "${INSTALL_DIR}/mass_node"

echo "[MAST Install] Enrolling node '${NODE_ID}' via local keygen + PKCS#10 CSR..."
if ! printf '%s' "${NODE_ID}" | grep -Eq '^[A-Za-z0-9._-]{1,64}$'; then
  echo "ERROR: Invalid node id '${NODE_ID}' (allowed: A-Za-z0-9._-, max 64)." >&2
  exit 1
fi
if [ -n "${RELAY_ENDPOINT}" ] && ! printf '%s' "${RELAY_ENDPOINT}" | grep -Eq '^[A-Za-z0-9._:\[\]-]{1,128}$'; then
  echo "ERROR: Invalid relay endpoint '${RELAY_ENDPOINT}'." >&2
  exit 1
fi
"${INSTALL_DIR}/mass_node" \
  --node-id "${NODE_ID}" \
  --ca "${INSTALL_DIR}/certs/ca.crt" \
  --cert "${INSTALL_DIR}/certs/node.crt" \
  --key "${INSTALL_DIR}/certs/node.key" \
  --enroll "${JOIN_URI}" \
  --enroll-only

if command -v systemctl >/dev/null 2>&1; then
  EXTRA_ARGS=""
  case "${TRANSPORT_MODE}" in
    auto|direct|tunnel-only) ;;
    *) echo "ERROR: Invalid transport mode '${TRANSPORT_MODE}'." >&2; exit 1 ;;
  esac
  if [ "${TRANSPORT_MODE}" != "auto" ]; then
    EXTRA_ARGS="${EXTRA_ARGS} --transport-mode ${TRANSPORT_MODE}"
  fi
  if [ -n "${RELAY_ENDPOINT}" ]; then
    EXTRA_ARGS="${EXTRA_ARGS} --relay \"${RELAY_ENDPOINT}\""
  fi
  cat > /etc/systemd/system/mast-node.service <<EOF
[Unit]
Description=MAST Operation Mesh Node Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=${INSTALL_DIR}
ExecStart=${INSTALL_DIR}/mass_node --node-id "${NODE_ID}" --ca "${INSTALL_DIR}/certs/ca.crt" --cert "${INSTALL_DIR}/certs/node.crt" --key "${INSTALL_DIR}/certs/node.key"${EXTRA_ARGS}
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable --now mast-node.service
  echo "[MAST Install] Service mast-node.service started."
else
  echo "[MAST Install] Enrollment complete. Run ${INSTALL_DIR}/mass_node manually (systemd not detected)."
fi
