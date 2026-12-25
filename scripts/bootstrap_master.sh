#!/usr/bin/env sh
set -eu

DOCKER_MODE=0
DATA_DIR="${MAST_DATA_DIR:-/var/lib/mast}"
BIND_HOST="${MAST_BIND_HOST:-0.0.0.0}"
WEBUI_BIND_HOST="${MAST_WEBUI_BIND_HOST:-0.0.0.0}"
PORTAL_PORT="${MAST_PORTAL_PORT:-6278}"
WEBUI_PORT="${MAST_WEBUI_PORT:-6280}"
MTLS_PORT="${MAST_MTLS_PORT:-6279}"
TUNNEL_PORT="${MAST_TUNNEL_PORT:-0}"
SAN_IPS="${MAST_CERT_SAN_IPS:-127.0.0.1}"

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
APP_DIR="/opt/mast"
if [ ! -x "${APP_DIR}/mass_master" ]; then
  if [ -x "${SCRIPT_DIR}/../backend/build/mass_master" ]; then
    APP_DIR="${SCRIPT_DIR}/../backend/build"
  elif [ -x "${SCRIPT_DIR}/mass_master" ]; then
    APP_DIR="${SCRIPT_DIR}"
  fi
fi

while [ $# -gt 0 ]; do
  case "$1" in
    --docker) DOCKER_MODE=1; shift ;;
    --data-dir) DATA_DIR="$2"; shift 2 ;;
    --san-ips) SAN_IPS="$2"; shift 2 ;;
    --webui-port) WEBUI_PORT="$2"; shift 2 ;;
    --portal-port) PORTAL_PORT="$2"; shift 2 ;;
    --mtls-port) MTLS_PORT="$2"; shift 2 ;;
    --tunnel-port) TUNNEL_PORT="$2"; shift 2 ;;
    -h|--help)
      echo "Usage: $0 [--docker] [--data-dir PATH] [--san-ips IP1,IP2] [--webui-port 6280] [--portal-port 6278] [--mtls-port 6279] [--tunnel-port 0]"
      exit 0
      ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done

CERT_DIR="${DATA_DIR}/certs"
mkdir -p "${CERT_DIR}"
umask 077

if [ ! -f "${CERT_DIR}/ca.crt" ] || [ ! -f "${CERT_DIR}/ca.key" ]; then
  echo "[MAST Bootstrap] Generating fresh ECDSA P-256 Root CA in ${CERT_DIR}..."
  openssl ecparam -name prime256v1 -genkey -noout -out "${CERT_DIR}/ca.key"
  openssl req -x509 -new -key "${CERT_DIR}/ca.key" -sha256 -days 1825 \
    -subj "/CN=MAST-Root-CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -out "${CERT_DIR}/ca.crt"
  chmod 600 "${CERT_DIR}/ca.key"
  chmod 644 "${CERT_DIR}/ca.crt"
fi

if [ ! -f "${CERT_DIR}/master.crt" ] || [ ! -f "${CERT_DIR}/master.key" ]; then
  echo "[MAST Bootstrap] Generating Master TLS/mTLS certificate (SAN IPs: ${SAN_IPS})..."
  SAN_ENTRIES="DNS:localhost,DNS:mass-master,IP:127.0.0.1"
  OLD_IFS="${IFS}"
  IFS=','
  for ip in ${SAN_IPS}; do
    trimmed="$(echo "${ip}" | tr -d ' \t\r\n')"
    if [ -n "${trimmed}" ] && [ "${trimmed}" != "127.0.0.1" ]; then
      SAN_ENTRIES="${SAN_ENTRIES},IP:${trimmed}"
    fi
  done
  IFS="${OLD_IFS}"

  EXT_FILE="${CERT_DIR}/.master_ext.cnf"
  cat > "${EXT_FILE}" <<EOF
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth,clientAuth
subjectAltName=${SAN_ENTRIES}
EOF
  openssl ecparam -name prime256v1 -genkey -noout -out "${CERT_DIR}/master.key"
  openssl req -new -key "${CERT_DIR}/master.key" -subj "/CN=mass-master" -out "${CERT_DIR}/master.csr"
  openssl x509 -req -in "${CERT_DIR}/master.csr" \
    -CA "${CERT_DIR}/ca.crt" -CAkey "${CERT_DIR}/ca.key" -CAcreateserial \
    -out "${CERT_DIR}/master.crt" -days 365 -sha256 -extfile "${EXT_FILE}"
  rm -f "${CERT_DIR}/master.csr" "${EXT_FILE}"
  chmod 600 "${CERT_DIR}/master.key"
  chmod 644 "${CERT_DIR}/master.crt"
fi

CA_FP="$(openssl x509 -in "${CERT_DIR}/ca.crt" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f')"
echo "[MAST Bootstrap] Root CA SHA-256: ${CA_FP}"
echo "[MAST Bootstrap] Data dir: ${DATA_DIR}"
echo "[MAST Bootstrap] WebUI: https://127.0.0.1:${WEBUI_PORT} (recovery token written to ${DATA_DIR}/webui_token.txt on first run)"

if [ ! -x "${APP_DIR}/mass_master" ]; then
  echo "[MAST Bootstrap] ERROR: mass_master binary not found in ${APP_DIR}" >&2
  exit 1
fi

if [ "${DOCKER_MODE}" -eq 1 ]; then
  cd "${DATA_DIR}"
  exec "${APP_DIR}/mass_master" \
    --db "${DATA_DIR}/mass_state.db" \
    --ca "${CERT_DIR}/ca.crt" \
    --cert "${CERT_DIR}/master.crt" \
    --key "${CERT_DIR}/master.key" \
    --listen-host "${BIND_HOST}" \
    --portal-port "${PORTAL_PORT}" \
    --mtls-port "${MTLS_PORT}" \
    --webui-host "${WEBUI_BIND_HOST}" \
    --webui-port "${WEBUI_PORT}" \
    --webui-dir "${APP_DIR}/webui" \
    --tunnel-port "${TUNNEL_PORT}"
fi

echo "[MAST Bootstrap] Ready. Start Master with:"
echo "  ${APP_DIR}/mass_master --db ${DATA_DIR}/mass_state.db --ca ${CERT_DIR}/ca.crt --cert ${CERT_DIR}/master.crt --key ${CERT_DIR}/master.key --portal-port ${PORTAL_PORT} --mtls-port ${MTLS_PORT} --webui-host ${WEBUI_BIND_HOST} --webui-port ${WEBUI_PORT} --webui-dir ${APP_DIR}/webui --tunnel-port ${TUNNEL_PORT}"
