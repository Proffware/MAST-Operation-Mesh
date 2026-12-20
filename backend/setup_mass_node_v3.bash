#!/usr/bin/env bash
# MASS Backend — Clean Node Installer (Server Rack / Workstation / NAS / PC)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MASS_VER="5.3.0"
for _vf in "${SCRIPT_DIR}/VERSION" "${SCRIPT_DIR}/mass-backend/VERSION" "${SCRIPT_DIR}/../VERSION"; do
    if [[ -f "${_vf}" ]]; then
        _v="$(tr -d ' \t\r\n' < "${_vf}" 2>/dev/null || true)"
        [[ -n "${_v}" ]] && MASS_VER="${_v}" && break
    fi
done

C_CYAN='\033[1;36m'
C_GREEN='\033[1;32m'
C_RED='\033[1;31m'
C_DIM='\033[0;90m'
C_BOLD='\033[1m'
C_RST='\033[0m'

ok()   { printf "\r\033[K  ${C_GREEN}✔${C_RST} %s\n" "$1"; }
fail() { printf "\r\033[K  ${C_RED}✖${C_RST} %s\n" "$1"; exit 1; }

WAVE_PID=""
start_wave() {
    local msg="$1"
    (
        local frames=("Mass" "mAss" "maSs" "masS" "maSs" "mAss")
        local i=0
        while true; do
            printf "\r\033[K  ${C_CYAN}[%s]${C_RST} %s" "${frames[$i]}" "${msg}"
            i=$(( (i + 1) % ${#frames[@]} ))
            sleep 0.14
        done
    ) &
    WAVE_PID=$!
}

stop_wave() {
    if [[ -n "${WAVE_PID}" ]]; then
        kill "${WAVE_PID}" >/dev/null 2>&1 || true
        wait "${WAVE_PID}" >/dev/null 2>&1 || true
        WAVE_PID=""
        printf "\r\033[K"
    fi
}
trap stop_wave EXIT

clear 2>/dev/null || true
printf "${C_CYAN}"
cat << 'BANNER'
█   █  ███   ████  ████     █ ████   ███  ████  █████  ███  █
██ ██░█ ░░█ █ ░░░░█ ░░░░   █ ░█░░░█ █ ░░█ █░░░█  ░█░░░█ ░░█ █░
█░█ █░█████░ ███░░░███░░░ █ ░ ████░░█░ ░█░████░░  █░░░█████░█░░
█░░░█░█░░░█░░ ░░█   ░░█  █ ░ ░█░░░░ █░░ █░█░░█░ ░ █░░ █░░░█░█░░
█░░ █░█░░░█░████░░████░░█ ░ ░ █░░░░░ ███ ░█░░░█░  █░░ █░░░█░█████
 ░░  ░░░░  ░░░░░░ ░░░░░ ░░ ░   ░░     ░░░ ░░░  ░   ░░  ░░  ░░░░░░░
  ░   ░ ░   ░ ░░░░  ░░░░  ░     ░      ░░░  ░   ░   ░   ░   ░ ░░░░░
BANNER
printf "${C_BOLD}                V%s • Cross-Platform (NODE)${C_RST}\n\n" "${MASS_VER}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="${SCRIPT_DIR}"
if [[ ! -f "${ROOT_DIR}/CMakeLists.txt" && ! -x "${ROOT_DIR}/build/mass_node" ]]; then
    if [[ -f "${ROOT_DIR}/mass-backend/CMakeLists.txt" || -x "${ROOT_DIR}/mass-backend/build/mass_node" ]]; then
        ROOT_DIR="${ROOT_DIR}/mass-backend"
    elif [[ -f "${ROOT_DIR}/../CMakeLists.txt" || -x "${ROOT_DIR}/../build/mass_node" ]]; then
        ROOT_DIR="$(cd "${ROOT_DIR}/.." && pwd)"
    fi
fi

MASTER_IP=""
MASTER_PORT=8444
NODE_PORT=8445
NODE_ID=""
ROLE=""
JOIN_URI=""
SKIP_DEPS=0
AUTO_MODE=0
RUN_USER="${SUDO_USER:-$USER}"
RUN_HOME="$(eval echo "~${RUN_USER}")"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --master-ip)   MASTER_IP="$2"; shift 2 ;;
        --master-port) MASTER_PORT="$2"; shift 2 ;;
        --port)        NODE_PORT="$2"; shift 2 ;;
        --node-id)     NODE_ID="$2"; shift 2 ;;
        --role)        ROLE="$2"; shift 2 ;;
        --join|--enroll) JOIN_URI="$2"; shift 2 ;;
        --skip-deps)   SKIP_DEPS=1; shift ;;
        --auto)        AUTO_MODE=1; shift ;;
        *) shift ;;
    esac
done

if [[ -f "${ROOT_DIR}/.mass_linux_node_config.sh" ]]; then
    # shellcheck disable=SC1091
    source "${ROOT_DIR}/.mass_linux_node_config.sh" || true
fi

DEFAULT_NAME="$(hostname 2>/dev/null || echo 'mass-node-01')"
if [[ -z "${NODE_ID}" ]]; then
    if [[ "${AUTO_MODE}" -eq 1 ]]; then
        NODE_ID="${SAVED_N_ID:-$DEFAULT_NAME}"
    else
        printf "  ${C_BOLD}Bu cihazı nasıl tanımlamak istersiniz?${C_RST}\n"
        read -r -p "  Cihaz adı [${SAVED_N_ID:-$DEFAULT_NAME}]: " CUSTOM_NAME
        NODE_ID="${CUSTOM_NAME:-${SAVED_N_ID:-$DEFAULT_NAME}}"
    fi
fi
if [[ -z "${ROLE}" ]]; then
    if [[ "${AUTO_MODE}" -eq 1 ]]; then
        ROLE="${SAVED_N_ROLE:-pc}"
    else
        printf "  Cihaz rolü seçin: ${C_DIM}(1) Server Rack  (2) Workstation  (3) NAS  (4) Kişisel PC  (5) Sunucu${C_RST}\n"
        read -r -p "  Seçim [4]: " ROLE_CHOICE
        case "${ROLE_CHOICE:-4}" in
            1) ROLE="rack" ;;
            2) ROLE="workstation" ;;
            3) ROLE="nas" ;;
            5) ROLE="server" ;;
            *) ROLE="pc" ;;
        esac
    fi
fi
if [[ -n "${JOIN_URI}" && -z "${MASTER_IP}" ]]; then
    MASTER_IP="$(echo "${JOIN_URI}" | sed -nE 's|^mass-join://([^:/]+).*|\1|p')"
fi
DEF_MASTER_IP="${SAVED_MASTER_IP:-}"
if [[ -z "${MASTER_IP}" ]]; then
    if [[ "${AUTO_MODE}" -eq 1 ]]; then
        MASTER_IP="${DEF_MASTER_IP}"
    else
        read -r -p "  Ana MASS Master IP veya mass-join:// token [${DEF_MASTER_IP}]: " IN_MIP
        if [[ "${IN_MIP}" == mass-join://* ]]; then
            JOIN_URI="${IN_MIP}"
            MASTER_IP="$(echo "${JOIN_URI}" | sed -nE 's|^mass-join://([^:/]+).*|\1|p')"
        else
            MASTER_IP="${IN_MIP:-$DEF_MASTER_IP}"
        fi
    fi
fi
echo ""

[[ -n "${MASTER_IP}" ]] || fail "Master IP belirtilmedi."
[[ -f "${ROOT_DIR}/CMakeLists.txt" || -x "${ROOT_DIR}/build/mass_node" ]] || fail "Ne CMakeLists.txt ne de hazır build/mass_node bulundu."

cat > "${ROOT_DIR}/.mass_linux_node_config.sh" <<EOF
SAVED_N_ID="${NODE_ID}"
SAVED_N_ROLE="${ROLE}"
SAVED_MASTER_IP="${MASTER_IP}"
EOF

CERTS_DIR="${ROOT_DIR}/certs"
BUILD_DIR="${ROOT_DIR}/build"
LOG_FILE="${ROOT_DIR}/mass_node_setup.log"
: > "${LOG_FILE}"

mkdir -p "${CERTS_DIR}"
if [[ -z "${JOIN_URI}" && ( ! -f "${CERTS_DIR}/ca.crt" || ! -f "${CERTS_DIR}/node.crt" || ! -f "${CERTS_DIR}/node.key" ) ]]; then
    if [[ "${AUTO_MODE}" -eq 0 ]]; then
        read -r -p "  Master WebUI (+ Add Node) Join Token [mass-join://...]: " JOIN_URI || true
    fi
fi
if [[ -z "${JOIN_URI}" ]]; then
    if [[ ! -f "${CERTS_DIR}/ca.crt" || ! -f "${CERTS_DIR}/node.crt" || ! -f "${CERTS_DIR}/node.key" ]]; then
        fail "Eksik mTLS sertifikalari. Master WebUI'dan (+ Add Node) Join Token alip '--join mass-join://...' parametresiyle calistirin."
    fi
    chmod 600 "${CERTS_DIR}/node.key" || true
    ok "Cluster mTLS sertifikaları doğrulandı"
else
    ok "Join Token alındı — kurulum sırasında otomatik mTLS kaydı yapılacak"
fi

sudo -v

if [[ "${SKIP_DEPS}" -eq 0 ]]; then
    start_wave "Sistem bağımlılıkları kontrol ediliyor..."
    if command -v apt-get >/dev/null 2>&1; then
        sudo apt-get install -y -qq build-essential cmake pkg-config libssl-dev \
            libsqlite3-dev nlohmann-json3-dev openssl ffmpeg scrot xdotool wmctrl >>"${LOG_FILE}" 2>&1 || true
    elif command -v dnf >/dev/null 2>&1; then
        sudo dnf install -y gcc-c++ cmake openssl-devel sqlite-devel json-devel \
            openssl ffmpeg scrot xdotool wmctrl >>"${LOG_FILE}" 2>&1 || true
    elif command -v pacman >/dev/null 2>&1; then
        sudo pacman -Sy --noconfirm --needed base-devel cmake openssl sqlite \
            nlohmann-json ffmpeg scrot xdotool wmctrl >>"${LOG_FILE}" 2>&1 || true
    fi
    stop_wave
    ok "Sistem bağımlılıkları hazır"
fi

sudo systemctl stop mass-node >/dev/null 2>&1 || true
sudo pkill -9 mass_node >/dev/null 2>&1 || true

if [[ -x "${BUILD_DIR}/mass_node" ]] && [[ "${SKIP_DEPS}" -eq 1 || ! -f "${ROOT_DIR}/CMakeLists.txt" ]]; then
    ok "Hazır mass_node V${MASS_VER} ikilisi kullanılıyor"
else
    start_wave "mass_node V${MASS_VER} derleniyor..."
    if cmake -S "${ROOT_DIR}" -B "${BUILD_DIR}" -DCMAKE_BUILD_TYPE=Release -DMASS_BUILD_TESTS=OFF >>"${LOG_FILE}" 2>&1 && \
       cmake --build "${BUILD_DIR}" --target mass_node -j"$(nproc 2>/dev/null || echo 4)" >>"${LOG_FILE}" 2>&1; then
        stop_wave
        ok "mass_node V${MASS_VER} derlendi"
    else
        stop_wave
        printf "  ${C_RED}✖ Derleme hatası:${C_RST}\n"
        tail -n 20 "${LOG_FILE}"
        exit 1
    fi
fi

LOCAL_IP="$(ip route get "${MASTER_IP}" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") {print $(i+1); exit}}' || true)"
if [[ -z "${LOCAL_IP}" || "${LOCAL_IP}" == 127.* ]]; then
    LOCAL_IP="$(hostname -I 2>/dev/null | tr ' ' '\n' | grep -vE '^(127\.|169\.254\.|192\.168\.56\.|172\.(1[6-9]|2[0-9]|3[0-1])\.)' | head -n 1 || echo '127.0.0.1')"
fi
[[ -z "${LOCAL_IP}" ]] && LOCAL_IP="127.0.0.1"

if [[ -n "${JOIN_URI}" ]]; then
    start_wave "Master üzerinden bu cihaza özel mTLS sertifikası alınıyor..."
    if "${BUILD_DIR}/mass_node" --enroll "${JOIN_URI}" --enroll-only \
        --node-id "${NODE_ID}" --role "${ROLE}" --ip "${LOCAL_IP}" \
        --cert "${CERTS_DIR}/node.crt" --key "${CERTS_DIR}/node.key" --ca "${CERTS_DIR}/ca.crt" >>"${LOG_FILE}" 2>&1; then
        stop_wave
        chmod 600 "${CERTS_DIR}/node.key" || true
        ok "Dedicated mTLS sertifikası otomatik olarak alındı (CN=${NODE_ID})"
    else
        stop_wave
        tail -n 15 "${LOG_FILE}"
        fail "Otomatik sertifika kaydı başarısız oldu. Join Token süresi dolmuş veya Master erişilemiyor olabilir."
    fi
fi

# Node cihazında yanlışlıkla açılmış yerel mass-master varsa durdur ve devre dışı bırak
sudo systemctl disable --now mass-master mass-tunnel >/dev/null 2>&1 || true
sudo systemctl stop mass-node >/dev/null 2>&1 || true
sudo pkill -9 mass_master >/dev/null 2>&1 || true
sudo pkill -9 mass_node >/dev/null 2>&1 || true

sudo iptables -C INPUT -p tcp --dport "${NODE_PORT}" -j ACCEPT >/dev/null 2>&1 || \
    sudo iptables -I INPUT -p tcp --dport "${NODE_PORT}" -j ACCEPT >/dev/null 2>&1 || true
if command -v ufw >/dev/null 2>&1 && sudo ufw status 2>/dev/null | grep -q "Status: active"; then
    sudo ufw allow "${NODE_PORT}/tcp" >/dev/null 2>&1 || true
fi
ok "Güvenlik duvarı (:${NODE_PORT}) ayarlandı"

mkdir -p "${ROOT_DIR}/logs"
XAUTH_PATH="${XAUTHORITY:-${RUN_HOME}/.Xauthority}"
DISP_VAL="${DISPLAY:-:0}"

sudo tee /etc/systemd/system/mass-node.service >/dev/null <<EOF
[Unit]
Description=MASS Backend V${MASS_VER} Node (${NODE_ID} - ${ROLE})
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${RUN_USER}
NoNewPrivileges=yes
PrivateTmp=yes
WorkingDirectory=${ROOT_DIR}
Environment=DISPLAY=${DISP_VAL}
Environment=XAUTHORITY=${XAUTH_PATH}
ExecStart=${BUILD_DIR}/mass_node --require-cmd-sig --node-id ${NODE_ID} --role ${ROLE} --master-host ${MASTER_IP} --master-port ${MASTER_PORT} --port ${NODE_PORT} --ip ${LOCAL_IP} --cert ${CERTS_DIR}/node.crt --key ${CERTS_DIR}/node.key --ca ${CERTS_DIR}/ca.crt --log-file ${ROOT_DIR}/logs/node.log
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable --now mass-node.service >/dev/null 2>&1
sleep 2

if [[ "$(sudo systemctl is-active mass-node 2>/dev/null || true)" == "active" ]]; then
    ok "mass-node servisi aktif (${NODE_ID} • ${ROLE})"
else
    fail "mass-node başlatılamadı (sudo journalctl -u mass-node -n 20)."
fi

echo ""
printf "  ${C_BOLD}Sürüm  :${C_RST} V%s\n" "${MASS_VER}"
printf "  ${C_BOLD}Düğüm  :${C_RST} %s (%s) • %s:%s\n" "${NODE_ID}" "${ROLE}" "${LOCAL_IP}" "${NODE_PORT}"
printf "  ${C_BOLD}Master :${C_RST} https://%s:%s (mTLS)\n\n" "${MASTER_IP}" "${MASTER_PORT}"
