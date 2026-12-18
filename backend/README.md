# MASS Backend (`v6.0.0` — Linux & Windows, C++20 / CMake)

This directory contains the native C++20 server and node agent behind MASS Portal. It compiles cleanly on Linux (x86_64 and ARM64 / Raspberry Pi) and Windows (MSVC + vcpkg), providing fleet telemetry, unlimited node scaling (base 16), the embedded Master WebUI Control Panel (`:6280`), persistent remote shells, remote desktop streaming (X11/Wayland and Win32 GDI+/SendInput), SHA-256 verified file transfers, and Distributed AGI Mesh orchestration with per-chat `mem.md` memory across Ollama / OpenAI-compatible local LLMs.

## Ports

| Port | Binary | Protocol & Role |
| :--- | :--- | :--- |
| `6277` | `mass_master` | Android Portal HTTPS API (TLS 1.3, ECDSA P-256 + 30 s nonce + `X-MASS-E2E: v1`) |
| `6280` | `mass_master` | Master WebUI Control Panel (localhost HTTP / off-localhost TLS 1.3, PBKDF2 password + HttpOnly/CSRF) |
| `8444` | `mass_master` | Internal Node & IDE Coordinator (TLS 1.3 mTLS + `CN` role isolation) |
| `8445` | `mass_node` | Node mTLS control endpoint (shell, remote desktop, file transfers, actions) |
| `11434` | Ollama *(optional)* | Local LLM runtime (`/api/tags`, `/api/ps`, `/api/generate`) |

> For off-LAN access, prefer connecting over a VPN like **Tailscale** or **WireGuard** rather than exposing these ports via router port forwarding.

## Quick Launch

### Windows

```bat
REM Start Master + local Node:
start_mass_v3.bat

REM Issue a dedicated per-node cert on Master, then copy certs\nodes\<NODE_ID>\{ca.crt,node.crt,node.key} to the new host:
build\Release\mass-cli.exe node issue-cert --node-id <NODE_ID> --ip <NODE_IP>
setup_mass_node_v3.bat --node-id <NODE_ID> --master-ip <MASTER_IP>
```

### Linux & Raspberry Pi

```bash
sudo apt update
sudo apt install -y build-essential cmake pkg-config libssl-dev libsqlite3-dev nlohmann-json3-dev scrot xdotool wmctrl ffmpeg

chmod +x start_mass_v3.bash setup_mass_node_v3.bash scripts/mass_server.sh scripts/mass_node.sh
./start_mass_v3.bash

# Issue a dedicated per-node cert on Master, then copy certs/nodes/<NODE_ID>/{ca.crt,node.crt,node.key} to the new host:
./build/mass-cli node issue-cert --node-id <NODE_ID> --ip <NODE_IP>
./setup_mass_node_v3.bash --node-id <NODE_ID> --master-ip <MASTER_IP>
```

## Manual Build & Unit Tests

### Linux

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j"$(nproc)"
ctest --test-dir build --output-on-failure
```

To build with `-Werror` and ASan/UBSan enabled (as run in CI):

```bash
cmake -S . -B build-asan -DCMAKE_BUILD_TYPE=RelWithDebInfo -DMASS_WERROR=ON -DMASS_ENABLE_SANITIZERS=ON
cmake --build build-asan -j"$(nproc)"
ctest --test-dir build-asan --output-on-failure
```

### Windows (MSVC + vcpkg)

```powershell
vcpkg install openssl:x64-windows sqlite3:x64-windows nlohmann-json:x64-windows
cmake -S . -B build -A x64 `
  -DCMAKE_TOOLCHAIN_FILE="$env:VCPKG_ROOT\scripts\buildsystems\vcpkg.cmake" `
  -DVCPKG_TARGET_TRIPLET=x64-windows
cmake --build build --config Release --parallel
ctest --test-dir build -C Release --output-on-failure
```

## Managing Devices, Nodes & Keys (`mass-cli`)

```bash
# Generate a fresh 6-digit pairing code (60s TTL, max 5 failed attempts) + Master CA SHA-256 fingerprint
./build/mass-cli --db mass_state.db device pair-code --ca certs/ca.crt

# Issue a dedicated per-node mTLS certificate (CN=<NODE_ID>)
./build/mass-cli node issue-cert --node-id rpi5-lab --ip 10.10.0.15

# Show paired device and cluster status
./build/mass-cli --db mass_state.db status

# Revoke a lost phone or IDE key
./build/mass-cli --db mass_state.db device revoke
./build/mass-cli --db mass_state.db ide revoke
```

## Security

Core protections (`X-MASS-E2E: v1` bound to the pinned CA, agent-side command signature verification, per-node `CN` enforcement, and 5-attempt pairing lockout) are enabled by default. See [SECURITY.md](SECURITY.md) for the threat model and additional options (`--attestation-roots`, Named Cloudflare Tunnel, and `--shell-allowlist`).
