# Mast Operation Mesh

[![CI](https://github.com/Proffware/MAST-Operation-Mesh/actions/workflows/ci.yml/badge.svg)](https://github.com/Proffware/MAST-Operation-Mesh/actions/workflows/ci.yml)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPLv3-blue.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/Proffware/MAST-Operation-Mesh?include_prereleases)](https://github.com/Proffware/MAST-Operation-Mesh/releases)
[![Security Policy](https://img.shields.io/badge/Security-THREAT__MODEL.md-brightgreen)](THREAT_MODEL.md)
[![Reproducible Builds](https://img.shields.io/badge/Supply_Chain-Reproducible_%26_Verifiable-informational)](docs/REPRODUCIBLE_BUILDS.md)

**Mast Operation Mesh V7.0.0 (`EUS-7.0-rc8`)** is a free, open-source (**GNU AGPLv3**), self-hosted remote monitoring, management (RMM), and local AI orchestration platform built in **C++20** with **SQLite WAL**.

- **No license keys. No subscriptions. No device limits. No phone-home telemetry.**
- Runs completely offline on your LAN, homelab, WireGuard/Tailscale VPN, or optional zero-knowledge `mass_relay` opaque TLS passthrough relay.
- Single lightweight native backend (`mass_master`, `mass_node`, `mass-cli`, `mass_relay`) with an embedded WebUI and companion Android app.

> **Security & Verification:** Review [`THREAT_MODEL.md`](THREAT_MODEL.md), [`SECURITY.md`](SECURITY.md), and [`docs/REPRODUCIBLE_BUILDS.md`](docs/REPRODUCIBLE_BUILDS.md). Windows binaries are currently **unsigned** by default; self-hosters can verify upstream Ed25519 + SHA-256 digests offline (`scripts/verify_release.sh` / `.ps1`) and re-sign with their own Azure Artifact Signing or PFX cert via [`.github/workflows/self-host-sign.template.yml`](.github/workflows/self-host-sign.template.yml).

## Quick Start (< 5 Minutes)

- **Docker Compose:**
  ```sh
  cp .env.example .env
  docker compose up -d --build
  ```
- **Native Guided Bootstrap:** `./scripts/bootstrap_master.sh` (Linux) or `.\scripts\bootstrap_master.ps1` (Windows PowerShell).
- **Scoped Agent Onboarding:** Open **+ Add Node** in WebUI, pick Organization / Client / Site / Group, and paste the generated single-use PowerShell or `sh` command (`scripts/install_node.{ps1,sh}`). Join tokens are SHA-256 hashed at rest, revocable, and tenant-bound.

---

## Key Features

### Fleet Control & Monitoring
- **Live Telemetry:** CPU, RAM, GPU, temperature, disk utilization, and network interface/port monitoring.
- **Remote Desktop (MJPEG):** Live screen streaming, monitor selection, and mouse/keyboard control (exempt from generic per-IP API rate limits while keeping auth, RBAC, and CSRF enforcement).
- **Remote Console & Shell:** Multi-tab remote shell sessions with shell-free allowlisted execution options and sudo/elevation prompt support.
- **File Manager:** Chunked upload/download with SHA-256 verification, directory browsing, rename, move, delete, and Unicode path support.
- **Wake-on-LAN:** Send UDP magic packets from Master to wake offline machines on the LAN.
- **System & Windows Controls:** Process list/termination, window management (focus, minimize, maximize, tile/snap), clipboard, and cancellable shutdown/restart/sleep countdowns.

### Fleet Operations (RMM)
- **Patch Management:** Fleet patch scanning, critical update installation, and Fleet Compliance Matrix.
- **Cloud Backup:** Backup targets, jobs, and run history with real archive creation, SHA-256 verification, and DPAPI-encrypted target secrets at rest.
- **Multi-Tenant Policies & Tickets:** Tenant hierarchy, group-scoped execution policies, tickets with tenant-isolated internal technician notes, and status tracking.
- **Alerts & Event Backbone:** Alert routing with quiet hours and notification channels (SMTP, Telegram, Slack, Teams, Webhook).
- **Hardware, Software & Posture Checks:** Inventory snapshots, SMART/disk checks, AV/EDR and BitLocker posture checks, OS event logs, scheduled scripts, and LAN device discovery.

### SI Mesh (Optional Local AI Orchestration)
- **Auto-Detect & Auto-Start `llama.cpp`:** Automatically discovers `llama-server` (PATH, WinGet, standard install dirs) and local `.gguf` models (plus raw GGUF blobs in `~/.ollama/models/blobs`), auto-starts `llama-server` with `-c 0 --jinja` when enabled, and probes `/props`, `/v1/models`, and `/models`.
- **Multi-Runtime Support:** Works with **llama.cpp** (`:18080`, `:8080`, `:8081`), **Ollama** (`:11434`), **LM Studio** (`:1234`), and custom OpenAI-compatible endpoints (`:8000` or configured URLs).
- **No Artificial Token Limits:** Default `num_ctx = 0` and `max_tokens = 0` (unlimited / model native context window). Ollama queries automatically query `/api/show` for the model's native `context_length` and pass `num_predict: -1`; `llama.cpp` requests pass `n_predict: -1`. Session memory (`mem.md`), conversation history, and tool observations are passed without artificial truncation.
- **38 Native Tools & Enforced Approval Gate:** Native tool calling for files, system diagnostics, processes, windows, network, desktop, clipboard, and power — gated in C++ under `strict`, `hybrid`, or `autonomous` policy with single-use approvals.

### Unified Configuration Center
- **53 Typed Settings across 7 Categories:** `Startup`, `Network`, `Backend/Runtime`, `Security`, `Frontend/UI`, `Thresholds`, and `Advanced` — single source of truth defined in `backend/include/mass/config_schema.hpp` and `backend/src/common/config_schema.cpp`.
- **Atomic Persistence & Precedence:** Stored atomically in `config.json` (`User Saved Setting > Environment Variable > Schema Default`).
- **Hot-Reload & Graceful Restart:** Runtime, UI, threshold, and `llama.cpp` settings apply immediately; startup settings display a **Restart Required** banner with a one-click **Graceful Restart Master** button.
- **Security & Portability:** Secret fields are DPAPI-encrypted at rest, masked in API responses (`••••••••`), preserved on blank patches, and excluded from JSON export/import.

### Security Architecture
- **Mutual TLS (mTLS) & Stage 6-0 Enrollment:** Nodes generate their own private keys locally and submit CSRs; Master pins `ca_sha256` during the TLS handshake, binds join tokens to `node_id`/tenant/group, enforces short certificate validity, and applies strict SYSTEM/owner DACLs on Windows private keys.
- **Zero-Trust Auth & RBAC:** PBKDF2-HMAC-SHA256 (210,000 iterations) master password, CSRF protection, per-IP rate limiting on non-desktop APIs, API keys, and RBAC roles (`admin`, `operator`, `readonly`, `client_portal`).
- **Origin Signing & Audit Log:** ECDSA P-256 command origin signing, SSRF guards on outbound URLs, strict allowlisted shell-free execution, and an append-only SQLite audit log with chain integrity checks.

---

## Quick Start

### Windows
1. Download **`Mast-Operation-Mesh-Installer.exe`** (and `SHA256SUMS.txt` to verify) from [GitHub Releases](https://github.com/Proffware/MAST-Operation-Mesh/releases).
2. Run the installer as Administrator to set up the Master server, local Node agent, WebUI (`http://127.0.0.1:6280`), mTLS certificates, firewall rules, Start Menu shortcuts, and **Windows Apps & Features** registration (with built-in `--uninstall` and silent `--install-master --quiet` support) under `C:\Program Files\MAST-Operation-Mesh`.
3. To add another machine, generate a single-use Join Token from the WebUI and run the installer or `setup_mass_node_v3.bat` on that node.
4. Ready-to-submit **WinGet** manifests (`Proffware.MastOperationMesh`) live in `installer/windows/winget/` — see [`docs/WINDOWS_SIGNING_AND_DISTRIBUTION.md`](docs/WINDOWS_SIGNING_AND_DISTRIBUTION.md).

### Linux (x64 & ARM64)
```bash
tar -xzf mass-backend-linux-*.tar.gz
cd mass-backend-linux-*
./start_mass_v3.bash --auto        # Start Master + local Node
./setup_mass_node_v3.bash          # Enroll an additional Node
```
*(A lightweight Tkinter GUI installer is also included at `installer/linux/mass_installer_gui.py`.)*

### Build from Source (Windows / CMake + vcpkg)
```powershell
cmake -S backend -B backend/build -DCMAKE_BUILD_TYPE=Release -DMASS_WERROR=ON `
  -DCMAKE_TOOLCHAIN_FILE="$env:VCPKG_ROOT/scripts/buildsystems/vcpkg.cmake"
cmake --build backend/build --config Release --parallel
ctest --test-dir backend/build -C Release --output-on-failure
```

### Build from Source (Linux)
```bash
cmake -S backend -B backend/build -DCMAKE_BUILD_TYPE=Release -DMASS_WERROR=ON
cmake --build backend/build -j"$(nproc)"
ctest --test-dir backend/build --output-on-failure
```

### Windows Installer Build
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File installer/windows/build_installer.ps1
```
Outputs `installer/windows/Mast-Operation-Mesh-Installer.exe`.

---

## Ports & Default Configuration

| Service | Default Bind | Port | Notes |
| :--- | :--- | :---: | :--- |
| Portal HTTPS | `0.0.0.0` | `6277` | TLS 1.3 enrollment, Android app & LAN discovery |
| Node mTLS | `0.0.0.0` | `8444` | Mutual-TLS node heartbeats & telemetry |
| Master WebUI | `127.0.0.1` | `6280` | Control panel (keep loopback unless behind VPN) |
| llama.cpp (auto-start) | `127.0.0.1` | `18080` | Configurable via `runtime.llama_cpp_port` |

All ports, hosts, limits, AI settings, and UI options can be managed in **Settings → Unified Configuration Center** or via `MASS_*` environment variables.

---

## Project Layout

```text
backend/
  include/mass/        # C++20 headers (config_schema, ssa, rmm, crypto, webui, ...)
  src/common/          # Crypto, auth, DB, RMM core, unified config store
  src/master/          # master_server, webui_server, ssa_client, discovery, file_transfer
  src/node/            # node_agent, telemetry, remote_desktop, shell_session, rmm_tools
  src/cli/             # mass-cli utility
  tests/               # GoogleTest unit & security test suite (110 tests)
  webui/               # Embedded frosted-glass control panel (index.html, app.js, vendor/)
installer/
  windows/             # MastOperationMeshInstaller.cs & build_installer.ps1
  linux/               # mass_installer_gui.py
android/               # Companion Android Kotlin/Jetpack Compose client
tests/e2e/             # End-to-end Python test harness
```

---

## Documentation

- [`SECURITY.md`](SECURITY.md) — Threat model, security controls, and reporting policy.
- [`docs/WINDOWS_SIGNING_AND_DISTRIBUTION.md`](docs/WINDOWS_SIGNING_AND_DISTRIBUTION.md) — Free Windows Apps & Features registration, WinGet manifests, SignPath Foundation signing policy, and Microsoft WDSI submission.
- [`CHANGELOG.md`](CHANGELOG.md) — Version and release candidate history.
- [`RELAY_ARCHITECTURE_DESIGN.md`](RELAY_ARCHITECTURE_DESIGN.md) — Planned NAT relay design (Rev 3).
- [`RMM_ROADMAP_V7.md`](RMM_ROADMAP_V7.md) — V7 roadmap and milestone notes.
- [`LICENSE`](LICENSE) — GNU AGPLv3 license text.

---

## Verification Status

- **C++ Unit & Security Tests:** `110 / 110 PASS` (Windows MSVC Release, `-DMASS_WERROR=ON`, 0 errors / 0 warnings).
- **Windows E2E & Security Regression Tests:** `33` Python E2E tests (`tests/e2e/`).
- **Linux x64 CI (Release & ASan/UBSan):** `-DMASS_WERROR=ON` clean build (`quote_win_arg` guarded for Windows).
- **WebUI JS Syntax:** Verified cleanly with `node --check backend/webui/app.js`.
- **Android Client:** Included in `android/` (APK builds run in GitHub Actions release workflow).

---

## License

Licensed under the **GNU Affero General Public License v3.0 (AGPLv3)**. Free, open source, no license key, no device limit. See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).
