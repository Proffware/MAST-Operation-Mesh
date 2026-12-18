# Mast Operation Mesh (`v7.0.0`(rc6 released))

<img width="400" height="225" alt="MAST" src="https://github.com/user-attachments/assets/550c1a58-7661-4f8f-ae02-5c9cd53a6bd5" />

**Mast Operation Mesh** is a **free, open source (GNU AGPLv3)**, self-hosted, local-AI-native **Fleet Operations & SI Mesh** platform written in **C++20**, **Kotlin (Android)**, and vanilla **HTML/JS**. It manages Windows and Linux machines over mutual TLS (mTLS) with a server-enforced policy gate, multi-tenant RBAC, tamper-evident audit logging, remote desktop, persistent shell, file management, patching/inventory, and local LLM orchestration (**SI Mesh**) — with **no license key, no device limit, no cloud dependency, and zero phone-home**.

> **Özet (Türkçe):** Mast Operation Mesh, bulut bağımlılığı ve lisans/cihaz sınırı olmadan yerel ağdaki veya VPN (WireGuard/Tailscale) üzerindeki Windows ve Linux makineleri mTLS, sunucu-zorunlu politika kapısı, çok kiracılı RBAC, uzak masaüstü, terminal, yama/envanter ve yerel LLM destekli **SI Mesh** ile yöneten ücretsiz ve açık kaynaklı (GNU AGPLv3) bir operasyon platformudur.
>
> **Pre-Audit Notice:** Mast Operation Mesh is independently engineered and has **not** undergone an external third-party security audit or penetration test. Review [SECURITY.md](SECURITY.md) before exposing any port outside a private LAN or VPN.

---

## Core Architecture

```
  WebUI (:6280) / Android App (:6277 TLS 1.3 + ECDSA + E2E v1)
                          │
                          ▼
               ┌──────────────────────┐
               │     mass_master      │  SQLite (WAL) + Immutable Audit Chain
               │  MasterActionGate    │  RBAC + Effective Policy + Approvals
               │  SI Mesh Orchestrator│────► Local LLMs (Ollama / llama.cpp / LM Studio)
               └──────────┬───────────┘
                          │ mTLS (:8444 / :8445, CN == node_id)
            ┌─────────────┴─────────────┐
            ▼                           ▼
     ┌─────────────┐             ┌─────────────┐
     │  mass_node  │             │  mass_node  │
     │ Windows x64 │             │ Linux x64 / │
     │ (61 tools)  │             │   ARM64     │
     └─────────────┘             └─────────────┘
```

### Network Ports

| Port | Binary | Recommended Scope | Protocol & Purpose |
| :--- | :--- | :--- | :--- |
| `6280` | `mass_master` | `127.0.0.1` (default) / VPN | Master WebUI Control Panel (Fleet, Remote Desktop, Console, Files, System, SI Mesh, Approvals, Patches, Alerts, Scripts, Audit). Refuses non-loopback bind without TLS 1.3. |
| `6277` | `mass_master` | LAN / VPN | Android Portal HTTPS API: TLS 1.3, single-use challenge nonce + ECDSA P-256 request signing over full target + upload headers, optional/enforced `X-MASS-E2E: v1` (P-256 ECDH + HKDF-SHA256 + AES-256-GCM). |
| `8444` | `mass_master` | Private LAN / VPN only | Internal Node & Controller mTLS Coordinator (`CN == node_id` enforced; reserved controller CNs blocked). |
| `8445` | `mass_node` | Private LAN / VPN only | Node control & telemetry server (mTLS, agent-side origin signature verification, MJPEG/JPEG desktop capture, persistent shell). |
| `11434` / `18080` / `1234` | Local LLM *(optional)* | Localhost / LAN | Ollama, `llama.cpp`, LM Studio, or OpenAI-compatible inference endpoints discovered by SI Mesh. |

---

## Capabilities & Verification Status (`v7.0.0`)

Every row below reflects what is implemented and verified in the repository — without overstating unverified areas.

| Area | Status | Verified Details |
| :--- | :--- | :--- |
| **Central Policy Gate (`MasterActionGate`)** | Implemented & Verified | Private `execute_action_unchecked_`; single public `execute_action` / `authorize_or_queue` path through `enforce_policy` for WebUI, SI Mesh chat, scheduler, console, desktop, scripts, plugins, and Android portal. |
| **Execution Policies (`Strict` / `Hybrid` / `Autonomous`)** | Implemented & Verified | Server-side strictest-wins resolution (`resolve_effective_policy`). Clients can tighten but never weaken node group policy; `autonomous` requires `admin` role + `autonomous` group policy; destructive actions still enforce a cancelable countdown (`>= 15s`). |
| **Shell-Free Read-Only Allowlist** | Implemented & Verified | `parse_read_only_allowlisted_command`: executes allowlisted read-only commands directly via `argv` without a shell, with per-command flag allowlists, `<= 15s` timeout, `64 KiB` output cap, and explicit bans on shells, PowerShell subexpressions/aliases, `git`, and remote-host flags. |
| **Single-Use Hash-Bound Approvals** | Implemented & Verified | Approvals bind `(node_id, action, params)` SHA-256, 5-minute TTL, single-use consumption, and `approve_actions` RBAC capability. |
| **Prompt-Injection Defense** | Implemented & Verified | Tool calls originating from untrusted tool output (`chat_react`, `untrusted_origin=true`) always pause for explicit human approval; markdown/HTML image & link exfiltration patterns are stripped in WebUI rendering. |
| **61 Executable Fleet & Control Tools** | Implemented & Verified | `44` host control tools (`pc_control.cpp`), `16` fleet operations tools (`rmm_tools.cpp`: patching, software deploy, hardware/software inventory, AV/EDR posture, backup/BitLocker, event logs, service control, LAN discovery, SNMP v2c GET, compliance audit, signed self-update), and `1` Master-side `wol.wake`. See [RMM_ROADMAP_V7.md](RMM_ROADMAP_V7.md). |
| **Multi-Tenant Hierarchy & RBAC** | Implemented & Verified | `Organization -> Client -> Site -> Device Group -> Node`. 4 roles: `admin`, `technician`, `readonly`, `client_portal` (default-deny tenant scoping; cross-tenant requests return `403`). |
| **CSR Enrollment & TLS CA Pinning (Stage 6-0)** | Implemented & Verified | Mandatory `ca_sha256` pinned inside TLS 1.3 handshake; node generates ECDSA P-256 key locally and submits PKCS#10 CSR (`node.key` never leaves the node); Windows `PROTECTED_DACL` / POSIX `0600`; 90-day leaf certificates; `mass-cli node issue-cert` disabled unless `--unsafe-server-keygen` is passed. |
| **Signed Agent Self-Updates (V7.1)** | Implemented & Verified | Fail-closed Ed25519 signature verification against node-pinned `--update-pubkey` (request-supplied keys and arbitrary `target_binary_path` rejected), compile-time platform/arch/version checks, manifest expiry (`<= 180d`), SSRF guard, atomic swap + `.bak` rollback. |
| **Persistent Scheduled Power** | Implemented & Verified | Scheduled shutdown/restart persisted in SQLite; survives Master restarts; synchronized countdown banner and idempotent Cancel across WebUI and Android. |
| **Alerts & Notification Channels** | Implemented & Unit-Tested | Telemetry threshold & offline alerts with cooldown, quiet hours, and auto-dispatch to **native OpenSSL SMTP/SMTPS/STARTTLS email**, **Telegram**, **Slack**, **Teams**, and **HTTPS Webhooks**. Channel secrets encrypted at rest via Windows DPAPI (`dpapi_v1:`) / POSIX AES-256-GCM (`aesgcm_v1:`). |
| **Remote Desktop, Console & File Manager** | Implemented & E2E-Tested | Multi-monitor MJPEG live stream + JPEG frame polling, mouse/keyboard/clipboard control, persistent shell session, chunked SHA-256-verified file upload/download, and node-to-node transfer. |
| **SI Mesh (Local AI Compute Mesh)** | Implemented & Verified | Discovers local LLMs across Master and Edge nodes; supports `Strict` / `Hybrid` / `Autonomous` modes, session memory (`mem.md`), Markdown/Mermaid `11.17.2` diagrams, optional vision screenshot attachment, and inline chat approval cards. |
| **Android Companion App** | Implemented & CI-Built | Jetpack Compose app (`android/`), TLS 1.3 + ECDSA P-256 hardware-backed Keystore signing + `X-MASS-E2E: v1`, fleet dashboard, alerts, pending power cancel, remote desktop, console, files, and SI Mesh. |
| **Predictive Health & Control Checklist** | Implemented & Unit-Tested | Predictive trend analysis requires `>= 6` samples over `>= 30 min` (`collecting_data` before baseline). Internal self-assessment checklist mapped to KVKK / ISO 27001 / SOC 2 controls (**not** a third-party certification). |
| **NAT / Internet Relay** | **Design Only** | Documented in [RELAY_ARCHITECTURE_DESIGN.md](RELAY_ARCHITECTURE_DESIGN.md) (Rev 3); not yet implemented. Use WireGuard or Tailscale for cross-network access. |
| **macOS Agent** | **Not Implemented** | Supported targets are Windows x64, Linux x64, and Linux ARM64. |

---

## CI & Test Coverage

Automated verification in [.github/workflows/ci.yml](.github/workflows/ci.yml) and [.github/workflows/release.yml](.github/workflows/release.yml):

| Suite / Pipeline | Platform | Coverage |
| :--- | :--- | :--- |
| `backend-windows` | Windows x64 (MSVC, Release) | C++20 build + CTest unit suite (`107` tests) + 5 non-Ollama Python E2E & security regression suites (`33` tests) |
| `backend-linux` | Ubuntu x64 (GCC, Release) | C++20 build + CTest unit suite + shell script syntax check |
| `backend-linux-sanitizers` | Ubuntu x64 (GCC, `-DMASS_WERROR=ON`) | AddressSanitizer + UndefinedBehaviorSanitizer build & full CTest suite |
| `android` | Ubuntu (JDK 21, Gradle) | Kotlin JVM unit tests + Debug & Release APK builds |
| `static-analysis` | Ubuntu | `cppcheck` (`crypto.cpp`, `auth.cpp`, `db.cpp`) + GitHub CodeQL (`cpp` & `java-kotlin`) |
| `Mast Operation Mesh Release` | Windows x64, Linux x64, Linux ARM64, Android | Packages binaries, Windows GUI Installer, Android APK, `SHA256SUMS.txt`, and `latest.json` |

---

## Quick Start

### Option 1 — Prebuilt Release (`EUS-7.0`)
Download the latest release assets from [GitHub Releases](https://github.com/Proffware/MAST-PORTAL/releases) and verify checksums against `SHA256SUMS.txt`:
- **Windows:** Run `MASS-Portal-Installer.exe` (or extract `mass-backend-windows-x64.zip` and run `start_mass_v3.bat`).
- **Linux (x64 / ARM64):** Extract `mass-backend-linux-x64.tar.gz` or `mass-backend-linux-arm64.tar.gz` and run `./start_mass_v3.bash`.
- **Android:** Install the APK and pair with the 6-character pairing code shown in the Master console/WebUI.

Open the WebUI at `http://127.0.0.1:6280` on the Master host to set your initial Master Password (minimum 12 characters, letters + digits).

### Option 2 — Build from Source

#### Windows (MSVC + vcpkg)
```powershell
vcpkg install openssl:x64-windows sqlite3:x64-windows nlohmann-json:x64-windows

cmake -S backend -B backend/build -A x64 -DMASS_WERROR=ON `
  -DCMAKE_TOOLCHAIN_FILE="$env:VCPKG_ROOT\scripts\buildsystems\vcpkg.cmake" `
  -DVCPKG_TARGET_TRIPLET=x64-windows
cmake --build backend/build --config Release --parallel
ctest --test-dir backend/build -C Release --output-on-failure
```

#### Linux (Debian / Ubuntu x86_64 or ARM64)
```bash
sudo apt update && sudo apt install -y \
  build-essential cmake pkg-config libssl-dev libsqlite3-dev nlohmann-json3-dev

cmake -S backend -B backend/build -DCMAKE_BUILD_TYPE=Release -DMASS_WERROR=ON
cmake --build backend/build -j"$(nproc)"
ctest --test-dir backend/build --output-on-failure
```

#### Run Python E2E & Security Regression Suites (Windows)
```powershell
python -m pip install cryptography
python -m unittest `
  tests/e2e/test_security_regression.py `
  tests/e2e/test_tier1_v4_features.py `
  tests/e2e/test_tier1_v4_1_hardening.py `
  tests/e2e/test_tier2_f9_android_settings.py `
  tests/e2e/test_tier2_f10_android_ssa.py
```

---

## Operations: Health, Metrics, Backups & Retention

- **Health Check:** `GET /api/health` (`read_fleet`) — Master uptime, online/total nodes, SQLite + WAL size, audit-chain status.
- **Prometheus / JSON Metrics:** `GET /api/metrics` or `GET /api/metrics?format=prometheus` (`read_audit`).
- **Online WAL-Safe Backup:** `POST /api/rmm/backup/create` (`admin`) uses the SQLite Online Backup API to write a consistent snapshot to `<db_dir>/backups/`.
- **Automated Maintenance:** Runs hourly (`POST /api/rmm/maintenance/run` for on-demand execution) to checkpoint/cap WAL size (`<= 16 MiB`) and prune expired telemetry and events.

---

## Project Layout

| Path | Description |
| :--- | :--- |
| `backend/src/common/` | Core cryptography (`crypto.cpp`), request/replay auth (`auth.cpp`), SQLite storage (`db.cpp`, `rmm_store.cpp`), policy engine, RBAC, DPAPI/AES-GCM secrets, SMTP client, SSRF guard (`rmm.cpp`). |
| `backend/src/master/` | `mass_master` coordinator (`master_server.cpp`), WebUI HTTP/TLS server (`webui_server.cpp`), SI Mesh client (`ssa_client.cpp`), node-to-node file transfer (`file_transfer.cpp`). |
| `backend/src/node/` | `mass_node` agent (`node_agent.cpp`), 44 host control tools (`pc_control.cpp`), 16 fleet operations tools (`rmm_tools.cpp`), remote desktop (`remote_desktop.cpp`), persistent shell (`shell_session.cpp`), hardware telemetry (`telemetry.cpp`). |
| `backend/webui/` | Master WebUI (`index.html`, `app.js`, vendored `mermaid.min.js` 11.17.2) with strict `script-src 'self'` CSP. |
| `backend/tests/` | GoogleTest C++20 unit & security integration test suite (`107` tests). |
| `tests/e2e/` | Python end-to-end security regression, file transfer, desktop, and Android contract parity suites. |
| `android/` | Kotlin + Jetpack Compose Android companion application. |
| `installer/windows/` | Standalone C# WPF GUI installer (`MassPortalInstaller.cs`). |

---

## Documentation & License

- **Security Policy & Threat Model:** [SECURITY.md](SECURITY.md)
- **Changelog:** [CHANGELOG.md](CHANGELOG.md)
- **Feature & Tool Roadmap:** [RMM_ROADMAP_V7.md](RMM_ROADMAP_V7.md)
- **Stage 0 Historical Audit Snapshot:** [AUDIT_INVENTORY_V7.md](AUDIT_INVENTORY_V7.md)
- **NAT Relay Architecture Design (Rev 3):** [RELAY_ARCHITECTURE_DESIGN.md](RELAY_ARCHITECTURE_DESIGN.md)
- **Release Signing Plan:** [docs/RELEASE_SIGNING_PLAN.md](docs/RELEASE_SIGNING_PLAN.md)
- **Scheduled Job Pre-Approval Design:** [docs/SCHEDULED_JOB_PREAPPROVAL_DESIGN.md](docs/SCHEDULED_JOB_PREAPPROVAL_DESIGN.md)
- **DPAPI Secret Storage & DR Plan:** [docs/DPAPI_SECRET_STORAGE_PLAN.md](docs/DPAPI_SECRET_STORAGE_PLAN.md)
- **Legacy Node Key Cleanup & CSR Re-Enrollment:** [docs/NODE_KEY_CLEANUP_AND_REENROLLMENT.md](docs/NODE_KEY_CLEANUP_AND_REENROLLMENT.md)
- **CycloneDX SBOM:** [sbom/mast-operation-mesh-v7.cdx.json](sbom/mast-operation-mesh-v7.cdx.json)
- **License:** **GNU Affero General Public License v3.0 (AGPLv3)** — free, open source, no license key, no device limit ([LICENSE](LICENSE), [NOTICE](NOTICE)).
