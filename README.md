# Mast Operation Mesh (`v7.0.0-rc1`)

## Heads up: R-C is currently broken
[!WARNING]
> Working on a fix right now. New release should drop in ~5 hours (assuming my sanity survives). Don't use it for now. *(14.12.2026, 19:00 UTC+3)*

**Mast Operation Mesh** is a **free, open source (GNU AGPLv3), no license key, no device limit** self-hosted, local-AI-native **Fleet Operations & SI Mesh** platform engineered in C++20 for supervised and policy-governed management of Windows and Linux hosts — with **zero cloud dependency**, **offline device authentication (mTLS)**, and **zero phone-home**.

> **Özet (Türkçe):** Mast Operation Mesh, bulut bağımlılığı olmadan yerel ağdaki veya VPN üzerindeki Windows/Linux makineleri güvenli politika kapısı, çok kiracılı RBAC, mTLS ve yerel LLM destekli **SI Mesh** ile yöneten açık kaynak (GNU AGPLv3) bir operasyon platformudur.
>
> **Pre-Audit Notice:** Mast Operation Mesh is independently engineered and has not undergone an external third-party security audit. Review [SECURITY.md](SECURITY.md) before exposing services outside a trusted LAN or VPN.

---

## Honest Feature & Tool Matrix (`v7.0.0-rc1`, `v7-test @ fa394c6`)

| Capability | Current Status | Notes |
|---|---|---|
| **Policy Engine & Central Gate** | Implemented & Unit-Tested (106 Windows tests, Red→Green mutation-tested) | Compiler-enforced central `ActionExecutionGate` (`Strict` / `Hybrid` / `Autonomous`); server-side strictest-wins policy; single-use SHA-256-bound approvals; prompt-injection tainting; shell-free read-only `argv` allowlist; scheduled job pre-approvals (Rev 3) *(subject to code review; not formally proven unbypassable)* |
| **Registered Fleet & Control Tools** | **61 tools registered**, **61 executable** (`44` in `pc_control.cpp`, `16` in `rmm_tools.cpp`, `1` Master-only `wol.wake`) | Exact current breakdown in [RMM_ROADMAP_V7.md](RMM_ROADMAP_V7.md) *(historical Stage 0 snapshot in [AUDIT_INVENTORY_V7.md](AUDIT_INVENTORY_V7.md))* |
| **Multi-Tenant Hierarchy & RBAC** | Implemented & Unit-Tested | `Org -> Client -> Site -> Group -> Node`; 4 roles (`admin`, `technician`, `readonly`, `client_portal`); default-deny tenant scoping |
| **CSR Enrollment & TLS CA Pinning (Stage 6-0)** | Implemented & Unit-Tested (Red→Green mutation-tested) | Mandatory `ca_sha256` pinned inside TLS 1.3 handshake; node-side ECDSA P-256 keygen + PKCS#10 CSR (`node.key` never touches Master); Windows `PROTECTED_DACL` / POSIX `0600`; 90-day leaf certs; `mass-cli node issue-cert` disabled by default (`--unsafe-server-keygen`) |
| **Persistent Scheduled Power** | Implemented & Unit-Tested | Survives Master restarts; server-epoch countdown banner + idempotent gated Cancel across all WebUI views |
| **Alerting & Channels** | Implemented (Unit-Tested; live webhook VM test pending) | Auto-dispatch on open/resolve to Telegram/Slack/Teams/Webhook; cooldown, quiet hours, DPAPI/AES-GCM secret encryption, SSRF guard |
| **Predictive Maintenance** | Implemented & Unit-Tested | Requires >= 6 samples over >= 30 min (`collecting_data` / `N/A` before baseline) |
| **Internal Control Checklist** | Implemented & Unit-Tested | Self-assessment checklist mapped to KVKK / ISO 27001 / SOC 2 controls (explicitly **not** a certification) |
| **NAT / Internet Relay** | **Design Only** ([RELAY_ARCHITECTURE_DESIGN.md](RELAY_ARCHITECTURE_DESIGN.md) Rev 3) | Awaiting implementation approval; currently LAN/VPN mTLS |
| **Windows / Linux / macOS Agents** | Windows MSVC builds cleanly (`-DMASS_WERROR=ON`, 106/106 tests PASS) | **Linux build targets exist in CMake but have NOT yet been executed in CI or on a live Linux VM**; macOS agent not implemented; full multi-VM E2E verification pending |

---

## Architecture & Ports

| Port | Service | Scope | Purpose |
| :--- | :--- | :--- | :--- |
| `6280` | `mass_master` | Localhost / LAN | Master WebUI Control Panel (Fleet Operations, Remote Desktop, Console, Files, SI Mesh) |
| `6277` | `mass_master` | LAN / VPN | Android Portal HTTPS API (TLS 1.3, ECDSA P-256 nonce auth, `X-MASS-E2E: v1`) |
| `8444` | `mass_master` | Internal LAN only | Internal Node & IDE mTLS Coordinator (`CN == node_id` enforced) |
| `8445` | `mass_node` | Internal LAN only | Node control server (mTLS, agent-side command signature verification) |
| `11434` / `18080` / `1234` | Local LLMs *(optional)* | Localhost / LAN | Ollama, `llama.cpp`, LM Studio, or OpenAI-compatible runtimes discovered by SI Mesh |

---

## Building from Source

### Windows (MSVC + vcpkg)

```powershell
vcpkg install openssl:x64-windows sqlite3:x64-windows nlohmann-json:x64-windows

cmake -S backend -B backend/build -A x64 -DMASS_WERROR=ON `
  -DCMAKE_TOOLCHAIN_FILE="$env:VCPKG_ROOT\scripts\buildsystems\vcpkg.cmake" `
  -DVCPKG_TARGET_TRIPLET=x64-windows
cmake --build backend/build --config Release --parallel
ctest --test-dir backend/build -C Release --output-on-failure
```

### Linux (x86_64 / ARM64) *(Not Yet Verified in CI)*

> **Verification Note:** Linux CMake build paths and POSIX code exist in the repository, but have **not yet been executed in GitHub Actions CI or on a live Linux VM** for `v7-test`. Treat Linux builds as unverified until CI/VM testing completes.

```bash
sudo apt update && sudo apt install -y build-essential cmake pkg-config libssl-dev libsqlite3-dev nlohmann-json3-dev
cmake -S backend -B backend/build -DCMAKE_BUILD_TYPE=Release -DMASS_WERROR=ON
cmake --build backend/build -j"$(nproc)"
ctest --test-dir backend/build --output-on-failure
```

---

## Operations: Health, Metrics & Backups
- **Health Check:** `GET /api/health` (authenticated `read_fleet`) — uptime, storage/WAL size, online nodes, audit-chain status.
- **Metrics:** `GET /api/metrics` (JSON) or `GET /api/metrics?format=prometheus` (`read_audit`).
- **Online Backup:** `POST /api/rmm/backup/create` (Admin) creates a WAL-safe snapshot via SQLite Online Backup API under `<db_dir>/backups/`.
- **WAL & Retention Maintenance:** Runs automatically every hour (`POST /api/rmm/maintenance/run` for manual trigger); caps WAL size at 16 MB and prunes expired telemetry/events.

## Documentation & Governance
- Security policy & threat model: [SECURITY.md](SECURITY.md)
- Honest inventory & tool audit: [AUDIT_INVENTORY_V7.md](AUDIT_INVENTORY_V7.md)
- Roadmap: [RMM_ROADMAP_V7.md](RMM_ROADMAP_V7.md)
- NAT Relay architecture design: [RELAY_ARCHITECTURE_DESIGN.md](RELAY_ARCHITECTURE_DESIGN.md)
- Release signing plan: [docs/RELEASE_SIGNING_PLAN.md](docs/RELEASE_SIGNING_PLAN.md)
- Scheduled job pre-approval design: [docs/SCHEDULED_JOB_PREAPPROVAL_DESIGN.md](docs/SCHEDULED_JOB_PREAPPROVAL_DESIGN.md)
- DPAPI secret storage & DR plan: [docs/DPAPI_SECRET_STORAGE_PLAN.md](docs/DPAPI_SECRET_STORAGE_PLAN.md)
- Legacy node key cleanup & CSR re-enrollment: [docs/NODE_KEY_CLEANUP_AND_REENROLLMENT.md](docs/NODE_KEY_CLEANUP_AND_REENROLLMENT.md)
- CycloneDX SBOM: [sbom/mast-operation-mesh-v7.cdx.json](sbom/mast-operation-mesh-v7.cdx.json)
- License: GNU AGPLv3 — free, open source, no license key, no device limit ([LICENSE](LICENSE), [NOTICE](NOTICE))
