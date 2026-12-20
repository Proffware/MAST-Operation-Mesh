# Mast Operation Mesh V7 — Fleet Operations & SI Mesh Reality Matrix

**Product:** **Mast Operation Mesh** — Free, open source (GNU AGPLv3), no license key, no device limit; self-hosted, local-AI-native **Fleet Operations & SI Mesh** platform with offline mTLS device authentication.  
**License:** GNU AGPLv3 ([LICENSE](LICENSE), [NOTICE](NOTICE)).  
**Current Release Candidate Baseline:** **`EUS-7.0-rc7`** (`v7.0.0`, post-unified config center, `llama.cpp` auto-start/discovery, unlimited SI Mesh tokens, frosted-glass WebUI, and legacy installer cleanup) *(supersedes the historical Stage 0 snapshot @ `5ea3c49` archived in [AUDIT_INVENTORY_V7.md](AUDIT_INVENTORY_V7.md))*.  
**Verification Standard:** Nothing is marked *Verified in Production/VM* unless actually executed on a live target host or VM. Current automated proof is **`110 / 110` C++ unit/security tests** on Windows MSVC (`-DMASS_WERROR=ON`, 0 errors / 0 warnings), **`33` Python Windows E2E tests** (`tests/e2e/`), Linux x64 GCC Release + ASan/UBSan CI builds, and WebUI `app.js` `node --check` (`0`). Multi-VM live deployment checks remain **pending**.

---

## 1. Honest Feature & Implementation Matrix (`v7-test @ fa394c6`)

| Domain | Capability | Actual Status (`v7-test`) | What Is Implemented & Tested Today (Windows Unit/Integration) | What Remains Partial, Open, or Unverified |
| :--- | :--- | :--- | :--- | :--- |
| **1. Inventory** | Hardware, OS, Disks, SMART, Software Packages | **Implemented (VM Unverified)** | `inventory.hardware` and `inventory.software` handlers in `rmm_tools.cpp` persist JSON snapshots to `rmm_snapshots`. | Not yet verified end-to-end on clean Windows 10/11, Server, and Ubuntu VMs; no diff/change tracking. |
| **2. Remote Access** | Persistent Shell, Remote Desktop (MJPEG/H.264), File Manager + SHA-256 Transfer | **Implemented (LAN/VPN)** | mTLS + ECDSA P-256 signed commands on LAN/VPN; mutating file/console/desktop actions route through `MasterActionGate`; tenant scoping enforced for `client_portal`. | NAT/internet relay is **Design Only** ([RELAY_ARCHITECTURE_DESIGN.md](RELAY_ARCHITECTURE_DESIGN.md) Rev 3); macOS agent not implemented. |
| **3. Monitoring & Alerts** | Threshold Alerts, Event Logs, Service Control, Notification Channels | **Implemented (Live Channel VM Test Pending)** | Auto-dispatch on open/resolve to Telegram/Slack/Teams/Webhook with cooldown dedup, quiet hours, failure event logging, SSRF guard, DPAPI/AES-GCM secret storage, and Admin-only secret masking. Background `watched_services` monitor wired through `MasterActionGate`. | No native SMTP email transport yet; live webhook delivery tested via unit/SSRF guards only (not yet against live Telegram/Slack/Teams endpoints on VM). |
| **4. Patch Management** | OS Update Scan, Install, Reboot Scheduling | **Implemented (VM Unverified)** | `patch.scan`, `patch.install`, `patch.reboot_schedule` handlers in `rmm_tools.cpp`; background `patch_schedule` loop routes actions through `MasterActionGate`. | Not yet verified on live Windows Update / Ubuntu `apt` VMs; timezone/maintenance-window UX pending. |
| **5. Automation & Scripts** | Script Library, Recurring Scheduled Jobs, Shell-Free Read-Only Allowlist, Pre-Approvals (Rev 3) | **Implemented & Hardened** | `rmm_sched_thread` and `/api/rmm/scripts/run` route through `MasterActionGate`; allowlisted read-only commands execute **shell-free via `argv`** with per-command flag allowlists, `<= 15s` timeout, `64 KiB` output cap, PowerShell/alias/`git`/remote-host bans; `rmm_job_preapprovals` (Rev 3: `binding_hash`, group `member_set_hash` drift suspension, Admin password re-auth, 30d default / 90d cap, dual-control, creation+exec notifications) implemented & Red→Green verified. | WebUI modal for managing pre-approvals and timezone maintenance windows pending. |
| **6. Software Deployment** | Remote Package Install, Upgrade, Uninstall | **Implemented (VM Unverified)** | `software.install`, `software.upgrade`, `software.uninstall` (`winget` / `choco` / `apt` / `dnf`) gated through `MasterActionGate`. | End-to-end execution on clean Windows/Linux VMs pending. |
| **7. Ticketing & PSA** | Built-in Service Desk + External PSA Sync | **Implemented (Live PSA Test Pending)** | Built-in `rmm_tickets` CRUD + auto-ticket on critical alert; outbound HTTPS Jira & Freshdesk sync with SSRF guard and DPAPI-encrypted API tokens. | ConnectWise/Autotask adapters not implemented; live Jira/Freshdesk sandbox verification pending. |
| **8. Reporting** | Per-Client SLA & Operations Reports | **Implemented (JSON + CSV)** | `GET /api/rmm/reports/client` (JSON & CSV export) scoped by tenant `client_scope_id`. | PDF export and historical SLA uptime rollup pending. |
| **9. Multi-Tenancy, RBAC & Auth** | `Org -> Client -> Site -> Group -> Device`, 4 RBAC Roles, Strong Auth, Strict Script CSP | **Implemented & Unit-Tested** | Default-deny tenant isolation (`client_portal` with `client_scope_id <= 0` maps to `-1`); strong password (>= 12 chars), 5-fail/5-min lockout, 24h/3-use recovery token (`webui_token.txt` protected with Windows `PROTECTED_DACL` / POSIX `0600`), API key rotation/revoke, WebUI JS extracted to `/app.js` with strict `script-src 'self'` CSP, `Permissions-Policy`. | Live browser E2E verification of all WebUI screens pending. |
| **10. Security, Enrollment, Audit & Agent Updates** | Central Policy Gate, CSR Enrollment, Audit Chain, Pinned Signed Agent Updates (V7.1), DPAPI DR | **Implemented & Hardened (Red→Green Verified)** | `MasterActionGate` (`private: execute_action_unchecked_`), server-side strictest-wins policy, single-use hash-bound approvals, prompt-injection tainting, persistent `rmm_pending_power` countdowns, tamper-evident `rmm_audit_chain`, **Stage 6-0** TLS 1.3 handshake CA pinning + node-side CSR keygen + Windows `PROTECTED_DACL` + 90-day leaf certs + `issue-cert` gate; **P0 `agent.self_update` closed** (node-pinned `--update-pubkey`, compile-time version/platform/arch/binary pinning, V7.1 manifest expiry <= 180d); **DPAPI DR** (`PRAGMA secure_delete=ON`, WAL `TRUNCATE`+`VACUUM`, `requires_reentry` audit, `bkp_v1:` portable export/import); node HTTP SSRF guard + expanded `system.env` redaction; legacy license gate removed (`4ab8872`). | Live multi-VM & Linux CI verification pending; service-account `CURRENT_USER` DPAPI migration planned for Windows service installer. |
| **11. Network & SNMP** | LAN Discovery & Native SNMP v2c | **Implemented (Unit-Tested Only)** | Zero-dependency C++20 SNMP v2c BER encoder/decoder (fuzz/negative-tested); `network.discover` and `network.snmp_get` handlers. | Not yet verified on physical network devices; SNMP v2c community string is plaintext (SNMP v3 `authPriv` planned). |
| **12. SI Mesh (Local AI), Predictive Health, Checklist, Importer & Android** | Local LLM SI Mesh, Predictive Scoring, Internal Checklist, Format Importer, Plugins, Android | **Implemented (Partial VM/Mobile)** | Local Ollama/`llama.cpp`/LM Studio discovery with concurrency cap (`2`), inline approval & countdown cards, `mem.md`, Mermaid `11.17.2` (`DOMPurify 3.4.12`), predictive baseline guard (`>= 6` samples / `>= 30 min`), KVKK/ISO 27001/SOC 2 **internal self-check checklist** (not a certification), dry-run CSV/JSON importer, gated plugin runner. | Android app Gradle build and V7 Fleet Operations screens not yet verified in CI/emulator; competitor CSV real-export testing pending. |

---

## 2. Exact Tool Inventory Truth (`v7-test @ fa394c6`)

- **Registered in `mass::rmm::all_tool_specs()` (`backend/src/common/rmm.cpp`):** **61 entries**
- **Real executable handlers:**
  - **44** in `backend/src/node/pc_control.cpp` (`dispatch_action`, including `files.rename` -> `handle_files_move`, `desktop.input`, `data.read_json`, `screen.watch`, `web.fetch`, `web.read_html`)
  - **16** in `backend/src/node/rmm_tools.cpp` (`dispatch_rmm_action`, including `agent.self_update`)
  - **1** Master-only in `backend/src/master/master_server.cpp` (`wol.wake`)
  - **= 61 / 61 registered tools have real handlers (0 dead registry entries)**

*(Note: [AUDIT_INVENTORY_V7.md](AUDIT_INVENTORY_V7.md) preserves the original Stage 0 pre-hardening baseline snapshot @ `5ea3c49` when 57 entries were registered and 1 entry lacked a handler.)*

---

## 3. Naming & Compatibility Notes
- Product brand: **Mast Operation Mesh** (**Fleet Operations** + **SI Mesh**).
- `/api/fleet/*` aliases are active alongside backward-compatible `/api/rmm/*`.
- Internal C++ filenames (`rmm.hpp/cpp`, `rmm_store.hpp/cpp`, `rmm_tools.hpp/cpp`, `test_rmm_v7.cpp`, `RMM_ROADMAP_V7.md`) remain stable to avoid unnecessary churn during security hardening.
