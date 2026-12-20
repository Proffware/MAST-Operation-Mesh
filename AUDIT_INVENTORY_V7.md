# MASS Portal V7 — Stage 0 Security & Architecture Audit Inventory (Historical)

> **Historical Snapshot Notice:** This file preserves the original Stage 0 pre-hardening baseline (`v7-test @ 5ea3c49`). For current **`EUS-7.0-rc7`** status (`110 / 110` C++ tests, `33` Windows E2E tests, `53` Unified Configuration Center settings, `61 / 61` active tool handlers), see [RMM_ROADMAP_V7.md](RMM_ROADMAP_V7.md), [CHANGELOG.md](CHANGELOG.md), and [README.md](README.md).

**Audited Baseline:** Local branch `v7-test` @ `5ea3c49` (zero Stage 1 code changes applied).  
**Purpose:** Establish ground-truth inventory of tools, HTTP endpoints, execution call sites, background threads, secret storage, browser storage, and third-party dependency licenses before starting hardening stages.

---

## 1. Tool Registry vs Real Execution Inventory

### 1.1 Summary Counts
- Registered in `mass::rmm::all_tool_specs()` (`backend/src/common/rmm.cpp`): **57**
- Real node handlers in `backend/src/node/pc_control.cpp`: **39** (registered) + **4** (unregistered standalone: `data.read_json`, `screen.watch`, `web.fetch`, `web.read_html`) + **8** (internal sub-op aliases: `input.click`, `input.mouse_move`, `close`, `focus`, `maximize`, `minimize`, `move_resize`, `restore`)
- Real node handlers in `backend/src/node/rmm_tools.cpp`: **16**
- Master-only handler (`backend/src/master/master_server.cpp`): **1** (`wol.wake`)
- **Registry-only (NO handler anywhere):** **1** (`files.rename`)

### 1.2 Full 57-Entry Registry Matrix

| # | Action | Risk | Min Role | AI Schema | Execution Location | Notes |
| :-: | :--- | :--- | :--- | :-: | :--- | :--- |
| 1 | `files.list` | ReadOnly | ReadOnly | Yes | `pc_control.cpp` | Active |
| 2 | `files.read` | ReadOnly | ReadOnly | Yes | `pc_control.cpp` | Active |
| 3 | `files.search` | ReadOnly | ReadOnly | Yes | `pc_control.cpp` | Active |
| 4 | `files.tail` | ReadOnly | ReadOnly | Yes | `pc_control.cpp` | Active |
| 5 | `files.stat` | ReadOnly | ReadOnly | Yes | `pc_control.cpp` | Active |
| 6 | `files.hash` | ReadOnly | ReadOnly | Yes | `pc_control.cpp` | Active |
| 7 | `files.roots` | ReadOnly | ReadOnly | Yes | `pc_control.cpp` | Active |
| 8 | `system.info` | ReadOnly | ReadOnly | Yes | `pc_control.cpp` | Active |
| 9 | `system.top` | ReadOnly | ReadOnly | Yes | `pc_control.cpp` | Active |
| 10 | `system.services` | ReadOnly | ReadOnly | Yes | `pc_control.cpp` | Active |
| 11 | `system.env` | ReadOnly | ReadOnly | Yes | `pc_control.cpp` | Active (note: can expose env secrets) |
| 12 | `network.status` | ReadOnly | ReadOnly | Yes | `pc_control.cpp` | Active |
| 13 | `network.connections` | ReadOnly | ReadOnly | Yes | `pc_control.cpp` | Active |
| 14 | `network.ping` | ReadOnly | ReadOnly | Yes | `pc_control.cpp` | Active |
| 15 | `network.http_check` | ReadOnly | ReadOnly | Yes | `pc_control.cpp` | Active (SSRF risk — review in Stage 4) |
| 16 | `process.list` | ReadOnly | ReadOnly | Yes | `pc_control.cpp` | Active |
| 17 | `windows.list` | ReadOnly | ReadOnly | Yes | `pc_control.cpp` | Active |
| 18 | `desktop.monitors` | ReadOnly | ReadOnly | Yes | `pc_control.cpp` | Active |
| 19 | `clipboard.get` | ReadOnly | Technician | Yes | `pc_control.cpp` | Active |
| 20 | `inventory.software` | ReadOnly | ReadOnly | Yes | `rmm_tools.cpp` | Active (unverified in VM) |
| 21 | `inventory.hardware` | ReadOnly | ReadOnly | Yes | `rmm_tools.cpp` | Active (unverified in VM) |
| 22 | `monitoring.event_logs` | ReadOnly | ReadOnly | Yes | `rmm_tools.cpp` | Active (unverified in VM) |
| 23 | `patch.scan` | ReadOnly | ReadOnly | Yes | `rmm_tools.cpp` | Active (unverified in VM) |
| 24 | `security.av_status` | ReadOnly | ReadOnly | Yes | `rmm_tools.cpp` | Active (unverified in VM) |
| 25 | `backup.status` | ReadOnly | ReadOnly | Yes | `rmm_tools.cpp` | Active (unverified in VM) |
| 26 | `network.discover` | ReadOnly | Technician | Yes | `rmm_tools.cpp` | Active (unverified in VM) |
| 27 | `network.snmp_get` | ReadOnly | Technician | Yes | `rmm_tools.cpp` | Active (BER unit-tested; unverified on real switch) |
| 28 | `compliance.audit` | ReadOnly | ReadOnly | Yes | `rmm_tools.cpp` | Active (internal checklist only) |
| 29 | `files.write` | Mutating | Technician | Yes | `pc_control.cpp` | Active |
| 30 | `files.edit` | Mutating | Technician | Yes | `pc_control.cpp` | Active |
| 31 | `files.mkdir` | Mutating | Technician | Yes | `pc_control.cpp` | Active |
| 32 | `files.rename` | Mutating | Technician | No | **NONE (REGISTRY ONLY)** | Missing handler in `pc_control.cpp` (only `files.move` exists) |
| 33 | `files.copy` | Mutating | Technician | Yes | `pc_control.cpp` | Active |
| 34 | `files.move` | Mutating | Technician | Yes | `pc_control.cpp` | Active |
| 35 | `process.launch` | Mutating | Technician | Yes | `pc_control.cpp` | Active |
| 36 | `windows.sort` | Mutating | Technician | Yes | `pc_control.cpp` | Active |
| 37 | `windows.move_resize` | Mutating | Technician | Yes | `pc_control.cpp` | Active |
| 38 | `windows.focus` | Mutating | Technician | Yes | `pc_control.cpp` | Active |
| 39 | `windows.minimize` | Mutating | Technician | Yes | `pc_control.cpp` | Active |
| 40 | `windows.maximize` | Mutating | Technician | Yes | `pc_control.cpp` | Active |
| 41 | `windows.restore` | Mutating | Technician | Yes | `pc_control.cpp` | Active |
| 42 | `windows.close` | Mutating | Technician | Yes | `pc_control.cpp` | Active |
| 43 | `clipboard.set` | Mutating | Technician | Yes | `pc_control.cpp` | Active |
| 44 | `desktop.input` | Mutating | Technician | Yes | `pc_control.cpp` | Active |
| 45 | `system.open_url` | Mutating | Technician | Yes | `pc_control.cpp` | Active |
| 46 | `shell.exec` | Mutating | Technician | Yes | `pc_control.cpp` | Active |
| 47 | `monitoring.service_control` | Mutating (ReadOnly if `status`/`list`) | Technician | Yes | `rmm_tools.cpp` | Active (unverified in VM) |
| 48 | `patch.install` | Mutating | Technician | Yes | `rmm_tools.cpp` | Active (unverified in VM) |
| 49 | `software.install` | Mutating | Technician | Yes | `rmm_tools.cpp` | Active (unverified in VM) |
| 50 | `software.upgrade` | Mutating | Technician | Yes | `rmm_tools.cpp` | Active (unverified in VM) |
| 51 | `agent.self_update` | Mutating | Admin | Yes | `rmm_tools.cpp` | **Partial & Fail-Open** (local verify only; skips Ed25519 if pubkey empty) |
| 52 | `files.delete` | Destructive | Technician | Yes | `pc_control.cpp` | Active |
| 53 | `process.kill` | Destructive | Technician | Yes | `pc_control.cpp` | Active |
| 54 | `power.control` | Destructive (Mutating if `cancel`/`lock`) | Technician | Yes | `pc_control.cpp` | Active |
| 55 | `patch.reboot_schedule` | Destructive | Technician | Yes | `rmm_tools.cpp` | Active (unverified in VM) |
| 56 | `software.uninstall` | Destructive | Admin | Yes | `rmm_tools.cpp` | Active (unverified in VM) |
| 57 | `wol.wake` | Mutating | Technician | No | `master_server.cpp` | Master UDP broadcast only |

---

## 2. Complete HTTP Endpoint Security Inventory

### 2.1 Master WebUI Server (`:6280` — `backend/src/master/webui_server.cpp`)

| Path | Method | Auth / Required Capability | Tenant Scoped | Central Policy Gate | Audit Logged | Notes / Gaps |
| :--- | :---: | :--- | :-: | :-: | :-: | :--- |
| `/` & `/vendor/:file` | GET | Public (HTML/JS static) | N/A | N/A | No | CSP includes `'unsafe-inline'` and `fonts.googleapis.com` |
| `/api/auth/status` | GET | Public | N/A | N/A | No | Returns `authenticated`, `password_configured`, `is_local_client` |
| `/api/auth/setup` | POST | Same-origin + local or Setup Code | N/A | N/A | Yes (`db`+`chain`) | Rate-limited 5/min/IP |
| `/api/auth/login` | POST | Same-origin | N/A | N/A | Yes (`db`+`chain`) | Rate-limited 5/min/IP; `webui_token.txt` never expires |
| `/api/auth/change-password` | POST | `manage_rbac` (Admin) | N/A | N/A | Yes (`db`+`chain`) | Admin master password only |
| `/api/auth/logout` | POST | Same-origin | N/A | N/A | No | Revokes session cookie in RAM |
| `/api/mesh/status` | GET | `read_fleet` (any role) | **No** | N/A | No | Leaks master status to all roles |
| `/api/nodes` | GET | `read_fleet` (any role) | **No** | N/A | No | **Gap:** `client_portal` sees ALL clients' nodes |
| `/api/nodes/delete` | POST | `delete_nodes` (Admin) | No | No | Yes (`db`) | Not in `rmm_audit_chain` |
| `/api/nodes/join-token` | POST | `manage_tenants` (Admin) | No | No | Yes (`db`) | 10-min single-use join URI |
| `/api/mesh/models` | GET | `read_fleet` (any role) | No | N/A | No | Lists local/edge AI models |
| `/api/mesh/query` | POST | `read_fleet` (`readonly`/`client_portal` clamped to `strict`) | **No** | Partial (client `policy_mode` can bypass group policy!) | Yes (`db`) | **Gap:** Technician/Admin can send `autonomous` to override Hybrid/Strict group policy |
| `/api/mesh/memory` | GET | `read_fleet` | No | N/A | No | Session `mem.md` read |
| `/api/mesh/memory` | POST | `execute_actions` (Tech/Admin) | No | No | No | Session `mem.md` write |
| `/api/mesh/memory/clear` | POST | `execute_actions` (Tech/Admin) | No | No | No | Session `mem.md` delete |
| `/api/approvals` | GET | `read_alerts` (ReadOnly+) | No | N/A | No | Lists pending & recent actions |
| `/api/approvals/decide` | POST | `approve_actions` (Tech/Admin) | No | Partial | Yes (`db`) | Not bound to parameter hash or expiry; not in `rmm_audit_chain` |
| `/api/node/action` | POST | `read_fleet` + `role_can_execute_action` | **No** | **NO (BYPASS!)** | Yes (`db`) | **CRITICAL:** Executes destructive actions directly without Hybrid/Strict approval |
| `/api/console/exec` | POST | `execute_actions` (Tech/Admin) | **No** | **NO (BYPASS!)** | Yes (`db`) | Direct shell bypasses Hybrid/Strict approval |
| `/api/desktop/monitors` | GET | `read_fleet` | **No** | N/A | No | Leaks monitors across tenants |
| `/api/node/screenshot` | GET | `execute_actions` | **No** | No | No | Unaudited screenshot access |
| `/api/desktop/stream` | GET | `execute_actions` | **No** | No | No | Unaudited MJPEG stream |
| `/api/desktop/input` | POST | `execute_actions` | **No** | **NO (BYPASS!)** | No | Direct mouse/keyboard injection unaudited |
| `/api/files/list` | POST | `read_fleet` | **No** | No | No | **Gap:** `client_portal` can browse any node's files |
| `/api/files/download` | GET | `execute_actions` | **No** | No | Yes (`db`) | No tenant check |
| `/api/files/upload_chunk` | POST | `execute_actions` | **No** | **NO (BYPASS!)** | Yes (`db`) | No policy gate |
| `/api/files/transfers` | GET | `read_fleet` | **No** | N/A | No | Lists all transfer jobs |
| `/api/files/transfer` | POST | `execute_actions` | **No** | **NO (BYPASS!)** | Yes (`db`) | Node-to-node transfer |
| `/api/audit` | GET | `read_audit` (ReadOnly+) | No | N/A | No | Legacy `audit_log` table |
| `/api/settings` | GET | `read_fleet` | No | N/A | No | Leaks settings to all roles |
| `/api/settings` | POST | `manage_policies` (Admin) | No | No | Yes (`db`) | Updates `full_access`, LLM config, AI endpoints |
| `/api/settings/ai-endpoints` | GET | `read_fleet` | No | N/A | No | Lists custom AI URLs |
| `/api/settings/ai-endpoints` | POST | `manage_policies` (Admin) | No | No | Yes (`db`) | No SSRF validation |

### 2.2 Master Fleet Operations Router (`/api/rmm/*` — `backend/src/master/master_server.cpp:4941-5404`)

All routes require WebUI session+CSRF or `X-MASS-API-Key`/`Bearer` token via `require_webui_auth_ident`.

| Subpath | Method | Capability Check | Tenant Scoped | Policy Gate | `rmm_audit_chain` | Notes / Gaps |
| :--- | :---: | :--- | :-: | :-: | :-: | :--- |
| `/api/rmm/tools` | GET | **NONE (any auth)** | No | N/A | No | Registry metadata |
| `/api/rmm/tenants` | GET | **NONE (any auth)** | **No** | N/A | No | **Gap:** Leaks all orgs/clients/sites/groups |
| `/api/rmm/tenants/{org,client,site,group,assign}` | POST | `manage_tenants` (Admin) | N/A | No | Yes | Admin-only |
| `/api/rmm/policies` | GET | **NONE (any auth)** | No | N/A | No | Leaks all policies |
| `/api/rmm/policies/{save,delete}` | POST | `manage_policies` (Admin) | N/A | No | Yes | Admin-only |
| `/api/rmm/users` | GET | `manage_rbac` (Admin) | N/A | N/A | No | Password hashes excluded |
| `/api/rmm/users/{create,delete}` | POST | `manage_rbac` (Admin) | N/A | No | Yes | Admin-only |
| `/api/rmm/apikeys` | GET | `manage_api_keys` (Admin) | N/A | N/A | No | Prefix only |
| `/api/rmm/apikeys/{create,revoke}` | POST | `manage_api_keys` (Admin) | N/A | No | Yes | Raw key returned once |
| `/api/rmm/audit` | GET | `read_audit` (ReadOnly+) | No | N/A | No | `rmm_audit_chain` entries |
| `/api/rmm/audit/verify` | GET | `read_audit` (ReadOnly+) | No | N/A | No | Recomputes SHA-256 chain |
| `/api/rmm/events` | GET | **NONE (any auth)** | **No** | N/A | No | **Gap:** Cross-tenant leak |
| `/api/rmm/alerts` | GET | **NONE (any auth)** | Yes | N/A | No | Filtered by `client_scope_id` |
| `/api/rmm/alerts/status` | POST | `manage_alerts` (Tech+) | **No** | No | Yes | Ack/Resolve alert |
| `/api/rmm/channels` | GET | **NONE (any auth)** | **No** | N/A | No | **CRITICAL LEAK:** Returns plaintext `config` (bot token / webhook URL) to any user! |
| `/api/rmm/channels/create` | POST | `manage_policies` (Admin) | No | No | Yes | Stores config plaintext; no SSRF check |
| `/api/rmm/channels/delete` | POST | `manage_policies` (Admin) | No | No | **No** | Missing audit |
| `/api/rmm/channels/test` | POST | `manage_alerts` (Tech+) | No | No | **No** | **SSRF risk:** Sends HTTP POST to arbitrary user-supplied URL! |
| `/api/rmm/scripts` | GET | **NONE (any auth)** | No | N/A | No | Leaks script bodies |
| `/api/rmm/scripts/create` | POST | `run_scripts` (Tech+) | No | No | Yes | Saves script |
| `/api/rmm/scripts/delete` | POST | `manage_policies` (Admin) | No | No | **No** | Missing audit |
| `/api/rmm/scripts/run` | POST | `run_scripts` (Tech+) | **No** | **NO (BYPASS!)** | Yes | **CRITICAL:** Executes script via `direct_node_action`, bypassing Hybrid/Strict approval |
| `/api/rmm/jobs` | GET | **NONE (any auth)** | No | N/A | No | Lists jobs + runs |
| `/api/rmm/jobs/create` | POST | `run_scripts` (Tech+) | **No** | **NO (BYPASS!)** | Yes | **CRITICAL:** Allows scheduling destructive actions/scripts with zero approval |
| `/api/rmm/jobs/{toggle,delete}` | POST | `run_scripts` (Tech+) | No | No | **No** | Missing audit |
| `/api/rmm/tickets` | GET | **NONE (any auth)** | Partial | N/A | No | Tickets filtered by `client_scope_id`, but `integrations` list returned unfiltered |
| `/api/rmm/tickets/create` | POST | `create_ticket` (Client+/Tech+) | Yes | No | Yes | Scoped to client |
| `/api/rmm/tickets/status` | POST | `manage_tickets` (Tech+) | No | No | **No** | Missing audit |
| `/api/rmm/psa/save` | POST | `manage_integrations` (Admin) | No | No | Yes | Stores `api_token` plaintext |
| `/api/rmm/psa/delete` | POST | `manage_integrations` (Admin) | No | No | **No** | Missing audit |
| `/api/rmm/snapshots` | GET | **NONE (any auth)** | **No** | N/A | No | **Gap:** Cross-tenant snapshot leak |
| `/api/rmm/action-cache` | POST | `role_can_execute_action` | **No** | **NO (BYPASS!)** | Yes | **CRITICAL:** Runs any RBAC-allowed action bypassing Hybrid/Strict approval |
| `/api/rmm/network-devices` | GET | **NONE (any auth)** | **No** | N/A | No | Cross-tenant LAN device leak |
| `/api/rmm/predictive` | GET | **NONE (any auth)** | **No** | N/A | No | **Gap:** Cross-tenant predictive leak |
| `/api/rmm/reports/client` | GET | **NONE (any auth)** | Yes | N/A | No | Enforces `client_scope_id` when > 0 |
| `/api/rmm/import` | POST | `import_rmm` (Admin) | N/A | No | Yes | No payload/row limit or CSV XSS sanitization |
| `/api/rmm/releases` | GET | **NONE (any auth)** | No | N/A | No | Lists releases |
| `/api/rmm/releases/register` | POST | `manage_agent_releases` (Admin) | N/A | No | Yes | Admin-only |
| `/api/rmm/plugins` | GET | **NONE (any auth)** | No | N/A | No | Lists plugins |
| `/api/rmm/plugins/create` | POST | `manage_plugins` (Admin) | N/A | No | Yes | CRUD only (not executed yet) |
| `/api/rmm/plugins/delete` | POST | `manage_plugins` (Admin) | N/A | No | **No** | Missing audit |

### 2.3 Android Portal Server (`:6277` TLS 1.3 — `master_server.cpp`)
- Public/Bootstrap: `GET /v1/auth/challenge`, `GET /v1/device/attestation-challenge`, `POST /v1/device/pair` (6-digit code, 5/min/IP + 5-strike burn), `POST /v1/nodes/enroll` (single-use join token + 5-strike burn).
- Authenticated (`authenticate_and_unwrap_portal`: ECDSA P-256 nonce + `X-MASS-E2E: v1` AES-256-GCM; implicitly single paired owner = Admin):
  - `GET /v1/health`, `GET/POST /v1/settings`, `GET /v1/nodes`, `POST /v1/nodes/delete`, `POST /v1/console/exec`, `GET /v1/desktop/{monitors,frame,h264,stream}`, `POST /v1/desktop/input`, `GET /v1/ssa/models`, `POST /v1/ssa/{query,stream}`, `GET /v1/ssa/approvals`, `POST /v1/ssa/{approve,reject}`, `POST /v1/files/{list,rename,stat,mkdir,delete,upload_chunk,transfer}`, `GET /v1/files/{download,transfers}`, `POST /v1/nodes/{wol,power,clipboard}`, `GET /v1/audit/logs`.
  - **Note:** `/v1/nodes/power`, `/v1/files/delete`, `/v1/console/exec`, `/v1/desktop/input` do NOT pass through `enforce_policy` (paired Android owner executes directly); none write to `rmm_audit_chain` (only legacy `audit_log`).

### 2.4 Internal mTLS Coordinator (`:8444` — `master_server.cpp`) & Node Agent (`:8445` — `node_agent.cpp`)
- Master `:8444` (TLS 1.3 mTLS + strict `CN` verification): `GET /internal/auth/challenge`, `POST /internal/nodes/register`, `POST /internal/nodes/telemetry`, `GET /internal/nodes/list`, `POST /internal/nodes/action` (IDE/DynamicPlato ECDSA origin-signed).
- Node `:8445` (TLS 1.3 mTLS, requires Master client cert + `require_cmd_sig = true` ECDSA origin signature on mutating endpoints): `POST /node/{exec,action,sync-signers,ai/query,desktop/input,files/chunk,files/finalize,files/read,files/write}`, `GET /node/{ai/models,desktop/monitors,desktop/frame,desktop/h264,desktop/stream,files/stream}`.

---

## 3. `execute_action_on_node` & Direct `/node/action` Call Sites (`master_server.cpp`)

- **`execute_action_on_node` definition:** `master_server.cpp:1396` (free lambda — no compile-time policy enforcement!).
- **`execute_action_on_node` callers:**
  1. `master_server.cpp:2073` — `run_ssa_turn` (Hybrid mode read-only batch)
  2. `master_server.cpp:2179` — `run_ssa_turn` (Full Access / Autonomous loop)
  3. `master_server.cpp:2235` — `run_ssa_turn` (Autonomous ReAct continuation loop)
  4. `master_server.cpp:2484` — `POST /v1/ssa/approve` (Android approval execution)
  5. `master_server.cpp:4231` — `wcb.decide_approval` (WebUI approval execution)
  6. `master_server.cpp:5448` — `rmm_sched_thread` (**BYPASS: zero policy/approval check!**)
- **Direct `/node/action` POSTs bypassing `execute_action_on_node` entirely:**
  1. `master_server.cpp:2664, 2703, 2753, 2792, 2824, 2872, 2917` — Android `/v1/files/{list,rename,stat,mkdir,delete}`
  2. `master_server.cpp:3349, 3394` — Android `/v1/nodes/power` & `/v1/nodes/clipboard`
  3. `master_server.cpp:3885, 3889` — Internal mTLS `/internal/nodes/action` (IDE/DynamicPlato)
  4. `master_server.cpp:4261, 4266` — WebUI `wcb.direct_node_action` (`/api/node/action`, `/api/rmm/action-cache`, `/api/rmm/scripts/run` — **BYPASS!**)
  5. `master_server.cpp:4439, 4463, 4508` — WebUI `wcb.list_files` (`files.roots`, `files.list`, `files.read`)

---

## 4. Background & Detached Threads (`std::thread`)

| File & Line | Thread | Lifecycle | Purpose |
| :--- | :--- | :--- | :--- |
| `master_server.cpp:5406` | `webui_thread` | Joinable (shutdown) | Runs Master WebUI HTTP(S) server (`:6280`) |
| `master_server.cpp:5413` | `rmm_sched_thread` | Joinable (shutdown) | Polls `rmm_jobs` every 20s and runs due jobs |
| `master_server.cpp:5459` | `discovery_thread` | Joinable (opt-in) | UDP LAN discovery responder |
| `master_server.cpp:5464` | `node_thread` | Joinable (shutdown) | Runs internal mTLS node coordinator (`:8444`) |
| `master_server.cpp:1052` | Detached lambda | Detached per stream | Relays MJPEG/H.264 desktop stream from node |
| `master_server.cpp:2374` | `keepalive_thr` | Joinable per SSE | Sends SSE keepalive pings during `/v1/ssa/stream` |
| `master_server.cpp:2979` | Detached lambda | Detached per download | Relays Android file download stream from node |
| `master_server.cpp:4556` | Detached lambda | Detached per download | Relays WebUI file download stream from node |
| `master_server.cpp:4741` | Detached lambda | Detached per transfer | Executes async node-to-node SHA-256 file transfer |
| `webui_server.cpp:1017/1034` | `stopper` | Joinable | Polls `stop_flag` every 200ms to stop WebUI server |
| `node_agent.cpp:990` | `telemetry_thread` | Joinable | Sends telemetry heartbeats to Master every ~2s |
| `pc_control.cpp:6778/6782` | `t_out`, `t_err` | Joinable per exec | Reads child process stdout/stderr pipes |

---

## 5. Secrets Storage Inventory

| Location | Secret / Sensitive Data | Protection Today | Risk / Remediation Stage |
| :--- | :--- | :--- | :--- |
| `backend/certs/{ca,master,node,ide}.key` | ECDSA P-256 private keys | Filesystem only (`chmod 0600` on Linux; default Windows ACL) | Stage 4: Restricted directory + Windows ACL |
| `backend/vendor_priv.pem` | Ed25519 license signing key | Plaintext PEM on local disk (not in git) | Stage 4 / Stage 10: Move off runtime tree & resolve AGPLv3 conflict |
| `backend/webui_token.txt` | Master recovery access token | Plaintext file (64-hex), never expires/rotates | Stage 3: Rotation, TTL/use limit, ACL |
| `mass_state.db` (`settings.webui_password_hash`) | Admin WebUI password | PBKDF2-HMAC-SHA256 (210k iters, 16B salt) | OK |
| `mass_state.db` (`rbac_users.password_hash`) | RBAC user passwords | PBKDF2-HMAC-SHA256 (210k iters, 16B salt) | OK |
| `mass_state.db` (`rmm_api_keys.key_hash`) | Scoped Public API keys | SHA-256 hash only (raw key shown once) | OK (add last-used/scope/rotation in Stage 3) |
| `mass_state.db` (`rmm_integrations.api_token`) | External PSA API tokens | **PLAINTEXT in SQLite** | Stage 4: Encrypt with DPAPI + migration |
| `mass_state.db` (`rmm_channels.config_json`) | Telegram `bot_token`, Slack/Teams `webhook_url` | **PLAINTEXT in SQLite + LEAKED by `GET /api/rmm/channels`** | Stage 3 (RBAC) + Stage 4 (DPAPI + UI masking) |
| `mass_state.db-wal` | SQLite WAL (~82 MB on dev host) | Uncheckpointed WAL growth | Stage 7: Periodic `TRUNCATE` checkpoint + retention |
| Browser `localStorage` (`mass_mesh_threads_v3`) | Full AI chat history & tool outputs | Plaintext browser storage (XSS-readable) | Stage 3/8: Minimize sensitive tool outputs / harden CSP |

### 5.1 Complete Browser Storage Inventory (`backend/webui/index.html`)
- `sessionStorage`: **0 usages**.
- `document.cookie`: **0 JS accesses** (session cookie `mass_webui_sid` is `HttpOnly; SameSite=Strict`).
- `localStorage` (8 keys total):
  1. `mass_theme` (`dark` | `light`)
  2. `mass_dash_sort` (`status` | ...)
  3. `mass_dash_group` (`none` | ...)
  4. `mass_dash_cols` (`auto` | `1`..`4`)
  5. `mass_show_activity` (`0` | `1`)
  6. `mass_mesh_policy` (`strict` | `hybrid` | `autonomous`)
  7. `mass_sessions_collapsed` (`0` | `1`)
  8. `mass_mesh_threads_v3` (JSON array of chat threads, prompts, AI answers, and tool outputs — persists on browser disk even after Sign Out!)

---

## 6. Third-Party Dependencies, Licenses & Vendor Bundle Audit

| Dependency | Version | Scope | License | AGPLv3 Compatible? | Security / Notes |
| :--- | :--- | :--- | :--- | :-: | :--- |
| **OpenSSL** | `3.x` (>= 3.0) | Backend runtime | Apache-2.0 | **Yes** | FSF-confirmed GPLv3/AGPLv3 compatible |
| **SQLite3** | System/vcpkg (`3.46+`) | Backend runtime | Public Domain | **Yes** | Compatible |
| **nlohmann/json** | `3.11.3` | Backend header | MIT | **Yes** | Compatible |
| **cpp-httplib** | `v0.18.1` | Backend header | MIT | **Yes** | Compatible |
| **GoogleTest** | `v1.14.0` | Backend tests only | BSD-3-Clause | **Yes** | Test-only |
| **Mermaid** (`backend/webui/vendor/mermaid.min.js`, 3.34 MB) | **`10.9.3`** | WebUI offline vendor | MIT | **Yes** | Bundles **`DOMPurify 3.1.6`** (Apache-2.0/MPL-2.0). **KNOWN CVE:** DOMPurify `< 3.2.4` affected by mXSS bypass (`CVE-2025-26791`); upgrade bundle + remove CSP `'unsafe-inline'` in Stage 3/8. |
| **Google Fonts** (`fonts.googleapis.com` / `fonts.gstatic.com`) | External CDN | WebUI CSS (`index.html:7-9`) | SIL OFL 1.1 (Inter, JetBrains Mono) | **Yes** | External network call leaks client IP/referrer when opening WebUI; bundle locally or remove in Stage 3/8 for true offline privacy. |
| **AndroidX / Jetpack Compose / Material3 / Kotlin** | Compose BOM `2026.02.01`, Kotlin `2.2.10`, AGP `9.5.1` | Android APK | Apache-2.0 | **Yes** | Compatible |
| **Retrofit / Gson / OkHttp** | `2.11.0` / `4.12.0` | Android APK | Apache-2.0 | **Yes** | Compatible |
| **Gradle Wrapper** (`gradle-wrapper.jar`) | Build tool | Android build only | Apache-2.0 | **Yes** | Build-time only |
| **JUnit 4** (`junit:junit:4.13.2`) | `4.13.2` | Android `testImplementation` only | **EPL-1.0** | **WARNING (Incompatible if shipped)** | EPL-1.0 is incompatible with AGPLv3 if distributed together; safe only because it is strictly `testImplementation` (never packaged in APK). Flagged for migration/verification. |
| **Windows .NET Framework 4.8 WPF** (`csc.exe`) | OS system lib | Windows Installer | System Library Exception (AGPLv3 §1) | **Yes** | Standard OS runtime |
| **Proprietary License-Key Subsystem** (`license.{hpp,cpp}`, `keygen_main.cpp`, `license.mass`, `vendor_priv.pem`) | Internal | Backend | N/A (Internal) | **POLICY CONFLICT (Review in Stage 10)** | Not modified now. Hardware-locked proprietary license enforcement conflicts with AGPLv3 user freedoms (AGPLv3 §7/§10); decision options will be presented in Stage 10. |

---

## 7. Naming Consistency Analysis: `"AGI Mesh"` vs `"Operations Mesh"` (Recommendation Only — Not Changed)

- **Observation:** The product is now positioned as **Operations Mesh** (with **Fleet Operations** as the RMM domain). Keeping the label **"AGI Mesh"** creates two friction points:
  1. **"AGI"** overpromises (signals Artificial General Intelligence rather than deterministic, policy-gated local LLM orchestration) and weakens credibility with sysadmins/MSPs who value reliability over hype.
  2. Having both **"Operations Mesh"** (product) and **"AGI Mesh"** (a sidebar tab) creates overlapping "Mesh" terminology.
- **Recommended Alternatives (for your decision — not modified yet):**
  1. **`AI Operations`** or **`AI Console`** *(Recommended)* — Clear, grounded, matches **Fleet Operations** in the sidebar without repeating "Mesh".
  2. **`Local AI Mesh`** — Preserves "Mesh" (emphasizing distributed edge-node inference) while dropping the hype term "AGI".
  3. **`Command AI`** — Short, technical, fits the Warm Obsidian & Cream editorial tone.
