# Security Policy & Threat Model — Mast Operation Mesh (`v7.0.0`)

> **Additional Security Documentation:** See [`THREAT_MODEL.md`](THREAT_MODEL.md) (STRIDE matrix & 6 libFuzzer harnesses), [`docs/REPRODUCIBLE_BUILDS.md`](docs/REPRODUCIBLE_BUILDS.md) (offline Ed25519 + SHA-256 verification & self-hosted re-signing template), and [`docs/FUTURE_SCOPE_NOTES.md`](docs/FUTURE_SCOPE_NOTES.md) (deferred macOS & SNMPv3 design).

> **Pre-Audit Notice:** Mast Operation Mesh (`mass_master`, `mass_node`, `mass-cli`, `mass_relay`, WebUI, Windows installer, and Android client) is independently engineered and has **not** undergone an external third-party penetration test or formal security audit. Treat this platform as high-privilege infrastructure: follow least privilege, keep `:6279` and `:6281` on private LANs or encrypted VPNs (WireGuard/Tailscale), and never expose `:6280` directly to the public internet.

---

## 1. Security Model & Core Principles

1. **Zero Cloud Dependency & Zero Phone-Home:** All device identity verification (mTLS certificates, CA pinning, join tokens, signed agent updates) is strictly cryptographic and runs 100% offline. Mast Operation Mesh has no license gate, no telemetry phone-home, and no device cap.
2. **Code-Enforced Policy Over Prompt Compliance:** Local AI models used in SI Mesh may be unaligned or exposed to prompt injection from untrusted remote outputs (files, process names, event logs, web pages). All safety boundaries are enforced in C++ on `mass_master` and `mass_node`, never delegated to LLM system prompts.
3. **Fail-Closed Defaults:** Missing CA pins, empty update signing keys, unmapped `client_portal` tenant scopes, expired approvals, invalid RBAC roles, and non-loopback plaintext WebUI binds all fail closed.
4. **Defense in Depth:** Transport security (TLS 1.3 / mTLS) is paired with application-layer request authentication (ECDSA P-256 + single-use nonces + `X-MASS-E2E: v1`), server-side policy gating, agent-side origin signature checks, and an append-only SHA-256 audit chain.

---

## 2. Threat Model & Trust Boundaries

| Boundary | Threats Addressed | Enforced Controls |
| :--- | :--- | :--- |
| **Operator Browser ↔ `mass_master` (`:6280`)** | Credential brute-force, CSRF, XSS, session hijacking, plaintext LAN sniffing | PBKDF2-HMAC-SHA256 (`210,000` iterations) Master/RBAC passwords (`>= 12` chars, letters + digits); 5-failure -> 5-min IP + account lockout; `HttpOnly; SameSite=Strict` cookies; `X-MASS-CSRF` token on mutating calls; strict `script-src 'self'` CSP (0 inline scripts); refuses non-loopback bind without TLS 1.3. |
| **Android Client ↔ `mass_master` (`:6278`)** | Replay attacks, query/header tampering, TLS-terminating proxy eavesdropping | TLS 1.3; single-use challenge nonce (`X-MASS-Nonce`); ECDSA P-256 signature over `METHOD\nFULL_TARGET\nNONCE\nSHA256(BODY)` plus upload control headers (`X-MASS-Node-Id`, `X-MASS-Path-B64`, `Offset`, `Truncate`, `Finalize`, `Expected-SHA256`); `X-MASS-E2E: v1` (P-256 ECDH + HKDF-SHA256 + AES-256-GCM bound to server X.509 certificate). |
| **`mass_master` ↔ `mass_node` (`:6279` / `:6281`)** | Rogue node impersonation, stolen shared key, MITM during enrollment | Dedicated per-node ECDSA P-256 leaf certs (90-day lifetime) with `CN == node_id` enforced; reserved controller CNs blocked; Stage 6-0 CSR enrollment pins `ca_sha256` inside TLS 1.3 handshake and generates `node.key` strictly on the node (never transmitted to Master); Windows `PROTECTED_DACL` / POSIX `0600` on private keys. |
| **SI Mesh AI Agent ↔ Fleet Actions** | Prompt injection, privilege escalation, unintended destructive commands | `MasterActionGate` (`private: execute_action_unchecked_`) routes every action through `enforce_policy`. `chat_react` (`untrusted_origin=true`) always requires human approval. Client requests cannot weaken node group policy; `autonomous` requires `admin` + `autonomous` group policy and still enforces a `>= 15s` cancelable countdown on destructive actions. |
| **Multi-Tenant Operators (`client_portal`, `readonly`, `technician`, `admin`)** | Cross-tenant data leakage, unauthorized writes | 4-role RBAC checked first in `enforce_policy` and on every HTTP route; `client_portal` with `client_scope_id <= 0` maps to `-1` (zero rows); cross-tenant node/alert/event/ticket/predictive access returns `403`. |
| **Outbound HTTP / Webhooks / Updates** | SSRF into LAN/metadata services, trojanized agent updates | `validate_outbound_url` blocks non-HTTPS, loopback, RFC1918, CGNAT, link-local, and cloud metadata IPs (`169.254.169.254`, IPv4-mapped IPv6 `::ffff:*`), with `follow_location=false`. `agent.self_update` requires a node-pinned `--update-pubkey` Ed25519 key, rejects request-supplied keys & arbitrary binary paths, verifies V7.1 manifest expiry (`<= 180d`), platform, arch, and SHA-256, and swaps atomically with `.bak` rollback. |
| **Master Database & Local Disk** | Secret exfiltration from DB/backups, audit log tampering, token file snooping | Channel configs (SMTP passwords, Telegram/Slack/Teams/Webhook tokens) and PSA API tokens encrypted at rest via Windows DPAPI (`dpapi_v1:`) / POSIX AES-256-GCM (`aesgcm_v1:`); `webui_token.txt` (24h, 3 uses) restricted via Windows `PROTECTED_DACL` / POSIX `0600`; SQLite `UPDATE`/`DELETE` triggers protect `rmm_audit_chain` SHA-256 hash chain + 15-min integrity check. |

---

## 3. Enforced Controls & Verification Scope

> **Verification Scope Note:** Controls below are implemented in C++20 and verified via automated CI:
> - **Windows x64 (MSVC, Release, `-DMASS_WERROR=ON`):** `110` CTest unit/integration tests + `33` Python E2E & security regression tests.
> - **Linux x64 (GCC, Release + ASan/UBSan `-DMASS_WERROR=ON`):** full CTest unit/integration suite (`quote_win_arg` guarded with `#ifdef _WIN32`).
> - **Static Analysis:** `cppcheck` (`crypto.cpp`, `auth.cpp`, `db.cpp`) and GitHub CodeQL (`cpp` and `java-kotlin`).
> - **Red→Green Mutation Tests:** Policy gate, replay/TTL/`params_hash`, `untrusted_origin`, RBAC, shell-free `argv` allowlist, CSR enrollment / CA pinning, and signed self-update rules were individually mutated to prove test failure before restoring.

| Control | Implementation | Verification |
| :--- | :--- | :--- |
| **Central Policy Gate** | `MasterActionGate` (`private: execute_action_unchecked_`), `enforce_policy` (`rmm.cpp`) | CTest + Mutation + Python E2E *(subject to code review; not formally proven unbypassable)* |
| **Server-Side Effective Policy** | `resolve_effective_policy(group_policy, requested_mode, actor_role)` | CTest + Mutation |
| **Shell-Free Read-Only Allowlist** | `parse_read_only_allowlisted_command`: `argv`-only execution, per-command flag allowlists, `<= 15s` timeout, `64 KiB` output cap, PowerShell/alias/`git`/remote-host bans | CTest + Mutation |
| **Single-Use Hash-Bound Approvals** | `verify_and_consume_approval` binds `(node_id, action, params)` SHA-256, 5-min TTL, single-use, `approve_actions` RBAC | CTest + Mutation + Python E2E |
| **Scheduled Job Pre-Approvals (Rev 3)** | `rmm_job_preapprovals` with `binding_hash`, group `member_set_hash` drift suspension, Admin password re-auth (`confirm_password`, API keys blocked), 30-day default / 90-day cap, optional dual-control | CTest + Mutation |
| **Prompt-Injection Defense** | `chat_react` (`untrusted_origin=true`) forces human approval; WebUI strips markdown/HTML exfil vectors; Mermaid `11.17.2` (`securityLevel: 'strict'` + DOMPurify `3.4.12` + secondary SVG sanitizer) | CTest + Mutation |
| **Default-Deny Tenant Isolation** | `node_in_tenant_scope`, `client_portal` scope `-1` fallback on `<= 0` | CTest |
| **Secrets at Rest** | Windows DPAPI (`dpapi_v1:`) / POSIX AES-256-GCM (`aesgcm_v1:`) on channel & PSA secrets + auto-migration | CTest |
| **Outbound SSRF Guard & Env Redaction** | `validate_outbound_url` + `follow_location=false` on webhooks, `network.http_check`, `web.fetch`, `web.read_html`; `system.env` redacts 29 sensitive key patterns | CTest + Mutation |
| **CSR Enrollment & TLS CA Pinning** | Mandatory `ca_sha256` verified inside TLS 1.3 handshake; node-local keygen + PKCS#10 CSR; 90-day certs; `mass-cli node issue-cert` requires `--unsafe-server-keygen` | Live TLS 1.3 CTest + Subprocess + Mutation |
| **Signed Agent Updates (V7.1)** | Node-pinned `--update-pubkey` Ed25519 trust anchor, compile-time version/platform/arch check, `<= 180d` manifest expiry, SSRF guard, atomic swap + `.bak` rollback | CTest + Mutation |
| **Tamper-Evident Audit Chain** | Append-only `rmm_audit_chain` SHA-256 hash chain + SQLite immutability triggers + 15-min verifier | CTest |
| **Desktop View Rate-Limit Exemption** | `/api/desktop/*` exempt from generic 180 req/min API limit for smooth live streaming & input; full session/API-key auth, RBAC, and CSRF remain enforced | Code + CTest |
| **Shell-Free `llama.cpp` Auto-Start** | `ensure_llama_cpp_running` launches `llama-server` directly via `CreateProcessA` (Windows) / `fork+execv` (POSIX) without invoking a shell, bound to `127.0.0.1` | CTest (`SiMeshLlamaCppAndUnlimitedTokensTest`) |

---

## 4. Known Limitations & Honest Caveats

1. **No External Audit Yet:** The codebase has not been audited by an independent security firm.
2. **SNMP v2c Plaintext Community Strings:** `network.snmp_get` uses SNMP v2c over UDP/161 (plaintext community strings). Restrict it to isolated management VLANs with read-only communities until SNMPv3 USM (`authPriv`) is implemented.
3. **WebUI CSS CSP:** `script-src 'self'` enforces zero inline JavaScript (`backend/webui/app.js`), while `style-src 'self' 'unsafe-inline'` remains for inline CSS styles.
4. **Windows DPAPI Scope & Backup Portability:** DPAPI encryption (`dpapi_v1:`) ties encrypted channel/PSA secrets to the host machine/account; migrating backups to a different Master host requires re-entering channel secrets or following the recovery flow in [docs/DPAPI_SECRET_STORAGE_PLAN.md](docs/DPAPI_SECRET_STORAGE_PLAN.md).
5. **Unsigned Windows Binaries:** Prebuilt Windows executables are not Authenticode-signed by a commercial EV certificate. Heuristic AV/EDR products may alert on `mass_node.exe` when executing remote administrative commands unless you sign builds with your own organization certificate or explicitly trust the installation directory. Free SignPath Foundation open-source code signing policy, CI integration, and Microsoft Defender WDSI false-positive submission instructions are documented in [`docs/WINDOWS_SIGNING_AND_DISTRIBUTION.md`](docs/WINDOWS_SIGNING_AND_DISTRIBUTION.md).
6. **NAT Relay Not Yet Implemented:** Direct cross-internet connections without a VPN are not yet implemented; design is in [RELAY_ARCHITECTURE_DESIGN.md](RELAY_ARCHITECTURE_DESIGN.md) (Rev 3). Use WireGuard or Tailscale for remote access.
7. **Clock Rollback on Self-Update:** Manifest expiry checks compare against local system time; monotonic high-water-mark rollback defense is documented in [docs/RELEASE_SIGNING_PLAN.md](docs/RELEASE_SIGNING_PLAN.md) (Section 2.2) and not yet implemented in `rmm_tools.cpp`.

---

## 5. Deployment Hardening Checklist

- Bind WebUI (`:6280`) to `127.0.0.1` and access remotely only over WireGuard or Tailscale.
- Keep `:6279` and `:6281` firewalled to your private LAN / VPN subnets only.
- Use **Hybrid** or **Strict** group policies on production nodes; reserve **Autonomous** exclusively for trusted personal workstations under an `admin` account.
- Enroll every node via single-use Join Tokens (`--join`, Stage 6-0 CSR + `ca_sha256` pinning); do not use `--unsafe-server-keygen` in production.
- Pin `--update-pubkey` on every `mass_node` if you enable `agent.self_update`.
- Verify release downloads against `SHA256SUMS.txt` before deployment.

---

## 6. Reporting Vulnerabilities

Please report security vulnerabilities **privately** via **GitHub Private Vulnerability Reporting (Security Advisories)** on [Proffware/MAST-Operation-Mesh](https://github.com/Proffware/MAST-Operation-Mesh/security) rather than opening a public issue. Include:
- Affected version / commit SHA and component (`mass_master`, `mass_node`, `webui`, `android`, `installer`).
- Minimal reproduction steps or proof-of-concept.
- Estimated impact and any suggested remediation.

We will acknowledge reports promptly and coordinate disclosure after a fix is verified.
