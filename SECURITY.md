# Security Policy & Threat Model — Mast Operation Mesh (`v7.0.0-rc1`)

> **Pre-Audit Notice:** Mast Operation Mesh (`mass_master`, `mass_node`, `mass-cli`, WebUI, and Android client) is independently engineered and has **not** undergone an external third-party penetration test or security audit. Follow least privilege and keep `:8444` / `:8445` strictly on private LANs or VPNs.

---

## 1. Security Controls & Verification Scope (V7)

> **Verification Scope Note:** Controls marked **Enforced** below are implemented in C++ (`v7-test @ fa394c6`) and verified via automated **Windows MSVC (`-DMASS_WERROR=ON`) unit/integration tests and Red→Green mutation tests (`106 / 106 PASS`)**. They have **not yet** been executed in Linux CI, on live multi-host Windows/Linux VMs, or audited by an independent external penetration tester.

| Control | Default Behavior & Verification Scope | Implementation |
|---|---|---|
| **Central Action Policy Gate** | Enforced *(Windows unit + mutation-tested; compiler-enforced within `MasterActionGate`, subject to code review)* | `ActionExecutionGate` (`private: execute_action_unchecked_`), `enforce_policy` |
| **Shell-Free Read-Only Allowlist** | Enforced *(Windows unit + mutation-tested)* | `parse_read_only_allowlisted_command`: shell-free `argv`, per-command flag allowlist, `<= 15s` timeout, `64 KiB` output cap, PowerShell/alias/`git`/remote-host bans |
| **Server-Side Effective Policy** | Enforced *(Windows unit + mutation-tested)* | Client cannot weaken node group policy; `autonomous` requires `admin` + `autonomous` group policy |
| **Single-Use Hash-Bound Approvals** | Enforced *(5-min TTL; Windows unit + mutation-tested)* | `verify_and_consume_approval` binds `(node_id, action, params)` SHA-256 + RBAC |
| **Prompt-Injection Defense** | Enforced *(Windows unit + mutation-tested)* | `chat_react` (`untrusted_origin=true`) always pauses for human approval; markdown/HTML exfil stripped |
| **Default-Deny Tenant Isolation** | Enforced *(Windows unit-tested)* | `client_portal` with `client_scope_id <= 0` maps to `-1` (0 records); cross-tenant calls return `403` |
| **Strong Password & Lockout** | Enforced *(Windows unit-tested)* | >= 12 chars (letters + digits); 5 failed logins -> 5-min IP + account lockout; 24h/3-use recovery token |
| **Secrets at Rest** | Enforced *(Windows unit-tested; service-account DPAPI scope planned)* | Windows DPAPI (`dpapi_v1:`) / POSIX AES-256-GCM (`aesgcm_v1:`) on channel configs & PSA tokens + auto-migration |
| **Outbound SSRF Guard** | Enforced *(Windows unit-tested)* | Blocks non-HTTPS, loopback, RFC1918, CGNAT, link-local, cloud metadata (`169.254.169.254`, `::ffff:*`) |
| **CSR Enrollment & TLS CA Pinning** | Enforced *(Windows live TLS 1.3 + subprocess + mutation-tested)* | Mandatory `ca_sha256` verified inside TLS 1.3 handshake; node-local keygen + PKCS#10 CSR; 90-day leaf certs; Windows `PROTECTED_DACL` / POSIX `0600`; `mass-cli node issue-cert` disabled by default |
| **Signed Agent Updates (V7.1)** | Enforced *(Windows unit + mutation-tested)* | Node-pinned Ed25519 trust anchor (`--update-pubkey`; request-supplied keys & `target_binary_path` rejected), compile-time version/platform/arch pinning, V7.1 manifest expiry (`<= 180d`), SSRF guard, atomic swap + `.bak` rollback |
| **Scheduled Job Pre-Approvals (Rev 3)** | Enforced *(Windows unit + mutation-tested)* | `rmm_job_preapprovals` with `binding_hash`, group `member_set_hash` drift suspension, Admin password re-auth (`confirm_password`, API keys blocked), 30-day default / 90-day cap, optional dual-control, Strict override |
| **WebUI Strict Script CSP & Token ACL** | Enforced *(Windows unit + `node --check` verified)* | Inline script extracted to `/app.js`; `script-src 'self'` (zero `'unsafe-inline'`); `webui_token.txt` protected with Windows `PROTECTED_DACL` / POSIX `0600` |
| **Node HTTP SSRF & Env Redaction** | Enforced *(Windows unit + mutation-tested)* | `network.http_check`, `web.fetch`, `web.read_html` enforce `validate_outbound_url` + `follow_location=false`; `system.env` redacts 29 sensitive key patterns |
| **mTLS Node Identity (`CN == node_id`)** | Enforced *(Windows unit-tested)* | Dedicated per-node ECDSA P-256 certs; reserved controller CNs blocked |
| **Tamper-Evident Audit Chain** | Enforced *(Windows unit-tested)* | Append-only SHA-256 hash chain with SQLite `UPDATE`/`DELETE` triggers + 15-min integrity monitor |

---

## 2. Known Security Limitations & Honest Caveats
1. **SNMP v2c Plaintext Community Strings:** `network.snmp_get` uses SNMP v2c over UDP/161, which transmits community strings in plaintext. Restrict usage to isolated management VLANs with read-only communities until SNMPv3 USM (`authPriv`) is implemented.
2. **Strict Script CSP (`script-src 'self'`):** Inline JavaScript has been extracted from `backend/webui/index.html` into `backend/webui/app.js` (0 inline scripts remaining); `script-src 'self'` no longer permits `'unsafe-inline'`. (`style-src 'self' 'unsafe-inline'` remains for inline CSS styles.)
3. **Vendored `mermaid.min.js` (`11.17.2`):** Upgraded from `10.9.3` to `11.17.2` (bundling `DOMPurify 3.4.12`, remediating CVE-2025-26791) and invoked with `securityLevel: 'strict'` plus secondary SVG DOM sanitization.
4. **NAT Relay:** Not yet implemented; design is documented in [RELAY_ARCHITECTURE_DESIGN.md](RELAY_ARCHITECTURE_DESIGN.md) awaiting approval.
5. **No Outbound Telemetry & No License Gate:** Mast Operation Mesh is free, open source (GNU AGPLv3), no license key, no device limit, and zero phone-home. Device verification (mTLS certificates, CA pinning, join tokens, signed agent updates) is strictly for cryptographic security and runs 100% offline.
6. **Linux Build & Multi-VM Verification Pending:** Linux build targets and POSIX code paths have not yet been executed in CI or on a live Linux VM for `v7-test`.

---

## 3. Reporting Vulnerabilities
Please report security issues **privately** to the repository maintainer via GitHub Private Vulnerability Reporting (Security Advisories) rather than opening a public issue. Include affected version, component, reproduction steps, and impact so a fix can be prepared before public disclosure.
