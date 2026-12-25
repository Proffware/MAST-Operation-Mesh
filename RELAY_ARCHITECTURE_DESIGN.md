# Mast Operation Mesh V7 — NAT/Internet Relay Architecture & Platform Parity Design

**Status:** DESIGN PROPOSAL (**Revision 3 — Cryptographic & Operational Hardening**) — Awaiting Operator Approval before any C++ implementation (Stage 6-0 and Stage 6A–6C remain gated).
**Product:** Mast Operation Mesh (Fleet Operations & SI Mesh)
**Scope:** Outbound-only NAT traversal tunnel for Fleet control actions (Stages 6-0, 6A, 6B) and separately gated interactive data streams for Remote Desktop, Console, and File Transfer (Stage 6C, requiring separate approval).

---

## 1. Problem Statement
Currently, `mass_master` initiates direct mTLS HTTPS connections to each `mass_node` (`node_control_urls_[node_id]`, port `6281`). This works on LANs and VPNs (Tailscale/WireGuard), but fails when an edge node sits behind residential NAT, corporate egress firewalls, or CGNAT with no routable inbound IP. Furthermore, keeping an inbound `:6281` listener open on every edge node creates unnecessary LAN lateral-movement exposure for tunnel-managed hosts.

---

## 2. Core Architecture: Isolated Tunnel Listener, Transport Models & Proxy Limitations

```
  [WebUI Browser] --(TLS 1.3 + Cookie + CSRF :6280)--> [mass_master (WebUI/API)]
  [Android App]   --(TLS 1.3 + E2E + ECDSA :6278)----> [mass_master (Portal)]
                                                              |
                                             (Internal IPC / mTLS Control)
                                                              |
                                                      [mass_tunnel / mass_relay]
                                                 (Isolated Process & Port :6282 / :443)
                                                              ^
  [NAT / Egress Firewall / HTTP CONNECT Proxy] ---------------|  (Outbound TCP/443 ONLY)
                                                              |
                                                        [mass_node]
                                              (tunnel-only mode: :6281 CLOSED)
```

### 2.1 Process & Port Isolation (Separate from WebUI)
- The agent tunnel listener **MUST NOT** share the WebUI HTTP listener (`:6280`), thread pool, cookie auth middleware, or attack surface.
- It runs either as a **separate dedicated process (`mass_relay`)** or at minimum as an **isolated TLS 1.3 mTLS listener on a dedicated port** (`:6282` internally or `:443` externally) with its own bounded socket/memory budget and zero browser-facing routes.

### 2.2 Transport Justification: Model A (Raw TLS + HTTP CONNECT) vs. Model B (WebSocket)
1. **Model A — Raw TLS 1.3 mTLS over TCP/443 with HTTP `CONNECT` Proxy Support (Preferred Default):**
   - `mass_node` connects directly over raw TLS 1.3 mTLS (ALPN `mast-tunnel-v1`) to `mass_master` or through an untrusted SNI/ALPN TCP passthrough `mass_relay` that **never terminates TLS**.
   - Supports standard corporate forward proxies via **HTTP `CONNECT <host>:443 HTTP/1.1`** (including optional proxy Basic/NTLM/Kerberos egress auth) before establishing the end-to-end TLS 1.3 mTLS handshake.
   - Zero WebSocket framing overhead, zero L7 TLS termination on the relay, and plaintext traffic is completely opaque to `mass_relay`.
2. **Model B — WebSocket (RFC 6455 over TLS 1.3 TCP/443) — Justified ONLY for L7 HTTP-Only Gateways:**
   - **Why WebSocket exists at all:** Some enterprise ingress layers, L7 reverse proxies, and managed edge gateways (e.g., Cloudflare Tunnel, AWS ALB, Nginx/Envoy L7 HTTP-only routers) refuse raw opaque TCP streams and only forward HTTP/1.1 `Upgrade: websocket` traffic on port 443.
   - In Model B, because the outer TLS/WebSocket transport may terminate at an L7 edge proxy, **every control command and `SessionGrant` MUST remain end-to-end signed by Master's pinned Ed25519 key** (and sensitive payloads optionally E2E-encrypted). A compromised relay/proxy cannot forge, alter, replay, or cross-route commands.
3. **Explicit Operational Limitation — Corporate TLS-Inspecting (MITM) Proxies:**
   - Because `mass_node` strictly enforces **TLS 1.3 mTLS client certificates AND pinned Root CA SHA-256 verification**, tunnels **WILL NOT WORK through SSL/TLS-inspecting MITM proxies** that re-sign outbound TLS with a corporate proxy CA.
   - Pinning and mTLS will **never** be weakened to accommodate TLS inspection. In TLS-inspecting networks, administrators must configure an explicit **SSL-inspection bypass rule** for the Mast Operation Mesh Master/Relay FQDN.

### 2.3 Tunnel-Only Node Mode (Disabling Inbound `:6281`)
- Currently `mass_node` unconditionally binds `:6281` (`backend/src/node/node_agent.cpp:43, 1117`).
- Add explicit `--transport-mode` flag on `mass_node`:
  - `tunnel-only` (**default for NAT/internet nodes**): `node_svr.listen(..., 6281)` is **never started** (`0` open inbound listening sockets on the host).
  - `hybrid`: Outbound tunnel + optional LAN `:6281` direct fast-path (explicit opt-in only).
  - `direct-only`: Legacy LAN/VPN `:6281` mode.

---

## 3. Threat Model & Countermeasures (Corrected Rev 3)

| Threat Actor | Capabilities & Attack Vector | Blast Radius Without Controls | Design Countermeasures | Honest Residual Risk |
|---|---|---|---|---|
| **1. Stolen Node Certificate & Key** (`node.crt` + `node.key`) | Attacker steals cert/key from a compromised endpoint and connects from another host to impersonate `node_id` or extend access via `CERT_RENEW`. | Persistent impersonation of that node if key is exportable and self-renewal is unchecked. | (a) Strict `peer_cn == node_id` — zero lateral pivot. (b) **Non-exportable hardware/OS key storage** (Windows CNG/TPM 2.0 KSP; fallback machine/service-bound DPAPI wrapping so a copied key file cannot be used off-host). (c) **Anomaly-gated `CERT_RENEW` refusal** (blocks renewal on IP change, conflict alert, or abnormal cadence). (d) **Reject-on-conflict supersede rule** (live healthy node is NOT kicked off by a different IP; immediate `critical` alert). (e) Immediate revocation drops active tunnel + 60s sweep. | **Honest Rev 3 Correction:** Short-lived (14-day) certs alone do **NOT** bound a stolen exportable key if `CERT_RENEW` succeeds silently. Effective bounding depends on non-exportable CNG/TPM storage + anomaly-gated renewal refusal + conflict detection + Admin revocation. If an attacker retains persistent root/SYSTEM on the *original* host, they can sign with the TPM key until the host is quarantined/revoked. |
| **2. Compromised Relay** (`mass_relay`) | Full root on internet-facing relay; can inspect, drop, delay, replay, inject, or flood bytes, or spoof PROXY protocol headers. | Fleet hijacking if relay were trusted for auth or commands. | (a) Model A raw TCP passthrough hides all plaintext; Model B enforces **Master Ed25519 E2E signatures** over all fields (length-prefixed + RFC 8785 JCS) + signed `SessionGrant`. (b) Relay holds ZERO Master signing or CA keys. (c) Persistent bounded nonce cache + monotonic `highest_seen_issued_at` blocks replay & clock tricks. (d) PROXY Protocol v2 accepted ONLY from allowlisted relays and treated as **informational only**. | Compromised relay can cause Denial-of-Service (drop connections) and observe connection metadata (timing/IPs). |
| **3. Compromised Master** (`mass_master`) | Root/admin compromise of Master host or DB; attacker attempts mass ransomware deployment, key rotation hijack, or silent workstation spying. | Highest-risk scenario (Kaseya-class blast radius). | (a) **2-tier PKI:** Offline Root CA signs online Intermediate CA; `KEY_ROTATE_ANNOUNCE` requires **offline Root signature** (compromised Master cannot permanently swap trust anchors). (b) **Mandatory `origin_sig` ON by default** on `tunnel-only` nodes for destructive actions and `shell.exec` (requires separate operator phone/IDE/hardware key). (c) `agent.self_update` requires **offline Ed25519 release key**. (d) **Node-local consent & unattended policy authority** (Master `SessionGrant` can only tighten, NEVER disable local consent without offline-signed policy or local owner config). | Compromised Master can still issue read-only telemetry queries and attempt online Intermediate CA cert issuance until the Intermediate CA is revoked by the Offline Root CA. |
| **4. Malicious Intra-Tenant User** (`client_portal`, `readonly`, rogue `technician`) | Authenticated user tries cross-tenant access, policy escalation to `autonomous`, re-enrolling existing `node_id`, or raw stream abuse. | Cross-tenant leak or unauthorized destructive actions. | (a) Default-deny tenant scope (`client_scope_id <= 0` -> `-1`). (b) `MasterActionGate` enforces server-side strictest-wins policy + Hybrid/Strict approvals. (c) Enrollment tokens **server-bind `node_id`, tenant, and group**; re-enrolling an existing `node_id` requires explicit Admin authorization. (d) Granular `SessionGrant` permissions + immutable SHA-256 audit chain. | Legitimate tenant Admin retains authorized destructive power (mitigated by immutable audit chain, 15s/60s countdowns, and future 4-eyes approval). |
| **5. Local User on Node** (Standard user / physical desktop user) | Unprivileged user tries to steal `node.key`, spoof `mass_ui_helper.exe` pipe, kill consent banner, or roll back OS clock. | Local privilege escalation or silent hijacking. | (a) Non-exportable CNG/TPM or `SYSTEM`+service-SID-only DACL on `node.key` and `node_nonce_cache.db`. (b) Named Pipe enforces DACL + verifies exact spawned PID, token SID, binary path, and **Authenticode/SHA-256 signature**. (c) Fail-closed stream termination if helper exits. (d) Visible `[Disconnect]` banner. (e) Monotonic clock-rollback detection fails closed. | A local **Administrator** on the endpoint controls the OS and can tamper with any local software agent. |
| **6. Network Attacker** (MITM, DDoS, BGP/DNS hijack, Fuzzing) | Intercepts enrollment/tunnel, replays packets, sends malformed CSR/frames, or triggers quarantine DoS. | Token theft, crash/RCE in parser, or service outage. | (a) Mandatory **in-handshake Root CA SHA-256 pinning** during enrollment. (b) Pre-handshake per-IP rate limits + 5s timeout + strict frame (`64 KB` / `256 KB`) & CSR (`8 KB`) size caps. (c) Dedicated libFuzzer harnesses (`fuzz_tunnel_frame.cpp`, `fuzz_enrollment_csr.cpp`). (d) Anti-DoS supersede/quarantine design (unpromoted conflict probes never disconnect or auto-quarantine a healthy live node). | Volumetric L3/L4 DDoS against a public relay IP still requires upstream network/firewall DDoS mitigation. |

---

## 4. Cryptographic Command Envelope, Clock-Rollback Defense & Bounded Persistent Nonce Cache

### 4.1 Signed Command Envelope Format (All Fields Signed, Single Algorithm, RFC 8785 JCS)
- **Single Tunnel Signature Algorithm:** **`Ed25519` ONLY** for all Master command envelopes and `SessionGrant`s (zero algorithm agility / zero ECDSA-vs-Ed25519 downgrade surface).
  - *(Note: Secondary operator `origin_sig` uses its dedicated field `origin_sig_alg: "ES256"` for Android StrongBox/TEE ECDSA P-256 hardware keys or `"Ed25519"` for CLI/hardware keys, strictly verified against the pinned key's fixed algorithm — never chosen by the envelope.)*
- **All Fields Signed (Zero Unsigned Metadata):**

```json
{
  "version": 1,
  "node_id": "prod-win-01",
  "action": "power.control",
  "nonce": "<32-hex 128-bit CSPRNG>",
  "issued_at": 1765630000,
  "expires_at": 1765630090,
  "params_hash": "<sha256-hex of RFC 8785 JCS(params)>",
  "params": { "delay_sec": 30, "mode": "restart" },
  "origin_actor": "admin",
  "master_key_id": "mk-2026-01",
  "master_sig": "<base64 Ed25519 signature over length-prefixed canonical preimage>",
  "origin_sig_alg": "ES256",
  "origin_sig": "<base64 operator signature — MANDATORY by default for destructive & shell.exec on tunnel-only nodes>"
}
```

- **Strict Charset Validation (Reject Before Signature Verification):**
  - `node_id`, `action`, `master_key_id`, `origin_actor`: strictly ASCII `[A-Za-z0-9._:-]`, max 64 bytes (zero whitespace, newlines, or control chars).
  - `nonce`: exactly 32 lowercase hex chars (`[0-9a-f]{32}`).
  - `params_hash`: exactly 64 lowercase hex chars (`[0-9a-f]{64}`).
- **Deterministic `params` Canonicalization (RFC 8785 JCS):**
  - `params_hash = sha256_hex(JCS(params))` strictly implementing **RFC 8785 (JSON Canonicalization Scheme)**: lexicographical UTF-16 code-unit key sorting, no insignificant whitespace, ES6/IEEE-754 deterministic number formatting, minimal string escaping.
- **Unambiguous Length-Prefixed Canonical Preimage (Eliminates Delimiter Injection):**
  - Every field is encoded as `uint32_be(byte_len) || utf8_bytes` (or fixed `uint64_be` for integers):
    ```text
    preimage =
      LP("MAST-TUNNEL-CMD-V1") ||
      U32BE(version) ||
      LP(node_id) ||
      LP(action) ||
      LP(nonce) ||
      U64BE(issued_at) ||
      U64BE(expires_at) ||
      LP(params_hash) ||
      LP(origin_actor) ||
      LP(master_key_id)
    ```
  - Every envelope metadata field is bound inside `master_sig` (and `origin_sig` signs the identical `preimage` with domain tag `LP("MAST-ORIGIN-CMD-V1")`).
- **Mandatory `origin_sig` Default on `tunnel-only` Nodes:**
  - On `tunnel-only` nodes, `require_cmd_sig = true` is **enforced by default** for all **destructive actions** (`power.control`, `files.delete`, `process.kill`, `patch.reboot_schedule`, `agent.self_update`) and **`shell.exec`** (unless explicitly matching a local read-only allowlist or explicitly overridden via audited local config `--allow-master-only-cmd`).

### 4.2 Clock-Rollback & Time-Skew Attack Defense
An attacker who controls local NTP or restores a VM snapshot could roll back a node's system clock to replay an old command or revive expired certificates/nonces.
- **Persistent Monotonic High-Water Mark (`highest_seen_issued_at`):**
  - `mass_node` durably persists `highest_seen_issued_at` (the maximum `issued_at` ever observed in a validly signed Master command or heartbeat) in `node_nonce_cache.db` (fsync'd).
  - **Rule 1 (Envelope Monotonicity):** Reject any command where `issued_at < highest_seen_issued_at - 30` (blocks rollback replay even if the OS clock was turned back).
  - **Rule 2 (OS Clock Rollback Detection):** If `local_os_utc < highest_seen_issued_at - 60`, `mass_node` enters **fail-closed `CLOCK_FAULT` state**, refuses all mutating/destructive commands, and sends a `clock.rollback_detected` alert frame to Master.
- **Authenticated Master Time via Heartbeat (`PONG`):**
  - Every Master heartbeat response carries `{ master_utc_epoch, hb_seq, master_key_id, master_sig }` (Ed25519-signed over `LP("MAST-HB-TIME-V1") || LP(node_id) || U64BE(hb_seq) || U64BE(master_utc_epoch)`).
  - `mass_node` requires `hb_seq` to strictly increase, updates `highest_seen_issued_at = max(highest_seen_issued_at, master_utc_epoch)`, and alerts + fails closed if `|local_os_utc - master_utc_epoch| > 60s`.

### 4.3 Bounded Restart-Persistent Node Nonce Cache
- **Current Gap:** `backend/src/node/node_agent.cpp:91` stores seen nonces only in RAM (`auth::UsedNonceCache`), lost on restart.
- **Rev 3 Design (`node_nonce_cache.db` SQLite WAL, service-only ACL):**
  - Persists `(nonce TEXT PRIMARY KEY, expires_at INTEGER NOT NULL)` + `meta(key, val)` storing `highest_seen_issued_at`.
  - Written durably (`synchronous=FULL` or WAL+fsync) **before** executing any verified command or `SessionGrant`.
  - **Hard Size Cap & Pruning:**
    - Periodic cleanup (every 60s) AND write-triggered cleanup (whenever `count > 12,000`): `DELETE FROM seen_nonces WHERE expires_at < (effective_now - 60);`
    - **Hard maximum active entries:** **`16,384` rows** (and max DB size **`4 MB`**).
    - **Fail-Closed When Full:** If `count >= 16,384` unexpired entries exist simultaneously (flood attack), `mass_node` **refuses new commands (`429 ResourceExhausted`)** rather than evicting unexpired nonces (evicting unexpired nonces would reopen a replay window).

---

## 5. Per-Stream Signed `SessionGrant` (Phase 6C Data Channels)

Every non-control multiplexed stream (`desktop_mjpeg`, `desktop_input`, `console_pty`, `file_read`, `file_write`) MUST present a Master Ed25519-signed, short-lived **`SessionGrant`** inside `STREAM_OPEN` (all fields signed using length-prefixed encoding + strict charset):

```json
{
  "version": 1,
  "grant_id": "<32-hex 128-bit CSPRNG>",
  "node_id": "prod-win-01",
  "stream_id": 42,
  "channel_type": "desktop_mjpeg",
  "permissions": ["desktop.view"],
  "actor": "tech_alice",
  "actor_role": "technician",
  "tenant_client_id": 2,
  "issued_at": 1765630000,
  "open_expires_at": 1765630030,
  "session_max_until": 1765633600,
  "require_local_consent": true,
  "master_key_id": "mk-2026-01",
  "master_sig": "<base64 Ed25519 signature over ALL grant fields>"
}
```

- **Binding & Enforcement on `mass_node`:**
  1. `stream_id` and `channel_type` in `STREAM_OPEN` header MUST match the signed `SessionGrant`.
  2. `grant_id` is stored in `node_nonce_cache.db` (single-use; replay blocked across restarts).
  3. `open_expires_at` <= 30s; `session_max_until` caps total session lifetime (default 60 min; idle desktop closes after 15 min).
  4. `mass_node` enforces `permissions[]` locally on every frame AND applies **node-local consent authority** (Section 9 — grant can ONLY tighten consent, never weaken it).

---

## 6. Two-Tier PKI, Non-Exportable Node Keys, Anomaly-Gated `CERT_RENEW` & Offline Root Key Rotation

### 6.1 Offline Root CA + Online Intermediate CA (2-Tier PKI)
Replace the current single-tier online `ca.key` on `mass_master` with a strict **2-tier PKI**:
1. **Offline Root CA (`root_ca.crt` / `root_ca.key`):**
   - Generated and kept **strictly offline** (air-gapped host / encrypted USB / HSM); **`root_ca.key` is NEVER placed on `mass_master`**.
   - Signs ONLY:
     1. The online Intermediate CA certificate (`BasicConstraints: CA:TRUE, pathlen:0`, validity 1–2 years),
     2. `KEY_ROTATE_ANNOUNCE` & `EMERGENCY_KEY_REPLACE` master signing key rotation manifests,
     3. Offline-signed unattended workstation policy bundles (Section 9).
   - Every `mass_node` pins `root_ca.crt` (SHA-256 fingerprint verified during TLS enrollment).
2. **Online Intermediate CA (`inter_ca.crt` / `inter_ca.key`):**
   - Stored on `mass_master` with service-account-only ACL/DPAPI.
   - Signs short-lived (default **14-day**, configurable 7–30 day) leaf certificates for enrolled nodes (`CN == node_id`, `BasicConstraints: CA:FALSE`, `EKU: clientAuth`).
   - If `mass_master` is ever compromised, the operator mints a new Intermediate CA + revocation list with the **Offline Root CA** without re-bootstrapping trust anchors on every node.

### 6.2 Non-Exportable Node Private Key Storage
To prevent a stolen key file from being copied off-host and used to impersonate the node or extend validity via `CERT_RENEW`:
1. **Windows (Preferred):** Generate and store the node's ECDSA P-256 private key inside **Windows CNG (`NCryptCreatePersistedKey`)** using **`MS_PLATFORM_CRYPTO_PROVIDER` (TPM 2.0 KSP)** with **`NCRYPT_ALLOW_EXPORT_FLAG` OFF** (hardware non-exportable!).
   - If no TPM 2.0 is available (e.g., older VM), fall back to **`MS_KEY_STORAGE_PROVIDER` (Software KSP, non-exportable)** bound to the dedicated service account SID, OR as last resort **machine+service-bound DPAPI-wrapped key blob** with `SYSTEM` + service-SID-only NTFS DACL.
2. **Linux:** Prefer TPM 2.0 PKCS#11 (`tpm2-pkcs11`) when present; otherwise `chmod 0600` owned by dedicated `mast-node` service user with optional OS keyring sealing.

### 6.3 Anomaly-Gated `CERT_RENEW` (Blocks Stolen Key Extension)
At **65% of certificate lifetime** (day 9 of 14), `mass_node` generates a fresh local keypair (in CNG/TPM) + PKCS#10 CSR and submits `CERT_RENEW` over its authenticated mTLS tunnel.
- **Master MUST REJECT `CERT_RENEW` (fail-closed -> require Admin review / re-enrollment) if ANY of the following hold:**
  1. Active cert serial is in `revoked_certs` or expired.
  2. Node has an unacknowledged `node_tunnel_ip_conflict` / `tunnel.conflict_rejected` / `tunnel.supersede_ip_change` event within the last 14 days.
  3. Tunnel remote IP differs from the node's last baseline IP without an Admin-acknowledged mobility flag (workstations marked `mobile = true` still reject renewal if a concurrent IP conflict occurred).
  4. Node is in quarantine or has failed authenticated heartbeat / `CLOCK_FAULT` state.
  5. Abnormal renewal frequency (attempted before 50% of lifetime elapsed, or > 1 renewal within 24 hours).
- **Immediate Revocation & 60s Sweep:** `POST /api/rmm/certs/revoke` (Admin only, audited) inserts into `revoked_certs` AND immediately closes any open tunnel matching `node_id` or `cert_serial` (`CLOSE_REVOKED`). Master re-checks `revoked_certs` and `notAfter` every 60 seconds and before every dispatch.

### 6.4 Master Signing Key Rotation (`KEY_ROTATE_ANNOUNCE`) & Emergency Replacement
- **Offline Root Signature Mandatory:** `KEY_ROTATE_ANNOUNCE(next_master_key_id, next_ed25519_pub, valid_from, valid_until, rotation_seq)` **MUST carry a valid Ed25519 signature from the pinned Offline Root Key** (the online Master key alone is NEVER accepted to add a new signing key!).
  - Phase 1 (Overlap): Master distributes the offline-signed `KEY_ROTATE_ANNOUNCE`; nodes verify the Offline Root signature and strictly increasing `rotation_seq`, then pin both keys during the overlap window (e.g., 7 days).
  - Phase 2 (Cutover & Retire): Master signs with `next_master_key_id`; after fleet convergence, distributes offline-signed `KEY_RETIRE(old_key_id)`.
- **Emergency Key Replacement Path (Compromised Master Key):**
  - If Master's online signing key is suspected compromised, Admin signs `EMERGENCY_KEY_REPLACE(revoke_key_ids[], new_master_key, rotation_seq, effective_immediately=true)` using the **Offline Root Key**.
  - Delivered via tunnel (or out-of-band signed file drop `/etc/mast-node/emergency_rotate.json` / `C:\ProgramData\MastOperationMesh\emergency_rotate.json` if Master is offline).
  - Upon verifying the Offline Root signature, `mass_node` **immediately evicts** all `revoke_key_ids[]`, rejects all in-flight envelopes signed by them, and trusts only `new_master_key`.

---

## 7. Token-Bound CSR Enrollment, Re-Enrollment Admin Gate & Enrollment Fuzz/Size Limits

### 7.1 Audit of Current Codebase (Observed Reality — Fixed in Stage 6-0)
1. **`mass-cli node issue-cert` (`backend/src/cli/main.cpp:119-188`):** Generates `node.key` + 825-day `node.crt` on Master and writes `certs/nodes/<ID>/node.key` to Master's disk (verified locally: `backend\certs\nodes\proffslap\node.key` still exists on disk).
2. **`POST /v1/nodes/enroll` (`backend/src/master/master_server.cpp:620-701`):** Generates `node.key` server-side (825 days) and sends `"node_key"` in JSON response.
3. **Post-Response CA Pinning Bug (`backend/src/node/node_agent.cpp:1183, 1222-1234`):** Disables TLS cert verification (`enable_server_certificate_verification(false)`) and transmits the Join Token *before* checking `ca_sha256` (and skips check entirely if `ca_sha256` is omitted).
4. **Windows Private Key ACL (`backend/src/node/node_agent.cpp:1254-1256`):** `(void)is_secret;` leaves `node.key` with inherited directory ACLs on Windows.

### 7.2 Target Token-Bound CSR Enrollment Flow (Rev 3)
1. **Server-Bound Join Token (`node_id`, Tenant, Group Locked at Mint Time):**
   - When Admin calls `POST /api/nodes/join-token`, the token MUST bind server-side:
     `{ token_hash, bound_node_id, bound_org_id, bound_client_id, bound_site_id, bound_group_id, allow_reenroll: false, created_by_admin, expires_at }`.
   - The enrolling node **cannot supply an arbitrary `node_id` or choose its own tenant/group**; Master enforces `req.node_id == token.bound_node_id` (or ignores client `node_id` and uses `token.bound_node_id` authoritatively) and atomically writes `node_tenants`.
2. **Existing `node_id` Re-Enrollment Requires Explicit Admin Approval:**
   - If `bound_node_id` already exists in `nodes`, minting a token requires explicit Admin flag `allow_reenroll = true` (separate confirmation + audited `node.reenroll_authorized`).
   - Any enrollment attempt for an existing `node_id` using a normal (`allow_reenroll = false`) token fails closed with **`409 Conflict`**.
   - On successful authorized re-enrollment, Master **automatically revokes all previous certificates** for that `node_id` in `revoked_certs` and terminates any old tunnel.
3. **Mandatory In-Handshake Root CA Pinning:**
   - `mass-join://<host>:<port>/<token>/<ca_sha256>` MUST carry `<ca_sha256>`. Missing `ca_sha256` fails closed immediately before opening a socket.
   - `mass_node` validates the TLS certificate chain's Root CA SHA-256 **inside the TLS handshake verify callback** before transmitting any HTTP headers or Join Token.
4. **Local Keygen + PKCS#10 CSR (Private Key Never Leaves Node):**
   - `mass_node` generates ECDSA P-256 locally (CNG/TPM preferred; fallback explicit `SYSTEM` + service-SID-only Windows DACL / POSIX `0600`), builds a signed PKCS#10 CSR, and sends `{ token, node_id, csr_pem, hostname, role }`.
   - Master verifies CSR Proof-of-Possession, enforces ECDSA P-256, **strips/ignores all CSR Subject/SAN/extensions**, stamps authoritative `CN = bound_node_id`, signs a **14-day** leaf cert using the online Intermediate CA, and returns `{ root_ca_crt, inter_ca_crt, node_crt, master_signing_pubkeys, cert_serial, expires_at }` — **never `node_key`**.
5. **Strict Enrollment & CSR Parser Size Limits + Fuzz Harness:**
   - Max `POST /v1/nodes/enroll` HTTP body: **`16 KB`**.
   - Max `csr_pem`: **`8 KB`** (decoded DER <= **`4 KB`**).
   - Reject non-P256 keys (prevents RSA-16384 CPU DoS during signature verification), reject malformed ASN.1/extensions, reject trailing garbage.
   - Add dedicated libFuzzer harness **`backend/fuzz/fuzz_enrollment_csr.cpp`** (`-fsanitize=fuzzer,address,undefined`) targeting JSON enrollment decoding + OpenSSL `PEM_read_bio_X509_REQ` + POP verification + CN/charset validation (**>= 10,000,000 runs, 0 crashes/leaks/UB** before production).

---

## 8. Supersede Security, Verified PROXY Protocol v2 & Quarantine Anti-DoS

### 8.1 Reject Different-IP While Active Tunnel Is Healthy
Only **1 active control tunnel** is permitted per `node_id`. When a new mTLS connection authenticates with `peer_cn == node_id` while an active tunnel exists:
1. **Same Remote IP:** Normal network reconnect — close stale socket, promote new socket, record `tunnel.reconnect`.
2. **Different Remote IP & Existing Tunnel Has Healthy Heartbeat (`now - last_pong <= 45s`):**
   - **REJECT the incoming connection (`CLOSE_CONFLICT`)** — NEVER evict the healthy live node!
   - Log `tunnel.conflict_rejected` in `rmm_audit_chain` with `{ node_id, active_ip, rejected_ip, active_serial, rejected_serial }`.
   - Fire a **`critical` alert (`node_tunnel_ip_conflict`)** + push notification AND set the node's `renewal_blocked_anomaly` flag (so `CERT_RENEW` is blocked until Admin clears/revokes!).
3. **Different Remote IP & Existing Tunnel Lost Heartbeat (`now - last_pong > 45s` or cleanly closed):**
   - Allow takeover (legitimate NAT/DHCP failover), log `tunnel.supersede_ip_change`, emit `warn` alert, and flag anomaly for `CERT_RENEW` review unless node is marked mobile with zero conflicts.

### 8.2 Real Client IP Behind Relay: PROXY Protocol v2 (Verified Relays Only, Informational Only)
- In Model A (raw TCP passthrough), `mass_master` sees the relay's TCP peer IP rather than the edge node's public IP.
- `mass_master` MAY accept a **PROXY Protocol v2** binary header **STRICTLY WHEN ALL OF THE FOLLOWING HOLD**:
  1. The direct TCP peer IP is in Master's explicit `trusted_relay_ips` allowlist AND (when relay-to-master uses outer mTLS) authenticates with a pinned relay certificate.
  2. Any PROXY v2 header arriving from an untrusted peer IP causes immediate TCP disconnect.
  3. **Informational Only:** The parsed client IP is used **exclusively** for audit logs, IP-change anomaly alerting, and operator visibility — **NEVER** for authentication, authorization, tenant scoping, or bypassing rate limits!

### 8.3 Preventing Quarantine from Being Abused as a DoS Vector
- **Attack Scenario (Fixed from Rev 2):** If an attacker who obtained a cloned cert (or triggered repeated conflict probes) caused automatic quarantine after 3 rejected probes, they could deliberately DoS a healthy production server!
- **Rev 3 Defense:**
  - Rejected different-IP conflict attempts (`CLOSE_CONFLICT`) apply **source-IP rate limiting + exponential backoff** against the *rejecting attacker's IP*, fire a `critical` alert, and block `CERT_RENEW`, **WITHOUT disconnecting or quarantining the healthy live tunnel**.
  - Automatic quarantine is ONLY triggered by confirmed **active-session instability** (repeated actual post-heartbeat-loss takeovers flapping across distinct IPs after legitimate session drops) OR explicit **Admin quarantine/revocation**.

---

## 9. Node-Local Consent Authority, Unattended Policy Signing, Session 0 Helper & UAC Limitations

### 9.1 Node-Local Authority (Master `SessionGrant` Can ONLY Tighten)
- Every `mass_node` stores its authoritative local access policy in a `SYSTEM`/root-only protected file (`node_policy.json`):
  - **Workstation default:** `require_local_consent = true`, `unattended_access_allowed = false`.
  - **Server (headless) default:** `require_local_consent = false`, `unattended_access_allowed = true` (explicitly set at install time).
- **Strict Tightening Rule:**
  - Effective consent at runtime: `effective_consent = node_local.require_local_consent || grant.require_local_consent || (!node_local.unattended_access_allowed)`.
  - A Master-signed `SessionGrant` with `require_local_consent: false` can **NEVER** disable local consent on a workstation where `node_policy.json` requires consent!
- **Enabling Unattended Access on a Workstation (Two Allowed Paths ONLY):**
  1. **Local Owner Configuration:** Physically/locally configured on the node by a local Administrator/root (`mass-node-ctl policy set-unattended --enable`), OR
  2. **Offline-Signed Policy Bundle:** A policy file signed by the **Offline Root Key** (NOT held by `mass_master`!), bound to `node_id` / `group_id` and bounded validity window. Even a fully compromised `mass_master` cannot silently convert attended workstations into unattended targets.

### 9.2 Always-Visible Session Indicator & Granular Permissions
- Every active remote desktop session displays a non-closable, always-on-top translucent top-edge banner:
  `"Mast Operation Mesh — Active Session: <operator> (<org>) · [<permissions>]  [Disconnect]"`
- Clicking `[Disconnect]` immediately tears down the desktop stream on `mass_node` and logs `desktop.local_user_disconnect`.
- Four independent `SessionGrant` permissions (shown explicitly in the consent dialog): `desktop.view`, `desktop.input` (can be revoked mid-session), `desktop.clipboard` (off by default), `files.access` (gated independently).

### 9.3 Windows Session 0 Helper (`mass_ui_helper.exe`): Pipe Verification & UAC/Lock-Screen Limitation
- Because `mass_node.exe` runs in Windows **Session 0**, it spawns unprivileged **`mass_ui_helper.exe`** inside the active user session via `WTSGetActiveConsoleSessionId` -> `WTSQueryUserToken` -> `CreateProcessAsUserW`.
- **Strict Named Pipe Server Verification (`\\.\pipe\MastMeshUiHelper_<session_id>`):**
  - Pipe DACL grants access ONLY to `LOCAL SYSTEM` / `mass_node` service SID and the target session's Logon SID.
  - On client connect, `mass_node.exe` enforces **ALL FOUR checks** before accepting any IPC message:
    1. **PID Match:** `GetNamedPipeClientProcessId` equals the exact child PID spawned by `mass_node.exe`.
    2. **SID Match:** `OpenProcessToken` + `GetTokenInformation(TokenUser, TokenLogonSid)` matches the expected session user & logon SID.
    3. **Immutable Path Check:** `QueryFullProcessImageNameW` matches the installed read-only binary path under `Program Files` (rejects user-writable locations).
    4. **Signature & Integrity Check:** Verifies **Authenticode signature (`WinVerifyTrust`)** when signed **AND** verifies exact **SHA-256 hash** of the on-disk helper binary against `mass_node`'s pinned helper digest!
  - **Fail-Closed:** If `mass_ui_helper.exe` fails verification, fails to start, crashes, or is killed, `mass_node.exe` immediately terminates the desktop stream.
- **Honest Windows Limitation — UAC Secure Desktop & Lock Screen:**
  - Because `mass_ui_helper.exe` runs as an unprivileged user-session process (least privilege), Windows desktop isolation **prevents it from capturing or injecting input onto the UAC Secure Desktop (`consent.exe`), Ctrl+Alt+Del SAS screen, or Winlogon lock screen**.
  - During UAC prompts or screen lock in Phase 6C, remote viewers see a `"Secure Desktop / Locked — Waiting for local user"` notice until the local user responds. Supporting unattended elevation/Winlogon capture requires a separate `SYSTEM`-privileged capture helper in the user session (elevating local attack surface) and is explicitly **out of scope** for Phase 6C unless approved in a dedicated privileged-support design.

---

## 10. Frame Parser Limits, Memory Budget, Pre-Handshake Rate Limits & Fuzz Test Plan

### 10.1 Binary Frame Specification & Strict Limits
- Fixed 16-byte big-endian header: `magic (2B = 0x4D54)` | `version (1B = 1)` | `channel_type (1B)` | `flags (2B)` | `stream_id (4B)` | `payload_len (4B)` | `reserved/seq (2B)`.
- **Hard Limits (Fail-Closed -> Immediate Disconnect):**
  - Max control/command frame payload: **`64 KB`**.
  - Max data stream chunk payload (`desktop_mjpeg`, `file_stream`): **`256 KB`**.
  - WebSocket compression (`permessage-deflate`): **DISABLED** (prevents zip-bomb amplification).
  - Max fragmented WebSocket reassembly: **`256 KB`**, max `16` fragments per frame.
  - Unknown `magic`, `version`, `channel_type`, or reserved `flags`: immediate disconnect + audit event.

### 10.2 Memory Budget & Credit-Based Flow Control
- Max `1` active control tunnel per `node_id`; max `4` concurrent data streams per node.
- Per-stream credit window (`WINDOW_UPDATE`): **`1 MB`** max unacknowledged bytes in flight.
- Per-node total buffer cap: **`4 MB`**; global relay/master tunnel buffer cap: **`256 MB`** (rejects new `STREAM_OPEN` with `503 ResourceExhausted`).

### 10.3 Pre-Handshake Rate Limiting
- Applied at TCP accept / TLS pre-upgrade layer before expensive mTLS/HTTP parsing:
  - Per-IP connection rate: max `10` new TCP connections / 60s (`burst 5`).
  - Max `3` concurrent in-progress handshakes per IP; global max `64` concurrent handshakes.
  - Hard **`5-second`** timeout for TLS 1.3 + mTLS (+ optional HTTP Upgrade).
  - Max HTTP Upgrade header block: **`4 KB`**.

### 10.4 Mandatory Fuzz Testing Targets
Two dedicated libFuzzer harnesses compiled under `-fsanitize=fuzzer,address,undefined`:
1. **`backend/fuzz/fuzz_tunnel_frame.cpp`:** Binary frame header/length overflows (`0xFFFFFFFF`), WebSocket masking/fragmentation, `WINDOW_UPDATE` credits, `SessionGrant` & command envelope JCS/preimage parsing, stream state-machine fuzzing.
2. **`backend/fuzz/fuzz_enrollment_csr.cpp`:** `POST /v1/nodes/enroll` JSON body (<= 16 KB), malformed PEM/DER PKCS#10 CSRs (<= 8 KB), ASN.1 length overflows, non-P256 keys, oversized extensions, invalid POP signatures, and hostile `node_id`/charset inputs.
- **Exit Criteria:** **>= 10,000,000 executions per harness** with **0 crashes, 0 ASan errors/leaks, 0 UBSan findings**.

---

## 11. WebSocket Origin & CSRF Protection
1. **Agent Tunnel Endpoint (`/internal/tunnel` on isolated tunnel listener):**
   - Authenticates **exclusively** via mTLS client cert (`CN == node_id`).
   - Rejects **any** request containing browser `Origin` or `Sec-Fetch-Mode` headers (`403 Forbidden`). Never accepts WebUI cookies or API keys.
2. **Browser Operator WebSockets (Phase 6C on WebUI `:6280` if enabled):**
   - Exact-match `Origin == http(s)://<Host>` + `Sec-Fetch-Site: same-origin`.
   - HttpOnly + `SameSite=Strict` cookie **PLUS** single-use, 15s-TTL CSRF-bound ticket minted via `POST /api/ws-ticket` (sent in `Sec-WebSocket-Protocol` or first authenticated frame — never in URL query params).

---

## 12. Audit Logging vs. Session Recording (Honest Scope Distinction)
- **Phases 6A–6C record tamper-evident audit & metadata logs ONLY** (in `rmm_audit_chain`): tunnel connect/disconnect/conflict, command envelopes (`params_hash`, verdict, exit code), `SessionGrant` issuance, local user consent outcome, session duration/bytes, masked console commands, and file transfer SHA-256 digests.
- **Full MP4/WebM screen video recording and replayable raw PTY capture are NOT part of Stages 6A–6C** (deferred to a separate future phase with encrypted blob storage & KVKK disclosures).

---

## 13. Mandatory Independent Security Review Gate (Pre-Production)
Before any production release enabling NAT/internet tunnels, an **independent external cryptographic and systems security review** (performed by a qualified reviewer outside the primary author) is **MANDATORY** for four high-assurance modules:
1. **Cryptographic Signing & Verification:** Master Ed25519 command/`SessionGrant` signing, `origin_sig` verification, Offline Root `KEY_ROTATE_ANNOUNCE` / `EMERGENCY_KEY_REPLACE` verification.
2. **Canonicalization & Framing:** RFC 8785 JCS implementation and length-prefixed binary preimage encoder (zero malleability / delimiter confusion).
3. **Replay & Clock-Rollback Protection:** Persistent `node_nonce_cache.db` durability, `16,384`-entry cap fail-closed behavior, `highest_seen_issued_at` monotonicity, and authenticated heartbeat time checks.
4. **Enrollment & PKI Issuance:** `POST /v1/nodes/enroll` handler, OpenSSL PKCS#10 CSR parser/validator, token-bound `node_id`/tenant enforcement, and 2-tier Root/Intermediate CA issuance.

---

## 14. Platform Tool Parity Matrix (Current Honest State — V7.0)

| Subsystem / Tool Category | Windows (`mass_node.exe`) | Linux (`mass_node`) | macOS (`mass_node`) | Notes |
|---|---|---|---|---|
| mTLS Agent & Telemetry (`cpu/ram/disk/gpu/net`) | Implemented (compiles WERROR) | Implemented (CI builds GCC) | Partial (not tested on macOS hardware) | GPU telemetry relies on `nvidia-smi` / WMI |
| Core File Ops (`files.*`, streaming upload/download) | Implemented & unit-tested | Implemented | Implemented (POSIX `std::filesystem`) | Protected OS paths blocked |
| Console (`shell.exec`, PowerShell / Bash) | Implemented | Implemented | Implemented | Policy-gated + strict read-only allowlist |
| Remote Desktop (DXGI/GDI MJPEG + Input) | Implemented (GDI/DXGI) | Partial (X11/stub fallback) | Not implemented | Requires Phase 6C for NAT; UAC Secure Desktop not captured |
| `inventory.software` / `inventory.hardware` | Implemented (Registry/WMI) | Implemented (`dpkg`/`rpm`/`/proc`) | Not implemented | VM E2E verification pending |
| `monitoring.event_logs` / `service_control` | Implemented (`wevtutil`/`sc`) | Implemented (`journalctl`/`systemctl`) | Not implemented | VM E2E verification pending |
| `patch.scan` / `patch.install` / `reboot_schedule` | Implemented (Windows Update COM / `shutdown`) | Implemented (`apt`/`dnf` check + `shutdown`) | Not implemented | Strictly policy-gated |
| `software.install` / `uninstall` / `upgrade` | Implemented (`winget`/`choco`) | Implemented (`apt-get`) | Not implemented | VM E2E verification pending |
| `security.av_status` / `backup.status` | Implemented (Defender/BitLocker/VSS) | Implemented (UFW/ClamAV/LUKS checks) | Not implemented | Read-only posture checks |
| `network.discover` / `network.snmp_get` | Implemented (ARP + SNMPv2c BER) | Implemented (ARP + SNMPv2c BER) | Partial | SNMPv2c community is plaintext UDP |
| `agent.self_update` | Fail-closed Ed25519 + SHA-256 + atomic swap | Fail-closed Ed25519 + SHA-256 + atomic swap | Same | Service auto-restart wrapper pending VM test |

---

## 15. Android Companion Backlog (V7 Fleet Operations)
- Current Android app (`android/`) communicates with Master over TLS 1.3 + ECDSA P-256 on `/v1/*`.
- Planned post-approval V7 Android additions: Fleet Operations tab (Alerts, Pending Power countdown + Cancel, Tickets), Inline Approval Card (`actor/source/target/params`), and background alert notifications (zero third-party telemetry).

---

## 16. Staged Implementation Plan (Strictly Gated by Operator Approval)

### Stage 6-0 — Enrollment & Key-Hygiene Prerequisites (*Awaiting Explicit Operator Approval*)
- In-handshake `ca_sha256` TLS verification in `mass_node` (fail-closed if missing/mismatched).
- Local node keypair generation + PKCS#10 CSR enrollment (`node.key` NEVER leaves node) + token-bound `node_id`/tenant/group + existing `node_id` re-enroll gate.
- Windows `SYSTEM` + service-account-only NTFS DACL on `node.key` (and CNG/TPM KSP where available).
- Shorten node certificate lifetime from 825 days to 14 days (configurable 7–30 days).
- Disable `mass-cli node issue-cert` by default behind `--unsafe-server-keygen`; document cleanup of legacy `certs/nodes/<id>/node.key` files and node re-enrollment.
- Negative tests + Red→Green proofs: wrong CA fingerprint, missing `ca_sha256`, enrolling another node's `node_id`, replayed join token.

### Stage 6A — Control Channel Only (Master / Isolated Tunnel Listener) — *Awaiting Approval After 6-0*
- Isolated tunnel listener (Model A raw TLS + optional Model B WebSocket), pre-handshake IP rate limiting, verified PROXY Protocol v2 (informational only), WebSocket `Origin` rejection.
- 2-tier PKI (Offline Root CA + Online Intermediate CA), `revoked_certs` immediate disconnect + 60s sweep, anomaly-gated `CERT_RENEW`, reject-on-conflict supersede rule (no DoS quarantine).
- All-fields-signed Ed25519 command envelopes (length-prefixed + RFC 8785 JCS) + offline-Root-signed `KEY_ROTATE_ANNOUNCE` / `EMERGENCY_KEY_REPLACE` + authenticated heartbeat time.
- Strict frame (`64 KB` / `256 KB`) & CSR (`8 KB`) caps + `fuzz_tunnel_frame.cpp` & `fuzz_enrollment_csr.cpp`.

### Stage 6B — Control Channel Only (`mass_node` Outbound Tunnel Agent) — *Awaiting Approval After 6-0*
- `--transport-mode=tunnel-only` (`:6281` closed), HTTP `CONNECT` proxy support, mandatory `origin_sig` default for destructive & `shell.exec`.
- Bounded persistent `node_nonce_cache.db` (16,384 cap, fail-closed) + monotonic `highest_seen_issued_at` clock-rollback detection + CNG/TPM non-exportable key support.

### Stage 6C — Interactive Data Streams (`Desktop`, `Console`, `Files`) — *Separate Gate AFTER 6A & 6B VM Verification & Independent Security Review*
- Per-stream Ed25519-signed `SessionGrant` + credit-based `WINDOW_UPDATE` (`1 MB/stream`, `4 MB/node`, `256 MB` global).
- Node-local consent & unattended policy authority (offline-Root-signed or local-owner config only).
- Windows Session 0 `mass_ui_helper.exe` with 4-factor Named Pipe verification (PID + SID + immutable path + Authenticode/SHA-256) + `[Disconnect]` banner (documenting UAC Secure Desktop / lock-screen limitation).
