# Threat Model — MAST Operation Mesh (`V7.0.0`)

This document captures the STRIDE threat model, trust boundaries, cryptographic primitives, enforced invariants, and honest non-goals for **MAST Operation Mesh** (`mass_master`, `mass_node`, `mass-cli`, `mass_relay`, WebUI, and Android companion).

## 1. Architecture & Trust Boundaries

```mermaid
flowchart LR
  Browser["Operator Browser (WebUI)"] -- "HTTPS/HTTP + HttpOnly SameSite=Strict + CSRF + Optional TOTP MFA" --> Master["mass_master (:6280 / :6277 / :8444 / :8446)"]
  Android["Android Companion"] -- "TLS 1.3 + ECDSA P-256 + Single-Use Nonce + AES-GCM E2E" --> Master
  Master -- "mTLS 1.3 (CN == node_id) + Ed25519 Signed Origin" --> Node["mass_node (:8445 or outbound tunnel)"]
  Node -- "Opaque TLS 1.3 Ciphertext (Zero Keys on Relay)" --> Relay["mass_relay (:8446)"]
  Relay -- "Opaque Passthrough (+ Optional Trusted PROXY v2)" --> Master
  Master -- "Local HTTP (untrusted_origin=true for log triage)" --> LLM["Local LLM (Ollama / llama.cpp / LM Studio)"]
  Node -- "Direct argv / Win32 APIs / Allowlisted IDs" --> OS["Target Host OS"]
```

## 2. Cryptographic Primitive Inventory

| Purpose | Algorithm / Protocol | Location |
|---|---|---|
| Transport security | TLS 1.3 (mTLS on Node↔Master & Tunnel) | `master_server.cpp`, `node_agent.cpp`, `tunnel_manager.cpp` |
| Node identity & enrollment | ECDSA P-256 local keygen + PKCS#10 CSR + in-handshake SHA-256 CA pin | `crypto.cpp`, `node_agent.cpp`, `db.cpp` (`node_join_tokens` SHA-256 hashed) |
| Signed updates | Ed25519 (`MAST-AGENT-UPDATE-V7.1`) + SHA-256 + SemVer anti-downgrade + expiry | `rmm.cpp` (`verify_agent_update_manifest_v71`), `rmm_tools.cpp` |
| Mobile/WebUI command origin | ECDSA P-256 origin signatures + single-use nonces | `auth.cpp`, `master_server.cpp` |
| Secrets at rest | Windows DPAPI / AES-256-GCM | `rmm.cpp` (`protect_secret`, `unprotect_secret`) |
| Password hashing | PBKDF2-HMAC-SHA256 | `webui_server.cpp` |
| Operator MFA | RFC 6238 TOTP (HMAC-SHA1), constant-time compare, monotonic `last_step`, hashed recovery codes | `rmm.cpp`, `webui_server.cpp`, `rmm_store.cpp` |
| Webhook integrity | HMAC-SHA256 (`X-MAST-Timestamp`, `X-MAST-Signature: sha256=...`) | `rmm.cpp`, `master_server.cpp` |
| Audit trail | Append-only SQLite trigger-protected SHA-256 hash chain | `rmm_store.cpp` (`rmm_audit_chain`) |
| Revocation | Persistent CRL serial table + 60s active-tunnel sweep | `db.cpp` (`revoked_certs`), `tunnel_manager.cpp` |

## 3. STRIDE Threat Matrix

| Threat | Boundary | Primary Controls | Residual Risk / Caveat |
|---|---|---|---|
| **Spoofing** | Node↔Master / Tunnel | mTLS `CN == node_id`, SHA-256 CA pin during TLS handshake, hashed single-use join tokens, CRL serial check | Legacy self-signed Windows binaries show SmartScreen warnings until signed (see `docs/WINDOWS_SIGNING_AND_DISTRIBUTION.md`). |
| **Tampering** | Updates / Webhooks / Audit / Reports | Ed25519 `V7.1` manifests, HMAC-SHA256 webhooks, append-only SQLite triggers on `rmm_audit_chain`, `sanitize_csv_cell` + `escape_html` | Local root/SYSTEM attacker on Master can replace both binary and DB. |
| **Repudiation** | Operator / AI actions | Immutable `rmm_audit_chain` recording actor, role, target, status, `issued_by`, desktop session start/end | Full MP4/WebM screen video recording is out of scope. |
| **Information Disclosure** | Relay / Multi-Tenant / SSRF | `mass_relay` forwards opaque TLS 1.3 ciphertext only; `effective_client_scope` & `node_in_tenant_scope`; `validate_outbound_url` blocks `169.254.169.254` & redirects | SNMPv2c community strings remain plaintext UDP (SNMPv3 planned in `docs/FUTURE_SCOPE_NOTES.md`). |
| **Denial of Service** | Relay / Desktop / Alert Triage | Frame caps (`64 KB` ctrl / `256 KB` data), credit window (`1 MB`/stream, `4 MB`/node), relay rate limits, max concurrent desktop streams (`2`/node, `8`/master), reject-on-conflict without evicting healthy node | Unauthenticated floods before TCP accept require OS firewall / reverse-proxy limits. |
| **Elevation of Privilege** | SI Mesh / Logs / Package Mgmt | `MasterActionGate`, RBAC capabilities, mandatory `untrusted_origin=true` for alert triage & post-tool-output LLM turns, strict `is_safe_kb_id` / `is_safe_package_id` allowlists | `mass_node` runs with elevated OS privileges to manage patches/services; audit & inspect code before deploying. |

## 4. Fuzzing Targets (`backend/fuzz/`)

| Target | Entry Point(s) |
|---|---|
| `fuzz_auth_parser` | Base64/hex decoding, AES-GCM envelope decryption, `verify_request_signature`, audit masking |
| `fuzz_action_json` | `enforce_policy`, `parse_competitor_rmm_export`, `decode_snmp_v2c_response`, `validate_outbound_url`, `sanitize_csv_cell` |
| `fuzz_tunnel_frame` | Binary frame decoder (`0x4D54`), `parse_proxy_v2_header`, `extract_tls_sni_from_client_hello` |
| `fuzz_enrollment_csr` | `sign_node_csr_mtls_certificate` (PEM/DER ASN.1 CSR parsing), `verify_agent_update_manifest_v71` |
| `fuzz_desktop_frame` | `extract_jpeg_frames_from_buffer`, `DesktopTileDiffEngine::compute_dirty_tiles` |
| `fuzz_ssa_tool_parser` | `ssa::resolve_proposed_actions` (adversarial LLM tool-call outputs) |

## 5. Non-Goals & Honest Caveats
- No built-in cloud relay hosted by Proffware; operators self-host `mass_relay` or use WireGuard/Tailscale.
- No commercial SaaS/PSA billing engine; outbound webhooks/Slack/Discord/Telegram/SMTP/Jira/Freshdesk/ITFlow are supported instead.
- Windows Session 0 helper for UAC Secure Desktop capture is documented as deferred in `RELAY_ARCHITECTURE_DESIGN.md` Section 9.3.
- OIDC provider callback token exchange requires deploying behind valid TLS with trusted root CAs.
