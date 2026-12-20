# Security Policy & Threat Model (Historical Mirror)

> **Notice:** The authoritative, up-to-date security policy for **Mast Operation Mesh V7.0.0 (`EUS-7.0-rc7`)** lives at the repository root: [`../SECURITY.md`](../SECURITY.md). This file is kept only as a historical v5.x reference.

# Security Policy & Threat Model (Pre-Audit Alpha)

> **Pre-Audit Alpha Notice:** MASS Portal (`mass_master`, `mass_node`, `mass-cli`, and the Android Portal client) is a young, solo-developed project and has **not** undergone an independent third-party security audit. While v5.2.0 enforces core cryptographic protections by default, you should treat it with appropriate caution on sensitive hosts, follow least privilege, and review the guarantees and limitations below before deploying.

---

## 1. Defaults vs. Opt-In Controls

A common pitfall in self-hosted tools is shipping security features behind flags nobody remembers to pass. Starting in v5.1.0, core protections are **enforced by default in code**:

| Control | Default in v5.2.0 | Notes |
| :--- | :--- | :--- |
| Application-layer E2E (`require_e2e`) | **Enabled** | `mass_master` rejects plaintext portal requests with `426` (opt-out: `--allow-plaintext-e2e`). |
| Agent-side command signature (`require_cmd_sig`) | **Enabled** | `mass_node` independently verifies phone/IDE ECDSA P-256 signatures and caches nonces (opt-out: `--allow-unsigned-cmd`). |
| IDE ECDSA pinning (`require_ide_sig`) | **Enabled** | `mass_master` requires signed IDE actions on `:8444` (opt-out: `--allow-unsigned-ide`). |
| Per-node certificate `CN` match (`enforce_node_cert_cn`) | **Enabled** | `mass_master` rejects nodes where `peer_cn != node_id` with `403` (opt-out: `--allow-shared-node-cert`). |
| Pairing brute-force defense | **Enabled** | `5 req/min/IP` rate limit plus a global **5-attempt SQLite lockout** that burns active 6-digit codes. |
| Public `*.trycloudflare.com` quick tunnel | **Disabled** | Must be explicitly enabled; VPN or Named Tunnel + Cloudflare Access is expected instead. |
| Android Key Attestation (`--require-attestation`) | Opt-in *(auto-enabled with `--attestation-roots`)* | Kept opt-in because emulators and non-GMS Android builds lack hardware attestation roots. |
| Command allowlist (`--shell-allowlist`) | Opt-in *(strict when set)* | Allowed leaf binaries depend on the host; when enabled, shells/interpreters are blocked by default. |

Explicit opt-out flags exist strictly for local debugging or staged upgrades and should not be left enabled in production.

---

## 2. Threat Model & Trust Boundaries

MASS Portal splits traffic across two trust boundaries so a compromised client or single worker node cannot easily pivot across the fleet.

### Boundary A: Android Client <-> Master (`:6277`)
- **Transport TLS Trust (Public/Tunnel vs. Private LAN) & First-Use TOFU:** Connections use TLS 1.3. On **public / tunnel URLs** (such as Cloudflare Tunnel or a public domain), first-time pairing bypasses TOFU and validates the outer HTTPS certificate strictly against Android's **system CA trust store**. On **private LAN addresses**, the client validates the Master's self-signed certificate against your **pinned `ca.crt`** (via a combined in-memory `KeyStore` passed to the standard `TrustManagerFactory`). Pasting `certs/ca.crt` manually into the Android app avoids LAN TOFU completely; if you rely on first-connection LAN TOFU instead, that initial pairing moment is the weakest link against an active on-path attacker—verify the **Master CA SHA-256 fingerprint** printed by `mass-cli device pair-code` out of band before trusting the CA.
- **How the E2E Key Is Cryptographically Bound to the Pinned CA:** Payloads use `X-MASS-E2E: v1` (`ECDH P-256 + HKDF-SHA256 + AES-256-GCM`). On startup, `mass_master` signs `"MASS-E2E-KEY-V1\n" + e2e_public_key_pem` with `master.key` and serves `e2e_key_signature_b64` alongside `master.crt` (`e2e_cert_pem`) in `/v1/auth/challenge` and `/v1/device/pair`. Before encrypting any request, the Android client checks that `master.crt` is within its validity period, chains to the pinned `ca.crt`, has `CN=mass-master`, and verifies `e2e_key_signature_b64`—refusing plaintext fallback if verification fails. Because an intermediate proxy or tunnel edge possesses neither `ca.key` nor `master.key`, it cannot silently substitute its own E2E public key.
- **Pairing Brute-Force Protection (6-Digit Code, 60 s TTL):** A 6-digit code has 1,000,000 possibilities. `/v1/device/pair` enforces both IP-based rate limiting (`5 req/min/IP` default) and a global SQLite counter (`failed_attempts`) that permanently deletes active codes on the **5th wrong guess** regardless of how many source IPs are used (capping guessing odds at 5 in 1,000,000 per issued code).
- **Per-Request Signed Nonces:** Every authenticated request fetches a single-use 32-byte nonce (`/v1/auth/challenge`, 30 s TTL) and signs `METHOD\nPATH\nNONCE\nSHA256(BODY)` using an ECDSA P-256 key inside Android Keystore (StrongBox/TEE, gated by biometric/device credential when configured).

### Boundary B: Master (`:8444`) & IDE Client <-> `mass_node` (`:8445`)
- **Dedicated Per-Node Certificates (Do Not Share `node.crt`/`node.key`):** Sharing one `node.crt`/`node.key` pair across every machine would mean compromising a single host leaks the identity of all nodes and weakens `CN` isolation. Each node must receive its own keypair and certificate minted on the Master via `mass-cli node issue-cert --node-id <ID> --ip <IP>`, which assigns `CN=<ID>` and blocks reserved controller CNs (`mass-master`, `mass-ide`, `mass-e2e-client`, `mass-node`). Move the generated bundle to the target node over an encrypted channel (e.g. `scp`/SFTP, `chmod 600 node.key`) and delete the staging copy under `certs/nodes/<ID>/` on the Master once copied.
- **Mutual TLS + Strict `CN` Isolation:** Control endpoints on `:8444` and `:8445` only accept controller CNs (`mass-master`, `mass-ide`). On `/internal/nodes/register` and `/internal/nodes/telemetry`, `mass_master` enforces `peer_cn == node_id` (`403 Forbidden` on mismatch), and outbound Master-to-node mTLS connections verify the target node's server certificate `CN`. A compromised node cannot impersonate another node or laterally dispatch commands.
- **Agent-Side Command Verification:** Even if the Master were compromised, `mass_node` (`require_cmd_sig = true`) verifies the originating phone or IDE's ECDSA P-256 signature (`X-MASS-Cmd-Signature` / `X-MASS-Origin-Signature`) and rejects replayed nonces locally before running shell commands or privileged actions (`files.delete`, `power.control`, `process.kill`, `files.write`, `files.edit`).

---

## 3. Practical Hardening & Known Pitfalls

1. **Keep `:8444` and `:8445` Strictly Internal; Prefer VPN over Port Forwarding:**
   - Never expose `:8444` or `:8445` outside your private LAN.
   - Even for `:6277`, reaching your Master through **Tailscale** or **WireGuard** is safer than opening ports via router port forwarding.
   - If you use Cloudflare Tunnel instead of a VPN, use a Named Tunnel (`MASS_TUNNEL_TOKEN` in a `chmod 600` `certs/tunnel.env` file loaded via systemd `EnvironmentFile=`), `--origin-ca-pool certs/ca.crt` (never `--no-tls-verify`), and Cloudflare Access service tokens (`--cf-access-client-id` / `--cf-access-client-secret`).

2. **Avoid the `--shell-allowlist` Interpreter Trap:**
   - Listing shells or script runtimes (`bash`, `sh`, `dash`, `zsh`, `cmd`, `powershell`, `pwsh`, `python*`, `perl*`, `ruby*`, `node`, `awk`, `env`, `xargs`, `sudo`, etc.) inside `--shell-allowlist` defeats the entire restriction because arbitrary commands can be executed through them.
   - Allow only narrow leaf binaries you genuinely need (for example: `systemctl,uptime,df`). `mass_node` enforces direct argv execution (blocking shell metacharacters) and refuses shells, interpreters, and exec wrappers at both startup and runtime unless explicitly overridden with `--allow-unsafe-shell-interpreters`.

3. **Avoid Sending `sudo` Passwords Over the Network:**
   - The protocol still supports forwarding a `sudo` password when interactive elevation is requested. Although it travels inside the E2E-encrypted envelope and is zeroed from memory immediately after use, transporting `sudo` credentials over the network increases blast radius if either endpoint is compromised.
   - In production, run Linux services as a dedicated non-root user (`User=...`, `NoNewPrivileges=yes`, `PrivateTmp=yes`) and grant narrow `NOPASSWD:` rules in `/etc/sudoers.d/mass-node` strictly for the specific commands needed.

4. **Enable Android Hardware Attestation & Biometrics Where Supported:**
   - Pass `--attestation-roots <google_roots.pem>` (which automatically enables `--require-attestation`) on `mass_master` when pairing real GMS Android hardware (`OID 1.3.6.1.4.1.11129.2.1.17`).
   - Keep a screen lock or biometric credential enabled on the phone so Keystore keys stay protected by StrongBox/TEE and `BiometricPrompt`.

5. **Understand the Limit of Same-Release `.sha256` Files:**
   - Checking an EUS updater script against `eus/SHA256SUMS.txt` published in the **same** GitHub Release detects accidental download corruption and tampering by third-party mirrors, **not** a compromised GitHub account that replaces both the release asset and `SHA256SUMS.txt` at once. Inspect the updater before running it, compare against a signed Git commit, or build directly from source.

6. **Revoking Lost Devices or IDE Keys:**
   - Revoke a paired phone: `mass-cli --db mass_state.db device revoke`
   - Revoke a paired IDE key: `mass-cli --db mass_state.db ide revoke`

---

## 4. Reporting Vulnerabilities

If you find a security issue, please report it privately to the repository maintainer rather than opening a public GitHub issue. Include reproduction steps and affected versions/platforms where possible so it can be investigated and patched before disclosure.
