# MASS Portal (`v6.1.0`)

MASS Portal is a self-hosted remote management, desktop control, and distributed local AI orchestration stack built for direct control over your own machines without routing traffic through a third-party cloud. It pairs a C++20/CMake backend (`mass_master`, `mass_node`, `mass-cli`) with a **Master WebUI Control Panel** (`:6280`), **native GUI installers** (Windows WPF `.exe` and Linux Tkinter GUI), **1-click Join Token node enrollment**, and a Jetpack Compose Android app — providing live telemetry, interactive remote desktop streaming, a persistent remote shell, SHA-256 verified file transfers, unlimited node scaling (Base 16), and a **Distributed AGI Compute Mesh** with per-chat persistent `mem.md` memory and full Markdown/diagram rendering.

For more about the next update, check out [DevLog.md](./DevLog.md).

> **Pre-Audit Alpha Notice:** MASS Portal is a young, solo-developed project and has **not** undergone an independent third-party security audit. Review the security notes below and [SECURITY.md](SECURITY.md) before exposing it outside a trusted LAN.
>
> **Upgrade Recommended (`v6.0.0` and earlier):** Upgrading to `v6.1.0` introduces **1-click Join Token node enrollment** (`+ Add Node` in WebUI / `mass-cli node join-token` / `mass_node --enroll`), **native GUI installers** (`MASS-Portal-Installer.exe` on Windows & `mass_installer_gui.py` on Linux), and automatic local certificate CN repair — eliminating manual certificate copying when adding worker nodes while keeping strict per-node ECDSA P-256 mTLS (`CN == node_id`). See [EUS_v6.1.0_README.md](EUS_v6.1.0_README.md) or run EUS with `--readme`.

## How It Fits Together

A typical setup runs one **Master** host on your network and one or more **Node** agents on Linux, Raspberry Pi, or Windows machines (the Master host usually runs a local Node agent for itself too).

- `backend/` — Core C++20 libraries and binaries: the Master coordinator (`:6277` Portal API, `:8444` internal mTLS), the Node agent (`:8445` mTLS), `mass-cli` for administration and per-node certificate issuance, GoogleTest unit tests, and libFuzzer targets.
- `android/` — The Android Portal client written in Kotlin and Jetpack Compose. Signing keys stay in Android Keystore (StrongBox/TEE when available), requests are signed with ECDSA P-256, payloads are end-to-end encrypted with AES-256-GCM, and remote desktop supports H.264/MJPEG with touch input.
- `installer/` — Native GUI installers: standalone Windows WPF installer (`installer/windows/MASS-Portal-Installer.exe`, built automatically in GitHub Releases) and Linux/Raspberry Pi Tkinter GUI (`installer/linux/mass_installer_gui.py`) for 1-click Master setup, Join Token worker onboarding, and service management.
- `tests/e2e/` — Isolated Python end-to-end and security regression suites.
- **GitHub Releases** — Prebuilt Windows/Linux/ARM64 backend packages, compiled `MASS-Portal-Installer.exe`, Android APK, and SHA-256 checksums (`SHA256SUMS.txt`). See [EUS_v6.1.0_README.md](EUS_v6.1.0_README.md) for v6.1.0 release notes.

## Ports & Network Layout

| Port | Service | Scope | What It Handles |
| :--- | :--- | :--- | :--- |
| `6280` | `mass_master` | Localhost / LAN | Master WebUI Control Panel — PBKDF2 Master Password auth, fleet dashboard, remote desktop, console, files, system, and AGI Compute Mesh |
| `6277` | `mass_master` | LAN / VPN | Android Portal HTTPS API — TLS 1.3, per-request 30 s ECDSA P-256 nonce auth, and CA-bound `X-MASS-E2E: v1` encryption |
| `8444` | `mass_master` | Internal LAN only | Internal Node & IDE coordinator — TLS 1.3 mTLS with strict `CN` role and per-node identity checks |
| `8445` | `mass_node` | Internal LAN only | Node control server — TLS 1.3 mTLS for shell sessions, file transfers, remote desktop, and system actions |
| `11434` / `18080` / `1234` | Local LLMs *(optional)* | Localhost / LAN | Ollama, `llama.cpp`, LM Studio, or OpenAI-compatible runtimes discovered by the AGI Compute Mesh |

> **Network Exposure Note:** Ports `8444` and `8445` must stay strictly on your internal network and should never be exposed to the internet. Even for `:6277`, accessing your Master over a VPN like **Tailscale** or **WireGuard** is safer than opening ports through router port forwarding.

## Security Model & Honest Trade-Offs

To save you from having to dig through the source just to check the fundamentals, here is where v5.2.0 stands in code today—including the parts that still carry real trade-offs:

1. **Project maturity:** This is a new, solo-developed project with no independent security audit yet. Treat it as pre-audit alpha software and follow least privilege.
2. **Enforced by default vs. opt-in:** Starting in v5.1.0 and carried into v5.2.0, core defenses are **on by default**—not just documentation recommendations: `mass_master` enforces `require_e2e = true` (rejecting plaintext portal requests with `426`), `require_ide_sig = true`, `enforce_node_cert_cn = true`, pairing rate limits (`5 req/min/IP`), and a global 5-attempt pair-code lockout; `mass_node` enforces `require_cmd_sig = true`; and public `*.trycloudflare.com` quick tunnels are disabled by default. Two controls remain opt-in by necessity: `--require-attestation` / `--attestation-roots` (because emulators and non-GMS Android devices lack Google hardware attestation roots) and `--shell-allowlist` (because which leaf binaries are allowed depends on the host).
3. **Transport TLS vs. E2E key binding & first-pairing trust (TOFU):** Transport TLS validation depends on the address scope: **public / tunnel URLs** validate the outer HTTPS certificate against Android's **system CA trust store** (skipping TOFU on first pairing), while **private LAN addresses** validate the Master's self-signed certificate against your **pinned `ca.crt`**. At the application layer (`X-MASS-E2E: v1`), to stop a TLS-terminating proxy or MITM from swapping the server's E2E key, the Master signs `"MASS-E2E-KEY-V1\n" + e2e_public_key_pem` with `master.key` and returns `e2e_key_signature_b64` alongside `master.crt`; whenever `ca.crt` is pinned (imported manually or saved during pairing), the Android app verifies that `master.crt` is valid, chains to that pinned `ca.crt`, and carries `CN=mass-master`—refusing plaintext fallback. If you rely on first-use **LAN TOFU** instead of copying `ca.crt` manually, that initial pairing moment is the weakest point: prefer pasting `backend/certs/ca.crt` directly or verifying the Master CA SHA-256 fingerprint printed by `mass-cli device pair-code` out of band.
4. **6-digit pairing code protection:** A 6-digit code is valid for 60 seconds and single-use. To prevent brute-forcing (1-in-1,000,000 space), `/v1/device/pair` applies **both** per-IP rate limiting (`5 req/min/IP` default) and a global SQLite lockout that burns active codes immediately after **5 failed guesses** across any number of IPs.
5. **Dedicated per-node certificates (`CN=<node_id>`):** Never copy a single shared `node.crt`/`node.key` across multiple hosts—if one machine were compromised, it would hold every node's identity and weaken lateral-movement isolation. Issue a dedicated keypair and certificate per machine with `mass-cli node issue-cert --node-id <ID> --ip <IP>`. By default, the Master enforces `peer_cn == node_id` (`403 Forbidden` on mismatch) and checks the target node's `CN` on outbound mTLS connections.
6. **`--shell-allowlist` interpreter pitfall:** Putting shells or script interpreters (`bash`, `sh`, `powershell`, `pwsh`, `cmd`, `python*`, `perl*`, `ruby*`, `node`, `awk`, `env`, `xargs`, `sudo`, etc.) into `--shell-allowlist` effectively voids the restriction. List only specific leaf binaries (such as `systemctl`, `df`, `uptime`). `mass_node` enforces this by refusing interpreters and exec wrappers both at startup and at runtime by default.
7. **`sudo` passwords over the network:** The protocol still allows sending a `sudo` password for interactive convenience (protected inside the E2E envelope and zeroed from memory immediately after use), but this is not recommended in production. Prefer narrow `NOPASSWD:` entries in `/etc/sudoers.d/mass-node` scoped to only the exact commands you need.
8. **Ports & remote access:** Keep `8444` and `8445` LAN-only, and prefer Tailscale or WireGuard over forwarding `6277` on your router.
9. **SHA-256 verification caveat:** Verifying EUS scripts against `eus/SHA256SUMS.txt` hosted in the **same** GitHub Release catches corrupted downloads and third-party mirror tampering, not a compromised GitHub account that modifies both files together. Inspect the script before running it, check against a signed commit, or build directly from source.

For full threat-model details, flags, and revocation commands, see [SECURITY.md](SECURITY.md).

## Building from Source

### Linux & Raspberry Pi (x86_64 / ARM64)

```bash
sudo apt update
sudo apt install -y build-essential cmake pkg-config libssl-dev libsqlite3-dev nlohmann-json3-dev

cmake -S backend -B backend/build -DCMAKE_BUILD_TYPE=Release
cmake --build backend/build -j"$(nproc)"
ctest --test-dir backend/build --output-on-failure
```

For remote desktop capture and input injection on X11 hosts, also install `scrot`, `xdotool`, `wmctrl`, and `ffmpeg`.

### Windows (MSVC + vcpkg)

```powershell
vcpkg install openssl:x64-windows sqlite3:x64-windows nlohmann-json:x64-windows

cmake -S backend -B backend/build -A x64 `
  -DCMAKE_TOOLCHAIN_FILE="$env:VCPKG_ROOT\scripts\buildsystems\vcpkg.cmake" `
  -DVCPKG_TARGET_TRIPLET=x64-windows
cmake --build backend/build --config Release --parallel
ctest --test-dir backend/build -C Release --output-on-failure
```

### Android Client

Requires JDK 21 (or the JBR bundled with Android Studio) and the Android SDK:

```bash
cd android
./gradlew testDebugUnitTest assembleDebug
```

## Quick Start — GUI Installer or 1-File EUS (Recommended)

You do **not** need Visual Studio, `vcpkg`, CMake, Android Studio, or a full repo clone.

- **Windows GUI Installer (Easiest):** Download `MASS-Portal-Installer.exe` from the [latest GitHub Release](https://github.com/Proffware/MASS-PORTAL/releases/latest) and double-click it — choose **Main Server (Master + WebUI)** or **Join as Worker Node** (paste the Join Token from Master WebUI), with automatic UAC elevation, firewall setup, and cert repair.
- **Linux / Raspberry Pi GUI Installer:** Run `python3 installer/linux/mass_installer_gui.py` (or use `MASS_EUS.sh` on headless hosts).
- **1-File CLI EUS:** Download `MASS_EUS.bat` (`MASS_EUS_v6.1.0.bat`) on Windows or `MASS_EUS.sh` (`MASS_EUS_v6.1.0.sh`) on Linux/Raspberry Pi:
  ```bash
  chmod +x MASS_EUS.sh && ./MASS_EUS.sh
  ```
  *(Installs cleanly to `C:\MASS-Portal\backend` on Windows or `~/mass-portal/backend` on Linux by default. Verify checksums first with `sha256sum -c SHA256SUMS.txt`.)*

### Manual Start (from a cloned repo)

### 1. Start the Master (plus local Node)

The launcher scripts handle compilation, X.509 v3 TLS/mTLS certificate generation, local `license.mass` generation, firewall rules, and service startup, then print a 6-digit pairing code and the Master CA's SHA-256 fingerprint:

> *Notes:*
> - **Node Capacity:** Base capacity starts at `16` nodes with **unlimited** fleet scaling enabled (no hard cap on registered nodes). The local offline Ed25519 machine-binding file is generated automatically on first run with no phone-home or cloud activation.
> - **About the `v3` script names:** The `v3` suffix in `start_mass_v3.{bash,bat}` and `setup_mass_node_v3.{bash,bat}` is kept strictly for backward compatibility with existing shortcuts, Windows Scheduled Tasks, and `systemd` units—it does **not** indicate the software version (`v6.1.0`, read dynamically from `backend/VERSION`).

- **Linux:**
  ```bash
  cd backend
  chmod +x start_mass_v3.bash && ./start_mass_v3.bash
  ```
- **Windows:**
  ```bat
  cd backend
  start_mass_v3.bat
  ```

### 2. Add Additional Nodes (1-Click Join Token — No Manual Cert Copying)

Each node gets its own unique ECDSA P-256 certificate (`CN=<NODE_ID>`) signed by the Master's internal CA. No private keys are shipped in this repository.

1. **Generate a 10-minute single-use Join Token** on Master:
   - **WebUI:** Open `http://127.0.0.1:6280` -> Dashboard -> click **`+ Add Node`** and copy the `mass-join://<MASTER_IP>:6277/<TOKEN>/<CA_SHA256>` URI.
   - **CLI:** `./backend/build/mass-cli node join-token` *(Windows: `backend\build\Release\mass-cli.exe node join-token`)*.
2. **Enroll the new machine** (verifies the pinned Master CA SHA-256 over TLS 1.3 and saves its dedicated `ca.crt`, `node.crt`, `node.key` automatically):
   - **Windows GUI:** Run `MASS-Portal-Installer.exe` -> **Join as Worker Node** -> paste the Join Token -> click **Join Fleet**.
   - **Linux / Raspberry Pi GUI or CLI:**
     ```bash
     ./setup_mass_node_v3.bash --join "mass-join://<MASTER_IP>:6277/<TOKEN>/<CA_SHA256>"
     ```
   - **Windows CLI:**
     ```bat
     setup_mass_node_v3.bat --join "mass-join://<MASTER_IP>:6277/<TOKEN>/<CA_SHA256>"
     ```

*(Manual offline certificate issuance via `mass-cli node issue-cert --node-id <NODE_ID> --ip <NODE_IP>` remains supported for air-gapped hosts.)*

### 3. Pair the Android App

Open **Settings** in the Android app, set the Master URL (`https://<MASTER_IP>:6277`), paste `backend/certs/ca.crt` directly (or verify the Master CA SHA-256 fingerprint printed by `mass-cli device pair-code` instead of blind TOFU), and enter the 6-digit code.

## Further Reading

- [SECURITY.md](SECURITY.md) — Threat model, trust boundaries, default protections, and known limitations
- [EUS_v6.1.0_README.md](EUS_v6.1.0_README.md) — Detailed v6.1.0 changelog and Easy Update Script guide (also embedded in `MASS_EUS_v6.1.0.{sh,bat}`)
- [backend/starter_guide.md](backend/starter_guide.md) — Step-by-step setup, pairing, and daily administration
- [backend/README.md](backend/README.md) — Backend build options and `mass-cli` reference
- [CHANGELOG.md](CHANGELOG.md) — Release history
