# MASS EUS v6.1.0 — All-in-One Installer, Updater & Manager

> **Historical Document:** This document covers the legacy `v6.1.0` release. For current **`Mast Operation Mesh V7.0.0 (EUS-7.0-rc7)`** documentation, see [`../README.md`](../README.md) and [`../CHANGELOG.md`](../CHANGELOG.md).

**EUS (Easy Update Script) v6.1.0** turns `MASS_EUS_v6.1.0.bat` (Windows) and `MASS_EUS_v6.1.0.sh` (Linux / Raspberry Pi) into a **single entry point** for both **brand-new installations** and **in-place upgrades** (v2.9 through v5.3.0). End users do not need to clone the repository, install Visual Studio / `vcpkg` / Android Studio, or run multiple separate scripts.

A copy of this document is embedded directly inside both scripts (`--readme` / `--notes`) and extracted to `<backend>/EUS_v6.1.0_README.md` during install/upgrade (with full `--rollback` support).

---

## What Changed in v6.1.0

### 1. 1-Click Automatic Node Enrollment (`Join Token`) & Native GUI Installers
- **Zero Manual Certificates:** Click **`+ Add Node`** in Master WebUI (or run `mass-cli node join-token`) to generate a single-use, 10-minute `mass-join://<master_ip>:6277/<token>/<ca_sha256>` URI. Paste it into the **Windows GUI Installer (`MASS-Portal-Installer.exe`)**, **Linux GUI (`installer/linux/mass_installer_gui.py`)**, or `setup_mass_node_v3.{bat,bash} --join "<uri>"` — the new node verifies the pinned CA SHA-256 over TLS 1.3 and receives its dedicated `CN == node_id` mTLS bundle automatically.
- **Native Windows GUI Installer (`MASS-Portal-Installer.exe`):** Standalone UAC-elevated WPF GUI (Warm Obsidian & Cream, TR/EN) for **Main Server (Master + WebUI)**, **Join as Worker Node**, and **Manage & Status** (1-click cert repair, Join Token, Android pair code, restart/stop).
- **Automatic Local Cert CN Repair:** `start_mass_v3.bat` and the GUI installer detect `node.crt` CN mismatches and re-issue automatically so local nodes never get stuck on `HTTP 403`.

### 2. Embedded Master WebUI Control Panel (`:6280`)
- **Full Browser Fleet Management:** `mass_master` now serves an integrated, security-hardened control panel on `http://127.0.0.1:6280` (automatically enforcing TLS 1.3 when bound off-localhost).
- **Warm Obsidian & Cream Editorial UI (+ Light Theme):** Unified visual system with G2-smooth surfaces, crisp DPI-independent vector SVG status dots/rings, unified severity thresholds (`>= 80%` amber, `>= 92%` danger; GPU temp `>= 75 C` / `>= 88 C`), and subtle corner accents.
- **Dashboard Layout Controls:** Persisted sort order (`status` / `name` / `cpu` / `ram` / `role`), grouping (`none` / `role` / `status`), grid column selector (`auto` / `1` / `2` / `3` / `4`), and collapsible Recent Activity stream.
- **Complete Parity with Android Portal:** Fleet Dashboard, live Remote Desktop stream + multi-monitor input, persistent Remote Console, File Manager + node-to-node SHA-256 transfers, System & Windows control, Approvals queue, and Audit Log.
- **First-Time Master Password Setup:** Open the WebUI on localhost to create your Master password (stored as PBKDF2-HMAC-SHA256 with 210,000 iterations), with HttpOnly SameSite=Strict session cookies, CSRF tokens, rate limiting, `--reset-webui-password` recovery, and a fallback token in `webui_token.txt`.

### 3. Distributed AGI Compute Mesh & Persistent Per-Chat `mem.md`
- **Cross-Node AI Execution:** Discover local models across Ollama and OpenAI-compatible endpoints (LM Studio, llama.cpp, vLLM) running on Master or any edge node, and dispatch actions to a chosen target node or the entire cluster under **Strict**, **Hybrid** (inline chat approve/deny), or **Autonomous** execution policies.
- **Offline Markdown & Diagram Rendering:** Bundles `webui/vendor/mermaid.min.js` locally (served via path-traversal-safe `/vendor/:file`) so Mermaid flowcharts/diagrams, sanitized inline SVGs, ASCII box drawings, and GFM tables render cleanly offline with Source/Preview, Copy, and Expand controls.
- **Persistent Per-Chat `mem.md` Memory:** Each AGI Mesh chat session maintains its own `si_memory/<session_id>/mem.md` file next to the SQLite database. `mass_master` injects it into every turn prompt and updates structured turn notes automatically while preserving user-pinned notes (editable via the WebUI `mem.md` modal and collapsible Sessions drawer).

### 4. Unlimited Node Capacity (Base 16, Unlimited Scaling)
- Removed the hard node registration cap (`max_nodes <= 0` enables unlimited scaling beyond the base 16 capacity) across `mass_master`, `db`, WebUI, and Android Portal (`N active · Unlimited (Base 16)`), verified by the `UnlimitedNodeQuotaAllowsBeyondBase16` and `NodeJoinTokenSingleUseAndFiveAttemptLockout` unit tests (`70/70` passing).

### 5. All-in-One EUS v6.1.0 Installer & Offline Payload Support
- Prebuilt packages (`mass-backend-windows-x64.zip`, `mass-backend-linux-x64.tar.gz`, `mass-backend-linux-arm64.tar.gz`) now include `webui/` (`index.html` + `vendor/mermaid.min.js`).
- Offline `--from-source` builds embed all V6.1.0 C++20 sources (`include/mass/webui.hpp`, `src/master/webui_server.cpp`), `webui/index.html`, and gzip-compressed `webui/vendor/mermaid.min.js` with SHA-256 verification on extraction.

---

## Files EUS Never Touches

Before writing anything, EUS creates a timestamped backup under `.eus_backups/pre_v6.1.0_<timestamp>/` (including previous binaries and `webui/` for instant rollback). The following user data and secrets are **explicitly excluded**:

- `certs/` (`ca.crt`, `ca.key`, `master.crt`, `master.key`, `node.crt`, `node.key`, `ide.crt`, `ide.key`, `certs/nodes/*`)
- `license.mass` and `vendor_*.pem`
- `mass_state.db` (plus `-wal` / `-shm`)
- `si_memory/` (persistent per-chat `mem.md` files)
- `webui_token.txt` (local WebUI recovery/API token)
- `.mass_win_config.cmd`, `.mass_win_node_config.cmd`, `.mass_linux_node_config.sh`
- `android/local.properties` and any `*.keystore` signing files

---

## How to Run EUS (1 File, Fresh Install or Upgrade)

### Windows
Double-click `MASS_EUS.bat` (or `MASS_EUS_v6.1.0.bat`), or run from PowerShell/CMD:
```bat
MASS_EUS_v6.1.0.bat
```

### Linux & Raspberry Pi
```bash
chmod +x MASS_EUS_v6.1.0.sh
./MASS_EUS_v6.1.0.sh
```

### CLI Flags (Scriptable / Non-Interactive)

| Flag | What It Does |
| :--- | :--- |
| `--install` | Fresh install into `--dir` (default: `C:\MASS-Portal\backend` / `~/mass-portal/backend`) |
| `--master` / `--node` | Select Master + local Node or Node-only role |
| `--master-ip <IP>` | Set Master IP (implies `--node`) |
| `--from-source` / `--offline` | Skip prebuilt download; compile from embedded source payloads |
| `--download-apk` | Download SHA-256 verified Android APK (and offer ADB install if attached) |
| `--self-update` | Check GitHub Releases for a newer EUS script and download with SHA-256 verification |
| `--pair-code` | Generate a 6-digit single-use Android pairing code + Master CA SHA-256 |
| `--issue-cert` | Issue a dedicated per-node mTLS bundle (`--node-id <ID> --node-ip <IP>`) |
| `--status` / `--stop` | Inspect service/port status (`6277`, `6280`, `8444`, `8445`) or stop MASS processes |
| `--install-service` | Configure OS autostart (`MASS_Portal_Autostart` / `systemd`) |
| `--release-tag <TAG>` | Download prebuilt assets from a specific GitHub Release tag |
| `--readme` / `--notes` | Print embedded release notes and exit |
| `--check` | Show installed vs. target version without modifying files |
| `--rollback` | Restore the latest backup (including binaries and `webui/`) from `.eus_backups/` |
| `--lang tr\|en` | Set UI language upfront |
| `--dir <path>` | Target backend directory |
| `--android-dir <path>` | Optional companion Android source directory |
| `--yes` / `-y` | Non-interactive mode (skips menu and confirmation prompts) |

---

## Verifying Integrity (SHA-256)

```bash
# Linux / macOS
sha256sum -c SHA256SUMS.txt
```

```powershell
# Windows
Get-FileHash .\MASS_EUS_v6.1.0.bat -Algorithm SHA256
```

> **Trust Boundary Note:** Because `SHA256SUMS.txt` is published in the same GitHub Release as the binaries and EUS scripts, matching these hashes catches download corruption and third-party mirror tampering, not a compromised GitHub account. For higher assurance, inspect the script contents, verify against a signed Git commit, or run with `--from-source`.

Expected hashes (repository EUS scripts — GitHub Release publishes hashes for all archives and APK too):

| File | SHA-256 |
| :--- | :--- |
| `eus/MASS_EUS_v6.1.0.bat` | `69b28ffd1677b91583083a4cf2efb6f8115c699060c157d64cb432686ac5c19e` |
| `eus/MASS_EUS_v6.1.0.sh` | `fc3f9ae3ab3b6f472202654101496221204c67c9233a04b2e72c4bb35934b0e8` |
