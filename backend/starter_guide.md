# MASS Portal `v6.0.0` — Getting Started Guide

This guide walks through setting up a Master machine, pairing the Android Portal app, adding extra Linux/Raspberry Pi/Windows nodes, and handling common day-to-day administration tasks.

## 1. Set Up Your Master Host

Pick one always-on machine (Linux server, Raspberry Pi, or Windows PC) to act as your **Master**. Run the platform launcher from the `backend/` folder:

- **Windows:**
  ```bat
  start_mass_v3.bat
  ```
- **Linux:**
  ```bash
  chmod +x start_mass_v3.bash && ./start_mass_v3.bash
  ```

On the first run, the script asks for a friendly device name and role, builds the C++20 binaries, generates your private X.509 v3 TLS/mTLS certificates under `certs/`, generates a local offline Ed25519 machine-binding file (base `16` capacity with unlimited node scaling), starts both `mass_master` and a local `mass_node`, and prints a **6-digit pairing code** valid for 60 seconds. *(The `v3` suffix in `start_mass_v3.*` / `setup_mass_node_v3.*` is kept only for backward compatibility with existing shortcuts and services; runtime version comes from `backend/VERSION`.)*

## 2. Pair the Android App

1. Open the `android/` directory and build the app with JDK 21+ (or Android Studio):
   ```bash
   cd android
   ./gradlew assembleDebug
   ```
2. Install the APK on your phone and open **Settings → MASS Master URL / IP**.
3. Enter your Master's LAN or VPN address, e.g. `https://<MASTER_IP>:6277`.
   *(Tip: If you plan to connect from outside your home/office Wi-Fi, running Tailscale or WireGuard between your phone and Master is safer than forwarding port 6277 on your router.)*
4. Paste the contents of `backend/certs/ca.crt` into **Server CA Certificate** (strongly preferred over blind TOFU—`mass-cli device pair-code` also prints the Master CA's SHA-256 fingerprint so you can verify it out of band).
5. Enter the 6-digit code printed by the Master (valid for 60 seconds, single-use, automatically burned after 5 wrong guesses) and tap **Pair Device**.

## 3. Add More Machines (Nodes)

Each node must have its own **dedicated ECDSA P-256 certificate** (`CN=<NODE_ID>`) signed by the Master's internal CA. Do not copy one shared `node.crt`/`node.key` across multiple hosts—the Master rejects mismatched node certificates (`403 Forbidden`).

1. On the Master host, issue a dedicated certificate bundle for the new machine:
   - **Linux:** `./build/mass-cli node issue-cert --node-id <NODE_ID> --ip <NODE_IP>`
   - **Windows:** `build\Release\mass-cli.exe node issue-cert --node-id <NODE_ID> --ip <NODE_IP>`
2. Transfer the three files generated inside `certs/nodes/<NODE_ID>/` (`ca.crt`, `node.crt`, `node.key`) into `backend/certs/` on that specific host over an **encrypted channel** (e.g. `scp` or SFTP, with `chmod 600 node.key` on Linux), and **delete the `certs/nodes/<NODE_ID>/` staging copy on the Master** afterward so the Master does not keep copies of node private keys.
3. Run the node installer with the matching `--node-id` and your Master's IP address:
   - **Linux / Raspberry Pi:**
     ```bash
     chmod +x setup_mass_node_v3.bash
     ./setup_mass_node_v3.bash --node-id <NODE_ID> --master-ip <MASTER_IP>
     ```
   - **Windows:**
     ```bat
     setup_mass_node_v3.bat --node-id <NODE_ID> --master-ip <MASTER_IP>
     ```

The installer compiles `mass_node`, opens `:8445` on the local firewall, registers the background service (with agent-side command signature verification enabled by default), and connects back to the Master over `:8444`.

## 4. Upgrading an Existing Setup (EUS v6.0.0)

If you already have an older MASS Portal setup (v2.9–v5.3.0), use the Easy Update Script from `eus/` instead of reinstalling from scratch. It automatically backs up changed files and preserves `certs/`, `license.mass`, `mass_state.db*`, `si_memory/`, `webui_token.txt`, `local.properties`, and `*.keystore`:

- **Linux / Raspberry Pi:** `chmod +x eus/MASS_EUS_v6.0.0.sh && ./eus/MASS_EUS_v6.0.0.sh` (`--readme` prints embedded notes)
- **Windows:** `eus\MASS_EUS_v6.0.0.bat` (`--readme` prints embedded notes)

Useful flags: `--check`, `--lang en|tr`, `--dir <path>`, `--android-dir <path>`, `--yes`, `--rollback`.

## 5. Master WebUI Control Panel (`:6280`)

When `mass_master` runs, open `http://127.0.0.1:6280` on the Master host to create your Master password (stored as PBKDF2-HMAC-SHA256) and manage nodes, Remote Desktop, Console, Files, AGI Compute Mesh (`mem.md` per chat), and Approvals directly from your browser. If you need to reset the password later, start `mass_master` once with `--reset-webui-password` (or sign in with the fallback token in `webui_token.txt`).

## 6. Handy Everyday Commands

- **Re-pair a phone (Linux):**
  ```bash
  ./build/mass-cli --db mass_state.db device revoke
  ./build/mass-cli --db mass_state.db device pair-code
  ```
- **Re-pair a phone (Windows):**
  ```bat
  build\Release\mass-cli.exe --db mass_state.db device revoke
  build\Release\mass-cli.exe --db mass_state.db device pair-code
  ```
- **Check Linux service status & logs:**
  ```bash
  sudo systemctl status mass-master mass-node --no-pager
  tail -n 30 logs/master.log logs/node.log
  ```
- **Stop or inspect Windows services:**
  ```bat
  start_mass_v3.bat --status
  start_mass_v3.bat --stop
  ```
