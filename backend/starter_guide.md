# Mast Operation Mesh `v7.0.0 (EUS-7.0-rc7)` — Getting Started Guide

This guide walks through setting up a Master machine, pairing the Android app, enrolling additional Windows/Linux/Raspberry Pi nodes, and configuring **SI Mesh** (`llama.cpp` / Ollama) and the **Unified Configuration Center**.

## 1. Set Up Your Master Host

- **Windows (Recommended):** Download and run **`Mast-Operation-Mesh-Installer.exe`** from [GitHub Releases](https://github.com/Proffware/MAST-Operation-Mesh/releases) as Administrator. It installs Master, local Node, WebUI (`http://127.0.0.1:6280`), mTLS certificates, and firewall rules under `C:\Program Files\MAST-Operation-Mesh\backend`.
- **Linux / From Source:**
  ```bash
  chmod +x start_mass_v3.bash && ./start_mass_v3.bash --auto
  ```

No license key is required — **Mast Operation Mesh** is free, open source (**GNU AGPLv3**), unlimited, and runs 100% offline.

## 2. First-Time WebUI Setup & Settings

1. Open `http://127.0.0.1:6280` on the Master machine and create your Master password (`>= 12` chars, letters + digits, stored with PBKDF2-HMAC-SHA256 at `210,000` iterations).
2. Use **Settings → Unified Configuration Center** to manage all **53 typed settings** (ports, hosts, security flags, thresholds, UI glass/motion, and `llama.cpp` auto-start).
3. Runtime settings hot-reload immediately; startup settings show a **Restart Required** banner with **Graceful Restart Master**.

## 3. Enroll Additional Nodes (Stage 6-0 CSR + CA Pinning)

1. In the Master WebUI click **`+ Add Node`** (or run `mass-cli node join-token`) to generate a single-use, 10-minute `mass-join://<MASTER_IP>:6277/<TOKEN>/<CA_SHA256>` URI.
2. On the new machine, run **`Mast-Operation-Mesh-Installer.exe`** (Windows) or `setup_mass_node_v3.bash --join "<URI>"` (Linux).
3. The node generates its own ECDSA P-256 private key locally, verifies `ca_sha256` inside the TLS 1.3 handshake, and receives its signed 90-day leaf certificate (`node.key` never leaves the node).

## 4. Pair the Android Companion App

1. Install the APK from GitHub Releases (or build `./gradlew assembleDebug` inside `android/`).
2. Enter `https://<MASTER_IP>:6277` (prefer **Tailscale** or **WireGuard** for remote access).
3. Pin `backend/certs/ca.crt` (or verify the CA SHA-256 fingerprint) and enter the 6-digit single-use pairing code from Master.

## 5. SI Mesh Local AI (`llama.cpp` / Ollama / LM Studio)

- **Automatic `llama.cpp`:** If `llama-server` is installed (e.g., via WinGet `ggml.llamacpp` or in `PATH`), Master automatically detects it and local `.gguf` models (plus raw GGUF blobs in `~/.ollama/models/blobs`) and starts it on `127.0.0.1:18080` with `-ngl 99 -c 0 --jinja`.
- **Custom Model / HF Repo:** Set `runtime.llama_cpp_model` in **Settings** to a `.gguf` file path or `hf:<org/repo:quant>`.
- **Unlimited Tokens:** Both `runtime.llm_num_ctx` and `runtime.llm_num_predict` default to **`0`** (unlimited / model native capacity).
- **Ollama / LM Studio:** Automatically discovered on `:11434` and `:1234` with clean model names (hashes stripped).
