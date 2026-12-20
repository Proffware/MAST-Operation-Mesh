# Mast Operation Mesh Backend (`v7.0.0 / EUS-7.0-rc7` — Windows & Linux, C++20 / CMake)

Native C++20 server (`mass_master`), node agent (`mass_node`), and CLI (`mass-cli`) powering **Mast Operation Mesh**. Free, open source (**GNU AGPLv3**), zero license keys, zero device limits, 100% offline-first.

See the root [`README.md`](../README.md), [`CHANGELOG.md`](../CHANGELOG.md), and [`SECURITY.md`](../SECURITY.md) for full documentation.

## Ports

| Port | Binary | Protocol & Role |
| :--- | :--- | :--- |
| `6277` | `mass_master` | Android Portal HTTPS API & Node CSR Enrollment (TLS 1.3, ECDSA P-256 + `X-MASS-E2E: v1`) |
| `6280` | `mass_master` | Master WebUI Control Panel (loopback HTTP / off-localhost TLS 1.3, PBKDF2 + HttpOnly/CSRF) |
| `8444` | `mass_master` | Internal Node & Controller mTLS Coordinator (TLS 1.3 mTLS + `CN` binding) |
| `8445` | `mass_node` | Node mTLS control endpoint (shell, remote desktop, file transfers, RMM tools) |
| `18080` | `llama-server` *(auto-start)* | Local `llama.cpp` OpenAI-compatible runtime (configurable via `runtime.llama_cpp_port`) |
| `11434` | Ollama *(optional)* | Local Ollama runtime (`/api/tags`, `/api/ps`, `/api/show`, `/api/chat`) |

## Quick Launch

### Windows
```bat
REM Start Master + local Node:
start_mass_v3.bat

REM Enroll a new node via single-use Join Token (Stage 6-0 CSR + TLS CA pinning):
setup_mass_node_v3.bat --join "mass-join://<MASTER_IP>:6277/<TOKEN>/<CA_SHA256>"
```

### Linux & Raspberry Pi
```bash
sudo apt update
sudo apt install -y build-essential cmake pkg-config libssl-dev libsqlite3-dev nlohmann-json3-dev

chmod +x start_mass_v3.bash setup_mass_node_v3.bash scripts/mass_server.sh scripts/mass_node.sh
./start_mass_v3.bash --auto

# Enroll a new node via single-use Join Token (Stage 6-0 CSR + TLS CA pinning):
./setup_mass_node_v3.bash --join "mass-join://<MASTER_IP>:6277/<TOKEN>/<CA_SHA256>"
```

## Build & Test

### Windows (MSVC + vcpkg)
```powershell
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DMASS_WERROR=ON `
  -DCMAKE_TOOLCHAIN_FILE="$env:VCPKG_ROOT/scripts/buildsystems/vcpkg.cmake"
cmake --build build --config Release --parallel
ctest --test-dir build -C Release --output-on-failure
```

### Linux (GCC)
```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DMASS_WERROR=ON
cmake --build build -j"$(nproc)"
ctest --test-dir build --output-on-failure
```

### Linux (ASan / UBSan CI check)
```bash
cmake -S . -B build-asan -DCMAKE_BUILD_TYPE=RelWithDebInfo -DMASS_WERROR=ON -DMASS_ENABLE_SANITIZERS=ON
cmake --build build-asan -j"$(nproc)"
ctest --test-dir build-asan --output-on-failure
```

Current test suite: **`110 / 110` C++ unit & security tests** + **`33` Python Windows E2E tests**.
