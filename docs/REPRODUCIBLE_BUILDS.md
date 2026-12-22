# Reproducible Builds & Release Verification — MAST Operation Mesh

This document explains how to build **MAST Operation Mesh** deterministically from source, verify official releases offline, and re-sign Windows binaries for your own organization without trusting a third party.

## 1. Pinned Dependencies

`backend/CMakeLists.txt` pins third-party dependencies fetched at configure time:
- **`yhirose/cpp-httplib` `v0.18.1`** — pinned to exact Git commit `5c1a34e766817cf0865ca8bc5af5edeb0f9b2df4` (`GIT_SHALLOW TRUE`).
- **`nlohmann/json` `v3.11.3`** — preferred from system/vcpkg package manager (`find_package`).
- **`googletest` `v1.14.0`** — test-only (`-DMASS_BUILD_TESTS=OFF` skips entirely for production builds).

## 2. Deterministic Build Commands

### Linux (x86_64 / ARM64)
```sh
export SOURCE_DATE_EPOCH=1700000000
cmake -S backend -B backend/build \
  -DCMAKE_BUILD_TYPE=Release \
  -DMASS_BUILD_TESTS=OFF \
  -DMASS_REPRODUCIBLE_BUILD=ON
cmake --build backend/build -j"$(nproc)"
```
With `-DMASS_REPRODUCIBLE_BUILD=ON`, GCC/Clang adds `-ffile-prefix-map` and `-fdebug-prefix-map` so embedded build paths do not leak into binaries.

### Windows (x64, MSVC + vcpkg)
```powershell
cmake -S backend -B backend/build -A x64 `
  -DCMAKE_TOOLCHAIN_FILE="$env:VCPKG_INSTALLATION_ROOT\scripts\buildsystems\vcpkg.cmake" `
  -DVCPKG_TARGET_TRIPLET=x64-windows `
  -DMASS_REPRODUCIBLE_BUILD=ON
cmake --build backend/build --config Release --parallel
```
With `-DMASS_REPRODUCIBLE_BUILD=ON`, MSVC adds `/BREPRO` (compiler & linker) for deterministic PE timestamps/GUIDs.

## 3. Offline Release Verification (Fail-Closed)

Always verify both the Ed25519 signature over `SHA256SUMS.txt` and every artifact digest before installing:

- **Linux / macOS:**
  ```sh
  ./scripts/verify_release.sh \
    --sums SHA256SUMS.txt \
    --sig SHA256SUMS.txt.sig \
    --pubkey keys/official_release_ed25519.pub \
    --dir ./downloads
  ```
- **Windows (PowerShell):**
  ```powershell
  .\scripts\verify_release.ps1 `
    -Sums .\downloads\SHA256SUMS.txt `
    -Sig .\downloads\SHA256SUMS.txt.sig `
    -PubKey .\keys\official_release_ed25519.pub `
    -Dir .\downloads
  ```

## 4. Self-Hosted Re-Signing (Azure Artifact Signing or Internal PFX/PKI)

1. Generate your own Ed25519 update-signing keypair (never reuse upstream private keys):
   ```sh
   openssl genpkey -algorithm ED25519 -out selfhost-ed25519.pem
   openssl pkey -in selfhost-ed25519.pem -pubout -out selfhost-ed25519.pub
   ```
2. Copy `.github/workflows/self-host-sign.template.yml` to `.github/workflows/self-host-sign.yml` in your private/fork repo.
3. Configure your signing secrets inside a protected `signing` GitHub Environment (`SELFHOST_SIGN_PFX_B64` + `SELFHOST_SIGN_PFX_PASS`, or Azure OIDC secrets `AZURE_TENANT_ID`/`AZURE_CLIENT_ID`/etc.) plus `SELFHOST_ED25519_PRIVATE_KEY_B64`.
4. Pin your fleet agents to your public key using `mass_node --update-pubkey /path/to/selfhost-ed25519.pub`. `verify_agent_update_manifest_v71` fails closed on any unsigned, downgraded, expired, or key-mismatched update.
