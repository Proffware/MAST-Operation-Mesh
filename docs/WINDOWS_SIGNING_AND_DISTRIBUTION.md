# Windows Registration, Signing & Free Distribution

This document covers every **free** Windows registration, code-signing, and distribution path configured for **Mast Operation Mesh** (`Proffware/MAST-Operation-Mesh`, GNU AGPLv3).

---

## 1. Code Signing Policy (SignPath Foundation)

Free code signing provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/).

### Team Roles & Approval
- **Committers & Reviewers:** `Proffware` repository maintainers (reviewing pull requests and CI checks before tagging).
- **Approvers:** `Proffware` repository owners (manually approving signing requests on release tags when SignPath Foundation signing is active).

### Build Provenance
- Official Windows release executables (`mass_master.exe`, `mass_node.exe`, `mass-cli.exe`, and `Mast-Operation-Mesh-Installer.exe`) are compiled exclusively on clean **GitHub Actions** runners from tagged commits in [`Proffware/MAST-Operation-Mesh`](https://github.com/Proffware/MAST-Operation-Mesh).
- Release archives and checksums (`SHA256SUMS.txt`) are published directly by `.github/workflows/release.yml`.

### Privacy Policy
- Mast Operation Mesh **does not collect telemetry**, **does not phone home**, and **does not transmit user data** to Proffware or any third party. All authentication, mTLS enrollment, and optional local AI inference (`SI Mesh`) run locally on your LAN or private VPN.

---

## 2. Applying for Free SignPath Foundation Signing

1. Submit an open-source application at [https://signpath.org/](https://signpath.org/) referencing:
   - Repository: `https://github.com/Proffware/MAST-Operation-Mesh`
   - License: GNU AGPLv3 (`LICENSE`)
   - Signing policy URL: `https://github.com/Proffware/MAST-Operation-Mesh/blob/main/docs/WINDOWS_SIGNING_AND_DISTRIBUTION.md`
2. Once approved, create a SignPath project and signing policy (`release-signing`) wired to GitHub Actions CI.
3. Add these **optional** repository secrets in GitHub (**Settings → Secrets and variables → Actions**):
   - `SIGNPATH_API_TOKEN`
   - `SIGNPATH_ORGANIZATION_ID`
   - `SIGNPATH_PROJECT_SLUG` (default: `mast-operation-mesh`)
   - `SIGNPATH_SIGNING_POLICY_SLUG` (default: `release-signing`)
   - `SIGNPATH_ARTIFACT_CONFIG_SLUG` (default: `initial`)
4. `.github/workflows/release.yml` automatically detects these secrets:
   - When **unset**, the signing step logs a skip message and continues normally (zero CI failures).
   - When **set**, it submits `mass_master.exe`, `mass_node.exe`, `mass-cli.exe`, and `Mast-Operation-Mesh-Installer.exe` to SignPath, waits for completion, verifies each binary with `Get-AuthenticodeSignature`, and packages the signed binaries into the GitHub Release.

---

## 3. Windows Apps & Features Registration & CLI Flags

`Mast-Operation-Mesh-Installer.exe` automatically registers **Mast Operation Mesh** in Windows on install/upgrade:

- **Apps & Features / Uninstall Key:** `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\MastOperationMesh`
  - `DisplayName`: `Mast Operation Mesh`
  - `Publisher`: `Proffware`
  - `InstallLocation`: `C:\Program Files\MAST-Operation-Mesh` (or parent of custom `--dir`)
  - `UninstallString`: `"<InstallLocation>\Mast-Operation-Mesh-Installer.exe" --uninstall --dir "<InstallDir>"`
  - `QuietUninstallString`: `"<InstallLocation>\Mast-Operation-Mesh-Installer.exe" --uninstall --quiet --dir "<InstallDir>"`
- **Start Menu Folder:** `%ProgramData%\Microsoft\Windows\Start Menu\Programs\Mast Operation Mesh\`
  - `Mast Operation Mesh Manager.lnk`
  - `Mast Operation Mesh WebUI.url` (`http://127.0.0.1:6280`, Master installs only)
  - `Uninstall Mast Operation Mesh.lnk`

### Supported Installer CLI Flags
| Flag | Description |
| :--- | :--- |
| `--install-master --quiet` (or `/S`, `--silent`) | Headless Master + WebUI + local Node install (used by WinGet); logs to `<dir>\logs\installer.log`. |
| `--uninstall` | Interactive uninstall (stops processes, deletes scheduled tasks, firewall rules, Start Menu shortcuts, registry entry, and files; prompts whether to keep data). |
| `--uninstall --quiet` | Silent full uninstall (used by WinGet `QuietUninstallString`). |
| `--uninstall --purge-data` | Removes database, mTLS certificates, config, and logs without a second prompt. |
| `--register-only` | Registers an already-installed folder in Windows Apps & Features and Start Menu without reinstalling binaries. |
| `--dir "<path>"` | Overrides the default `C:\Program Files\MAST-Operation-Mesh\backend` directory. |
| `--node-id "<id>"` | Sets the local Node ID during silent install. |
| `--role "<role>"` | Sets the local Node role (`server`, `workstation`, `rack`, `nas`, `pc`). |
| `--no-autostart` | Skips creating the logon scheduled task during silent install. |
| `--prefer-local` | Copies local build output if present instead of downloading from GitHub Releases. |

To register an existing local installation immediately without reinstalling:
```powershell
Start-Process -FilePath "Mast-Operation-Mesh-Installer.exe" -ArgumentList "--register-only" -Verb RunAs
```

---

## 4. Free WinGet Distribution (`microsoft/winget-pkgs`)

Ready-to-use WinGet 1.6.0 manifest templates live in `installer/windows/winget/`:
- `Proffware.MastOperationMesh.yaml`
- `Proffware.MastOperationMesh.installer.yaml`
- `Proffware.MastOperationMesh.locale.en-US.yaml`

After publishing a GitHub Release that includes `Mast-Operation-Mesh-Installer.exe` and `SHA256SUMS.txt`:

```powershell
# 1. Populate the exact uppercase SHA-256 and URL from GitHub Releases
powershell -NoProfile -ExecutionPolicy Bypass -File installer/windows/winget/update_winget_manifest.ps1

# 2. Validate manifests locally
winget validate --manifest "installer/windows/winget"

# 3. Submit a free PR to microsoft/winget-pkgs (via wingetcreate or manual fork/PR)
wingetcreate submit "installer/windows/winget"
```

Once merged, users can install and update with:
```powershell
winget install Proffware.MastOperationMesh
winget uninstall Proffware.MastOperationMesh
```

---

## 5. Free Microsoft Defender WDSI False-Positive Submission

If Windows Defender flags an unsigned or newly signed release binary:

1. Visit the Microsoft Security Intelligence portal: [https://www.microsoft.com/en-us/wdsi/filesubmission](https://www.microsoft.com/en-us/wdsi/filesubmission)
2. Select **Software developer** (free Microsoft account sign-in).
3. Upload the flagged release file(s):
   - `Mast-Operation-Mesh-Installer.exe`
   - `mass_master.exe`
   - `mass_node.exe`
4. State that the file is open-source software under GNU AGPLv3 and provide the GitHub Release URL and source repository link (`https://github.com/Proffware/MAST-Operation-Mesh`).
5. Microsoft reviews submissions at no cost and updates Defender definitions when verified clean.

---

## 6. Self-Hosted Re-Signing & Reproducible Builds

For organizations that want to verify official unsigned releases offline and re-sign Windows binaries with their own Azure Artifact Signing account or internal PFX/PKI certificate, see:
- [`docs/REPRODUCIBLE_BUILDS.md`](REPRODUCIBLE_BUILDS.md)
- [`.github/workflows/self-host-sign.template.yml`](../.github/workflows/self-host-sign.template.yml)
- `scripts/verify_release.sh` & `scripts/verify_release.ps1`
