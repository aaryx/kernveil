# Installing KERNVEIL (`v0.7.0-rc.1`)

## 1. User-Local Verified Install Scripts

### Linux / macOS (`bash`)
```bash
# 1. Inspect before executing:
curl -fsSL https://raw.githubusercontent.com/aaryx/kernveil/v0.7.0-rc.1/scripts/install/install.sh -o install.sh
less install.sh

# 2. Install into ~/.local/bin (verifies SHA256SUMS + optional cosign/gh provenance fail-closed):
bash install.sh --version v0.7.0-rc.1
# Require cryptographic signature verification (needs cosign or gh CLI installed):
bash install.sh --version v0.7.0-rc.1 --require-signature
```

### Windows PowerShell (`powershell.exe` / `pwsh`)
```powershell
Invoke-WebRequest -Uri https://raw.githubusercontent.com/aaryx/kernveil/v0.7.0-rc.1/scripts/install/install.ps1 -OutFile install.ps1 -UseBasicParsing
# Inspect install.ps1, then install to %LOCALAPPDATA%\kernveil\bin:
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1 -Version v0.7.0-rc.1
```

## 2. Offline / Local Release Directory Installation

Both installers support zero-network verified installation from a pre-verified release download directory containing `SHA256SUMS` and the target archive:

```bash
bash scripts/install/install.sh --version v0.7.0-rc.1 --local-dir /path/to/release-assets
```

```powershell
powershell -NoProfile -File scripts\install\install.ps1 -Version v0.7.0-rc.1 -LocalDir C:\path\to\release-assets
```

## 3. Go Source Toolchain Installation (`go install`)

With Go `1.24+` (Go `1.27.4` matches official release builds):

```bash
go install github.com/aaryx/kernveil/cmd/kernveil@v0.7.0-rc.1
```

## 4. Upgrading & Uninstalling (User State Preserved)

Re-running `install.sh` or `install.ps1` with a newer `--version` verifies checksums, runs `version --json` on the staged executable, and atomically replaces only the binary.

```bash
bash scripts/install/install.sh --uninstall
```
```powershell
powershell -NoProfile -File scripts\install\install.ps1 -Uninstall
```

Uninstalling removes only `~/.local/bin/kernveil` (or `%LOCALAPPDATA%\kernveil\bin\kernveil.exe`) and **never deletes `~/.kernveil`**, audit journals, Ed25519 keyrings, tool trust records, or snapshots.

## 5. Deferred Channels (`v0.7.0-rc.1`)

Homebrew taps, Winget/Scoop manifests, `.deb`/`.rpm` system packages, and OCI container images are **not published** for `v0.7.0-rc.1` (`M07-028`, `M07-029`).
