# Installing KERNVEIL (`v0.7.0-rc.1` / `v0.8.0-rc.1`)

Official binary installers require cryptographic publisher authenticity verification (`cosign` or GitHub CLI `gh`) **by default** before extracting or installing executables. See [Trusted Verifier Bootstrap](../security/trusted-verifier-bootstrap.md) before running an installer.

## 1. Official User-Local Verified Installers

### Linux / macOS (`sh`)
```sh
# 1. Inspect before executing:
curl -fsSL https://raw.githubusercontent.com/aaryx/kernveil/v0.7.0-rc.1/scripts/install/install.sh -o install.sh
less install.sh

# 2. Install into ~/.local/bin (authenticates publisher via cosign or gh attestation verify by default):
sh install.sh --version v0.7.0-rc.1
```

### Windows PowerShell (`powershell.exe` / `pwsh`)
```powershell
Invoke-WebRequest -Uri https://raw.githubusercontent.com/aaryx/kernveil/v0.7.0-rc.1/scripts/install/install.ps1 -OutFile install.ps1 -UseBasicParsing
# Inspect install.ps1, then install to %LOCALAPPDATA%\kernveil\bin (requires gh or cosign by default):
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1 -Version v0.7.0-rc.1
```

## 2. Offline / Air-Gapped Verified Installation

Supply a local asset directory containing `SHA256SUMS`, the platform archive, AND either `SHA256SUMS.sigstore.json` (+ optional `--trusted-root trusted_root.json` for offline `cosign`) or `--attestation-bundle <file.jsonl>` (for offline `gh attestation verify`):

```sh
sh scripts/install/install.sh --version v0.7.0-rc.1 --local-dir /path/to/assets --trusted-root /path/to/trusted_root.json
```

```powershell
powershell -NoProfile -File scripts\install\install.ps1 -Version v0.7.0-rc.1 -LocalDir C:\path\to\assets -AttestationBundle C:\path\to\bundle.jsonl
```

> **Development Rehearsal Note:** `--insecure-local-dev-unauthenticated` / `-UnsafeLocalDevUnauthenticated` is strictly limited to `--local-dir` CI pre-upload smoke rehearsals, emits an explicit warning, and is **refused** on remote HTTPS URLs. Never use it for production software.

## 3. Go Source Toolchain Installation (`go install`)

With Go `1.27+`:

```sh
go install github.com/aaryx/kernveil/cmd/kernveil@v0.7.0-rc.1
```

## 4. Upgrading & Uninstalling (User State Preserved)

Re-running `install.sh` or `install.ps1` authenticates the new release before touching the existing binary; failed checks leave the previous binary intact. Uninstall removes only the executable and preserves `~/.kernveil` state:

```sh
sh scripts/install/install.sh --uninstall
```
```powershell
powershell -NoProfile -File scripts\install\install.ps1 -Uninstall
```
