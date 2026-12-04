# How to Verify Official KERNVEIL Releases (`M07-020`)

Every official KERNVEIL release or pre-release published under `https://github.com/aaryx/kernveil/releases` distributes:
1. Platform archive (`kernveil_<ver>_<os>_<arch>.tar.gz` or `.zip`)
2. Consolidated checksum manifest (`SHA256SUMS`)
3. Sigstore Cosign OIDC keyless bundle (`SHA256SUMS.sigstore.json` + individual SBOM bundles)
4. GitHub SLSA Build Provenance attestations (`gh attestation verify`)
5. Source & binary SBOMs (CycloneDX `.cdx.json` + SPDX `.spdx.json`)

> **Important Distinction:** Upstream binary release verification uses **Cosign (`cosign verify-blob`)**, **GitHub Attestation CLI (`gh attestation verify`)**, and **`SHA256SUMS`**. Do **not** confuse this with KERNVEIL's runtime package-provenance gate (`internal/provenance`), which verifies package-manager artifacts inside mediated installs and intentionally returns `StatusUnsupported` when unrooted Sigstore third-party package bundles lack a pinned offline trust root.

## 1. Verify Checksum Manifest Authenticity (`cosign`)

```bash
cosign verify-blob \
  --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/aaryx/kernveil/\.github/workflows/release\.yml@refs/tags/' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  SHA256SUMS
```

If signature verification fails, **stop immediately and discard all downloaded files**.

## 2. Verify GitHub Build Provenance Attestation (`gh`)

```bash
gh attestation verify kernveil_v0.7.0-rc.1_linux_amd64.tar.gz --repo aaryx/kernveil
```

## 3. Verify Archive SHA-256 Before Extraction

### Linux
```bash
sha256sum -c --ignore-missing SHA256SUMS
```

### macOS
```bash
shasum -a 256 -c SHA256SUMS
```

### Windows PowerShell
```powershell
$expected = (Select-String -Path SHA256SUMS -Pattern 'kernveil_v0\.7\.0-rc\.1_windows_amd64\.zip$').Line.Split(' ')[0]
$actual = (Get-FileHash kernveil_v0.7.0-rc.1_windows_amd64.zip -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actual -ne $expected) { throw "SHA256 MISMATCH: $actual != $expected" }
Write-Output "Verified: $actual"
```

## 4. Verify Installed Binary Identity

```bash
kernveil version --json
kernveil doctor --json
```

Confirm `"module_path": "github.com/aaryx/kernveil"`, expected `"version"`, `"channel"`, and non-`unknown` `"commit"`.

## 5. Alternative: Direct Go Source Install

With Go `1.24+` (Go `1.27.4` recommended for release parity):

```bash
go install github.com/aaryx/kernveil/cmd/kernveil@v0.7.0-rc.1
```

Go verifies source module integrity against the Go Checksum Database (`sum.golang.org`), building locally without GitHub Release Cosign signatures (unless `--ldflags` are reproduced manually).
