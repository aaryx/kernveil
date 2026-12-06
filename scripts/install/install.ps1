<#
.SYNOPSIS
    KERNVEIL User-Local Windows Installer & Uninstaller (Secure-by-Default, Fail-Closed).
.DESCRIPTION
    Authenticates publisher identity BEFORE extracting or installing binaries:
      - Verifies SHA256SUMS.sigstore.json via Cosign (bound strictly to workflow + exact tag), OR
      - Verifies archive SLSA Build Provenance via GitHub CLI `gh attestation verify`
        (bound strictly to aaryx/kernveil, release.yml, refs/tags/<Version>, GitHub-hosted runners).
    Fails closed by default if verification fails or no trusted verifier is available.
    Verifies exact SHA-256 checksums, rejects unsafe ZIP member paths, checks staged binary
    self-test, and replaces the user-local binary atomically while preserving existing state on error or uninstall.
#>
[CmdletBinding()]
param(
    [string]$Version = 'v0.8.0-rc.2',
    [string]$BinDir = (Join-Path $env:LOCALAPPDATA 'kernveil\bin'),
    [string]$LocalDir = '',
    [string]$BaseUrl = '',
    [string]$TrustedRoot = '',
    [string]$AttestationBundle = '',
    [switch]$UnsafeLocalDevUnauthenticated,
    [switch]$Uninstall
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Repo = 'aaryx/kernveil'

if ($Version -notmatch '^v[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9._-]+)?$') {
    throw "Invalid Version format: '$Version'"
}

if ($Uninstall) {
    $targetExe = Join-Path $BinDir 'kernveil.exe'
    if (Test-Path -LiteralPath $targetExe) {
        Remove-Item -LiteralPath $targetExe -Force
        Write-Output "Removed $targetExe (user state directories preserved)"
    } else {
        Write-Output "No kernveil binary found at $targetExe"
    }
    exit 0
}

if ($UnsafeLocalDevUnauthenticated -and [string]::IsNullOrWhiteSpace($LocalDir)) {
    throw '-UnsafeLocalDevUnauthenticated is strictly restricted to -LocalDir local rehearsals; remote HTTPS downloads require publisher authentication'
}

$arch = if ([Environment]::Is64BitOperatingSystem) { 'amd64' } else { throw '32-bit Windows is not supported by KERNVEIL releases' }
$stem = "kernveil_${Version}_windows_${arch}"
$archive = "${stem}.zip"
$expectedZipEntry = "${stem}/kernveil.exe"

if ([string]::IsNullOrWhiteSpace($BaseUrl)) {
    $BaseUrl = "https://github.com/$Repo/releases/download/$Version"
}

$workDir = Join-Path ([IO.Path]::GetTempPath()) ("kernveil-install-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $workDir -Force | Out-Null

function Get-Asset {
    param([string]$Name, [string]$Dest, [switch]$Optional)
    if (-not [string]::IsNullOrWhiteSpace($LocalDir)) {
        $src = Join-Path $LocalDir $Name
        if (-not (Test-Path -LiteralPath $src)) {
            if ($Optional) { return $false }
            throw "Missing local release asset: $src"
        }
        Copy-Item -LiteralPath $src -Destination $Dest -Force
        return $true
    }
    if ($BaseUrl -notmatch '^https://') {
        throw "Refusing non-HTTPS release BaseUrl: $BaseUrl"
    }
    $uri = "$($BaseUrl.TrimEnd('/'))/$Name"
    try {
        Invoke-WebRequest -Uri $uri -OutFile $Dest -UseBasicParsing
        return $true
    } catch {
        if ($Optional) { return $false }
        throw "Failed downloading $uri : $_"
    }
}

try {
    $sumsPath = Join-Path $workDir 'SHA256SUMS'
    $archivePath = Join-Path $workDir $archive
    [void](Get-Asset -Name 'SHA256SUMS' -Dest $sumsPath)
    [void](Get-Asset -Name $archive -Dest $archivePath)

    $sigVerified = $false
    $escapedVer = [Regex]::Escape($Version)
    $certIdRegex = "^https://github\.com/$Repo/\.github/workflows/release\.yml@refs/tags/$escapedVer$"

    $bundlePath = Join-Path $workDir 'SHA256SUMS.sigstore.json'
    if ((Get-Asset -Name 'SHA256SUMS.sigstore.json' -Dest $bundlePath -Optional) -and (Get-Command cosign -ErrorAction SilentlyContinue)) {
        $cosignArgs = @(
            'verify-blob',
            '--bundle', $bundlePath,
            '--certificate-identity-regexp', $certIdRegex,
            '--certificate-oidc-issuer', 'https://token.actions.githubusercontent.com'
        )
        if (-not [string]::IsNullOrWhiteSpace($TrustedRoot)) {
            $cosignArgs += @('--trusted-root', $TrustedRoot, '--offline=true')
        }
        $cosignArgs += $sumsPath
        & cosign @cosignArgs | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw 'cosign verify-blob rejected SHA256SUMS publisher identity or signature'
        }
        $sigVerified = $true
        Write-Output 'Authenticated publisher via Cosign bundle (SHA256SUMS)'
    }

    if (-not $sigVerified -and (Get-Command gh -ErrorAction SilentlyContinue)) {
        if (-not [string]::IsNullOrWhiteSpace($AttestationBundle)) {
            & gh attestation verify $archivePath `
                --repo $Repo `
                --bundle $AttestationBundle `
                --signer-workflow "$Repo/.github/workflows/release.yml" `
                --source-ref "refs/tags/$Version" `
                --deny-self-hosted-runners | Out-Null
            if ($LASTEXITCODE -ne 0) {
                throw "gh attestation verify (--bundle) rejected $archive"
            }
            $sigVerified = $true
            Write-Output "Authenticated publisher via offline GitHub SLSA Build Provenance ($archive)"
        } elseif ([string]::IsNullOrWhiteSpace($LocalDir)) {
            & gh attestation verify $archivePath `
                --repo $Repo `
                --signer-workflow "$Repo/.github/workflows/release.yml" `
                --source-ref "refs/tags/$Version" `
                --deny-self-hosted-runners | Out-Null
            if ($LASTEXITCODE -ne 0) {
                throw "gh attestation verify rejected $archive"
            }
            $sigVerified = $true
            Write-Output "Authenticated publisher via GitHub SLSA Build Provenance ($archive)"
        }
    }

    if (-not $sigVerified) {
        if ($UnsafeLocalDevUnauthenticated -and -not [string]::IsNullOrWhiteSpace($LocalDir)) {
            Write-Warning 'UNAUTHENTICATED LOCAL-DEV CHECKSUM-ONLY MODE (-UnsafeLocalDevUnauthenticated); no publisher authenticity verified!'
        } else {
            throw "Refusing unauthenticated install for $archive ($Version). Install a trusted verifier (cosign or gh CLI >= 2.49) and supply valid signature/attestation material, or verify manually per docs/security/trusted-verifier-bootstrap.md."
        }
    }

    $lines = Get-Content -LiteralPath $sumsPath
    $expectedHash = $null
    $matchesCount = 0
    foreach ($line in $lines) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        if ($line -match '^([a-f0-9]{64})  ([^/\\:\r\n]+)$') {
            if ($Matches[2] -eq $archive) {
                $expectedHash = $Matches[1]
                $matchesCount++
            }
        } else {
            throw "Malformed line in SHA256SUMS: $line"
        }
    }
    if ($matchesCount -ne 1 -or [string]::IsNullOrWhiteSpace($expectedHash)) {
        throw "Checksum entry for $archive missing or ambiguous in SHA256SUMS"
    }

    $actualHash = (Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualHash -ne $expectedHash) {
        throw "SHA256 mismatch for $archive : got $actualHash want $expectedHash"
    }
    Write-Output "Verified SHA256 ($archive): $actualHash"

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [System.IO.Compression.ZipFile]::OpenRead($archivePath)
    try {
        $targetEntry = $null
        foreach ($entry in $zip.Entries) {
            $name = $entry.FullName
            if ($name.StartsWith('/') -or $name.Contains('\') -or $name.Contains('..') -or $name.Contains(':')) {
                throw "Unsafe zip entry path: $name"
            }
            if ($name -eq $expectedZipEntry) {
                $targetEntry = $entry
            }
        }
        if ($null -eq $targetEntry) {
            throw "Expected binary entry '$expectedZipEntry' missing from archive"
        }

        $stagedExe = Join-Path $workDir 'kernveil.exe'
        [System.IO.Compression.ZipFileExtensions]::ExtractToFile($targetEntry, $stagedExe, $true)
    } finally {
        $zip.Dispose()
    }

    & $stagedExe version --json | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Extracted binary failed self-check (version --json exited $LASTEXITCODE)"
    }

    New-Item -ItemType Directory -Path $BinDir -Force | Out-Null
    $destExe = Join-Path $BinDir 'kernveil.exe'
    $tmpDest = Join-Path $BinDir ("kernveil.exe.tmp." + $PID)
    Copy-Item -LiteralPath $stagedExe -Destination $tmpDest -Force
    Move-Item -LiteralPath $tmpDest -Destination $destExe -Force

    Write-Output "Installed kernveil $Version to $destExe"
    if (($env:PATH -split ';') -notcontains $BinDir) {
        Write-Output "Note: add '$BinDir' to your User PATH to invoke 'kernveil' directly."
    }
} finally {
    if (Test-Path -LiteralPath $workDir) {
        Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
