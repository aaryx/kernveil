<#
.SYNOPSIS
    KERNVEIL User-Local Windows Installer & Uninstaller (Fail-Closed).
.DESCRIPTION
    Downloads (HTTPS-only) or reads from -LocalDir a KERNVEIL release archive, verifies
    SHA256SUMS strictly before extraction, inspects all ZIP entry names against traversal/symlinks,
    optionally verifies Cosign/GitHub attestations, and installs atomically to user bin directory.
    Uninstall preserves user state directories under $HOME\.kernveil and $env:LOCALAPPDATA\kernveil\state.
#>
[CmdletBinding()]
param(
    [string]$Version = 'v0.7.0-rc.1',
    [string]$BinDir = (Join-Path $env:LOCALAPPDATA 'kernveil\bin'),
    [string]$LocalDir = '',
    [string]$BaseUrl = '',
    [switch]$RequireSignature,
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
    $bundlePath = Join-Path $workDir 'SHA256SUMS.sigstore.json'
    if ((Get-Asset -Name 'SHA256SUMS.sigstore.json' -Dest $bundlePath -Optional) -and (Get-Command cosign -ErrorAction SilentlyContinue)) {
        & cosign verify-blob `
            --bundle $bundlePath `
            --certificate-identity-regexp "^https://github\.com/$Repo/\.github/workflows/release\.yml@refs/tags/" `
            --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' `
            $sumsPath | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw 'cosign verify-blob failed for SHA256SUMS'
        }
        $sigVerified = $true
        Write-Output 'Verified SHA256SUMS Sigstore Cosign bundle'
    }

    if (-not $sigVerified -and [string]::IsNullOrWhiteSpace($LocalDir) -and (Get-Command gh -ErrorAction SilentlyContinue)) {
        & gh attestation verify $archivePath --repo $Repo | Out-Null
        if ($LASTEXITCODE -eq 0) {
            $sigVerified = $true
            Write-Output 'Verified GitHub SLSA Build Provenance attestation'
        }
    }

    if ($RequireSignature -and -not $sigVerified) {
        throw '-RequireSignature specified but cryptographic signature/attestation verification did not succeed'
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
