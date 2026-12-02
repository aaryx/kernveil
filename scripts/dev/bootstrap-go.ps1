param(
    [string]$Version = '1.27.4',
    [string]$ExpectedSha256 = '178ab98950ac69ab25069307dc6ade79f3816e414cce95b4da166a115cde1e7e'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$repoRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$toolsDir = Join-Path $repoRoot '.tools'
$goDir = Join-Path $toolsDir 'go'
$goExe = Join-Path $goDir 'bin\go.exe'

if (Test-Path -LiteralPath $goExe) {
    $verOut = & $goExe version
    if ($verOut -match [regex]::Escape("go$Version")) {
        Write-Output "Workspace Go already verified at $goExe ($verOut)"
        exit 0
    }
}

$filename = "go$Version.windows-amd64.zip"
$url = "https://go.dev/dl/$filename"
$dlDir = Join-Path $toolsDir 'downloads'
$zipPath = Join-Path $dlDir $filename

New-Item -ItemType Directory -Path $dlDir -Force | Out-Null

Write-Output "Downloading $url ..."
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$wc = New-Object System.Net.WebClient
$wc.DownloadFile($url, $zipPath)
$wc.Dispose()

$actualHash = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actualHash -cne $ExpectedSha256.ToLowerInvariant()) {
    Remove-Item -LiteralPath $zipPath -Force -ErrorAction SilentlyContinue
    throw "SHA-256 verification FAILED for ${filename}: got $actualHash, expected $ExpectedSha256"
}
Write-Output "Verified SHA-256: $actualHash"

$stagingDir = Join-Path $toolsDir ("go-stage-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $stagingDir -Force | Out-Null
try {
    Expand-Archive -LiteralPath $zipPath -DestinationPath $stagingDir -Force
    $extractedGo = Join-Path $stagingDir 'go'
    if (-not (Test-Path -LiteralPath (Join-Path $extractedGo 'bin\go.exe'))) {
        throw 'Extracted archive missing go/bin/go.exe'
    }
    if (Test-Path -LiteralPath $goDir) {
        Remove-Item -LiteralPath $goDir -Recurse -Force
    }
    Move-Item -LiteralPath $extractedGo -Destination $goDir
} finally {
    Remove-Item -LiteralPath $stagingDir -Recurse -Force -ErrorAction SilentlyContinue
}

$finalVer = & $goExe version
Write-Output "Installed workspace-local Go: $finalVer at $goDir"
