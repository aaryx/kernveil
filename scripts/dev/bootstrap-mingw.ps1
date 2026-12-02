param(
    [string]$ReleaseTag = '16.2.0posix-23.1.3-14.0.0-ucrt-r3',
    [string]$Filename = 'winlibs-x86_64-posix-seh-gcc-16.2.0-mingw-w64ucrt-14.0.0-r3.zip',
    [string]$ExpectedSha256 = '3c69305081e4a647144339a936244fcf7d3d9e558319e1ad7be2cd2886d4b6a1'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$repoRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$toolsDir = Join-Path $repoRoot '.tools'
$mingwDir = Join-Path $toolsDir 'mingw64'
$gccExe = Join-Path $mingwDir 'bin\gcc.exe'

if (Test-Path -LiteralPath $gccExe) {
    $ver = & $gccExe --version | Select-Object -First 1
    Write-Output "Workspace gcc already present at $gccExe ($ver)"
    exit 0
}

$url = "https://github.com/brechtsanders/winlibs_mingw/releases/download/$ReleaseTag/$Filename"
$dlDir = Join-Path $toolsDir 'downloads'
$zipPath = Join-Path $dlDir $Filename
New-Item -ItemType Directory -Path $dlDir -Force | Out-Null

Write-Output "Downloading $url ..."
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$wc = New-Object System.Net.WebClient
$wc.DownloadFile($url, $zipPath)
$wc.Dispose()

$actualHash = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actualHash -cne $ExpectedSha256.ToLowerInvariant()) {
    Remove-Item -LiteralPath $zipPath -Force -ErrorAction SilentlyContinue
    throw "SHA-256 verification FAILED for ${Filename}: got $actualHash, expected $ExpectedSha256"
}
Write-Output "Verified SHA-256: $actualHash"

$staging = Join-Path $toolsDir ("mingw-stage-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $staging -Force | Out-Null
try {
    Expand-Archive -LiteralPath $zipPath -DestinationPath $staging -Force
    $extracted = Join-Path $staging 'mingw64'
    if (-not (Test-Path -LiteralPath (Join-Path $extracted 'bin\gcc.exe'))) {
        throw 'Extracted archive missing mingw64/bin/gcc.exe'
    }
    if (Test-Path -LiteralPath $mingwDir) {
        Remove-Item -LiteralPath $mingwDir -Recurse -Force
    }
    Move-Item -LiteralPath $extracted -Destination $mingwDir
} finally {
    Remove-Item -LiteralPath $staging -Recurse -Force -ErrorAction SilentlyContinue
}

$ver = & $gccExe --version | Select-Object -First 1
Write-Output "Installed workspace-local gcc: $ver at $mingwDir"
