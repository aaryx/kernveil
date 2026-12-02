Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$goRoot = Join-Path $repoRoot '.tools\go'
$goExe = Join-Path $goRoot 'bin\go.exe'

if (-not (Test-Path -LiteralPath $goExe)) {
    throw "Workspace-local Go not found at $goExe. Run scripts/dev/bootstrap-go.ps1 first."
}

$cacheRoot = Join-Path $repoRoot '.gocache'
$goBuildCache = Join-Path $cacheRoot 'build'
$goModCache = Join-Path $cacheRoot 'pkg\mod'
$goPathDir = Join-Path $cacheRoot 'gopath'
$toolsBin = Join-Path $repoRoot '.tools\bin'
$mingwBin = Join-Path $repoRoot '.tools\mingw64\bin'

foreach ($d in @($goBuildCache, $goModCache, $goPathDir, $toolsBin)) {
    if (-not (Test-Path -LiteralPath $d)) {
        New-Item -ItemType Directory -Path $d -Force | Out-Null
    }
}

$prevCgo = $env:CGO_ENABLED
$prevPath = $env:PATH
try {
    $env:GOROOT = $goRoot
    $env:GOPATH = $goPathDir
    $env:GOMODCACHE = $goModCache
    $env:GOCACHE = $goBuildCache
    $env:GOTOOLCHAIN = 'local'
    if (-not [string]::IsNullOrEmpty($env:GOOS) -and $env:GOOS -ne 'windows') {
        $env:CGO_ENABLED = '0'
        $env:PATH = "$goRoot\bin;$toolsBin;$env:PATH"
    } elseif (Test-Path -LiteralPath (Join-Path $mingwBin 'gcc.exe')) {
        if (-not $env:CGO_ENABLED) { $env:CGO_ENABLED = '1' }
        $env:PATH = "$goRoot\bin;$mingwBin;$toolsBin;$env:PATH"
    } else {
        $env:PATH = "$goRoot\bin;$toolsBin;$env:PATH"
    }

    & $goExe @args
    exit $LASTEXITCODE
} finally {
    if ($null -eq $prevCgo) { Remove-Item Env:CGO_ENABLED -ErrorAction SilentlyContinue } else { $env:CGO_ENABLED = $prevCgo }
    $env:PATH = $prevPath
}
