Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

param(
    [string]$Version = 'v0.7.0-rc.1',
    [string]$OutDir = '.artifacts/release',
    [string]$Channel = '',
    [string]$BuildStatus = '',
    [int64]$Epoch = -1,
    [string]$Manifest = ''
)

$repoRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$goExe = Join-Path $repoRoot '.tools\go\bin\go.exe'
if (-not (Test-Path -LiteralPath $goExe)) {
    $goExe = 'go'
}

Push-Location $repoRoot
try {
    $argsList = @(
        'run', './cmd/kernveil-release',
        '-repo', $repoRoot,
        '-out', $OutDir,
        '-go', $goExe,
        '-version', $Version
    )
    if (-not [string]::IsNullOrWhiteSpace($Channel)) { $argsList += @('-channel', $Channel) }
    if (-not [string]::IsNullOrWhiteSpace($BuildStatus)) { $argsList += @('-status', $BuildStatus) }
    if ($Epoch -ge 0) { $argsList += @('-epoch', "$Epoch") }
    if (-not [string]::IsNullOrWhiteSpace($Manifest)) { $argsList += @('-manifest', $Manifest) }

    & $goExe @argsList
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally {
    Pop-Location
}
