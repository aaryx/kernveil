Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$demoDir = Join-Path ([IO.Path]::GetTempPath()) ('kernveil-demo-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
$binDir = Join-Path $demoDir 'bin'
New-Item -ItemType Directory -Force -Path $binDir | Out-Null

$goWrapper = Join-Path $repoRoot 'scripts\dev\go.ps1'
$kv = Join-Path $binDir 'kernveil.exe'
$mock = Join-Path $binDir 'mockmcp.exe'

try {
    Write-Output "=== KERNVEIL Offline Demo ($demoDir) ==="
    Push-Location $repoRoot
    & $goWrapper build -o $kv ./cmd/kernveil
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & $goWrapper build -o $mock ./testdata/mockmcp
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Output "`n--- 1. Platform & Doctor ---"
    & $kv version --json
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & $kv doctor --json
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Output "`n--- 2. Initialize & Validate Default-Deny Policy ---"
    $cfg = Join-Path $demoDir 'kernveil.json'
    & $kv init --output $cfg
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & $kv policy validate --config $cfg --json
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Output "`n--- 3. MCP Tool Discovery (non-executing) ---"
    & $kv tools list --config $cfg --json -- $mock
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Output "`n--- 4. Rooted Offline Sigstore Provenance Verification ---"
    $trStore = Join-Path $demoDir 'trustroots'
    $sums = Join-Path $repoRoot 'internal\provenance\testdata\v0.7.0-rc.1_SHA256SUMS'
    $bundle = Join-Path $repoRoot 'internal\provenance\testdata\v0.7.0-rc.1_SHA256SUMS.sigstore.json'
    $trJson = Join-Path $repoRoot 'internal\provenance\testdata\sigstore_public_good_trusted_root.json'
    $sha = (Get-FileHash -Algorithm SHA256 -Path $sums).Hash.ToLowerInvariant()

    & $kv provenance root init --store $trStore --root-id public-good-v1 --file $trJson --ttl-hours 720 --json
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & $kv provenance verify `
        --envelope $bundle `
        --digest "sha256:$sha" `
        --sigstore-root $trStore `
        --oidc-issuer https://token.actions.githubusercontent.com `
        --cert-san https://github.com/aaryx/kernveil/.github/workflows/release.yml@refs/tags/v0.7.0-rc.1 `
        --source-repo https://github.com/aaryx/kernveil `
        --require-github-hosted `
        --json
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Output "`nDEMO COMPLETED SUCCESSFULLY (offline)"
} finally {
    Pop-Location -ErrorAction SilentlyContinue
    Remove-Item -Recurse -Force -Path $demoDir -ErrorAction SilentlyContinue
}
