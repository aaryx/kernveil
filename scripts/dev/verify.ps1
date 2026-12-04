Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$goWrapper = Join-Path $PSScriptRoot 'go.ps1'

Push-Location $repoRoot
try {
    Write-Output '=== 1. Formatting Check (gofmt -l cmd internal testdata tests) ==='
    $gofmtExe = Join-Path $repoRoot '.tools\go\bin\gofmt.exe'
    $unformatted = & $gofmtExe -l cmd internal testdata tests
    if ($unformatted) {
        Write-Error ("Unformatted files:`n" + ($unformatted -join "`n"))
    }
    Write-Output 'gofmt clean'

    Write-Output '=== 2. Build & Vet ==='
    & $goWrapper build ./...
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & $goWrapper vet ./...
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Output '=== 3. Cross-Platform Builds ==='
    foreach ($p in @(@('linux','amd64'), @('darwin','amd64'), @('windows','amd64'))) {
        $env:GOOS = $p[0]
        $env:GOARCH = $p[1]
        & $goWrapper build ./...
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        Write-Output "Built $($p[0])/$($p[1])"
    }
    Remove-Item Env:GOOS, Env:GOARCH -ErrorAction SilentlyContinue

    Write-Output '=== 4. Full Test Suite with Race Detector ==='
    & $goWrapper test -count=1 -race -timeout=180s ./...
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Output '=== 5. Statement Coverage Profile ==='
    $covPkg = './cmd/kernveil,./internal/approval,./internal/artifact,./internal/audit,./internal/authorization,./internal/buildinfo,./internal/cache,./internal/capability,./internal/capabilitytoken,./internal/catalog,./internal/checkpoint,./internal/cli,./internal/config,./internal/depgraph,./internal/evidence,./internal/execution,./internal/fingerprint,./internal/gateway,./internal/identity,./internal/incident,./internal/installer,./internal/installplan,./internal/keyring,./internal/netguard,./internal/pkgid,./internal/policy,./internal/protocol,./internal/provenance,./internal/recovery,./internal/registry,./internal/release,./internal/runtimeexec,./internal/safefs,./internal/sandbox,./internal/sbom,./internal/schema,./internal/snapshot,./internal/supplychain,./internal/supplypolicy,./internal/tooltrust,./internal/typosquat,./internal/vuln'
    & $goWrapper test -count=1 -timeout=180s "-coverpkg=$covPkg" '-coverprofile=coverage.out' ./...
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & $goWrapper tool cover '-func=coverage.out' | Select-Object -Last 1

    $govulnExe = Join-Path $repoRoot '.tools\bin\govulncheck.exe'
    if (Test-Path -LiteralPath $govulnExe) {
        Write-Output '=== 6. Vulnerability Check (govulncheck) ==='
        $env:GOROOT = Join-Path $repoRoot '.tools\go'
        $env:PATH = "$(Join-Path $repoRoot '.tools\go\bin');$env:PATH"
        & $govulnExe -C $repoRoot ./...
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    } else {
        Write-Output '=== 6. Vulnerability Check: SKIPPED (.tools/bin/govulncheck.exe not installed) ==='
    }

    Write-Output '=== 7. Workspace Skill Integrity ==='
    powershell -NoProfile -File (Join-Path $repoRoot 'scripts\skills\verify.ps1')
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Output 'ALL VERIFY GATES PASSED'
} finally {
    Remove-Item Env:GOOS, Env:GOARCH -ErrorAction SilentlyContinue
    Pop-Location
}
