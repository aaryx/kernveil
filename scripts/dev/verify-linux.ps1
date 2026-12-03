Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$goExe = Join-Path $repoRoot '.tools\go\bin\go.exe'
$binDir = Join-Path $repoRoot '.artifacts\linux-bin'

New-Item -ItemType Directory -Force -Path $binDir | Out-Null

$env:GOROOT = Join-Path $repoRoot '.tools\go'
$env:GOPATH = Join-Path $repoRoot '.gocache\gopath'
$env:GOMODCACHE = Join-Path $repoRoot '.gocache\gomod'
$env:GOCACHE = Join-Path $repoRoot '.gocache\gobuild'
$env:GOTOOLCHAIN = 'local'
$env:CGO_ENABLED = '0'
$env:GOOS = 'linux'
$env:GOARCH = 'amd64'

try {
    Write-Output '=== 1. Cross-compile Linux binaries and test suites ==='
    & $goExe build -o (Join-Path $binDir 'kernveil') ./cmd/kernveil
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & $goExe build -o (Join-Path $binDir 'confinedmcp') ./testdata/confinedmcp
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    foreach ($pair in @(
        @('sandbox.test', './internal/sandbox'),
        @('runtimeexec.test', './internal/runtimeexec'),
        @('installer.test', './internal/installer'),
        @('approval.test', './internal/approval'),
        @('audit.test', './internal/audit'),
        @('checkpoint.test', './internal/checkpoint'),
        @('evidence.test', './internal/evidence'),
        @('snapshot.test', './internal/snapshot'),
        @('recovery.test', './internal/recovery'),
        @('cli.test', './internal/cli'),
        @('integration.test', './tests/integration')
    )) {
        & $goExe test -c -o (Join-Path $binDir $pair[0]) $pair[1]
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    }
} finally {
    Remove-Item Env:GOOS, Env:GOARCH -ErrorAction SilentlyContinue
}

$wslRepo = '/mnt/host/' + $repoRoot.Substring(0, 1).ToLowerInvariant() + $repoRoot.Substring(2).Replace('\', '/')
$wslCmd = @(
    'set -e',
    "cd '$wslRepo'",
    "echo '=== 2. sandbox doctor ==='",
    './.artifacts/linux-bin/kernveil sandbox doctor --json',
    "echo '=== 3. sandbox.test ==='",
    'if ! ./.artifacts/linux-bin/sandbox.test -test.v -test.count=1 > /tmp/kv-sandbox.log 2>&1; then cat /tmp/kv-sandbox.log; exit 1; fi',
    'cat /tmp/kv-sandbox.log',
    "grep -q -- '--- PASS: TestLaunchEstablishesAttestedBoundary' /tmp/kv-sandbox.log",
    "grep -q -- '--- PASS: TestSeccompDeniesDocumentedSyscallInWorkload' /tmp/kv-sandbox.log",
    "grep -q -- '--- PASS: TestStartConfined_InteractiveStdioAndStderrBackpressure' /tmp/kv-sandbox.log",
    "grep -q -- '--- PASS: TestLinuxConfinedChildCannotReadKeyringOrApprovalCanaries' /tmp/kv-sandbox.log",
    "grep -q -- '--- PASS: TestLinuxCgroupV2AggregateLimitsAndFailClosed' /tmp/kv-sandbox.log",
    'rm -f /tmp/kv-sandbox.log',
    "echo '=== 3b. approval.test ==='",
    'if ! ./.artifacts/linux-bin/approval.test -test.v -test.count=1 > /tmp/kv-approval.log 2>&1; then cat /tmp/kv-approval.log; exit 1; fi',
    "grep -q -- '--- PASS: TestClaimSingleUseCrossProcessOnceOnly' /tmp/kv-approval.log",
    'rm -f /tmp/kv-approval.log',
    "echo '=== 3c. audit / checkpoint / evidence / snapshot / recovery on Linux ==='",
    'if ! ./.artifacts/linux-bin/audit.test -test.v -test.count=1 > /tmp/kv-audit.log 2>&1; then cat /tmp/kv-audit.log; exit 1; fi',
    "grep -q -- '--- PASS: TestOpenJournalCrossProcessWriterLock' /tmp/kv-audit.log",
    'rm -f /tmp/kv-audit.log',
    './.artifacts/linux-bin/checkpoint.test -test.count=1',
    './.artifacts/linux-bin/evidence.test -test.count=1',
    'if ! ./.artifacts/linux-bin/snapshot.test -test.v -test.count=1 > /tmp/kv-snap.log 2>&1; then cat /tmp/kv-snap.log; exit 1; fi',
    "grep -q -- '--- PASS: TestSnapshotLinuxFIFOSpecialNodesNeverHangOrCopy' /tmp/kv-snap.log",
    'rm -f /tmp/kv-snap.log',
    './.artifacts/linux-bin/recovery.test -test.short -test.count=1',
    "echo '=== 4. runtimeexec.test ==='",
    'if ! ./.artifacts/linux-bin/runtimeexec.test -test.v -test.count=1 > /tmp/kv-rtexec.log 2>&1; then cat /tmp/kv-rtexec.log; exit 1; fi',
    "grep -q -- '--- PASS: TestModeConfined_EndToEndOnLinux' /tmp/kv-rtexec.log",
    'rm -f /tmp/kv-rtexec.log',
    "echo '=== 5. installer.test ==='",
    'if ! ./.artifacts/linux-bin/installer.test -test.v -test.count=1 > /tmp/kv-inst.log 2>&1; then cat /tmp/kv-inst.log; exit 1; fi',
    "grep -q -- '--- PASS: TestMediator_RealConfinedRunnerOnLinux' /tmp/kv-inst.log",
    'rm -f /tmp/kv-inst.log',
    "echo '=== 6. cli.test ==='",
    './.artifacts/linux-bin/cli.test -test.count=1',
    "echo '=== 7. integration.test (confined MCP) ==='",
    "if ! KERNVEIL_CONFINEDMCP_BIN='$wslRepo/.artifacts/linux-bin/confinedmcp' ./.artifacts/linux-bin/integration.test -test.v -test.count=1 > /tmp/kv-int.log 2>&1; then cat /tmp/kv-int.log; exit 1; fi",
    "grep -q -- '--- PASS: TestConfinedMCPGateway_EndToEnd' /tmp/kv-int.log",
    'rm -f /tmp/kv-int.log',
    "echo 'ALL LINUX KERNEL GATES PASSED'"
) -join '; '

wsl -d docker-desktop -e sh -c $wslCmd
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
