Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Mission 01 security-invariant mutation testing.
# Each mutation is applied to an ISOLATED temporary copy of the source tree, compiled,
# and then attacked with a targeted regression test. A mutation only counts as
# "detected" when it compiles successfully AND the targeted test fails.
# The real workspace is never modified.

$repoRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$goWrapper = Join-Path $PSScriptRoot 'go.ps1'
$gofmtExe = Join-Path $repoRoot '.tools\go\bin\gofmt.exe'

$mutations = @(
    @{
        Name   = 'M01-global-trust-requirement'
        Invariant = 'Configured global trust requirement cannot be bypassed.'
        File   = 'internal/policy/policy.go'
        Find   = 'if e.trustRequired && (act.TrustState == "" || act.TrustState == string(tooltrust.StateUnknown)) {'
        Replace = 'if false && e.trustRequired && (act.TrustState == "" || act.TrustState == string(tooltrust.StateUnknown)) {'
        Package = './internal/policy'
        Test   = 'TestGlobalTrustRequirement'
    },
    @{
        Name   = 'M02-rule-trust-binding'
        Invariant = 'A rule requiring trust cannot match an untrusted tool.'
        File   = 'internal/policy/policy.go'
        Find   = 'if act.TrustState != string(tooltrust.StateTrusted) {'
        Replace = 'if false {'
        Package = './internal/policy'
        Test   = 'TestTrustAndFingerprintBinding'
    },
    @{
        Name   = 'M03-schema-validation-gate'
        Invariant = 'Structured argument validation cannot be skipped before dispatch.'
        File   = 'internal/gateway/gateway.go'
        Find   = 'if g.cfg.SchemaValidationEnabled() && inCatalog && len(bytes.TrimSpace(entry.InputSchema)) > 0 {'
        Replace = 'if false && g.cfg.SchemaValidationEnabled() && inCatalog && len(bytes.TrimSpace(entry.InputSchema)) > 0 {'
        Package = './tests/integration'
        Test   = 'TestMission01_SchemaValidationBlocksInvalidArguments'
    },
    @{
        Name   = 'M04-mandatory-audit-fail-open'
        Invariant = 'Mandatory pre-dispatch audit failure must block dispatch.'
        File   = 'internal/gateway/gateway.go'
        Find   = 'return g.sendClientError(msg.ID, protocol.ErrCodeInternalError, "mandatory audit persistence failed; failing closed")'
        Replace = 'g.logDiag("audit failure ignored"); _ = 0'
        Package = './tests/integration'
        Test   = 'TestMission01_MandatoryAuditFailureBlocksDispatch'
    },
    @{
        Name   = 'M05-silent-trust-overwrite'
        Invariant = 'Silent replacement of an existing trust binding is refused.'
        File   = 'internal/tooltrust/tooltrust.go'
        Find   = 'if existing.State == StateTrusted && existing.Fingerprint != fp && !opts.Replace {'
        Replace = 'if false && existing.State == StateTrusted && existing.Fingerprint != fp && !opts.Replace {'
        Package = './internal/tooltrust'
        Test   = 'TestEnroll_RefusesSilentOverwriteAndInvalidFingerprint'
    },
    @{
        Name   = 'M06-exact-fingerprint-match'
        Invariant = 'Trust requires an exact fingerprint and profile match.'
        File   = 'internal/tooltrust/tooltrust.go'
        Find   = 'if r.Fingerprint == observedFingerprint && r.ProfileVersion == fingerprint.ProfileVersion {'
        Replace = 'if true {'
        Package = './internal/tooltrust'
        Test   = 'TestStateMachine_TrustedExactFingerprintOnly'
    },
    @{
        Name   = 'M07-duplicate-tool-rejection'
        Invariant = 'Duplicate tool definitions within a server are rejected.'
        File   = 'internal/catalog/catalog.go'
        Find   = 'if _, dup := seen[name]; dup {'
        Replace = 'if _, dup := seen[name]; false && dup {'
        Package = './internal/catalog'
        Test   = 'TestPublish_DuplicateNamesRejectedAndPriorSnapshotRetained'
    },
    @{
        Name   = 'M08-server-identity-binding'
        Invariant = 'Tool fingerprints are bound to the configured server identity.'
        File   = 'internal/fingerprint/fingerprint.go'
        Find   = '"server_id":             serverID,'
        Replace = '"server_id":             "constant-server-id",'
        Package = './internal/fingerprint'
        Test   = 'TestCompute_MaterialChangesDetected'
    }
)

$tempRoot = Join-Path ([IO.Path]::GetTempPath()) ("kernveil-mutation-" + [Guid]::NewGuid().ToString('N'))
$results = @()
$detected = 0
$applied = 0
$compiled = 0

try {
    New-Item -ItemType Directory -Path $tempRoot -Force | Out-Null
    foreach ($dir in @('internal', 'tests', 'cmd', 'testdata')) {
        Copy-Item -Recurse -Path (Join-Path $repoRoot $dir) -Destination (Join-Path $tempRoot $dir)
    }
    Copy-Item -Path (Join-Path $repoRoot 'go.mod') -Destination (Join-Path $tempRoot 'go.mod')
    Copy-Item -Path (Join-Path $repoRoot 'go.sum') -Destination (Join-Path $tempRoot 'go.sum')

    foreach ($m in $mutations) {
        $target = Join-Path $tempRoot $m.File
        # Restore pristine copy for each mutation from the real workspace.
        Copy-Item -Path (Join-Path $repoRoot $m.File) -Destination $target -Force

        $content = Get-Content -LiteralPath $target -Raw
        if (-not $content.Contains($m.Find)) {
            $results += [pscustomobject]@{ Mutation = $m.Name; Applied = $false; Compiled = $false; Detected = $false; Note = 'target string not found' }
            continue
        }
        $mutated = $content.Replace($m.Find, $m.Replace)
        Set-Content -LiteralPath $target -Value $mutated -NoNewline
        		$applied++


        & $gofmtExe -w $target | Out-Null
        Push-Location $tempRoot
        try {
            & $goWrapper build ./... 2>&1 | Out-Null
            $buildExit = $LASTEXITCODE
            if ($buildExit -ne 0) {
                $results += [pscustomobject]@{ Mutation = $m.Name; Applied = $true; Compiled = $false; Detected = $false; Note = 'mutation did not compile (not counted as detection)' }
                continue
            }
            $compiled++
            & $goWrapper test -count=1 -run $m.Test $m.Package 2>&1 | Out-Null
            $testExit = $LASTEXITCODE
            $isDetected = ($testExit -ne 0)
            if ($isDetected) { $detected++ }
            $results += [pscustomobject]@{ Mutation = $m.Name; Applied = $true; Compiled = $true; Detected = $isDetected; Note = $m.Invariant }
        } finally {
            Pop-Location
        }
    }
} finally {
    Remove-Item -Recurse -Force -LiteralPath $tempRoot -ErrorAction SilentlyContinue
}

Write-Output "MISSION01 MUTATION SUMMARY: applied=$applied compiled=$compiled detected=$detected total=$($mutations.Count)"
$results | Format-Table -AutoSize | Out-String -Width 200 | Write-Output

if ($detected -ne $mutations.Count) {
    Write-Error "Undetected security mutations: $($mutations.Count - $detected)"
    exit 1
}
exit 0
