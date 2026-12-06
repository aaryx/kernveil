Set-StrictMode -Version Latest
# Native build/test stderr is expected for compiling and failing mutations; exit codes
# are checked explicitly instead of letting PowerShell turn stderr into a termination.
$ErrorActionPreference = 'Continue'

# Mission 02 supply-chain security-invariant mutation testing.
# Each mutation is applied to an ISOLATED temporary copy of the source tree, formatted,
# compiled, and then attacked with a targeted regression test. A mutation only counts as
# detected when it compiles successfully AND the targeted test fails.
# The real workspace is never modified.

$repoRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$goWrapper = Join-Path $PSScriptRoot 'go.ps1'
$gofmtExe = Join-Path $repoRoot '.tools\go\bin\gofmt.exe'

$mutations = @(
    @{
        Name      = 'M02-01-artifact-digest-requirement'
        Invariant = 'Required artifact digest verification cannot be bypassed.'
        File      = 'internal/supplypolicy/supplypolicy.go'
        Find      = 'case verifiedArtifacts == 0:'
        Replace   = 'case verifiedArtifacts < 0:'
        Package   = './internal/supplypolicy'
        Test      = 'TestArtifactDigestAndProvenanceRequirements'
    },
    @{
        Name      = 'M02-02-deny-precedence'
        Invariant = 'An explicit package denial cannot be overridden.'
        File      = 'internal/supplypolicy/supplypolicy.go'
        Find      = 'if _, denied := e.deny[key]; denied || containsNormalized(e.deny, id.CanonicalName) {'
        Replace   = 'if false && (func() bool { _, d := e.deny[key]; return d || containsNormalized(e.deny, id.CanonicalName) })() {'
        Package   = './internal/supplypolicy'
        Test      = 'TestDenyPrecedenceAndAllowlistCannotBypass'
    },
    @{
        Name      = 'M02-03-metadata-unavailable-allow'
        Invariant = 'Missing registry metadata cannot become an allow decision.'
        File      = 'internal/supplypolicy/supplypolicy.go'
        Find      = 'if !c.MetadataPresent {'
        Replace   = 'if false {'
        Package   = './internal/supplypolicy'
        Test      = 'TestMetadataFreshnessAndAvailability'
    },
    @{
        Name      = 'M02-04-required-provenance-bypass'
        Invariant = 'Required provenance cannot be skipped when verification is unavailable.'
        File      = 'internal/supplypolicy/supplypolicy.go'
        Find      = 'if e.policy.RequireProvenance {'
        Replace   = 'if false && e.policy.RequireProvenance {'
        Package   = './internal/supplypolicy'
        Test      = 'TestArtifactDigestAndProvenanceRequirements'
    },
    @{
        Name      = 'M02-05-plan-expiry'
        Invariant = 'An expired installation plan cannot authorize installation.'
        File      = 'internal/installplan/installplan.go'
        Find      = 'if !now.UTC().Before(expires) {'
        Replace   = 'if false && !now.UTC().Before(expires) {'
        Package   = './internal/installplan'
        Test      = 'TestPlanExpiryAndPolicyBinding'
    },
    @{
        Name      = 'M02-06-plan-digest-binding'
        Invariant = 'A modified installation plan cannot authorize installation.'
        File      = 'internal/installplan/installplan.go'
        Find      = 'return ErrPlanModified'
        Replace   = 'return nil'
        Package   = './internal/installplan'
        Test      = 'TestPlanRoundTripAndIntegrity'
    },
    @{
        Name      = 'M02-07-install-input-binding'
        Invariant = 'Installer input bytes must match the bytes the plan authorized.'
        File      = 'internal/installer/installer.go'
        Find      = 'if installplan.InputDigest(inputBytes) != plan.InstallInputDigest {'
        Replace   = 'if false && installplan.InputDigest(inputBytes) != plan.InstallInputDigest {'
        Package   = './internal/installer'
        Test      = 'TestMediatorRejectsChangedInstallInput'
    },
    @{
        Name      = 'M02-08-installer-confirmation'
        Invariant = 'A denied installation must not invoke the installer.'
        File      = 'internal/installer/installer.go'
        Find      = 'if !req.Confirm {'
        Replace   = 'if false {'
        Package   = './internal/installer'
        Test      = 'TestMediatorDeniesWithoutConfirmationAndDoesNotDispatch'
    },
    @{
        Name      = 'M02-09-dependency-source-restriction'
        Invariant = 'Unapproved dependency sources fail closed.'
        File      = 'internal/supplypolicy/supplypolicy.go'
        Find      = 'if _, ok := e.sources[strings.ToLower(s)]; !ok {'
        Replace   = 'if _, ok := e.sources[strings.ToLower(s)]; false && !ok {'
        Package   = './internal/supplypolicy'
        Test      = 'TestDependencyGraphPolicies'
    },
    @{
        Name      = 'M02-10-verified-artifact-availability'
        Invariant = 'A verified artifact that disappeared or changed cannot be installed.'
        File      = 'internal/installer/installer.go'
        Find      = 'if _, err := m.Store.Verify(d); err != nil {'
        Replace   = 'if _, err := m.Store.Verify(d); false && err != nil {'
        Package   = './internal/installer'
        Test      = 'TestMediatorRequiresAuditAndVerifiedArtifacts'
    }
)

$tempRoot = Join-Path ([IO.Path]::GetTempPath()) ("kernveil-m02-mutation-" + [Guid]::NewGuid().ToString('N'))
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
            if ($LASTEXITCODE -ne 0) {
                $results += [pscustomobject]@{ Mutation = $m.Name; Applied = $true; Compiled = $false; Detected = $false; Note = 'mutation did not compile (not counted as detection)' }
                continue
            }
            $compiled++
            & $goWrapper test -count=1 -run $m.Test $m.Package 2>&1 | Out-Null
            $isDetected = ($LASTEXITCODE -ne 0)
            if ($isDetected) { $detected++ }
            $results += [pscustomobject]@{ Mutation = $m.Name; Applied = $true; Compiled = $true; Detected = $isDetected; Note = $m.Invariant }
        } finally {
            Pop-Location
        }
    }
} finally {
    Remove-Item -Recurse -Force -LiteralPath $tempRoot -ErrorAction SilentlyContinue
}

Write-Output "MISSION02 MUTATION SUMMARY: applied=$applied compiled=$compiled detected=$detected total=$($mutations.Count)"
$results | Format-Table -AutoSize | Out-String -Width 220 | Write-Output

if ($detected -ne $mutations.Count) {
    Write-Error "Undetected security mutations: $($mutations.Count - $detected)"
    exit 1
}
exit 0
