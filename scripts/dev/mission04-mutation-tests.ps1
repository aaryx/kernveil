Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$goBat = Join-Path $repoRoot "scripts\dev\go.ps1"

function New-IsolatedCopy {
    param([string]$Root)
    $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("kv-mut04-" + [guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $tmp | Out-Null
    Copy-Item (Join-Path $Root "go.mod") $tmp -Force
    Copy-Item (Join-Path $Root "go.sum") $tmp -Force
    Copy-Item (Join-Path $Root "cmd") (Join-Path $tmp "cmd") -Recurse -Force
    Copy-Item (Join-Path $Root "internal") (Join-Path $tmp "internal") -Recurse -Force
    Copy-Item (Join-Path $Root "testdata") (Join-Path $tmp "testdata") -Recurse -Force
    return $tmp
}

$mutants = @(
    @{
        Name    = "M1_policy_require_approval_overrides_deny"
        File    = "internal\policy\policy.go"
        Find    = 'if len(denyIDs) > 0 {'
        Replace = 'if false && len(denyIDs) > 0 {'
        Pkg     = "./internal/policy"
    },
    @{
        Name    = "M2_policy_require_approval_allows_execution"
        File    = "internal\policy\policy.go"
        Find    = 'if configuredEffect == config.ActionRequireApproval {' + "`n" + "`t`t" + 'd.EffectiveEffect = config.ActionRequireApproval' + "`n" + "`t`t" + 'd.RequiresApproval = true'
        Replace = 'if configuredEffect == config.ActionRequireApproval {' + "`n" + "`t`t" + 'd.Allowed = true' + "`n" + "`t`t" + 'd.EffectiveEffect = config.ActionRequireApproval' + "`n" + "`t`t" + 'd.RequiresApproval = true'
        Pkg     = "./internal/policy"
    },
    @{
        Name    = "M3_capability_skip_action_digest_compare"
        File    = "internal\capabilitytoken\capabilitytoken.go"
        Find    = 'subtle.ConstantTimeCompare([]byte(tok.ActionDigest), []byte(wantActionDigest)) != 1'
        Replace = 'subtle.ConstantTimeCompare([]byte(tok.ActionDigest), []byte(wantActionDigest)) < -1'
        Pkg     = "./internal/capabilitytoken"
    },
    @{
        Name    = "M4_capability_allow_cross_domain_reuse"
        File    = "internal\capabilitytoken\capabilitytoken.go"
        Find    = 'if expect.Domain != "" && tok.Domain != expect.Domain {'
        Replace = 'if false && expect.Domain != "" && tok.Domain != expect.Domain {'
        Pkg     = "./internal/capabilitytoken"
    },
    @{
        Name    = "M5_capability_skip_expiry_check"
        File    = "internal\capabilitytoken\capabilitytoken.go"
        Find    = 'if !nowUTC.Before(exp) {'
        Replace = 'if false && !nowUTC.Before(exp) {'
        Pkg     = "./internal/capabilitytoken"
    },
    @{
        Name    = "M6_approval_allow_self_approval"
        File    = "internal\approval\approval.go"
        Find    = 'if rec.Principal == approver {'
        Replace = 'if false && rec.Principal == approver {'
        Pkg     = "./internal/approval"
    },
    @{
        Name    = "M7_approval_disable_atomic_o_excl_claim"
        File    = "internal\safefs\safefs.go"
        Find    = 'os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)'
        Replace = 'os.OpenFile(path, os.O_CREATE|os.O_WRONLY, perm)'
        Pkg     = "./internal/approval"
    },
    @{
        Name    = "M8_approval_disable_clock_rollback_guard"
        File    = "internal\approval\approval.go"
        Find    = 'if nowUTC.Add(5 * time.Second).Before(prev) {'
        Replace = 'if false && nowUTC.Add(5 * time.Second).Before(prev) {'
        Pkg     = "./internal/approval"
    },
    @{
        Name    = "M9_authz_ignore_pre_dispatch_audit_failure"
        File    = "internal\authorization\authorization.go"
        Find    = 'if auditErr != nil {' + "`n" + "`t`t" + '_, _ = s.Approvals.RecordOutcome(receipt, approval.StatusOutcomeUnknown'
        Replace = 'if false && auditErr != nil {' + "`n" + "`t`t" + '_, _ = s.Approvals.RecordOutcome(receipt, approval.StatusOutcomeUnknown'
        Pkg     = "./internal/authorization"
    },
    @{
        Name    = "M10_sandbox_allow_reading_identity_approval_stores"
        File    = "internal\sandbox\hostcontext.go"
        Find    = 'for _, single := range []string{h.AuditDir, h.StateDir, h.IdentityDir, h.ApprovalDir, h.SnapshotDir, h.RecoveryDir, h.TrustRootDir} {' + "`n" + "`t`t" + 'if single != "" {' + "`n" + "`t`t`t" + 'readProtected = append(readProtected, single)'
        Replace = 'for _, single := range []string{h.AuditDir, h.StateDir} {' + "`n" + "`t`t" + 'if single != "" {' + "`n" + "`t`t`t" + 'readProtected = append(readProtected, single)'
        Pkg     = "./internal/sandbox"
    }
)

$killed = 0
$survived = 0
$tmpDir = New-IsolatedCopy -Root $repoRoot
try {
    foreach ($m in $mutants) {
        $targetPath = Join-Path $tmpDir $m.File
        $orig = Get-Content -Path $targetPath -Raw
        $normOrig = $orig -replace "`r`n", "`n"
        if ($normOrig.IndexOf($m.Find) -lt 0) {
            throw "Mutant $($m.Name): target pattern not found in $($m.File)"
        }
        $mutated = $normOrig.Replace($m.Find, $m.Replace)
        Set-Content -Path $targetPath -Value $mutated -NoNewline
        try {
            Push-Location $tmpDir
            $oldEA = $ErrorActionPreference
            $ErrorActionPreference = "Continue"
            $null = powershell -NoProfile -File $goBat test -count=1 -timeout 60s $m.Pkg 2>&1
            $code = $LASTEXITCODE
            $ErrorActionPreference = $oldEA
        } finally {
            Pop-Location
            Set-Content -Path $targetPath -Value $orig -NoNewline
        }
        if ($code -ne 0) {
            $killed++
            Write-Output "[KILLED]   $($m.Name) -> $($m.Pkg)"
        } else {
            $survived++
            Write-Output "[SURVIVED] $($m.Name) -> $($m.Pkg)"
        }
    }
} finally {
    Remove-Item -Path $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Output ("Mission 04 mutation summary: killed={0}/{1} survived={2}" -f $killed, $mutants.Count, $survived)
if ($survived -gt 0 -or $killed -ne $mutants.Count) {
    exit 1
}
exit 0
