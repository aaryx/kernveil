Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$goBat = Join-Path $repoRoot "scripts\dev\go.ps1"

function New-IsolatedCopy {
    param([string]$Root)
    $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("kv-mut05-" + [guid]::NewGuid().ToString("N"))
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
        Name    = "M05_1_audit_skip_writer_lock"
        File    = "internal\audit\audit.go"
        Find    = 'if errors.Is(err, safefs.ErrLocked) {'
        Replace = 'if false && errors.Is(err, safefs.ErrLocked) {'
        Pkg     = "./internal/audit"
    },
    @{
        Name    = "M05_2_keyring_skip_purpose_check"
        File    = "internal\keyring\keyring.go"
        Find    = 'if !purposeMatches(k.Purpose, expectedPurpose) {'
        Replace = 'if false && !purposeMatches(k.Purpose, expectedPurpose) {'
        Pkg     = "./internal/keyring"
    },
    @{
        Name    = "M05_3_checkpoint_ignore_history_divergence"
        File    = "internal\checkpoint\checkpoint.go"
        Find    = 'if recs[targetIdx].RecordHash != cp.HeadHash {'
        Replace = 'if false && recs[targetIdx].RecordHash != cp.HeadHash {'
        Pkg     = "./internal/checkpoint"
    },
    @{
        Name    = "M05_4_checkpoint_ignore_ledger_mismatch"
        File    = "internal\checkpoint\checkpoint.go"
        Find    = 'if journalLedger != "" && journalLedger != cp.LedgerID {'
        Replace = 'if false && journalLedger != "" && journalLedger != cp.LedgerID {'
        Pkg     = "./internal/checkpoint"
    },
    @{
        Name    = "M05_5_evidence_ignore_sha256_mismatch"
        File    = "internal\evidence\evidence.go"
        Find    = 'if gotHex != entry.SHA256 {'
        Replace = 'if false && gotHex != entry.SHA256 {'
        Pkg     = "./internal/evidence"
    },
    @{
        Name    = "M05_6_snapshot_allow_home_dir"
        File    = "internal\snapshot\snapshot.go"
        Find    = 'if sameNormPath(abs, filepath.Clean(home)) {'
        Replace = 'if false && sameNormPath(abs, filepath.Clean(home)) {'
        Pkg     = "./internal/snapshot"
    },
    @{
        Name    = "M05_7_snapshot_skip_symlink_check"
        File    = "internal\snapshot\snapshot.go"
        Find    = 'return mode&(fs.ModeSymlink|fs.ModeNamedPipe|fs.ModeSocket|fs.ModeDevice|fs.ModeCharDevice|fs.ModeIrregular) != 0'
        Replace = 'return false'
        Pkg     = "./internal/snapshot"
    },
    @{
        Name    = "M05_8_recovery_bypass_approval"
        File    = "internal\recovery\recovery.go"
        Find    = 'if err != nil || !dec.Authorized {'
        Replace = 'if false && (err != nil || !dec.Authorized) {'
        Pkg     = "./internal/recovery"
    },
    @{
        Name    = "M05_9_recovery_overwrite_conflicts"
        File    = "internal\recovery\recovery.go"
        Find    = 'if len(prev.Conflicts) > 0 {'
        Replace = 'if false && len(prev.Conflicts) > 0 {'
        Pkg     = "./internal/recovery"
    },
    @{
        Name    = "M05_10_recovery_skip_expiry_check"
        File    = "internal\recovery\recovery.go"
        Find    = 'if !nowUTC.Before(exp) {'
        Replace = 'if false && !nowUTC.Before(exp) {'
        Pkg     = "./internal/recovery"
    },
    @{
        Name    = "M05_11_approval_ignore_missing_clock_floor_scan"
        File    = "internal\approval\approval.go"
        Find    = 'if !maxSeen.IsZero() && nowUTC.Add(5*time.Second).Before(maxSeen) {'
        Replace = 'if false && !maxSeen.IsZero() && nowUTC.Add(5*time.Second).Before(maxSeen) {'
        Pkg     = "./internal/approval"
    }
)

$killed = 0
$total = $mutants.Count

foreach ($m in $mutants) {
    $iso = New-IsolatedCopy -Root $repoRoot
    try {
        $target = Join-Path $iso $m.File
        $orig = Get-Content -Raw -Encoding UTF8 $target
        if (-not $orig.Contains($m.Find)) {
            throw "Mutant $($m.Name) pattern not found in $($m.File)"
        }
        $mutated = $orig.Replace($m.Find, $m.Replace)
        Set-Content -Path $target -Value $mutated -Encoding UTF8 -NoNewline

        Push-Location $iso
        try {
            & $goBat test -count=1 $m.Pkg *> $null
            $exitCode = $LASTEXITCODE
        } finally {
            Pop-Location
        }
        if ($exitCode -eq 0) {
            throw "SURVIVED MUTANT: $($m.Name) passed tests when $($m.Find) was weakened!"
        }
        Write-Host "[KILLED] $($m.Name)"
        $killed++
    } finally {
        if (Test-Path $iso) { Remove-Item -Path $iso -Recurse -Force -ErrorAction SilentlyContinue }
    }
}

Write-Host "Mission 05 mutation kill ratio: $killed/$total (100%)"
if ($killed -ne $total) { exit 1 }
