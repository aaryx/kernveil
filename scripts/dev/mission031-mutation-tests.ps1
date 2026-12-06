Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Mission 03.1 Security Invariant Mutation Runner (Portable + WSL2 Linux).
$repoRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$goExe = Join-Path $repoRoot '.tools\go\bin\go.exe'
$binDir = Join-Path $repoRoot '.artifacts\linux-bin'
New-Item -ItemType Directory -Force -Path $binDir | Out-Null

$tmpBase = Join-Path ([IO.Path]::GetTempPath()) ("kv-mut031-" + [Guid]::NewGuid().ToString('N'))
$work = Join-Path $tmpBase 'repo'
New-Item -ItemType Directory -Force -Path $work | Out-Null

$mutations = @(
    @{
        Id      = 'M031-01'
        File    = 'internal/sandbox/handshake_linux.go'
        Pkg     = './internal/sandbox'
        Test    = 'TestAttestation_RejectsMismatchMissingAndCorruptEvidence'
        Linux   = $true
        Find    = "`tif ev.SessionID == `"`" || ev.SessionID != spec.SessionID {`n`t`treturn fmt.Errorf(`"boundary evidence session id mismatch (got %q want %q)`", ev.SessionID, spec.SessionID)`n`t}"
        Replace = "`t_, _ = ev.SessionID, spec.SessionID"
    },
    @{
        Id      = 'M031-02'
        File    = 'internal/sandbox/handshake_linux.go'
        Pkg     = './internal/sandbox'
        Test    = 'TestVerifyStatusFieldsRejectRetainedPrivileges'
        Linux   = $true
        Find    = "`tif got := fields[`"CapEff`"]; got != `"0000000000000000`" {`n`t`treturn fmt.Errorf(`"supervisor observed CapEff=%q for workload`", got)`n`t}"
        Replace = "`t_ = fields[`"CapEff`"]"
    },
    @{
        Id      = 'M031-03'
        File    = 'internal/sandbox/hostcontext.go'
        Pkg     = './internal/sandbox'
        Test    = 'TestValidateHostContext_ManualAndGeneratedProfiles'
        Linux   = $false
        Find    = "`tif home != `"`" && home != `"/`" && home != `".`" {"
        Replace = "`tif false && home != `"`" {"
    },
    @{
        Id      = 'M031-04'
        File    = 'internal/sandbox/profile.go'
        Pkg     = './internal/sandbox'
        Test    = 'TestProfileStructuralHardening_SegmentsAndProtectedPaths'
        Linux   = $false
        Find    = "`tfor _, seg := range strings.Split(cleaned, `"/`") {`n`t`tif seg == `"`" {`n`t`t`tcontinue`n`t`t}`n`t`tif _, bad := credentialRootNames[seg]; bad {`n`t`t`treturn true`n`t`t}`n`t}"
        Replace = "`tif i := strings.LastIndexByte(cleaned, '/'); i >= 0 { cleaned = cleaned[i+1:] }; if _, bad := credentialRootNames[cleaned]; bad { return true }"
    },
    @{
        Id      = 'M031-05'
        File    = 'internal/installer/installer.go'
        Pkg     = './internal/installer'
        Test    = 'TestMediator_ConfinedSandboxPreflightAndEnforcement'
        Linux   = $false
        Find    = "`t`tif _, err := sandbox.Prepare(sandbox.Request{"
        Replace = "`t`tif false { _, _ = sandbox.Prepare(sandbox.Request{"
        Find2   = "`t`t}); err != nil {`n`t`t`treturn m.deny(out, CodeDeniedConfinement, `"confinement preflight failed: `"+err.Error())`n`t`t}"
        Replace2 = "`t`t}) }"
    },
    @{
        Id      = 'M031-06'
        File    = 'internal/cli/cli.go'
        Pkg     = './internal/cli'
        Test    = 'TestCLI_SandboxSubcommandsAndFailClosedProxyInstall'
        Linux   = $false
        Find    = "`tif *profilePath != `"`" {`n`t`tif err := sandbox.CheckSupported(); err != nil {"
        Replace = "`tif false && *profilePath != `"`" {`n`t`tif err := sandbox.CheckSupported(); err != nil {"
    }
)

$env:GOROOT = Join-Path $repoRoot '.tools\go'
$env:GOPATH = Join-Path $repoRoot '.gocache\gopath'
$env:GOMODCACHE = Join-Path $repoRoot '.gocache\pkg\mod'
$env:GOCACHE = Join-Path $repoRoot '.gocache\build'
$env:GOTOOLCHAIN = 'local'
$env:CGO_ENABLED = '0'

try {
    Copy-Item (Join-Path $repoRoot 'go.mod') (Join-Path $work 'go.mod')
    Copy-Item (Join-Path $repoRoot 'go.sum') (Join-Path $work 'go.sum')
    foreach ($dir in @('cmd','internal','testdata','tests')) {
        Copy-Item -Recurse (Join-Path $repoRoot $dir) (Join-Path $work $dir)
    }

    $failed = 0
    Push-Location $work
    try {
        foreach ($m in $mutations) {
            $fpath = Join-Path $work $m.File
            $orig = [IO.File]::ReadAllText($fpath)
            $norm = $orig.Replace("`r`n", "`n")
            if (-not $norm.Contains($m.Find)) {
                throw "Target snippet not found for $($m.Id)"
            }
            $mut = $norm.Replace($m.Find, $m.Replace)
            if ($m.ContainsKey('Find2')) {
                if (-not $mut.Contains($m.Find2)) { throw "Find2 snippet not found for $($m.Id)" }
                $mut = $mut.Replace($m.Find2, $m.Replace2)
            }
            [IO.File]::WriteAllText($fpath, $mut)
            try {
                if ($m.Linux) {
                    $env:GOOS = 'linux'; $env:GOARCH = 'amd64'
                    $outBin = Join-Path $binDir ("mut-$($m.Id).test")
                    & $goExe test -c -o $outBin $m.Pkg | Out-Null
                    Remove-Item Env:GOOS, Env:GOARCH -ErrorAction SilentlyContinue
                    if ($LASTEXITCODE -ne 0) { throw "Mutation $($m.Id) failed to compile" }
                    $wslBin = '/mnt/host/' + $outBin.Substring(0, 1).ToLowerInvariant() + $outBin.Substring(2).Replace('\', '/')
                    $out = wsl -d docker-desktop -e $wslBin "-test.run=$($m.Test)" '-test.count=1' 2>&1
                    $code = $LASTEXITCODE
                    Remove-Item $outBin -ErrorAction SilentlyContinue
                } else {
                    Remove-Item Env:GOOS, Env:GOARCH -ErrorAction SilentlyContinue
                    $out = & $goExe test '-count=1' '-run' $m.Test $m.Pkg 2>&1
                    $code = $LASTEXITCODE
                }
                if ($code -ne 0) {
                    Write-Output "$($m.Id) : KILLED ($($m.Test))"
                } else {
                    Write-Output "$($m.Id) : SURVIVED!"
                    $failed++
                }
            } finally {
                [IO.File]::WriteAllText($fpath, $orig)
            }
        }
    } finally {
        Pop-Location
    }
    if ($failed -gt 0) { exit 1 }
} finally {
    Remove-Item Env:GOOS, Env:GOARCH -ErrorAction SilentlyContinue
    Remove-Item -Recurse -Force $tmpBase -ErrorAction SilentlyContinue
}
