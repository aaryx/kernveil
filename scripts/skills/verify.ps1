param([string]$Workspace = (Join-Path $PSScriptRoot '../..'))
. (Join-Path $PSScriptRoot 'common.ps1')

try {
    Assert-NoLink $Workspace
    $base = [IO.Path]::GetFullPath((Get-Item -LiteralPath $Workspace -Force).FullName).TrimEnd('\','/')
    $lockPath = Join-Path $base 'skills.lock.json'
    Assert-NoLink $lockPath

    $rawJson = Get-Content -LiteralPath $lockPath -Raw -Encoding UTF8
    if ([string]::IsNullOrWhiteSpace($rawJson)) { throw 'Empty manifest' }
    try {
        $lock = $rawJson | ConvertFrom-Json
    } catch {
        throw "Malformed JSON in skills.lock.json: $($_.Exception.Message)"
    }

    if ($null -eq $lock -or $null -eq $lock.PSObject.Properties['schema_version']) {
        throw 'Missing schema_version in manifest'
    }
    $sv = $lock.schema_version
    if (($sv -isnot [int] -and $sv -isnot [long]) -or $sv -ne 1) {
        throw "Unsupported manifest schema_version: $sv"
    }
    if ($null -eq $lock.PSObject.Properties['skills'] -or @($lock.skills).Count -eq 0) {
        throw 'Invalid or empty skills list in manifest'
    }

    $allowedReviewStatuses = @('statically-reviewed', 'behaviorally-verified')
    $names = @{}
    $expected = @{}
    $contentHashes = @{}
    $count = 0

    foreach ($skill in @($lock.skills)) {
        if ($null -eq $skill -or $null -eq $skill.PSObject.Properties['skill_identifier']) {
            throw 'Invalid manifest entry: missing skill_identifier'
        }
        $id = [string]$skill.skill_identifier
        if ($id -cnotmatch '^[a-z0-9]+(-[a-z0-9]+)*$' -or $id.Length -gt 64 -or $names.ContainsKey($id.ToLowerInvariant())) {
            throw "Invalid or duplicate identifier: $id"
        }
        $names[$id.ToLowerInvariant()] = $true

        $actPath = [string]$skill.local_activation_path
        if ($actPath -cne ".agents/skills/$id") {
            throw "Unsafe activation path: $id ($actPath)"
        }

        $srcType = [string]$skill.source_type
        if ($srcType -notin @('existing-centralized-local','newly-downloaded-external','original-kernveil')) {
            throw "Unknown source type: $id ($srcType)"
        }

        if ($srcType -ne 'original-kernveil') {
            $sha = [string]$skill.source_commit_sha
            if ($sha -cnotmatch '^[a-f0-9]{40}$') {
                throw "Unpinned external source: $id"
            }
            $lic = [string]$skill.license
            if ([string]::IsNullOrWhiteSpace($lic) -or $lic -match '^(?i)(unknown|none|noassertion|unverified)$') {
                throw "Missing or unresolved external license metadata: $id"
            }
        }

        $revStatus = [string]$skill.review_status
        if ($revStatus -notin $allowedReviewStatuses) {
            throw "Unreviewed or invalid review_status for skill: $id ($revStatus)"
        }

        $dir = [IO.Path]::GetFullPath((Join-Path $base $actPath)).TrimEnd('\','/')
        $skillsRootAbs = [IO.Path]::GetFullPath((Join-Path $base '.agents/skills')).TrimEnd('\','/')
        if (-not $dir.StartsWith($skillsRootAbs + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
            throw "Activation directory escapes .agents/skills: $id"
        }
        Assert-NoLink $dir

        if ($null -eq $skill.PSObject.Properties['files'] -or $null -eq $skill.files) {
            throw "Missing files map: $id"
        }
        $props = @($skill.files.PSObject.Properties)
        if ($props.Count -eq 0 -or 'SKILL.md' -notin $props.Name) {
            throw "Missing definition hash: $id"
        }

        $fileKeysInSkill = @{}
        foreach ($file in $props) {
            $relative = [string]$file.Name
            $expectedHash = [string]$file.Value
            if (-not (Test-SafeRelativePosixPath $relative) -or $expectedHash -cnotmatch '^[a-f0-9]{64}$') {
                throw "Unsafe file entry or invalid hash: $id / $relative"
            }
            if ($fileKeysInSkill.ContainsKey($relative.ToLowerInvariant())) {
                throw "Case-colliding file entry in manifest: $id / $relative"
            }
            $fileKeysInSkill[$relative.ToLowerInvariant()] = $true

            $osRel = $relative -replace '/', [IO.Path]::DirectorySeparatorChar
            $path = [IO.Path]::GetFullPath((Join-Path $dir $osRel))
            if (-not $path.StartsWith($dir + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
                throw "Escaped path: $id / $relative"
            }
            Assert-NoLink $path
            if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
                throw "Missing file: $path"
            }
            $absolute = (Get-Item -LiteralPath $path -Force).FullName
            if (-not $absolute.StartsWith($dir + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
                throw "Resolved path escaped skill directory: $path"
            }
            $normAbs = $absolute.ToLowerInvariant()
            if ($expected.ContainsKey($normAbs)) {
                throw "Duplicate file entry: $path"
            }
            $expected[$normAbs] = $true

            $actual = (Get-FileHash -LiteralPath $absolute -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($actual -cne $expectedHash) {
                throw "Modified file: $absolute"
            }
            $count++
        }

        # Bidirectional supporting_files closure
        $supportList = @()
        if ($null -ne $skill.PSObject.Properties['supporting_files'] -and $null -ne $skill.supporting_files) {
            $supportList = @($skill.supporting_files | ForEach-Object { [string]$_ })
        }
        $supportSeen = @{}
        foreach ($support in $supportList) {
            if ($support -ceq 'SKILL.md') { throw "SKILL.md must not be listed in supporting_files: $id" }
            if (-not (Test-SafeRelativePosixPath $support)) { throw "Unsafe supporting_files entry: $id / $support" }
            if ($supportSeen.ContainsKey($support.ToLowerInvariant())) { throw "Duplicate supporting_files entry: $id / $support" }
            $supportSeen[$support.ToLowerInvariant()] = $true
            if ($support -notin $props.Name) { throw "Untracked supporting file: $id / $support" }
        }
        foreach ($fname in $props.Name) {
            if ($fname -cne 'SKILL.md' -and ($fname -notin $supportList)) {
                throw "File in files map missing from supporting_files: $id / $fname"
            }
        }

        # License and attribution notice enforcement for external skills
        if ($srcType -ne 'original-kernveil') {
            foreach ($reqNotice in @('LICENSE', 'ATTRIBUTION.md')) {
                if ($reqNotice -notin $props.Name) {
                    throw "Missing required external notice ($reqNotice): $id"
                }
                $noticePath = Join-Path $dir $reqNotice
                if ((Get-Item -LiteralPath $noticePath -Force).Length -eq 0) {
                    throw "Empty required external notice ($reqNotice): $id"
                }
            }
        }

        $header = Get-SkillHeader (Join-Path $dir 'SKILL.md')
        if ($header.name -cne $id) {
            throw "Manifest/header mismatch: $id"
        }

        $h = [string]$skill.files.'SKILL.md'
        if ($contentHashes.ContainsKey($h)) {
            throw "Duplicate definition hash: $id"
        }
        $contentHashes[$h] = $true

        $body = Get-Content -LiteralPath (Join-Path $dir 'SKILL.md') -Raw -Encoding UTF8
        foreach ($m in [regex]::Matches($body, '\]\(([^)]+)\)')) {
            $target = $m.Groups[1].Value.Trim()
            if ($target -match '^(https?://|#)') { continue }
            $target = ($target -split '#')[0]
            if ([string]::IsNullOrEmpty($target)) { continue }
            if (-not (Test-SafeRelativePosixPath $target)) {
                throw "Unsafe reference in SKILL.md: $id / $target"
            }
            $refPath = [IO.Path]::GetFullPath((Join-Path $dir ($target -replace '/', [IO.Path]::DirectorySeparatorChar)))
            if (-not $refPath.StartsWith($dir + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
                throw "Escaped reference in SKILL.md: $id / $target"
            }
            Assert-NoLink $refPath
            if (-not (Test-Path -LiteralPath $refPath -PathType Leaf)) {
                throw "Missing reference in SKILL.md: $id / $target"
            }
        }
    }

    $activeRoot = Join-Path $base '.agents/skills'
    foreach ($file in Get-SkillFiles $activeRoot -RejectGitDir) {
        if (-not $expected.ContainsKey($file.FullName.ToLowerInvariant())) {
            throw "Untracked active file: $($file.FullName)"
        }
    }

    [pscustomobject]@{
        status            = 'PASS'
        skills            = $names.Count
        files             = $count
        runtime_discovery = 'SEPARATE_CHECK_REQUIRED'
        validator         = 'Strict local frontmatter profile; full active file closure + license/link checks'
    } | ConvertTo-Json
    exit 0
} catch {
    [pscustomobject]@{
        status = 'FAIL'
        error  = $_.Exception.Message
    } | ConvertTo-Json
    exit 1
}
