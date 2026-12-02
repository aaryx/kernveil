param(
    [string]$Workspace = (Join-Path $PSScriptRoot '../..'),
    [string]$CentralRoot = 'D:\Project\Skills',
    [string]$OutputJson = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$wsAbs = [IO.Path]::GetFullPath((Get-Item -LiteralPath $Workspace -Force).FullName).TrimEnd('\','/')
$verifyScript = Join-Path $PSScriptRoot 'verify.ps1'
$discoverScript = Join-Path $PSScriptRoot 'discover.ps1'
$inventoryScript = Join-Path $PSScriptRoot 'inventory.ps1'

$runId = [guid]::NewGuid().ToString('N')
$testRoot = Join-Path $wsAbs ".research\utility-tests\pre00.1-$runId"
New-Item -ItemType Directory -Path $testRoot -Force | Out-Null

function Copy-Fixture([string]$Name, [string]$SubDir = '') {
    $dest = if ([string]::IsNullOrEmpty($SubDir)) { Join-Path $testRoot $Name } else { Join-Path (Join-Path $testRoot $Name) $SubDir }
    New-Item -ItemType Directory -Path (Join-Path $dest '.agents') -Force | Out-Null
    Copy-Item -LiteralPath (Join-Path $wsAbs 'skills.lock.json') -Destination (Join-Path $dest 'skills.lock.json') -Force
    Copy-Item -LiteralPath (Join-Path $wsAbs '.agents\skills') -Destination (Join-Path $dest '.agents\skills') -Recurse -Force
    return $dest
}

function Invoke-VerifyCase([string]$CaseName, [string]$TargetWorkspace, [int]$ExpectedExit, [string]$ExpectedPattern = '') {
    $outLines = & powershell -NoProfile -File $verifyScript -Workspace $TargetWorkspace 2>&1
    $code = $LASTEXITCODE
    $outText = ($outLines | ForEach-Object { $_.ToString() }) -join "`n"
    $patternOk = [string]::IsNullOrEmpty($ExpectedPattern) -or ($outText -match $ExpectedPattern)
    $passed = ($code -eq $ExpectedExit) -and $patternOk
    [pscustomobject]@{
        case             = $CaseName
        exit_code        = $code
        expected         = $ExpectedExit
        expected_pattern = $ExpectedPattern
        passed           = $passed
        output           = $outText
    }
}

$results = New-Object System.Collections.Generic.List[object]

try {
    # 1. Baseline
    $c = Copy-Fixture '01-baseline'
    $results.Add((Invoke-VerifyCase 'baseline' $c 0 '"status":\s*"PASS"'))

    # 2. Modified SKILL.md
    $c = Copy-Fixture '02-modified-skill-md'
    Add-Content -LiteralPath (Join-Path $c '.agents\skills\golang-context\SKILL.md') -Value "`n# tampered" -Encoding UTF8
    $results.Add((Invoke-VerifyCase 'modified-skill-md' $c 1 'Modified file:'))

    # 3. Modified supporting file (references/generating.md)
    $c = Copy-Fixture '03-modified-supporting-file'
    Add-Content -LiteralPath (Join-Path $c '.agents\skills\property-based-testing\references\generating.md') -Value "`n# tampered" -Encoding UTF8
    $results.Add((Invoke-VerifyCase 'modified-supporting-file' $c 1 'Modified file:'))

    # 4. Missing file
    $c = Copy-Fixture '04-missing-file'
    Remove-Item -LiteralPath (Join-Path $c '.agents\skills\golang-context\SKILL.md') -Force
    $results.Add((Invoke-VerifyCase 'missing-file' $c 1 'Path does not exist:|Missing file:'))

    # 5. Extra unexpected file inside active skill
    $c = Copy-Fixture '05-extra-file'
    Set-Content -LiteralPath (Join-Path $c '.agents\skills\golang-context\unreviewed.ps1') -Value 'Write-Output 1' -Encoding UTF8
    $results.Add((Invoke-VerifyCase 'extra-file' $c 1 'Untracked active file:'))

    # 6. Untracked extra skill directory
    $c = Copy-Fixture '06-untracked-skill'
    New-Item -ItemType Directory -Path (Join-Path $c '.agents\skills\rogue-skill') -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $c '.agents\skills\rogue-skill\SKILL.md') -Value "---`nname: rogue-skill`ndescription: rogue`n---`n" -Encoding UTF8
    $results.Add((Invoke-VerifyCase 'untracked-skill' $c 1 'Untracked active file:'))

    # 7. Path traversal in local_activation_path
    $c = Copy-Fixture '07-traversal-activation'
    $j = Get-Content -LiteralPath (Join-Path $c 'skills.lock.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    $j.skills[0].local_activation_path = '.agents/skills/../evil'
    Set-Content -LiteralPath (Join-Path $c 'skills.lock.json') -Value ($j | ConvertTo-Json -Depth 10) -Encoding UTF8
    $results.Add((Invoke-VerifyCase 'traversal-activation-path' $c 1 'Unsafe activation path:'))

    # 8. Path traversal in files key
    $c = Copy-Fixture '08-traversal-files'
    $j = Get-Content -LiteralPath (Join-Path $c 'skills.lock.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    $j.skills[0].files | Add-Member -NotePropertyName '../escape.md' -NotePropertyValue ('a' * 64)
    Set-Content -LiteralPath (Join-Path $c 'skills.lock.json') -Value ($j | ConvertTo-Json -Depth 10) -Encoding UTF8
    $results.Add((Invoke-VerifyCase 'traversal-files-entry' $c 1 'Unsafe file entry'))

    # 9. Absolute POSIX path injection in files key
    $c = Copy-Fixture '09-abs-posix'
    $j = Get-Content -LiteralPath (Join-Path $c 'skills.lock.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    $j.skills[0].files | Add-Member -NotePropertyName '/etc/passwd' -NotePropertyValue ('a' * 64)
    Set-Content -LiteralPath (Join-Path $c 'skills.lock.json') -Value ($j | ConvertTo-Json -Depth 10) -Encoding UTF8
    $results.Add((Invoke-VerifyCase 'absolute-path-posix' $c 1 'Unsafe file entry'))

    # 10. Absolute Windows path injection in files key
    $c = Copy-Fixture '10-abs-windows'
    $j = Get-Content -LiteralPath (Join-Path $c 'skills.lock.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    $j.skills[0].files | Add-Member -NotePropertyName 'C:/Windows/win.ini' -NotePropertyValue ('a' * 64)
    Set-Content -LiteralPath (Join-Path $c 'skills.lock.json') -Value ($j | ConvertTo-Json -Depth 10) -Encoding UTF8
    $results.Add((Invoke-VerifyCase 'absolute-path-windows' $c 1 'Unsafe file entry'))

    # 11. Windows backslash in manifest key
    $c = Copy-Fixture '11-backslash-manifest'
    $j = Get-Content -LiteralPath (Join-Path $c 'skills.lock.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    $j.skills[0].files | Add-Member -NotePropertyName 'sub\file.md' -NotePropertyValue ('a' * 64)
    Set-Content -LiteralPath (Join-Path $c 'skills.lock.json') -Value ($j | ConvertTo-Json -Depth 10) -Encoding UTF8
    $results.Add((Invoke-VerifyCase 'windows-backslash-in-manifest' $c 1 'Unsafe file entry'))

    # 12. Duplicate identifier
    $c = Copy-Fixture '12-duplicate-id'
    $j = Get-Content -LiteralPath (Join-Path $c 'skills.lock.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    $j.skills += $j.skills[0]
    Set-Content -LiteralPath (Join-Path $c 'skills.lock.json') -Value ($j | ConvertTo-Json -Depth 10) -Encoding UTF8
    $results.Add((Invoke-VerifyCase 'duplicate-id' $c 1 'Invalid or duplicate identifier:'))

    # 13. Folder/name mismatch in frontmatter
    $c = Copy-Fixture '13-invalid-name'
    $p = Join-Path $c '.agents\skills\golang-context\SKILL.md'
    $txt = (Get-Content -LiteralPath $p -Raw -Encoding UTF8) -replace 'name: golang-context', 'name: wrong-name'
    [IO.File]::WriteAllText($p, $txt, (New-Object System.Text.UTF8Encoding($false)))
    $h = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant()
    $j = Get-Content -LiteralPath (Join-Path $c 'skills.lock.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    ($j.skills | Where-Object { $_.skill_identifier -eq 'golang-context' }).files.'SKILL.md' = $h
    Set-Content -LiteralPath (Join-Path $c 'skills.lock.json') -Value ($j | ConvertTo-Json -Depth 10) -Encoding UTF8
    $results.Add((Invoke-VerifyCase 'invalid-name-mismatch' $c 1 'Folder/name mismatch:'))

    # 14. Invalid frontmatter garbage line
    $c = Copy-Fixture '14-invalid-fm-garbage'
    $p = Join-Path $c '.agents\skills\golang-context\SKILL.md'
    $txt = (Get-Content -LiteralPath $p -Raw -Encoding UTF8) -replace 'license: MIT', "license: MIT`n:::not_valid_yaml:::"
    [IO.File]::WriteAllText($p, $txt, (New-Object System.Text.UTF8Encoding($false)))
    $h = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant()
    $j = Get-Content -LiteralPath (Join-Path $c 'skills.lock.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    ($j.skills | Where-Object { $_.skill_identifier -eq 'golang-context' }).files.'SKILL.md' = $h
    Set-Content -LiteralPath (Join-Path $c 'skills.lock.json') -Value ($j | ConvertTo-Json -Depth 10) -Encoding UTF8
    $results.Add((Invoke-VerifyCase 'invalid-frontmatter-garbage' $c 1 'Malformed frontmatter line'))

    # 15. Missing frontmatter
    $c = Copy-Fixture '15-missing-fm'
    $p = Join-Path $c '.agents\skills\golang-context\SKILL.md'
    [IO.File]::WriteAllText($p, "# No frontmatter here`n", (New-Object System.Text.UTF8Encoding($false)))
    $h = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant()
    $j = Get-Content -LiteralPath (Join-Path $c 'skills.lock.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    ($j.skills | Where-Object { $_.skill_identifier -eq 'golang-context' }).files.'SKILL.md' = $h
    Set-Content -LiteralPath (Join-Path $c 'skills.lock.json') -Value ($j | ConvertTo-Json -Depth 10) -Encoding UTF8
    $results.Add((Invoke-VerifyCase 'invalid-frontmatter-missing' $c 1 'Missing or malformed frontmatter'))

    # 16. Missing supporting file referenced in supporting_files
    $c = Copy-Fixture '16-missing-support'
    $j = Get-Content -LiteralPath (Join-Path $c 'skills.lock.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    ($j.skills | Where-Object { $_.skill_identifier -eq 'golang-context' }).supporting_files += 'absent.md'
    Set-Content -LiteralPath (Join-Path $c 'skills.lock.json') -Value ($j | ConvertTo-Json -Depth 10) -Encoding UTF8
    $results.Add((Invoke-VerifyCase 'missing-support' $c 1 'Untracked supporting file:'))

    # 17. Reverse support mismatch (file in files map omitted from supporting_files)
    $c = Copy-Fixture '17-unlisted-support'
    $j = Get-Content -LiteralPath (Join-Path $c 'skills.lock.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    ($j.skills | Where-Object { $_.skill_identifier -eq 'golang-context' }).supporting_files = @('LICENSE')
    Set-Content -LiteralPath (Join-Path $c 'skills.lock.json') -Value ($j | ConvertTo-Json -Depth 10) -Encoding UTF8
    $results.Add((Invoke-VerifyCase 'unlisted-support-entry' $c 1 'missing from supporting_files'))

    # 18. Literal "unreviewed" review_status (regression test for substring -match bug!)
    $c = Copy-Fixture '18-unreviewed-literal'
    $j = Get-Content -LiteralPath (Join-Path $c 'skills.lock.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    ($j.skills | Where-Object { $_.skill_identifier -eq 'golang-context' }).review_status = 'unreviewed'
    Set-Content -LiteralPath (Join-Path $c 'skills.lock.json') -Value ($j | ConvertTo-Json -Depth 10) -Encoding UTF8
    $results.Add((Invoke-VerifyCase 'unreviewed-status-literal' $c 1 'Unreviewed or invalid review_status'))

    # 19. Malformed JSON
    $c = Copy-Fixture '19-malformed-json'
    Set-Content -LiteralPath (Join-Path $c 'skills.lock.json') -Value '{ "schema_version": 1, "skills": [' -Encoding UTF8
    $results.Add((Invoke-VerifyCase 'malformed-json' $c 1 'Malformed JSON'))

    # 20. Unsupported manifest schema_version (integer 2)
    $c = Copy-Fixture '20-unsupported-version-2'
    $j = Get-Content -LiteralPath (Join-Path $c 'skills.lock.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    $j.schema_version = 2
    Set-Content -LiteralPath (Join-Path $c 'skills.lock.json') -Value ($j | ConvertTo-Json -Depth 10) -Encoding UTF8
    $results.Add((Invoke-VerifyCase 'unsupported-schema-version-int' $c 1 'Unsupported manifest schema_version'))

    # 21. Unsupported manifest schema_version (boolean true — PowerShell $true -eq 1 trap)
    $c = Copy-Fixture '21-unsupported-version-bool'
    $j = Get-Content -LiteralPath (Join-Path $c 'skills.lock.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    $j.schema_version = $true
    Set-Content -LiteralPath (Join-Path $c 'skills.lock.json') -Value ($j | ConvertTo-Json -Depth 10) -Encoding UTF8
    $results.Add((Invoke-VerifyCase 'unsupported-schema-version-bool' $c 1 'Unsupported manifest schema_version'))

    # 22. Unsupported manifest schema_version (string "1")
    $c = Copy-Fixture '22-unsupported-version-str'
    $j = Get-Content -LiteralPath (Join-Path $c 'skills.lock.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    $j.schema_version = '1'
    Set-Content -LiteralPath (Join-Path $c 'skills.lock.json') -Value ($j | ConvertTo-Json -Depth 10) -Encoding UTF8
    $results.Add((Invoke-VerifyCase 'unsupported-schema-version-string' $c 1 'Unsupported manifest schema_version'))

    # 23. Missing required LICENSE notice on external skill
    $c = Copy-Fixture '23-missing-license'
    Remove-Item -LiteralPath (Join-Path $c '.agents\skills\golang-context\LICENSE') -Force
    $j = Get-Content -LiteralPath (Join-Path $c 'skills.lock.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    $sk = $j.skills | Where-Object { $_.skill_identifier -eq 'golang-context' }
    $sk.files.PSObject.Properties.Remove('LICENSE')
    $sk.supporting_files = @('ATTRIBUTION.md')
    Set-Content -LiteralPath (Join-Path $c 'skills.lock.json') -Value ($j | ConvertTo-Json -Depth 10) -Encoding UTF8
    $results.Add((Invoke-VerifyCase 'missing-external-license-notice' $c 1 'Missing required external notice \(LICENSE\)'))

    # 24. Missing required ATTRIBUTION.md notice on external skill
    $c = Copy-Fixture '24-missing-attribution'
    Remove-Item -LiteralPath (Join-Path $c '.agents\skills\golang-context\ATTRIBUTION.md') -Force
    $j = Get-Content -LiteralPath (Join-Path $c 'skills.lock.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    $sk = $j.skills | Where-Object { $_.skill_identifier -eq 'golang-context' }
    $sk.files.PSObject.Properties.Remove('ATTRIBUTION.md')
    $sk.supporting_files = @('LICENSE')
    Set-Content -LiteralPath (Join-Path $c 'skills.lock.json') -Value ($j | ConvertTo-Json -Depth 10) -Encoding UTF8
    $results.Add((Invoke-VerifyCase 'missing-external-attribution-notice' $c 1 'Missing required external notice \(ATTRIBUTION\.md\)'))

    # 25. Nested .git directory inside .agents/skills
    $c = Copy-Fixture '25-nested-git'
    New-Item -ItemType Directory -Path (Join-Path $c '.agents\skills\golang-context\.git') -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $c '.agents\skills\golang-context\.git\HEAD') -Value 'ref: refs/heads/main' -Encoding UTF8
    $results.Add((Invoke-VerifyCase 'nested-git-dir' $c 1 'Nested git repository rejected'))

    # 26. Filesystem link (NTFS directory junction inside .agents/skills)
    $c = Copy-Fixture '26-junction-link'
    $jTarget = Join-Path $testRoot '26-junction-target'
    New-Item -ItemType Directory -Path $jTarget -Force | Out-Null
    $jLink = Join-Path $c '.agents\skills\golang-context\linked-dir'
    cmd /c mklink /J "`"$jLink`"" "`"$jTarget`"" | Out-Null
    $results.Add((Invoke-VerifyCase 'filesystem-link-junction' $c 1 'Filesystem link rejected'))

    # 27. Invalid manifest entry (missing skill_identifier)
    $c = Copy-Fixture '27-invalid-entry'
    $j = Get-Content -LiteralPath (Join-Path $c 'skills.lock.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    $j.skills += [pscustomobject]@{ source_type = 'original-kernveil' }
    Set-Content -LiteralPath (Join-Path $c 'skills.lock.json') -Value ($j | ConvertTo-Json -Depth 10) -Encoding UTF8
    $results.Add((Invoke-VerifyCase 'invalid-manifest-entry' $c 1 'Invalid manifest entry'))

    # 28. Unicode workspace path and Unicode supporting filename
    $uniName = "28-unicode-pr" + [char]0x00FC + "f-" + [char]0x65E5 + [char]0x672C
    $c = Copy-Fixture $uniName
    $uniFile = "notes-caf" + [char]0x00E9 + ".md"
    $uniPath = Join-Path $c (".agents\skills\kernveil-architecture\" + $uniFile)
    [IO.File]::WriteAllText($uniPath, "# Unicode test`n", (New-Object System.Text.UTF8Encoding($false)))
    $uh = (Get-FileHash -LiteralPath $uniPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $j = Get-Content -LiteralPath (Join-Path $c 'skills.lock.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    $sk = $j.skills | Where-Object { $_.skill_identifier -eq 'kernveil-architecture' }
    $sk.files | Add-Member -NotePropertyName $uniFile -NotePropertyValue $uh
    $sk.supporting_files = @($sk.supporting_files) + @($uniFile)
    [IO.File]::WriteAllText((Join-Path $c 'skills.lock.json'), ($j | ConvertTo-Json -Depth 10), (New-Object System.Text.UTF8Encoding($false)))
    $results.Add((Invoke-VerifyCase 'unicode-paths' $c 0 '"status":\s*"PASS"'))

    # 29. Windows path normalization (mixed/trailing forward slash)
    $c = Copy-Fixture '29-win-norm'
    $mixed = ($c -replace '\\', '/') + '/'
    $results.Add((Invoke-VerifyCase 'windows-path-normalization' $mixed 0 '"status":\s*"PASS"'))

    # 30. discover.ps1 workspace
    $dOut = & powershell -NoProfile -File $discoverScript 2>&1
    $dCode = $LASTEXITCODE
    $dObj = ($dOut | Out-String | ConvertFrom-Json)
    $dCount = if ($null -eq $dObj) { 0 } elseif ($dObj -is [System.Array]) { $dObj.Count } else { 1 }
    $results.Add([pscustomobject]@{
        case           = 'discover.ps1 workspace'
        exit_code      = $dCode
        expected_count = 20
        actual_count   = $dCount
        passed         = ($dCode -eq 0 -and $dCount -eq 20)
    })

    # 31. inventory.ps1 workspace
    $iOut = & powershell -NoProfile -File $inventoryScript 2>&1
    $iCode = $LASTEXITCODE
    $iObj = ($iOut | Out-String | ConvertFrom-Json)
    $iCount = if ($null -eq $iObj.skills) { 0 } elseif ($iObj.skills -is [System.Array]) { $iObj.skills.Count } else { 1 }
    $dupCount = if ($null -eq $iObj.duplicates) { 0 } elseif ($iObj.duplicates -is [System.Array]) { $iObj.duplicates.Count } else { 1 }
    $results.Add([pscustomobject]@{
        case           = 'inventory.ps1 workspace'
        exit_code      = $iCode
        expected_count = 20
        actual_count   = $iCount
        duplicates     = $dupCount
        passed         = ($iCode -eq 0 -and $iCount -eq 20 -and $dupCount -eq 0)
    })

    # 32. discover.ps1 central (read-only)
    $cOut = & powershell -NoProfile -File $discoverScript -Root $CentralRoot 2>&1
    $cCode = $LASTEXITCODE
    $cObj = ($cOut | Out-String | ConvertFrom-Json)
    $cCount = if ($null -eq $cObj) { 0 } elseif ($cObj -is [System.Array]) { $cObj.Count } else { 1 }
    $results.Add([pscustomobject]@{
        case           = 'discover.ps1 central'
        exit_code      = $cCode
        expected_count = 31
        actual_count   = $cCount
        passed         = ($cCode -eq 0 -and $cCount -eq 31)
    })
} finally {
    # Remove junction safely before recursive delete so target isn't traversed
    $jLinkCleanup = Join-Path $testRoot '26-junction-link\.agents\skills\golang-context\linked-dir'
    if (Test-Path -LiteralPath $jLinkCleanup) {
        cmd /c rmdir "`"$jLinkCleanup`"" | Out-Null
    }
    Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue
}

$passedCount = @($results | Where-Object { $_.passed }).Count
$failedCases = @($results | Where-Object { -not $_.passed })
$statusVal = if ($failedCases.Count -eq 0) { 'PASS' } else { 'FAIL' }
$summary = New-Object PSObject -Property ([ordered]@{
    schema_version = 1
    run_date       = (Get-Date -Format 'yyyy-MM-dd')
    total_cases    = [int]$results.Count
    passed         = [int]$passedCount
    failed         = [int]$failedCases.Count
    status         = $statusVal
    cases          = $results.ToArray()
})

$jsonText = $summary | ConvertTo-Json -Depth 8
if (-not [string]::IsNullOrEmpty($OutputJson)) {
    [IO.File]::WriteAllText($OutputJson, $jsonText + "`n", (New-Object System.Text.UTF8Encoding($false)))
}

Write-Output ("UTILITY_TESTS: {0}/{1} PASS | FAILED: {2}" -f $passedCount, $results.Count, $failedCases.Count)
foreach ($fc in $failedCases) {
    Write-Output ("FAIL_CASE: {0} -> {1}" -f $fc.case, ($fc | ConvertTo-Json -Compress))
}
if ($failedCases.Count -gt 0) { exit 1 } else { exit 0 }
