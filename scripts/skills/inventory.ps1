param([string]$Root = (Join-Path $PSScriptRoot '../../.agents/skills'))
. (Join-Path $PSScriptRoot 'common.ps1')
$all = @(Get-SkillFiles $Root)
$rows = @($all | Where-Object { $_.Name -ieq 'SKILL.md' } | ForEach-Object {
    $skillDir = $_.DirectoryName
    $header = Get-SkillHeader $_.FullName
    $hash = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    [pscustomobject]@{ name=$header.name; description=$header.description; source_path=$_.FullName; sha256=$hash; supporting_files=@($all | Where-Object { $_.FullName.StartsWith($skillDir + [IO.Path]::DirectorySeparatorChar) -and $_.Name -ine 'SKILL.md' } | Select-Object -ExpandProperty FullName) }
})
$duplicates = @($rows | Group-Object sha256 | Where-Object Count -gt 1 | ForEach-Object { @($_.Group.name) })
[pscustomobject]@{ skills=$rows; duplicates=$duplicates } | ConvertTo-Json -Depth 8
