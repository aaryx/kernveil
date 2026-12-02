param([string]$Root = (Join-Path $PSScriptRoot '../../.agents/skills'))
. (Join-Path $PSScriptRoot 'common.ps1')
$rows = @(Get-SkillFiles $Root | Where-Object { $_.Name -ieq 'SKILL.md' } | ForEach-Object {
    [pscustomobject]@{ path=$_.FullName; sha256=(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant() }
})
ConvertTo-Json -InputObject $rows -Depth 5
