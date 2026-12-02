Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Assert-NoLink([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { throw "Path does not exist: $Path" }
    $item = Get-Item -LiteralPath $Path -Force
    while ($null -ne $item) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw "Filesystem link rejected: $($item.FullName)"
        }
        if ($item -is [IO.FileInfo]) { $item = $item.Directory } else { $item = $item.Parent }
    }
}

function Get-SkillFiles([string]$Root, [switch]$RejectGitDir) {
    Assert-NoLink $Root
    $pending = @((Get-Item -LiteralPath $Root -Force).FullName)
    while ($pending.Count -gt 0) {
        $current = $pending[0]
        $pending = @($pending | Select-Object -Skip 1)
        foreach ($item in Get-ChildItem -LiteralPath $current -Force) {
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw "Filesystem link rejected: $($item.FullName)"
            }
            if ($item.PSIsContainer) {
                if ($item.Name -ieq '.git') {
                    if ($RejectGitDir) { throw "Nested git repository rejected: $($item.FullName)" }
                    continue
                }
                $pending += $item.FullName
            } else {
                $item
            }
        }
    }
}

function Test-SafeRelativePosixPath([string]$RelPath) {
    if ([string]::IsNullOrWhiteSpace($RelPath)) { return $false }
    if ($RelPath -match '[\x00-\x1F]') { return $false }
    if ($RelPath -ne $RelPath.Trim()) { return $false }
    if ($RelPath.StartsWith('/') -or $RelPath.EndsWith('/')) { return $false }
    if ($RelPath -match '\\|:|//') { return $false }
    foreach ($seg in ($RelPath -split '/')) {
        if ([string]::IsNullOrEmpty($seg) -or $seg -eq '.' -or $seg -eq '..') { return $false }
        if ($seg -match '^(?i)(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\.|$)') { return $false }
    }
    return $true
}

function Get-SkillHeader([string]$Path) {
    $text = Get-Content -LiteralPath $Path -Raw -Encoding UTF8
    if ($null -eq $text -or $text -notmatch '(?s)\A---\r?\n(.*?)\r?\n---(?:\r?\n|$)') {
        throw "Missing or malformed frontmatter: $Path"
    }
    $front = $Matches[1]
    $keys = @{}
    $inMetadata = $false
    $metaKeys = @{}
    foreach ($line in ($front -split '\r?\n')) {
        if ($line -match '^\s*$') { continue }
        if ($inMetadata -and $line -match '^  ([a-zA-Z0-9_-]+):\s+(.+)$') {
            $mk = $Matches[1]; $mv = $Matches[2].Trim()
            if ($metaKeys.ContainsKey($mk)) { throw "Duplicate nested metadata key: $Path / $mk" }
            if ($mv -match '^[>|]') { throw "Unsupported multiline metadata value: $Path / $mk" }
            $metaKeys[$mk] = $mv.Trim('"', "'")
            continue
        }
        $inMetadata = $false
        if ($line -match '^([a-z][a-z-]*):\s*(.*)$') {
            $key = $Matches[1]; $value = $Matches[2].Trim()
            if ($keys.ContainsKey($key)) { throw "Duplicate metadata key: $Path / $key" }
            if ($key -notin @('name','description','license','compatibility','metadata')) {
                throw "Unsupported metadata key: $Path / $key"
            }
            if ($key -eq 'metadata') {
                if (-not [string]::IsNullOrEmpty($value)) { throw "Invalid metadata header: $Path" }
                $inMetadata = $true
                $keys[$key] = $metaKeys
            } else {
                if ([string]::IsNullOrEmpty($value) -or $value -match '^[>|]') {
                    throw "Invalid or unsupported multiline value for $key`: $Path"
                }
                if (($value.StartsWith('"') -and -not $value.EndsWith('"')) -or ($value.StartsWith("'") -and -not $value.EndsWith("'"))) {
                    throw "Unclosed quote in frontmatter ($key): $Path"
                }
                $keys[$key] = $value
            }
        } else {
            throw "Malformed frontmatter line in $Path`: $line"
        }
    }
    if (-not $keys.ContainsKey('name') -or -not $keys.ContainsKey('description')) {
        throw "Required metadata missing: $Path"
    }
    $name = $keys['name'].Trim('"', "'")
    if ($name.Length -eq 0 -or $name.Length -gt 64 -or $name -cnotmatch '^[a-z0-9]+(-[a-z0-9]+)*$') {
        throw "Invalid skill name: $Path"
    }
    $desc = $keys['description'].Trim('"', "'")
    if ([string]::IsNullOrWhiteSpace($desc) -or $desc.Length -gt 1024 -or $desc -match '^[>|]') {
        throw "Invalid description or unsupported multiline profile: $Path"
    }
    if ((Split-Path (Split-Path $Path -Parent) -Leaf) -cne $name) {
        throw "Folder/name mismatch: $Path"
    }
    [pscustomobject]@{ name=$name; description=$desc; metadata=$metaKeys }
}
