# Probe a release against a committed fork revision without checking it out.
[CmdletBinding()]
param([string]$Tag)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$repo = 'https://github.com/aliasmode/aliasmode.git'
if (!$Tag) {
    # GitHub's "latest" endpoint excludes the beta releases used by the fork.
    $releases = Invoke-RestMethod -Uri 'https://api.github.com/repos/aliasmode/aliasmode/releases?per_page=50' -TimeoutSec 30
    $candidate = $releases | Where-Object {
        !$_.draft -and $_.tag_name -cmatch '^v[0-9]+\.[0-9]+\.[0-9]+-beta\.[0-9]+$'
    } | Sort-Object published_at -Descending | Select-Object -First 1
    if (!$candidate) { throw 'No published upstream beta found' }
    $Tag = $candidate.tag_name
}
if ($Tag -cnotmatch '\Av[0-9]+\.[0-9]+\.[0-9]+(-beta\.[0-9]+)?\z') {
    throw 'Expected an AliasMode version tag'
}
$fork = git rev-parse --verify HEAD
if ($LASTEXITCODE) { throw 'Cannot identify fork revision' }
$ref = "refs/portable-candidates/$Tag"
git fetch --no-tags --no-write-fetch-head $repo "refs/tags/${Tag}:$ref"
if ($LASTEXITCODE) { throw 'Cannot fetch the upstream tag' }
$upstream = git rev-parse --verify "$ref^{commit}"
if ($LASTEXITCODE) { throw 'Cannot identify upstream revision' }
Write-Output "Fork $fork, upstream $Tag $upstream"
$merge = @(git merge-tree --write-tree --name-only $fork $upstream)
$code = $LASTEXITCODE
if ($code -eq 1) {
    foreach ($line in ($merge | Select-Object -Skip 1)) {
        if (!$line) { break }
        Write-Output "Conflict in $line"
    }
    throw 'Blocked. Resolve conflicts in a separate branch before building.'
}
if ($code -ne 0 -or $merge[0] -cnotmatch '^[a-f0-9]{40}$') { throw 'Merge preflight failed' }
Write-Output "Candidate tree $($merge[0]). Requires review, build and relocation tests."
