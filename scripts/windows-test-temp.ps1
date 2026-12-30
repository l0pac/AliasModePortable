# Windows may expose the profile TEMP via an 8.3 alias (RUNNER~1). Use a
# fresh child of the physical runner directory for this job and its children.
$ErrorActionPreference = 'Stop'
if ($env:RUNNER_TEMP -notmatch '^(?:[A-Za-z]:[\\/]|/)') { throw 'Expected an absolute RUNNER_TEMP' }
$root = node -p "require('node:fs').realpathSync.native(process.env.RUNNER_TEMP)"
if ($LASTEXITCODE -or !$root -or $root -match '~[0-9]') { throw 'Cannot resolve physical RUNNER_TEMP' }
$dir = New-Item -ItemType Directory -Path (Join-Path $root ("tests-" + [guid]::NewGuid().ToString('N').Substring(0, 12)))
$env:TEMP = $env:TMP = $env:TMPDIR = $dir.FullName
