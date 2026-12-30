# Validate a Bun JUnit report through the shared cross-platform suite policy.
param([string]$Report, [ValidateSet('isolated','strict','scans')][string]$Mode = 'strict', [string]$Log)
$ErrorActionPreference = 'Stop'
if (!$Report -or !(Test-Path -LiteralPath $Report -PathType Leaf)) { throw 'Missing Bun report' }
if (!$Log -and $Mode -ne 'scans') { throw 'Missing full test log' }
if ($Log -and !(Test-Path -LiteralPath $Log -PathType Leaf)) { throw 'Missing Bun log' }
$nodeArgs = @("$PSScriptRoot/check-test-suite.mjs", '--platform', 'windows', '--mode', $Mode, '--report', $Report)
if ($Log) { $nodeArgs += @('--log', $Log) }
node @nodeArgs
if ($LASTEXITCODE) { throw 'Windows Bun suite policy failed' }
