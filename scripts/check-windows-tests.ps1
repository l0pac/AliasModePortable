# Called with the Bun JUnit report. A filtered scan run is never a full-suite result.
param([string]$Report, [ValidateSet('isolated','strict','scans')][string]$Mode = 'strict', [string]$Log)
$ErrorActionPreference = 'Stop'
if (!$Report -or !(Test-Path -LiteralPath $Report -PathType Leaf)) { throw 'Missing Bun report' }
[xml]$xml = Get-Content -LiteralPath $Report -Raw -Encoding utf8
$root = $xml.testsuites
# Bun nests describe() groups as additional testsuites.
$cases = @($xml.SelectNodes('/testsuites//testcase'))
$inactive = @($xml.SelectNodes('/testsuites//testcase[skipped]'))
if (!$cases.Count -or $root.failures -cne '0' -or $xml.SelectNodes('//failure|//error').Count -or
    $cases.Count -ne [int]$root.tests -or $inactive.Count -ne [int]$root.skipped) {
  throw 'Inconsistent or failed Bun tests'
}
foreach ($name in @(
    'native Windows scan lists this process with the same fields as WMI',
    'the Windows process scan works when PATH has no PowerShell folder'
)) {
  $row = @($cases | Where-Object { $_.file -ceq 'launcher.test.ts' -and $_.name -ceq $name })
  if ($row.Count -ne 1 -or $row[0].SelectSingleNode('skipped') -or [int]$row[0].assertions -lt 1) {
    throw "Required Windows test did not pass: $name"
  }
}
$passed = $cases.Count - $inactive.Count
if ($Mode -eq 'scans') {
  if ($passed -ne 2) { throw 'Expected both Windows scans' }
  Write-Host 'Both Windows scans passed'
  return
}
if (!$Log) { throw 'Missing full test log' }
$text = Get-Content -LiteralPath $Log -Raw
function Get-TestCount([string]$label, [switch]$Optional) {
  $counts = [regex]::Matches($text, "(?m)^\s*(\d+) $label\s*$")
  if ($Optional -and !$counts.Count) { return 0 }
  if ($counts.Count -ne 1) { throw "Missing or ambiguous Bun $label count" }
  return [int]$counts[0].Groups[1].Value
}
if ($text -match '(?i)xfail|xpass' -or (Get-TestCount 'fail') -ne 0 -or
    (Get-TestCount 'pass') -ne $passed -or (Get-TestCount 'skip(?:ped)?' -Optional) -ne $inactive.Count) {
  throw 'Failed or inconsistent Bun log'
}
$allowed = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
if ($Mode -eq 'isolated') {
  foreach ($item in (Get-Content -LiteralPath "$PSScriptRoot/windows-test-exclusions.json" -Raw | ConvertFrom-Json)) {
    if (!$item.file -or !$item.name -or !$item.reason) { throw 'Invalid trusted test exclusion' }
    $allowed.Add("$($item.file) | $($item.name)", $item.reason)
  }
}
$lines = @("Bun tests passed $passed, failed 0, skipped $($inactive.Count) ($Mode)")
foreach ($row in $inactive) {
  $key = "$($row.file) | $($row.name)"
  if (!$allowed.ContainsKey($key)) { throw "Unexpected skipped test: $key" }
  $lines += "- $key - $($allowed[$key])"
  [void]$allowed.Remove($key)
}
if ($allowed.Count) { throw "Missing expected inactive tests: $($allowed.Keys -join ', ')" }
$lines | Write-Host
if ($env:GITHUB_STEP_SUMMARY) { $lines | Add-Content $env:GITHUB_STEP_SUMMARY }
