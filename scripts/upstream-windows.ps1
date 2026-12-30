# Runs in source/ on the read-only Windows runner. PR checks are test-only.
param([ValidateSet('isolated','strict')][string]$Mode = 'strict')
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$sha = $env:EXPECTED_SHA
if ($sha -cnotmatch '^[a-f0-9]{40}$' -or $env:ALIASMODE_FORK_CHANNEL -cne 'test-local') { throw 'Invalid source or channel' }
$env:CARGO_PROFILE_DEV_DEBUG = '0'
$env:CARGO_BUILD_JOBS = '5'
$env:NODE_OPTIONS = '--max-old-space-size=8192'
$env:NO_COLOR = '1'
$verify = Join-Path $PSScriptRoot 'verify-tracked.mjs'
# For a PR rehearsal both checkouts must match the head, not GitHub's merge commit.
# Dispatch and schedule always keep the checks pinned to main.
$checksSha = if ($env:GITHUB_EVENT_NAME -ceq 'pull_request') { $sha } else { $env:GITHUB_SHA }
$trusted = @($verify, "$PSScriptRoot/check-windows-tests.ps1", "$PSScriptRoot/check-test-suite.mjs", "$PSScriptRoot/windows-test-exclusions.json") |
  Get-FileHash -Algorithm SHA256
function Assert-ExactTree {
  node $verify $sha @args
  if ($LASTEXITCODE) { throw 'Changes to candidate tree' }
}
function Assert-Checks {
  foreach ($file in $trusted) {
    if ((Get-FileHash -LiteralPath $file.Path -Algorithm SHA256).Hash -cne $file.Hash) {
      throw "Trusted verifier or test policy changed: $($file.Path)"
    }
  }
  Push-Location "$PSScriptRoot/.."
  try {
    node $verify $checksSha
    if ($LASTEXITCODE) { throw 'Trusted checks changed' }
  } finally { Pop-Location }
}

Assert-Checks
Assert-ExactTree
& "$PSScriptRoot/windows-test-temp.ps1"
$zip = Join-Path $env:RUNNER_TEMP "bun-windows-x64-baseline.zip"
$root = Join-Path $env:RUNNER_TEMP "bun-windows-x64-baseline"
curl.exe -fsSL --max-time 300 "https://github.com/oven-sh/bun/releases/download/bun-v1.2.21/bun-windows-x64-baseline.zip" -o $zip
if ($LASTEXITCODE -ne 0) { throw "official baseline Bun download failed" }
$expectedSha = "23f2df1f40d963e5b6104e1a565df992aab8968da5004f460617073843b8b8be"
$actualSha = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actualSha -cne $expectedSha) { throw "official baseline Bun archive SHA-256 mismatch" }
Expand-Archive -LiteralPath $zip -DestinationPath $root -Force
$candidates = @(Get-ChildItem -LiteralPath $root -Recurse -File -Filter "bun.exe")
if ($candidates.Count -ne 1) { throw "official baseline Bun archive must contain exactly one bun.exe" }
$baselineBun = $candidates[0].FullName
$baselineVersion = (& $baselineBun --version).Trim()
if ($LASTEXITCODE -ne 0 -or $baselineVersion -cne "1.2.21") { throw "official baseline Bun version is incorrect" }
$baselineDirectory = Split-Path -Parent $baselineBun
$env:PATH = "$baselineDirectory;$env:PATH"
if ((Get-Command bun).Source -cne $baselineBun) { throw 'Baseline Bun missing from PATH' }
$rust = rustc -Vv
if ($LASTEXITCODE -or $rust[0] -cnotmatch '^rustc 1\.89\.0 ') { throw 'Unexpected Rust compiler' }
$toolchain = rustup show active-toolchain
if ($LASTEXITCODE -or $toolchain -cnotmatch '^1\.89\.0-x86_64-pc-windows-msvc ') { throw 'Unexpected active Rust toolchain' }

bun install --frozen-lockfile
if ($LASTEXITCODE) { throw 'Dependency install failed' }
Assert-Checks
Assert-ExactTree
$bunLog = "$env:RUNNER_TEMP/bun-tests.log"
$report = "$env:RUNNER_TEMP/bun-tests.xml"
bun test --reporter=junit --reporter-outfile="$report" --timeout 30000 2>&1 | Tee-Object -FilePath $bunLog
if ($LASTEXITCODE) { throw 'Bun test suite failed' }
Assert-Checks
Assert-ExactTree
& "$PSScriptRoot/check-windows-tests.ps1" -Report $report -Mode $Mode -Log $bunLog
bun run typecheck
if ($LASTEXITCODE) { throw 'Type check failed' }
bun run i18n:locales:check
if ($LASTEXITCODE) { throw 'Locale check failed' }
bun test ./scripts/package-managed.integration.ts
if ($LASTEXITCODE) { throw 'Synthetic package tests failed' }
Assert-ExactTree

# The existing managed-portable Rust tests need desktop resources. Only the Slim build is packaged.
$pin = (Get-Content "$PSScriptRoot/../portable/slim-browser.json" -Raw | ConvertFrom-Json).firefox
if ($pin.version -cne '159.0-beta.43') { throw 'Review the Firefox release pin' }
$file = "aliasmode-$($pin.version)-win.x86_64.zip"
$archive = Join-Path $env:RUNNER_TEMP $file
curl.exe -fsSL --max-time 300 "https://github.com/aliasmode/aliasmode-firefox/releases/download/aliasmode-runtime-159.0-beta.43-r3/$file" -o $archive
if ($LASTEXITCODE -or (Get-FileHash -LiteralPath $archive).Hash.ToLowerInvariant() -cne $pin.archiveSha256) { throw 'Invalid Firefox download' }
$env:ALIASMODE_FIREFOX_ARCHIVE = $archive
$env:ALIASMODE_FIREFOX_ARCHIVE_SHA256 = $pin.archiveSha256
$env:ALIASMODE_FIREFOX_EXECUTABLE_SHA256 = $pin.sha256
bun run desktop:prepare
if ($LASTEXITCODE) { throw 'Rust test resources unavailable' }
cargo fmt --manifest-path src-tauri/Cargo.toml -- --check
if ($LASTEXITCODE) { throw 'Rust formatting failed' }
foreach ($feature in 'managed-portable', 'managed-portable-slim') {
  $rustLog = "$env:RUNNER_TEMP/rust-tests-$feature.log"
  cargo test --locked --manifest-path src-tauri/Cargo.toml --features $feature 2>&1 | Tee-Object -FilePath $rustLog
  if ($LASTEXITCODE) { throw "Rust tests failed for $feature" }
  $rows = [regex]::Matches((Get-Content $rustLog -Raw), '(?m)^test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored;')
  $passed = 0
  foreach ($row in $rows) {
    $passed += [int]$row.Groups[1].Value
    if ([int]$row.Groups[2].Value -or [int]$row.Groups[3].Value) { throw "Failed or ignored Rust tests for $feature" }
  }
  if (!$passed) { throw "No passing Rust tests for $feature" }
  "Rust tests ($feature) passed $passed, failed 0, ignored 0" | Add-Content $env:GITHUB_STEP_SUMMARY
}
Assert-ExactTree --after-cargo
cargo fetch --locked --manifest-path src-tauri/Cargo.toml --target x86_64-pc-windows-msvc
if ($LASTEXITCODE) { throw 'Cannot prepare Slim dependencies' }
Assert-Checks
Assert-ExactTree
$name = "upstream-slim-test-$sha"
bun run portable:build --managed --slim --debug --offline --record-tree --output-name $name
if ($LASTEXITCODE) { throw 'Slim build failed' }
Assert-ExactTree --after-cargo
Assert-Checks
bun "$PSScriptRoot/package-managed.ts" $name $sha --slim
if ($LASTEXITCODE) { throw 'Slim ZIP verification failed' }
Assert-ExactTree
$zip = "dist/$name.zip"
$hash = (Get-FileHash -LiteralPath $zip).Hash.ToLowerInvariant()
if ((Get-Content "$zip.sha256" -Raw).Trim() -cne "$hash  $name.zip") { throw 'ZIP hash mismatch' }
pwsh -NoProfile -File "$PSScriptRoot/test-portable.ps1" -Managed -Package "dist/$name.unpacked" -Slim
if ($LASTEXITCODE) { throw 'Extracted Slim smoke failed' }
Assert-ExactTree --after-cargo
Assert-Checks
if ((Get-FileHash -LiteralPath $zip).Hash.ToLowerInvariant() -cne $hash) { throw 'ZIP changed after verification' }
"## Test only - Windows Slim", "$name.zip SHA256 $hash", "Source $sha" | Add-Content $env:GITHUB_STEP_SUMMARY
