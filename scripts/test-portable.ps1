# Run in a separate pwsh process. All test writes go into a new synthetic installation.
[CmdletBinding()]
param([string]$Package = "dist\AliasModePortable-debug")

$ErrorActionPreference = 'Stop'
$packagePath = (Resolve-Path -LiteralPath $Package).Path
if (!(Test-Path -LiteralPath "$packagePath\aliasmode-portable.json") -or
    (Test-Path -LiteralPath "$packagePath\data")) { throw 'Expected a fresh portable build without data' }
$base = Join-Path $env:TEMP ("portable-test-" + [guid]::NewGuid().ToString('N'))
$out = Join-Path $base 'Копия 1'
$env:APPDATA = Join-Path $base 'Roaming'
$env:LOCALAPPDATA = Join-Path $base 'Local'
$env:ALIASMODE_STATE_ROOT = Join-Path $base 'other'
$env:ALIASMODE_RUNTIME_DESCRIPTOR = Join-Path $base 'wrong.json'
$env:ALIASMODE_DESKTOP_EXE = Join-Path $base 'wrong.exe'
New-Item -ItemType Directory -Path $base,$env:APPDATA,$env:LOCALAPPDATA | Out-Null
$env:ALIASMODE_DEFAULT_DATA_DIR = Join-Path $base 'env-default'
$env:ALIASMODE_DATA_DIR = Join-Path $base 'env-data'
$env:ALIASMODE_RUNTIMES_DIR = Join-Path $base 'env-runtimes'
$pointer = @{
  version = 1
  dataDir = Join-Path $base 'pointer-data'
  runtimesDir = Join-Path $base 'pointer-runtimes'
}
# Valid, writable targets rule out a fallback caused by an unavailable directory.
$decoys = @($env:ALIASMODE_DEFAULT_DATA_DIR, $env:ALIASMODE_DATA_DIR, $env:ALIASMODE_RUNTIMES_DIR,
            $pointer.dataDir, $pointer.runtimesDir)
New-Item -ItemType Directory -Path $decoys | Out-Null
Write-Output "Test directory $base"
robocopy $packagePath $out /E /XJ /R:0 /W:0 /NFL /NDL /NJH /NJS /NP
if ($LASTEXITCODE -gt 7) { throw 'Cannot copy package' }
$sidecar = Join-Path $out 'app\aliasmode-sidecar.exe'
New-Item -ItemType Directory -Path "$out\data" | Out-Null
$pointer | ConvertTo-Json | Set-Content -LiteralPath "$out\data\storage-location.json" -Encoding utf8NoBOM
$pointerHash = (Get-FileHash -LiteralPath "$out\data\storage-location.json").Hash
& $sidecar list
if ($LASTEXITCODE -ne 0 -or !(Test-Path "$out\data\profiles.sqlite")) { throw 'CLI chose the wrong database' }
& $sidecar list --state-root $base 2>$null
if ($LASTEXITCODE -eq 0) { throw 'CLI accepted a different state root' }
& $sidecar list --default-state-root $base 2>$null
if ($LASTEXITCODE -eq 0) { throw 'CLI accepted a different default root' }

function Test-PortableStorage([string]$root, $descriptor) {
  $port = [uint16]$descriptor.port
  $dashboard = Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction Stop
  if ($dashboard.OwningProcess -ne $descriptor.sidecarPid -or $dashboard.LocalAddress -ne '127.0.0.1') {
    throw 'Unexpected dashboard listener'
  }
  $origin = "http://127.0.0.1:$port"
  $api = "$origin/ui/api/storage"
  $info = Invoke-RestMethod -Uri $api -NoProxy -MaximumRedirection 0 -TimeoutSec 15
  if (!$info.ok -or !$info.portable -or $info.defaultDataDir -ne "$root\data" -or
      $info.activeDataDir -ne "$root\data" -or $info.activeRuntimesDir -ne "$root\data\runtimes" -or
      $info.customDataDir -or $info.customRuntimesDir -or $info.warning -or $info.restartRequired -or
      $info.configuredDataDir -or $info.configuredRuntimesDir -or
      $info.envOverrides.dataDir -or $info.envOverrides.runtimesDir) {
    throw 'Portable storage settings escaped the package or followed an override'
  }
  $requests = @{
    validate = @{ kind = 'data'; path = $pointer.dataDir }
    migrate = @{ dataDir = $pointer.dataDir; runtimesDir = $pointer.runtimesDir; keepBackup = $true }
    reset = @{ kind = 'all' }
  }
  foreach ($operation in $requests.Keys) {
    $result = Invoke-RestMethod -Method Post -Uri "$api/$operation" -Headers @{ Origin = $origin } `
      -ContentType 'application/json' -Body ($requests[$operation] | ConvertTo-Json -Compress) `
      -NoProxy -MaximumRedirection 0 -TimeoutSec 15 -SkipHttpErrorCheck -StatusCodeVariable status
    if ($status -ne 403 -or $result.error -ne 'Move the entire portable folder instead.') {
      throw "Expected portable storage rejection for $operation, got HTTP $status"
    }
  }
  Write-Output 'PASS - portable storage paths fixed, validate/migrate/reset rejected'
}
Add-Type -TypeDefinition @'
using System;
using System.Text;
using System.Runtime.InteropServices;
public static class PortableSmoke {
 delegate bool Callback(IntPtr window, IntPtr param);
 [DllImport("user32.dll")] static extern bool EnumWindows(Callback callback, IntPtr param);
 [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr window, out int pid);
 [DllImport("user32.dll")] static extern int GetClassName(IntPtr window, StringBuilder name, int size);
 [DllImport("user32.dll")] static extern bool PostMessage(IntPtr window, int msg, IntPtr w, IntPtr l);
 public static void Close(int pid) {
  EnumWindows((window, param) => {
   int owner;
   GetWindowThreadProcessId(window, out owner);
   if (owner == pid) {
    var name = new StringBuilder(128);
    GetClassName(window, name, 128);
    if (name.ToString()=="Tauri Window") PostMessage(window,16,IntPtr.Zero,IntPtr.Zero);
   }
   return true;
  }, IntPtr.Zero);
 }
}
'@
function Test-PortableDesktop([string]$root,[bool]$create) {
  $exe=Join-Path $root 'app\aliasmode.exe'
  $helper=Join-Path $root 'app\aliasmode-mcp.exe'
  $marker=Join-Path $root 'data\agent-runtime.json'
  $proc=Start-Process -FilePath $exe -ArgumentList '--background' -WorkingDirectory $base -WindowStyle Hidden -PassThru -RedirectStandardError "$base\stderr-$create.log"
  try {
    $deadline=(Get-Date).AddSeconds(45)
    while(!(Test-Path $marker) -and !$proc.HasExited -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 250 }
    if(!(Test-Path $marker)){Get-Content "$base\stderr-$create.log" -Tail 6; throw "No readiness descriptor. Exit $($proc.ExitCode)"}
    $r=Get-Content $marker -Raw | ConvertFrom-Json
    if($r.desktopPid -ne $proc.Id -or $r.readiness -ne 'local'){throw 'wrong desktop'}
    $listener = Get-NetTCPConnection -LocalPort 50401 -State Listen -ErrorAction Stop
    if ($listener.OwningProcess -ne $r.sidecarPid -or $listener.LocalAddress -ne '127.0.0.1') {
      throw 'Expected an isolated portable loopback endpoint'
    }
    Test-PortableStorage $root $r
    if($create){
      $result= & $helper profiles create --name PortableFixture
      if($LASTEXITCODE -ne 0){throw 'fixture creation failed'}
    }
    $list= & $helper profiles list
    if($LASTEXITCODE -ne 0 -or ($list -join "`n") -notmatch 'PortableFixture'){throw "fixture missing"}
    if(!(Test-Path "$root\data\webview\EBWebView")){throw 'Wrong WebView location'}
    "PASS - desktop + MCP + local profile + WebView ($root)"
  } finally {
    if(!$proc.HasExited){
      [PortableSmoke]::Close($proc.Id)
      if(!$proc.WaitForExit(20000)){throw "Test desktop did not exit. PID $($proc.Id)"}
    }
    if($proc.ExitCode -ne 0 -or (Test-Path $marker)){throw "Unclean exit $($proc.ExitCode)"}
  }
  if (Get-ChildItem -LiteralPath $decoys -Force) { throw 'Storage written into an override directory' }
}
Set-Content -LiteralPath "$out\data\config.json" -Value '{"version":1,"mode":"local","localAnalytics":false}' -Encoding utf8NoBOM
Set-Content -LiteralPath "$out\data\tray.json" -Value '{"version":1,"closeToTray":false}' -Encoding utf8NoBOM
Test-PortableDesktop $out $true
# Repeat with only the on-disk pointer so environment precedence cannot mask it.
$env:ALIASMODE_DEFAULT_DATA_DIR = $null
$env:ALIASMODE_DATA_DIR = $null
$env:ALIASMODE_RUNTIMES_DIR = $null
$moved=Join-Path $base 'Перенос 2'
Move-Item -LiteralPath $out -Destination $moved
Test-PortableDesktop $moved $false
if ((Get-FileHash -LiteralPath "$moved\data\storage-location.json").Hash -ne $pointerHash) {
  throw 'Storage pointer was modified'
}
if((Test-Path $env:ALIASMODE_STATE_ROOT) -or (Test-Path $out)){throw 'state leaked outside portable root'}
if (Get-ChildItem -LiteralPath $base -Directory | Where-Object { $_.FullName -notin (@($moved,$env:APPDATA,$env:LOCALAPPDATA) + $decoys) }) {
  throw 'Unexpected directory outside the moved package'
}
if (Get-ChildItem -LiteralPath $env:APPDATA,$env:LOCALAPPDATA -Filter '*aliasmode*' -Force) { throw 'AliasMode state in AppData' }
$source = Join-Path $base 'Offline data'
# WebView2 can release its final handles just after the desktop exits.
$deadline = (Get-Date).AddSeconds(15)
while ($true) {
  try { [IO.Directory]::Move((Join-Path $moved 'data'), $source); break }
  catch [System.IO.IOException], [System.UnauthorizedAccessException] {
    if ((Get-Date) -ge $deadline) { throw }
    Start-Sleep -Milliseconds 250
  }
}
$db = Join-Path $source 'profiles.sqlite'
$before = (Get-FileHash -LiteralPath $db).Hash
$version = (Get-Item "$moved\app\aliasmode.exe").VersionInfo.ProductVersion
& "$moved\app\aliasmode-sidecar.exe" portable-import --from $source --version $version
if ($LASTEXITCODE -ne 0 -or (Get-FileHash -LiteralPath $db).Hash -ne $before) { throw 'Offline import failed' }
if (Test-Path -LiteralPath "$moved\data\storage-location.json") { throw 'Imported an external storage pointer' }
& "$moved\app\aliasmode-sidecar.exe" portable-import --from $source --version $version 2>$null
if ($LASTEXITCODE -eq 0) { throw 'Import overwrote an existing profile store' }
Test-PortableDesktop $moved $false
Write-Output "PASS - offline Local import preserved source and refused overwrite"
Set-Content -LiteralPath "$moved\aliasmode-portable.json" -Value '{}' -Encoding utf8NoBOM
$invalid = Start-Process -FilePath "$moved\app\aliasmode.exe" -ArgumentList '--background' -WindowStyle Hidden -PassThru
if (!$invalid.WaitForExit(15000) -or $invalid.ExitCode -eq 0) { throw 'Desktop accepted invalid marker' }
& "$moved\app\aliasmode-mcp.exe" version 2>$null
if ($LASTEXITCODE -eq 0) { throw 'MCP accepted invalid marker' }
Write-Output "PASS - invalid manifest rejected"
# Only the disposable copy created by this invocation can be removed.
if ((Resolve-Path -LiteralPath $base).Path -ne $base -or (Split-Path $base -Leaf) -notmatch '^portable-test-[a-f0-9]{32}$') {
  throw 'Unexpected scratch path'
}
Remove-Item -LiteralPath $base -Recurse -Force
exit 0
