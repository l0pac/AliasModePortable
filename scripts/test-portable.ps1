# Run in a separate pwsh process. All test writes go into a new synthetic installation.
[CmdletBinding()]
param([string]$Package = "dist\AliasModePortable-debug", [switch]$Managed, [switch]$Slim)

$ErrorActionPreference = 'Stop'
$packagePath = (Resolve-Path -LiteralPath $Package).Path
if (!(Test-Path -LiteralPath "$packagePath\aliasmode-portable.json") -or
    (Test-Path -LiteralPath "$packagePath\data")) { throw 'Expected a fresh portable build without data' }
# Use the runner's short workspace when available. Resolve 8.3 components
# for storage assertions, but keep the caller's spelling for simple launches.
$scratch = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP }
           elseif ($Managed) { (Resolve-Path "$PSScriptRoot\..\src-tauri\target").Path }
           else { $env:TEMP }
if (![IO.Path]::IsPathFullyQualified($scratch)) { throw 'Expected an absolute scratch directory' }
$physical = [IO.Path]::GetFullPath($scratch)
$leaf = "portable-test-" + [guid]::NewGuid().ToString('N')
$base = Join-Path $physical $leaf
$launchBase = Join-Path $scratch $leaf
$logs = if ($env:BB_THREAD_STORAGE) { $env:BB_THREAD_STORAGE } else { $base }
if ($Slim -and !$Managed) { throw 'Slim requires Managed' }
$pair = ''
if ($Managed) {
  $pair = (Get-Content "$packagePath\current.json" -Raw | ConvertFrom-Json).pair
  if ($pair -cnotmatch '^sets/[a-f0-9]{32}$') { throw 'Invalid build pointer' }
  $pair = $pair.Replace('/','\')
  if (Get-ChildItem "$packagePath\$pair\data" -Force) { throw 'Expected an empty build' }
}
function Get-NodeImage([string]$root,[string]$active) {
  if ($Slim) { return "$root\runtime\node.exe" }
  return "$active\app\playwright\node\node.exe"
}
function Get-SidecarImage([string]$root,[string]$active) {
  if ($Slim) { return "$root\runtime\bun.exe" }
  return "$active\app\aliasmode-sidecar.exe"
}
function Get-TestPair([string]$root) {
  if ($Managed) { return Join-Path $root $pair }
  return $root
}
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
$active = Get-TestPair $out
$sidecar = if ($Managed) { Join-Path $out.ToLowerInvariant() 'ALIASMODE-CLI.EXE' } else { "$out\app\aliasmode-sidecar.exe" }
if ($Slim) {
  if (Test-Path "$out\runtime") { throw 'Preinstalled runtime in Slim package' }
  # Hide the build tools from every app process, including MCP discovery.
  $fixtureBun = (Get-Command bun.exe).Source
  $env:PATH = "$env:SystemRoot\System32;$env:SystemRoot"
  $env:ALIASMODE_RUNTIME_OFFLINE = '1'
  & "$out\AliasModeUpdate.exe" status 2>$null
  if (!$LASTEXITCODE -or (Test-Path "$out\runtime")) { throw 'Unexpected offline bootstrap' }
  $env:ALIASMODE_RUNTIME_OFFLINE = $null
  $status = & "$out\AliasModeUpdate.exe" status
  if ($LASTEXITCODE -or !($status | ConvertFrom-Json).ok) { throw 'Cold Slim bootstrap failed' }
  $env:ALIASMODE_RUNTIME_OFFLINE = '1'
  function Open-RuntimeTestWriter([string]$path, [IO.FileMode]$mode) {
    # Retry only sharing and lock violations while acquiring the exclusive test handle.
    for ($retry = 0; ; $retry++) {
      try { return [IO.File]::Open($path, $mode, 'Write', 'None') }
      catch [IO.IOException] {
        if ($retry -ge 20 -or $_.Exception.HResult -notin 0x80070020,0x80070021) { throw }
        Start-Sleep -Milliseconds 100
      }
    }
  }
  foreach ($item in @{
      'bun.exe' = '3317ecb8c97997ad4e3e48faf133a2bc58feab9fb7c73d7551c7a2cfefa0934a'
      'node.exe' = '0d0f5e39f9f3d9587bc19f73eab3c2c9c4903fd02d6dbf9c853dd81b3d95fad4'
      'webgl_data.db' = 'd293cabe7b546bf4ac3a2fb6c3cb6aee9891910659299d61fa2c88944d38c45d'
    }.GetEnumerator()) {
    $file = Join-Path "$out\runtime" $item.Key
    if ((Get-FileHash -LiteralPath $file).Hash -ne $item.Value) { throw "Runtime pin mismatch for $($item.Key)" }
    $size = (Get-Item $file).Length
    $writer = Open-RuntimeTestWriter $file 'Append'
    try { $writer.WriteByte(0) } finally { $writer.Dispose() }
    try {
      & $sidecar list 2>$null
      if (!$LASTEXITCODE) { throw "CLI accepted corrupt runtime file $($item.Key)" }
      & "$out\AliasModeUpdate.exe" status 2>$null
      if (!$LASTEXITCODE) { throw "Updater accepted corrupt runtime file $($item.Key)" }
    } finally {
      $writer = Open-RuntimeTestWriter $file 'Open'
      try { $writer.SetLength($size) } finally { $writer.Dispose() }
    }
    $alias = Join-Path $base 'linked.exe'
    New-Item -ItemType HardLink -Path $alias -Target $file | Out-Null
    try {
      & "$out\aliasmode-mcp.exe" version 2>$null
      if (!$LASTEXITCODE) { throw "MCP accepted linked runtime file $($item.Key)" }
    } finally { [IO.File]::Delete($alias) }
  }
  $assets = @("$out\slim\AliasModeUpdate.js", "$active\app\playwright\agent\sidecar.js",
    "$out\slim\fingerprint-network-definition.zip", "$out\slim\input-network-definition.zip",
    "$out\slim\header-network-definition.zip")
  foreach ($target in $assets) {
    $original = [IO.File]::ReadAllBytes($target)
    try {
      [IO.File]::AppendAllText($target, ' ')
      if ($target -like '*AliasModeUpdate.js') { & "$out\AliasModeUpdate.exe" status 2>$null }
      else { & "$out\aliasmode-mcp.exe" version 2>$null }
      if (!$LASTEXITCODE) { throw 'Modified Slim asset accepted' }
    } finally { [IO.File]::WriteAllBytes($target, $original) }
  }
  & "$out\aliasmode-mcp.exe" version
  if ($LASTEXITCODE) { throw 'Offline version check failed' }
  & "$out\runtime\node.exe" --input-type=module --eval 'import {pathToFileURL} from "node:url"; const sync = await import(pathToFileURL(process.argv[1])); if (typeof sync.createSyncOwner !== "function") process.exit(1)' "$active\app\playwright\synchronizer-worker.mjs"
  if ($LASTEXITCODE) { throw 'Packaged synchronizer worker or Playwright dependency unavailable' }
  $cache = "$out\runtime"
  $saved = "$base\saved-cache"
  [IO.Directory]::Move($cache, $saved)
  try {
    New-Item -ItemType Junction -Path $cache -Target $saved | Out-Null
    try {
      & $sidecar list 2>$null
      if (!$LASTEXITCODE) { throw 'CLI followed redirected runtime cache' }
    } finally { [IO.Directory]::Delete($cache) }
  } finally { [IO.Directory]::Move($saved, $cache) }
  if (Get-ChildItem "$active\data" -Force) { throw 'Runtime preparation initialized data' }
  'PASS - verified first download, offline refusal, corrupt and linked runtime files denied, data empty'
}
if (!$Managed) { New-Item -ItemType Directory -Path "$active\data" | Out-Null }
$pointer | ConvertTo-Json | Set-Content -LiteralPath "$active\data\storage-location.json" -Encoding utf8NoBOM
$pointerHash = (Get-FileHash -LiteralPath "$active\data\storage-location.json").Hash
& $sidecar list
if ($LASTEXITCODE -ne 0 -or !(Test-Path "$active\data\profiles.sqlite")) { throw 'CLI chose the wrong database' }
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
  if ($Slim) {
    foreach ($page in '/', '/tray-panel') {
      $html = (Invoke-WebRequest -UseBasicParsing -Uri "$origin$page" -NoProxy -MaximumRedirection 0 -TimeoutSec 10).Content
      $assets = [regex]::Matches($html, '(?:src|href)="\./([a-z0-9._-]+\.(?:js|css))"')
      if ($assets.Count -lt 2) { throw "Missing dashboard resources for $page" }
      foreach ($asset in $assets) {
        $resource = Invoke-WebRequest -UseBasicParsing -Uri "$origin/$($asset.Groups[1].Value)" -NoProxy -MaximumRedirection 0 -TimeoutSec 10
        if ($resource.RawContentLength -lt 100 -or [string]$resource.Headers.'Content-Type' -notmatch 'javascript|css') {
          throw 'Missing dashboard JS or CSS'
        }
      }
    }
  }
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
function Test-ManagedMcp([string]$root,[string]$active,[switch]$DirectNode) {
  foreach ($exe in "$root\AliasModePortable.exe","$active\app\aliasmode.exe") {
    $bytes = [IO.File]::ReadAllBytes($exe)
    $pe = [BitConverter]::ToInt32($bytes,60)
    if ([BitConverter]::ToUInt16($bytes,$pe+92) -ne 2) { throw 'Expected GUI subsystem' }
  }
  if ($DirectNode) {
    $start = [Diagnostics.ProcessStartInfo]::new((Get-NodeImage $root $active))
    # Run only the shipped guard, so eager MCP discovery cannot start a second
    # lock holder and mask a missing handle in Node.
    $start.ArgumentList.Add('--input-type=module')
    $start.ArgumentList.Add('--eval')
    $start.ArgumentList.Add('import {pathToFileURL} from "node:url"; await import(new URL("managed-host.mjs", pathToFileURL(process.argv[1]))); process.stdin.resume(); console.log("admitted")')
    $start.ArgumentList.Add("$active\app\playwright\agent\mcp-host.mjs")
    $start.Environment['ALIASMODE_PORTABLE_RUN'] = 'a' * 32
    foreach ($dir in 'app','data') {
      $start.Environment["ALIASMODE_PORTABLE_$($dir.ToUpperInvariant())"] = [Convert]::ToHexString([Text.Encoding]::UTF8.GetBytes("$active\$dir")).ToLowerInvariant()
    }
  } else {
    $start = [Diagnostics.ProcessStartInfo]::new("$root\ALIASMODE-MCP.EXE")
    $start.ArgumentList.Add('serve')
  }
  $start.CreateNoWindow = $true
  $start.UseShellExecute = $false
  $start.RedirectStandardInput = $start.RedirectStandardOutput = $true
  if ($DirectNode) {
    foreach ($file in 'gate.lock','session.lock','access.lock') {
      $lock = [IO.File]::Open("$root\$file",'Open','Read','None')
      try {
        $blocked = [Diagnostics.Process]::Start($start)
        $blocked.StandardInput.Close()
        if (!$blocked.WaitForExit(10000) -or $blocked.ExitCode -ne 1) { throw "Node accepted exclusive $file" }
      } finally { $lock.Dispose() }
    }
  }
  $server = [Diagnostics.Process]::Start($start)
  try {
    if ($DirectNode) {
      if ($server.StandardOutput.ReadLineAsync().WaitAsync([TimeSpan]::FromSeconds(10)).Result -ne 'admitted') { throw 'Node guard failed' }
    } else {
      $request = '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}}}'
      $server.StandardInput.WriteLine($request)
      $reply = $server.StandardOutput.ReadLineAsync().WaitAsync([TimeSpan]::FromSeconds(20)).Result | ConvertFrom-Json
      if ($reply.id -ne 1 -or !$reply.result.serverInfo) { throw 'MCP handshake failed' }
    }
    foreach ($file in 'session.lock','access.lock') {
      foreach ($access in 'Read','Write','Rename') {
        try {
          if ($access -eq 'Rename') { [IO.File]::Move("$root\$file","$root\$file.moved") }
          elseif ($access -eq 'Write') { ([IO.File]::Open("$root\$file",'Open','Write','ReadWrite,Delete')).Dispose() }
          else { ([IO.File]::Open("$root\$file",'Open','Read','None')).Dispose() }
          throw "MCP allowed $access on $file"
        } catch [IO.IOException] {
          if (($_.Exception.HResult -band 65535) -ne 32) { throw }
        }
      }
    }
    if (!$DirectNode) {
      $image = Get-SidecarImage $root $active
      $worker = Get-CimInstance Win32_Process -Filter "ParentProcessId = $($server.Id) AND Name = '$(Split-Path $image -Leaf)'"
      if ($worker.ExecutablePath -ne $image) { throw 'Wrong MCP sidecar' }
      $node = Get-CimInstance Win32_Process -Filter "ParentProcessId = $($worker.ProcessId) AND Name = 'node.exe'"
      if ($node.ExecutablePath -ne (Get-NodeImage $root $active)) { throw 'Wrong MCP host' }
      $server.StandardInput.WriteLine('{"jsonrpc":"2.0","method":"notifications/initialized"}')
      $server.StandardInput.WriteLine('{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"aliasmode_profiles_list","arguments":{}}}')
      $response = $server.StandardOutput.ReadLineAsync().WaitAsync([TimeSpan]::FromSeconds(60)).Result | ConvertFrom-Json
      $launcher = Get-CimInstance Win32_Process -Filter "ParentProcessId = $($node.ProcessId) AND Name = 'AliasModePortable.exe'"
      if ($launcher.ExecutablePath -ne "$root\AliasModePortable.exe" -or $launcher.CommandLine -notmatch '--background') { throw 'Missing root launcher' }
      $startResult = Get-Process -Id $launcher.ProcessId
      # Retain the process handle so Get-Process can report the exit code after shutdown.
      $null = $startResult.Handle
      Write-Host "MCP PID $($server.Id) -> sidecar $($worker.ProcessId) -> Node $($node.ProcessId) -> launcher $($launcher.ProcessId)"
      if ($response.id -ne 2 -or !$response.result -or $response.result.isError) { throw 'MCP tool failed' }
    }
  } finally {
    $server.StandardInput.Close()
    if (!$server.WaitForExit(15000) -or $server.ExitCode) { throw "MCP PID $($server.Id) did not exit cleanly" }
  }
  Write-Host "PASS - locks and shutdown PID $($server.Id), standalone Node guard = $DirectNode"
  if (!$DirectNode) { return $startResult }
  foreach ($file in 'session.lock','access.lock') { ([IO.File]::Open("$root\$file",'Open','Read','None')).Dispose() }
}
function Test-ManagedRefusals([string]$root,[string]$active,[string]$source,[string]$version) {
  $link = Join-Path $base 'junction'
  New-Item -ItemType Junction -Path $link -Target $root | Out-Null
  try {
    & "$link\aliasmode-cli.exe" list 2>$null
    if ($LASTEXITCODE -ne 1) { throw 'Launcher followed junction' }
    & "$link\$pair\app\aliasmode-sidecar.exe" __mcp version 2>$null
    if ($LASTEXITCODE -ne 1 -or (Get-ChildItem "$active\data" -Force)) { throw 'Sidecar followed junction' }
    'PASS - root and direct sidecar rejected junction before initialization'
  } finally {
    if ((Get-Item -LiteralPath $link).LinkType -eq 'Junction') { [IO.Directory]::Delete($link) }
  }
  $inactive = Join-Path "$root\sets" ([guid]::NewGuid().ToString('N'))
  robocopy $active $inactive /E /XJ /R:0 /W:0 /NFL /NDL /NJH /NJS /NP
  if ($LASTEXITCODE -gt 7) { throw 'Cannot create inactive copy' }
  function Assert-Denied([string]$reason, [string]$set = $active) {
    $app = "$set\app"
    $guis = @("$app\aliasmode.exe")
    if ($set -eq $active) {
      $guis += "$root\AliasModePortable.exe"
      & "$root\aliasmode-cli.exe" list 2>$null
      if ($LASTEXITCODE -ne 1) { throw "Root CLI accepted $reason" }
      & "$root\aliasmode-mcp.exe" version 2>$null
      if ($LASTEXITCODE -ne 1) { throw "Root MCP accepted $reason" }
    }
    foreach ($gui in $guis) {
      $attempt = Start-Process $gui -ArgumentList '--background' -WindowStyle Hidden -PassThru
      if (!$attempt.WaitForExit(10000) -or $attempt.ExitCode -ne 1) { throw "GUI accepted $reason, PID $($attempt.Id)" }
    }
    & "$app\aliasmode-mcp.exe" version 2>$null
    if ($LASTEXITCODE -ne 1) { throw "Direct MCP accepted $reason" }
    & "$app\aliasmode-sidecar.exe" list 2>$null
    if ($LASTEXITCODE -ne 1) { throw "Direct CLI accepted $reason" }
    & "$app\aliasmode-sidecar.exe" __mcp version 2>$null
    if ($LASTEXITCODE -ne 1) { throw "Direct sidecar MCP accepted $reason" }
    $errorText = & "$app\aliasmode-sidecar.exe" portable-import --from $source --version $version 2>&1
    if ($LASTEXITCODE -ne 1 -or "$errorText" -notmatch 'cannot open its data folder') { throw "Import passed admission for $reason" }
    if ((Get-ChildItem "$active\data","$inactive\data" -Force) -or (Test-Path "$root\data")) {
      throw "Data touched during $reason"
    }
    "PASS - rejected $reason before initialization"
  }
  Assert-Denied 'inactive snapshot' $inactive
  & (Get-NodeImage $root $inactive) "$inactive\app\playwright\agent\mcp-host.mjs" 2>$null
  if ($LASTEXITCODE -ne 1) { throw 'Inactive Node host accepted direct startup' }
  $current = [IO.File]::ReadAllText("$root\current.json")
  $journal = [IO.File]::ReadAllText("$root\journal.json")
  $manifest = [IO.File]::ReadAllText("$root\aliasmode-portable.json")
  foreach ($name in 'current.json','journal.json','aliasmode-portable.json') {
    [IO.File]::Move("$root\$name","$root\$name.absent")
    try {
      Assert-Denied "missing $name"
      if (Test-Path -LiteralPath "$root\$name") { throw "Recreated $name on startup" }
    } finally { [IO.File]::Move("$root\$name.absent","$root\$name") }
  }
  [IO.File]::WriteAllText("$root\current.json",'{"pair":"sets/../../app"}')
  Assert-Denied 'traversal'
  [IO.File]::WriteAllText("$root\current.json",'{"pair":"sets/' + (Split-Path $inactive -Leaf) + '"}')
  Assert-Denied 'current pointing to another valid set'
  [IO.File]::WriteAllText("$root\current.json",$current)
  [IO.File]::WriteAllText("$root\journal.json",$journal.Replace('"checksum":"','"checksum":"0'))
  Assert-Denied 'bad journal checksum'
  $payload = ($journal | ConvertFrom-Json).payload.Replace('"tx":null','"tx":{"phase":"switching"}')
  $checksum = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($payload))).ToLowerInvariant()
  [IO.File]::WriteAllText("$root\journal.json",([ordered]@{payload=$payload;checksum=$checksum} | ConvertTo-Json -Compress))
  Assert-Denied 'interrupted transaction with valid checksum'
  [IO.File]::WriteAllText("$root\journal.json",$journal)
  [IO.File]::WriteAllText("$root\aliasmode-portable.json",'{"product":"AliasModePortable","schema":1}')
  Assert-Denied 'legacy portable marker'
  [IO.File]::WriteAllText("$root\aliasmode-portable.json",$manifest)
  foreach ($file in 'gate.lock','session.lock','access.lock') {
    $lock = [IO.File]::Open("$root\$file",'Open','Read','None')
    try { Assert-Denied "exclusive $file" } finally { $lock.Dispose() }
  }
  [IO.File]::WriteAllText("$root\update.block",'')
  Assert-Denied 'persistent update prohibition'
  Remove-Item -LiteralPath "$root\update.block"
  $env:ALIASMODE_PORTABLE_RUN = 'a' * 32
  try {
    Assert-Denied 'incomplete launch context'
    $env:ALIASMODE_PORTABLE_APP = [Convert]::ToHexString([Text.Encoding]::UTF8.GetBytes("$active\app")).ToLowerInvariant()
    $env:ALIASMODE_PORTABLE_DATA = [Convert]::ToHexString([Text.Encoding]::UTF8.GetBytes("$inactive\data")).ToLowerInvariant()
    Assert-Denied 'mismatched launch data'
  } finally {
    $env:ALIASMODE_PORTABLE_RUN = $null
    $env:ALIASMODE_PORTABLE_APP = $null
    $env:ALIASMODE_PORTABLE_DATA = $null
  }

  & "$root\aliasmode-cli.exe" portable-import --from $source --version $version 2>$null
  if ($LASTEXITCODE -eq 0) { throw 'Import accepted foreign set' }
  [IO.Directory]::Move($inactive, (Join-Path $base 'inactive-fixture'))
  # Another process mentions this exact source. The root CLI must not
  # accidentally suppress it when excluding its own forwarding command line.
  $fixture = if ($Slim) { $fixtureBun } else { (Get-Command bun.exe).Source }
  $start = [Diagnostics.ProcessStartInfo]::new($fixture)
  $start.CreateNoWindow = $true
  $start.UseShellExecute = $false
  $start.RedirectStandardInput = $start.RedirectStandardOutput = $true
  foreach ($arg in @('-e','console.log("ready"); await Bun.stdin.text()', '--', $source)) { $start.ArgumentList.Add($arg) }
  $busy = [Diagnostics.Process]::Start($start)
  try {
    if ($busy.StandardOutput.ReadLineAsync().WaitAsync([TimeSpan]::FromSeconds(10)).Result -ne 'ready') { throw 'Fixture failed' }
    $errorText = & "$root\aliasmode-cli.exe" portable-import --from $source --version $version 2>&1
    if ($LASTEXITCODE -ne 1 -or $busy.HasExited -or "$errorText" -notmatch 'Close the source' -or
        (Get-ChildItem "$active\data" -Force)) { throw 'Busy source accepted' }
    "PASS - import rejected unrelated fixture PID $($busy.Id)"
  } finally {
    $busy.StandardInput.Close()
    if (!$busy.WaitForExit(10000) -or $busy.ExitCode) { throw "Fixture PID $($busy.Id) did not exit cleanly" }
  }
}
function Test-PortableDesktop([string]$root,[bool]$create) {
  $active = Get-TestPair $root
  $exe = if ($Managed) { "$root\aliasmodeportable.exe".ToLowerInvariant() }
         else { Join-Path $launchBase (Split-Path $root -Leaf) 'app\aliasmode.exe' }
  $helper = if ($Managed) { "$root\aliasmode-mcp.exe" } else { "$active\app\aliasmode-mcp.exe" }
  $marker=Join-Path $active 'data\agent-runtime.json'
  if (Test-Path $marker) { throw 'Stale descriptor' }
  if (Get-NetTCPConnection -LocalPort 50401 -State Listen -ErrorAction SilentlyContinue) { throw 'Portable port occupied' }
  $stderr = Join-Path $logs ("desktop-" + [guid]::NewGuid().ToString('N') + ".log")
  $proc = if ($Managed -and $create) { Test-ManagedMcp $root $active } else {
    Start-Process -FilePath $exe -ArgumentList '--background' -WorkingDirectory $base -WindowStyle Hidden -PassThru -RedirectStandardError $stderr
  }
  $desktop = $proc
  $gate = $null
  try {
    $deadline=(Get-Date).AddSeconds(45)
    while(!(Test-Path $marker) -and !$proc.HasExited -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 250 }
    if (!(Test-Path $marker)) {
      # Never print arbitrary desktop/sidecar stderr or runtime credentials.
      $failed = (Test-Path -LiteralPath $stderr) -and
        (Select-String -LiteralPath $stderr -SimpleMatch 'sidecar exited during startup' -Quiet)
      Write-Warning "No descriptor for PID $($proc.Id), sidecar exited early=$failed, image length=$($exe.Length), data length=$($active.Length + 5), alternate spelling=$($launchBase -cne $base)"
      throw "No readiness descriptor. Exit $($proc.ExitCode)"
    }
    $r=Get-Content $marker -Raw | ConvertFrom-Json
    if ($Managed) {
      $child = Get-CimInstance Win32_Process -Filter "ParentProcessId = $($proc.Id) AND ProcessId = $([int]$r.desktopPid)"
      if ($child.ExecutablePath -ne "$active\app\aliasmode.exe") { throw 'Wrong desktop child' }
      $desktop = Get-Process -Id $child.ProcessId
    }
    $worker = Get-CimInstance Win32_Process -Filter "ParentProcessId = $($desktop.Id) AND ProcessId = $([int]$r.sidecarPid)"
    if ($worker.ExecutablePath -ne (Get-SidecarImage $root $active)) { throw 'Wrong sidecar child' }
    "Launcher PID $($proc.Id), desktop PID $($desktop.Id), sidecar PID $($worker.ProcessId)"
    if($r.desktopPid -ne $desktop.Id -or $r.readiness -ne 'local'){throw 'wrong desktop'}
    $listener = Get-NetTCPConnection -LocalPort 50401 -State Listen -ErrorAction Stop
    if ($listener.OwningProcess -ne $r.sidecarPid -or $listener.LocalAddress -ne '127.0.0.1') {
      throw 'Expected an isolated portable loopback endpoint'
    }
    Test-PortableStorage $active $r
    if($create){
      $result= & $helper profiles create --name PortableFixture
      if($LASTEXITCODE -ne 0){throw 'fixture creation failed'}
    }
    $list= & $helper profiles list
    if($LASTEXITCODE -ne 0 -or ($list -join "`n") -notmatch 'PortableFixture'){throw "fixture missing"}
    if(!(Test-Path "$active\data\webview\EBWebView")){throw 'Wrong WebView location'}
    if ($Managed) {
      $gate = [IO.File]::Open("$root\gate.lock",'Open','Read','None')
      try {
        $exclusive = [IO.File]::Open("$root\session.lock",'Open','Read','None')
        $exclusive.Dispose()
        throw 'Session not held'
      } catch [IO.IOException] {
        if (($_.Exception.HResult -band 65535) -ne 32) { throw }
      }
      & "$root\aliasmode-cli.exe" list 2>$null
      if (!$LASTEXITCODE) { throw 'Gate did not block new CLI' }
    }
    "PASS - desktop + MCP + local profile + WebView ($root)"
  } finally {
    if(!$desktop.HasExited){
      [PortableSmoke]::Close($desktop.Id)
    }
    if(!$proc.HasExited){
      if(!$proc.WaitForExit(20000)){throw "Test desktop did not exit. PID $($proc.Id)"}
    }
    if ($gate) {
      $gate.Dispose()
      ([IO.File]::Open("$root\session.lock",'Open','Read','None')).Dispose()
      'PASS - gate denied CLI during live session, exclusive session available after clean shutdown'
    }
    if($proc.ExitCode -ne 0 -or (Test-Path $marker)){throw "Unclean exit $($proc.ExitCode)"}
  }
  if (Get-ChildItem -LiteralPath $decoys -Force) { throw 'Storage written into an override directory' }
}
Set-Content -LiteralPath "$active\data\config.json" -Value '{"version":1,"mode":"local","localAnalytics":false}' -Encoding utf8NoBOM
Set-Content -LiteralPath "$active\data\tray.json" -Value '{"version":1,"closeToTray":false}' -Encoding utf8NoBOM
if ($Managed) {
  # Exercise the two secondary Bun commands without a cloud connection or
  # opening the interactive import dialog. Never probe a real legacy source.
  $oldTemp = $env:TEMP,$env:TMP,$env:TMPDIR
  Push-Location "$active\data"
  try {
    $env:TEMP = $env:TMP = $env:TMPDIR = 'tmp'
    if ((Resolve-Path $env:TEMP).Path -cne "$active\data\tmp") { throw 'Unexpected secondary TEMP' }
    $result = & "$active\app\aliasmode-sidecar.exe" __import-cloakpit --state-root "$active\data" --source "$base\missing-source"
    if ($LASTEXITCODE -ne 1 -or ($result | ConvertFrom-Json).message -notmatch 'No profiles.sqlite') { throw 'Import sidecar did not reach isolated source' }
    & "$active\app\aliasmode-mcp.exe" version
    if ($LASTEXITCODE) { throw 'Secondary MCP failed' }
    'PASS - import and MCP with relative TEMP in Cyrillic data path'
  } finally {
    $env:TEMP,$env:TMP,$env:TMPDIR = $oldTemp
    Pop-Location
  }
}
Test-PortableDesktop $out $true
# Repeat with only the on-disk pointer so environment precedence cannot mask it.
$env:ALIASMODE_DEFAULT_DATA_DIR = $null
$env:ALIASMODE_DATA_DIR = $null
$env:ALIASMODE_RUNTIMES_DIR = $null
$moved=Join-Path $base 'Перенос 2'
Move-Item -LiteralPath $out -Destination $moved
$active = Get-TestPair $moved
if ($Managed) { Test-ManagedMcp $moved $active -DirectNode }
Test-PortableDesktop $moved $false
if ((Get-FileHash -LiteralPath "$active\data\storage-location.json").Hash -ne $pointerHash) {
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
  try { [IO.Directory]::Move((Join-Path $active 'data'), $source); break }
  catch [System.IO.IOException], [System.UnauthorizedAccessException] {
    if ((Get-Date) -ge $deadline) { throw }
    Start-Sleep -Milliseconds 250
  }
}
$db = Join-Path $source 'profiles.sqlite'
$before = (Get-FileHash -LiteralPath $db).Hash
$version = (Get-Item "$active\app\aliasmode.exe").VersionInfo.ProductVersion
$importer = "$active\app\aliasmode-sidecar.exe"
if ($Managed) {
  New-Item -ItemType Directory -Path "$active\data" | Out-Null
  Test-ManagedRefusals $moved $active $source $version
  $importer = Join-Path $moved.ToLowerInvariant() 'ALIASMODE-CLI.EXE'
}
& $importer portable-import --from $source --version $version
if ($LASTEXITCODE -ne 0 -or (Get-FileHash -LiteralPath $db).Hash -ne $before) { throw 'Offline import failed' }
if ($Managed) {
  $previous = $pair
  $pair = (Get-Content "$moved\current.json" -Raw | ConvertFrom-Json).pair.Replace('/','\')
  if ($pair -ceq $previous -or $pair -cnotmatch '^sets\\[a-f0-9]{32}$') { throw 'Import did not switch pair' }
  $active = Get-TestPair $moved
  if (!(Test-Path "$active\data\import-manifest.json")) { throw 'Missing import manifest' }
}
if (Test-Path -LiteralPath "$active\data\storage-location.json") { throw 'Imported an external storage pointer' }
& $importer portable-import --from $source --version $version 2>$null
if ($LASTEXITCODE -eq 0) { throw 'Import overwrote an existing profile store' }
Test-PortableDesktop $moved $false
Write-Output "PASS - offline Local import preserved source and refused overwrite"
Set-Content -LiteralPath "$moved\aliasmode-portable.json" -Value '{}' -Encoding utf8NoBOM
$invalid = Start-Process -FilePath "$active\app\aliasmode.exe" -ArgumentList '--background' -WindowStyle Hidden -PassThru
if (!$invalid.WaitForExit(15000) -or $invalid.ExitCode -eq 0) { throw 'Desktop accepted invalid marker' }
& "$active\app\aliasmode-mcp.exe" version 2>$null
if ($LASTEXITCODE -eq 0) { throw 'MCP accepted invalid marker' }
Write-Output "PASS - invalid manifest rejected"
if ($Managed) {
  if ((Get-ChildItem -LiteralPath $env:APPDATA,$env:LOCALAPPDATA -Filter '*aliasmode*' -Force -Recurse) -or
      (Test-Path "$moved\data") -or (Test-Path "$moved\app") -or (Test-Path $env:ALIASMODE_STATE_ROOT)) {
    throw 'Unexpected portable fallback after refusal'
  }
  Write-Output 'PASS - no AliasMode fallback in isolated AppData or beside sets'
}
# Only the disposable copy created by this invocation can be removed.
if ((Resolve-Path -LiteralPath $base).Path -ne $base -or (Split-Path $base -Leaf) -notmatch '^portable-test-[a-f0-9]{32}$') {
  throw 'Unexpected scratch path'
}
Remove-Item -LiteralPath $base -Recurse -Force
exit 0
