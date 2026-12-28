import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { closeSync, existsSync, fsyncSync, mkdirSync, mkdtempSync, openSync, realpathSync,
  renameSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { check, plain, readFile } from './authority.mjs';
import { MiB } from './metadata.mjs';

export function physical(path, directory = true) {
  path = resolve(path);
  if (process.platform === 'win32') check(/^[A-Za-z]:\\[^:]*$/.test(path), 'Требуется локальный путь без ADS');
  for (let d = dirname(path); d !== dirname(d); d = dirname(d)) plain(d, true);
  plain(path,directory);
  check(relative(path,realpathSync.native(path)) === '', 'Перенаправленный путь');
  return path;
}

export function disjoint(...paths) {
  for (const [i, a] of paths.entries()) for (const b of paths.slice(i+1)) {
    const outside = s => isAbsolute(s) || s === '..' || s.startsWith('..' + sep);
    check(outside(relative(a,b)) && outside(relative(b,a)), 'Каталоги доверия, свидетельств, входа и выхода должны быть раздельны');
  }
}

// Node cannot enumerate NTFS streams. Only start the host-pinned PowerShell 7
// from Program Files. No shell, profile, interpolated script or candidate cwd.
export function checkStreams(roots) {
  if (process.platform !== 'win32') return;
  const exe = process.env.ALIASMODE_TRUSTED_PWSH;
  check(exe && isAbsolute(exe) && /^[a-z]:\\Program Files\\(?:PowerShell\\7|WindowsApps\\Microsoft\.PowerShell_[\w.]+)\\pwsh\.exe$/i.test(exe)
    && relative(exe, realpathSync.native(exe)) === '', 'Укажите доверенный PowerShell 7.2+');
  const script = String.raw`
    $ErrorActionPreference = 'Stop'
    if ($PSVersionTable.PSVersion -lt [version]'7.2') { exit 2 }
    function Check-Path([string]$path) {
      $item = Get-Item -LiteralPath $path -Force
      if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { exit 3 }
      foreach ($s in (Get-Item -LiteralPath $path -Stream * -Force)) {
        if ($s.Stream -ne ':$DATA') { exit 4 }
      }
      if ($item.PSIsContainer) {
        foreach ($child in [IO.Directory]::EnumerateFileSystemEntries($path)) { Check-Path $child }
      }
    }
    foreach ($root in ([Console]::In.ReadToEnd() | ConvertFrom-Json)) { Check-Path $root }
    [Console]::Write('ok')
  `;
  const r = spawnSync(exe, ['-NoLogo','-NoProfile','-NonInteractive','-Command',script], {
    input: JSON.stringify(roots), encoding: 'utf8', windowsHide: true, cwd: dirname(exe),
    env: { ...process.env, POWERSHELL_TELEMETRY_OPTOUT: '1' },
  });
  check(r.status === 0 && r.stdout === 'ok', 'Потоки NTFS, перенаправление или ошибка проверки PowerShell');
}

export function writeNew(path, data) {
  const fd = openSync(path, 'wx', 0o600);
  try { writeFileSync(fd,data); fsyncSync(fd); } finally { closeSync(fd); }
}

export function copyChecked(source, output, files) {
  for (const f of files) {
    const target = join(output, f.path);
    mkdirSync(dirname(target), { recursive: true });
    const fd = openSync(target, 'wx', 0o600);
    try {
      readFile(join(source,f.path), f.size, (read, size) => {
        check(size === f.size, 'Подмена размера');
        const hash = createHash('sha256');
        while (size) {
          const block = read(Math.min(size, MiB));
          writeFileSync(fd, block);
          hash.update(block);
          size -= block.length;
        }
        check(hash.digest('hex') === f.sha256, 'Подмена при копировании');
      });
      fsyncSync(fd);
    } finally { closeSync(fd); }
  }
}

export function stage(output, populate) {
  physical(dirname(output));
  check(!existsSync(output), 'Требуется новый каталог');
  const temp = mkdtempSync(join(dirname(output),'.release-'));
  try {
    populate(temp);
    check(!existsSync(output), 'Каталог уже существует');
    renameSync(temp,output);
  } catch (e) {
    rmSync(temp,{ recursive: true, force: true });
    throw e;
  }
}
