// The client and test writer live in this process only. The signer is a separate
// Node process running a copy with no client modules, package.json or checkout.
import { test, expect } from 'bun:test';
import { spawnSync } from 'node:child_process';
import { copyFileSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, renameSync,
  rmSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSyntheticCleanManagedRoot, markBootstrap, syntheticPeX64, TEST_CHANNEL, TEST_NOW_ISO } from '../portable/update/test-fixtures.ts';
import { buildForkReleaseIdentity, buildRevocationList } from '../portable/update/contract.ts';
import { packManagedRelease, signPinnedArtifact } from '../portable/update/release.ts';
import { parseAndValidateTrustConfig } from '../portable/update/trust.ts';
import { verifyUpdatePackage } from '../portable/update/verify.ts';
import { createPortableTestHostFs } from '../portable/update/windows.ts';
import { bytes, sha } from './authority.mjs';
import { fixture, put, revision, success } from './fixtures.mjs';

test('isolated offline CLI, real packer and client verification with disposable Ed25519 keys', () => {
  const base = mkdtempSync(join(tmpdir(),'release-cli-'));
  const dir = (name: string) => {
    const path = join(base,name);
    mkdirSync(path, { recursive: true });
    return path;
  };
  try {
    const tool = dir('tool'), authority = dir('authority'), evidence = dir('evidence');
    const candidate = join(base,'candidate'), signed = join(base,'signed'), feed = join(base,'feed');
    const appData = dir('synthetic/roaming'), localData = dir('synthetic/local');
    for (const module of ['trusted-release','cleanliness','authority','filesystem','installation','metadata','package']) {
      copyFileSync(join(import.meta.dir,module+'.mjs'),join(tool,module+'.mjs'));
    }
    const { input, load, privateKeys } = fixture();
    const pem = (role: string) => join(base,role+'.pem');
    for (const [role,key] of Object.entries(privateKeys)) {
      writeFileSync(pem(role), key.export({ type: 'pkcs8', format: 'pem' }));
    }
    const host = createPortableTestHostFs();
    function pack(build: number, output: string) {
      const appVersion = '0.1.0-beta.' + (80+build);
      const src = buildSyntheticCleanManagedRoot(join(base, 'build'+build), appVersion, build === 2 ? 1100000 : 0);
      const options = { channel: TEST_CHANNEL, appVersion, forkBuild: build, gitRevision: build === 2 ? input.revision : revision('prev'),
        publishedAt: TEST_NOW_ISO, minRevocationSequence: 1 };
      const path = join(src.appDir,'fork-release.json');
      put(path,buildForkReleaseIdentity(options));
      markBootstrap(path);
      put(join(src.root,'AliasModeUpdate.exe'),syntheticPeX64({ subsystem: 3 }));
      for (const name of ['firefox-data/LICENSE','web/fonts/Inter-LICENSE.txt']) {
        mkdirSync(join(src.root,name,'..'),{ recursive: true });
        writeFileSync(join(src.root,name),'synthetic notice');
      }
      const result = packManagedRelease({ sourceManagedRoot: src.root, outputDir: output, ...options,
        compression: build === 1 ? 'raw' : 'deflate-1m-v1', expectedFirefoxSha256: src.firefoxSha, host });
      return { src, ...result };
    }
    const old = pack(1,join(authority,'previous'));
    signPinnedArtifact({ kind: 'manifest', artifactPath: old.manifestPath, expectedSha256: old.manifestSha256,
      privateKey: privateKeys.release!, outputSigPath: old.manifestPath+'.sig', host });
    input.previous.manifestSha256 = old.manifestSha256;
    const next = pack(2,candidate);
    const install = join(candidate,'install');
    renameSync(next.src.root,install);
    input.manifestSha256 = next.manifestSha256;
    const time = (ms: number) => new Date(Date.now()+ms).toISOString().replace(/\.\d{3}Z$/,'Z');
    const list = buildRevocationList({ channel: TEST_CHANNEL, sequence: 1, issuedAt: time(-60000), expiresAt: time(3600000),
      revokedKeys: [], revokedReleases: [] });
    put(join(authority,'revocations.json'),list);
    input.revocationsSha256 = sha(bytes(list));
    const paths: string[] = [];
    function walk(prefix: string) {
      for (const d of readdirSync(join(install,prefix), { withFileTypes: true })) {
        if (d.isDirectory()) walk(prefix + d.name + '/');
        else paths.push(prefix+d.name);
      }
    }
    walk('');
    const files = paths.sort().map(path => {
      const data = readFileSync(join(install,path));
      return { path, size: data.length, sha256: sha(data), component: 'synthetic-only', version: '1',
        source: 'test-fixture', license: 'test-only', redistribution: 'confirmed', rightsSha256: sha('synthetic fixture only') };
    });
    const inventory = { schema: 1, revision: input.revision, manifestSha256: next.manifestSha256, set: next.src.activeKey, files };
    function pin() {
      put(join(authority,'installation.json'),inventory);
      input.inventorySha256 = sha(bytes(inventory));
      put(join(authority,'policy.json'),input);
      return load();
    }
    const p = pin();
    const logs = dir('evidence/logs');
    for (const name of [...p.build,...p.matrix]) writeFileSync(join(logs,sha(name)),name);
    let policyPin = p.pin;
    const env: NodeJS.ProcessEnv = { ...process.env, APPDATA: appData, LOCALAPPDATA: localData };
    if (process.platform === 'win32' && !env.ALIASMODE_TRUSTED_PWSH) {
      const standard = join(env.ProgramFiles!, 'PowerShell', '7', 'pwsh.exe');
      if (existsSync(standard)) env.ALIASMODE_TRUSTED_PWSH = standard;
      else {
        const probe = spawnSync(join(env.SystemRoot!, 'System32/WindowsPowerShell/v1.0/powershell.exe'),
          ['-NoProfile','-NonInteractive','-Command','(Get-AppxPackage -Name Microsoft.PowerShell).InstallLocation'],
          { cwd: tool, windowsHide: true, encoding: 'utf8', env });
        if (!probe.stdout?.trim()) throw new Error('Set ALIASMODE_TRUSTED_PWSH to PowerShell 7.2+');
        env.ALIASMODE_TRUSTED_PWSH = join(probe.stdout.trim(),'pwsh.exe');
      }
    }
    function cli(ok: boolean, cmd: string, ...args: string[]) {
      const r = spawnSync('node',[join(tool,'trusted-release.mjs'),cmd,authority,policyPin,...args], {
        cwd: tool, windowsHide: true, encoding: 'utf8', env,
      });
      if (r.status !== (ok ? 0 : 1)) throw new Error(cmd+' exit '+r.status+' '+r.stderr+' '+r.stdout);
      if (ok) return r.stdout.trim() === 'OK' ? null : JSON.parse(r.stdout);
      expect(r.stderr).toContain('Выпуск заблокирован');
    }
    cli(true,'sign-revocations',pem('revocation'));
    files[0]!.license = 'unknown';
    policyPin = pin().pin;
    cli(false,'inspect',candidate);
    files[0]!.license = 'test-only';
    files[0]!.redistribution = 'unknown';
    policyPin = pin().pin;
    cli(false,'inspect',candidate);
    files[0]!.redistribution = 'confirmed';
    policyPin = pin().pin;
    cli(false,'inspect',candidate);
    writeFileSync(join(dir('authority/rights'),files[0]!.rightsSha256),'synthetic fixture only');
    const target = cli(true,'inspect',candidate);
    const sign = (ok: boolean) => cli(ok,'sign',candidate,evidence,pem('release'),signed);
    sign(false);
    expect(existsSync(signed)).toBe(false);
    function attest(role: string, subject: any, result: any) {
      const path = join(evidence,role+'.json');
      put(path,{ schema: 1, role, subject, result });
      if (existsSync(path+'.sig')) unlinkSync(path+'.sig');
      cli(true,'attest',role,path,pem(role));
    }
    const o = p.origin;
    attest('provenance',target,{ ...o, parents: [o.baseSha,o.upstreamSha], base: 'main', head: p.revision, mergeable: true, workflowChanges: false });
    attest('build',target,p.build.map(success));
    attest('review',target,{ pr: o.pr, reviewer: o.reviewer, approved: true, decisions: p.decisions });
    attest('owner',target,{ authorized: true });
    cli(false,'sign',candidate,evidence,pem('review'),signed);
    expect(existsSync(signed)).toBe(false);
    sign(true);
    const prepare = (ok: boolean) => cli(ok,'prepare-feed',signed,evidence,feed);
    prepare(false);
    const frozen = cli(true,'inspect-signed',signed,evidence);
    expect(frozen.filesSha256).not.toEqual(target.filesSha256);
    attest('matrix',frozen,p.matrix.slice(1).map(success));
    prepare(false);
    attest('matrix',frozen,p.matrix.map(success));
    expect(cli(true,'verify',signed,evidence)).toEqual(frozen);
    policyPin = sha('untrusted');
    prepare(false);
    policyPin = p.pin;
    const extra = join(signed,'install','local-api-key.json');
    writeFileSync(extra,'synthetic-only');
    prepare(false);
    unlinkSync(extra);
    const copy = join(base,'first install');
    cpSync(join(signed,'install'),copy,{ recursive: true });
    cli(true,'verify-install',signed,evidence,copy);
    writeFileSync(join(copy,'AliasModeUpdate.exe'),'tampered');
    cli(false,'verify-install',signed,evidence,copy);
    if (process.platform === 'win32') {
      const ads = join(signed,'install','AliasModePortable.exe') + ':extra';
      writeFileSync(ads,'synthetic-only');
      prepare(false);
      unlinkSync(ads);
    }
    for (const path of ['manifest.json.sig','installation.json','installation.json.sig','revocations.json.sig',
      next.manifest.package.fileName,'install/AliasModePortable.exe','install/aliasmode-cli.exe',
      'install/aliasmode-mcp.exe','install/AliasModeUpdate.exe']) {
      const full = join(signed,path), data = readFileSync(full);
      const corrupt = Buffer.from(data);
      corrupt[corrupt.length-1] = corrupt[corrupt.length-1]! ^ 1;
      put(full,corrupt);
      prepare(false);
      put(full,data);
    }
    const prevSig = old.manifestPath+'.sig', original = readFileSync(prevSig);
    copyFileSync(join(signed,'manifest.json.sig'),prevSig);
    prepare(false);
    put(prevSig,original);
    expect(existsSync(feed)).toBe(false);
    prepare(true);
    expect(readdirSync(feed).sort()).toEqual(['manifest.json','manifest.json.sig','revocations.json','revocations.json.sig',
      next.manifest.package.fileName].sort());
    const trust = parseAndValidateTrustConfig(JSON.stringify({ schema: 1, repository: input.repository, publisher: 'l0pac',
      product: 'AliasModePortable', channel: TEST_CHANNEL, minRevocationSequence: 1,
      keys: ['release','revocation'].map(role => ({ keyId: p.keys[role].id, spkiBase64: input.keys[role], roles: [role] })) }));
    const verify = () => verifyUpdatePackage({ rootPath: old.src.root, host, trust, manifestPath: join(feed,'manifest.json'),
      manifestSigPath: join(feed,'manifest.json.sig'), packagePath: join(feed,next.manifest.package.fileName),
      revocationPath: join(feed,'revocations.json'), revocationSigPath: join(feed,'revocations.json.sig') });
    expect(verify().manifestSha256).toBe(next.manifestSha256);
    writeFileSync(join(feed,next.manifest.package.fileName),'tampered');
    expect(verify).toThrow();
  } finally { rmSync(base,{ recursive: true, force: true }); }
}, 120000);
