// The client and test writer live in this process only. The signer is a separate
// Node process running a copy with no client modules, package.json or checkout.
import { test, expect } from 'bun:test';
import { spawnSync } from 'node:child_process';
import { copyFileSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, renameSync,
  rmSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSyntheticCleanManagedRoot, markBootstrap, syntheticPeX64, TEST_NOW_ISO } from '../portable/update/test-fixtures.ts';
import { buildForkReleaseIdentity, buildRevocationList, buildUpdateManifest } from '../portable/update/contract.ts';
import { packManagedRelease } from '../portable/update/release.ts';
import { parseAndValidateTrustConfig } from '../portable/update/trust.ts';
import { verifyUpdatePackage } from '../portable/update/verify.ts';
import { createPortableTestHostFs } from '../portable/update/windows.ts';
import { manifest as readManifest } from './metadata.mjs';
import { bytes, runtimeChecks, sha } from './authority.mjs';
import { clientKey, fixture, put, runtimeResult, success } from './fixtures.mjs';

test('isolated offline CLI, real packer and client verification with disposable Ed25519 keys', () => {
  const base = mkdtempSync(join(tmpdir(),'release-cli-'));
  const dir = (name: string) => {
    const path = join(base,name);
    mkdirSync(path, { recursive: true });
    return path;
  };
  try {
    const tool = dir('tool');
    const appData = dir('synthetic/roaming'), localData = dir('synthetic/local');
    for (const module of ['trusted-release','cleanliness','authority','filesystem','installation','metadata','package']) {
      copyFileSync(join(import.meta.dir,module+'.mjs'),join(tool,module+'.mjs'));
    }
    const host = createPortableTestHostFs();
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
    const time = (ms: number) => new Date(Date.now()+ms).toISOString().replace(/\.\d{3}Z$/,'Z');
    const issuedAt = time(-60000), expiresAt = time(3600000);
    const cases = ['private','public','fix'].map(label => fixture(label));
    type Prior = { authority: string, evidence: string, signed: string, pin: string, filesSha256: string };
    let prior: Prior | undefined;
    for (const [i,{ input, load, privateKeys, history }] of cases.entries()) {
      const prefix = 'case'+i+'/';
      const authority = dir(prefix+'authority'), evidence = dir(prefix+'evidence');
      const candidate = join(base,prefix,'candidate'), signed = join(base,prefix,'signed'), feed = join(base,prefix,'feed');
      const pem = (role: string) => join(base,prefix,role+'.pem');
      for (const [role,key] of Object.entries(privateKeys)) writeFileSync(pem(role),key.export({ type: 'pkcs8', format: 'pem' }));
      input.minSequence = input.client.minRevocationSequence = i+1;
      input.channel = input.client.channel = 'beta';
      Object.assign(input,{ extraBuild: ['release-profile-and-ci'] });
      const future = cases[i+1];
      if (future) {
        for (const role of ['release','revocation']) input.client.keys.push(clientKey(future.input.keys,role));
        input.client.keys.sort((a,b) => a.keyId.localeCompare(b.keyId));
      }
      const reason = { revokedAt: issuedAt, reason: 'fixture' };
      const list = buildRevocationList({ channel: input.channel, sequence: i+1, issuedAt, expiresAt,
        revokedKeys: i === 2 ? [{ keyId: clientKey(cases[1]!.input.keys,'release').keyId, ...reason }] : [],
        revokedReleases: i === 2 ? [{ forkBuild: 2, ...reason }] : [] });
      put(join(authority,'revocations.json'),list);
      input.revocationsSha256 = sha(bytes(list));
      if (prior) {
        const previous = dir(prefix+'authority/previous');
        for (const name of ['policy.json','rights']) cpSync(join(prior.authority,name),join(previous,name),{recursive:true});
        cpSync(prior.evidence,join(previous,'evidence'),{recursive:true});
        cpSync(prior.signed,join(previous,'bundle'),{recursive:true});
        for (const suffix of ['', '.sig']) copyFileSync(join(prior.signed,'revocations.json'+suffix),join(previous,'baseline.json'+suffix));
        input.previous = { visibility: i === 1 ? 'private' : 'public', policySha256: prior.pin,
          filesSha256: prior.filesSha256, revoked: i === 2 };
        input.baselineSha256 = sha(readFileSync(join(previous,'baseline.json')));
      } else {
        Object.assign(input,{ previous: null, baselineSha256: null });
      }
      const appVersion = '0.1.0-beta.' + (80+i);
      const src = buildSyntheticCleanManagedRoot(join(base,prefix,'build'),appVersion,i ? 1100000 : 0);
      const options = { channel: input.channel, appVersion, forkBuild: i+1, gitRevision: input.revision,
        publishedAt: TEST_NOW_ISO, minRevocationSequence: input.minSequence };
      const path = join(src.appDir,'fork-release.json');
      put(path,buildForkReleaseIdentity(options));
      markBootstrap(path);
      for (const file of ['firefox/xul.dll','firefox/omni.ja','firefox/browser/omni.ja',
        ...['import-schema.json','script-runner.mjs','script-runner.py','playwright-proxy.mjs',
          'playwright-runner.mjs','runtime-client.mjs'].map(n => 'playwright/agent/' + n),
        ...['playwright','playwright-core','ws','@modelcontextprotocol/sdk','@playwright/mcp']
          .map(n => 'playwright/node_modules/' + n + '/package.json')]) {
        mkdirSync(join(src.appDir,file,'..'),{ recursive:true });
        writeFileSync(join(src.appDir,file),'synthetic fixture');
      }
      for (const root of input.roots) {
        // Only a test model of the external laboratory's results. Never execute these images.
        // Case 2 also tests independent byte tampering at both identical console copies.
        const source = i === 2 && root.path === 'aliasmode-mcp.exe' ? 'aliasmode-cli.exe' : root.path;
        const exe = syntheticPeX64({ subsystem: root.path === 'AliasModePortable.exe' ? 2 : 3,
          extraPayload: root.path === 'AliasModeUpdate.exe' ? bytes(input.client) : bytes([source,i]) });
        exe.writeUInt32LE(0x1000,0x80+24+16);
        exe.writeUInt32LE(0x60000020,0x80+24+240+36);
        put(join(src.root,root.path),exe);
        root.sha256 = sha(exe);
      }
      for (const name of ['firefox-data/LICENSE','web/fonts/Inter-LICENSE.txt']) {
        mkdirSync(join(src.root,name,'..'),{ recursive: true });
        writeFileSync(join(src.root,name),'synthetic notice');
      }
      const next = packManagedRelease({ sourceManagedRoot: src.root, outputDir: candidate, ...options,
        compression: i ? 'deflate-1m-v1' : 'raw', expectedFirefoxSha256: src.firefoxSha, host });
      if (appVersion === '0.1.0-beta.82') {
        // Keep all counts, hashes, sizes and sort order intact. Both verifiers
        // must independently reject an omitted worker even with a replacement.
        const bad = structuredClone(next.manifest);
        const worker = bad.files.find(file => file.path === 'playwright/synchronizer-worker.mjs')!;
        worker.path = 'playwright/synchronizer-wrong.mjs';
        expect(() => buildUpdateManifest(bad)).toThrow('synchronizer');
        expect(() => readManifest(bytes(bad), input.channel)).toThrow('synchronizer');
      }
      const install = join(candidate,'install');
      renameSync(src.root,install);
      input.manifestSha256 = next.manifestSha256;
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
      const inventory = { schema: 1, revision: input.revision, manifestSha256: next.manifestSha256, set: src.activeKey, files };
      function pin() {
        put(join(authority,'installation.json'),inventory);
        input.inventorySha256 = sha(bytes(inventory));
        put(join(authority,'policy.json'),input);
        return load();
      }
      const p = pin();
      history(evidence);
      const logs = dir(prefix+'evidence/logs');
      for (const name of [...p.build,...p.matrix,...runtimeChecks]) writeFileSync(join(logs,sha(name)),name);
      let policyPin = p.pin;
      function cli(ok: boolean, cmd: string, ...args: string[]) {
        const r = spawnSync('node',[join(tool,'trusted-release.mjs'),cmd,authority,policyPin,...args], {
          cwd: tool, windowsHide: true, encoding: 'utf8', env,
        });
        if (r.status !== (ok ? 0 : 1)) throw new Error(i+' '+cmd+' exit '+r.status+' '+r.stderr+' '+r.stdout);
        if (ok) return r.stdout.trim() === 'OK' ? null : JSON.parse(r.stdout);
        expect(r.stderr).toContain('Выпуск заблокирован');
      }
      expect(cli(true,'checks')).toEqual({ build: p.build, runtime: runtimeChecks, matrix: i ? p.matrix : null });
      const rev = pem('revocation');
      if (!i) {
        const misplaced = join(authority,'key.pem');
        copyFileSync(rev,misplaced);
        cli(false,'sign-revocations',misplaced);
        unlinkSync(misplaced);
      }
      if (!i && process.platform === 'win32') {
        writeFileSync(rev+':extra','test');
        cli(false,'sign-revocations',rev);
        unlinkSync(rev+':extra');
      }
      if (i === 2) {
        const standalone = fixture('rogue');
        const issuer = input.keys.release, clientKeys = input.client.keys;
        input.keys.release = standalone.input.keys.release!;
        input.client.keys = ['release','revocation'].map(role => clientKey(input.keys,role)).sort((a,b) => a.keyId.localeCompare(b.keyId));
        policyPin = pin().pin;
        cli(false,'sign-revocations',rev);
        input.keys.release = issuer!;
        input.client.keys = clientKeys;
        input.minSequence = input.client.minRevocationSequence = 1;
        policyPin = pin().pin;
        cli(false,'sign-revocations',rev);
        input.minSequence = input.client.minRevocationSequence = i+1;
        const original = input.previous.revoked;
        input.previous.revoked = false;
        policyPin = pin().pin;
        cli(false,'sign-revocations',rev);
        input.previous.revoked = original;
        policyPin = pin().pin;
      }
      cli(true,'sign-revocations',rev);
      if (!i) {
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
      }
      writeFileSync(join(dir(prefix+'authority/rights'),files[0]!.rightsSha256),'synthetic fixture only');
      if (!i) {
        const root = input.roots[0]!, expected = root.sha256;
        root.sha256 = sha('unrelated binary');
        policyPin = pin().pin;
        cli(false,'inspect',candidate);
        root.sha256 = expected;
        policyPin = pin().pin;
      }
      const target = cli(true,'inspect',candidate);
      const sign = (ok: boolean) => cli(ok,'sign',candidate,evidence,pem('release'),signed);
      function attest(role: string, subject: unknown, result: unknown, ok = true, source = role === 'matrix' ? signed : candidate) {
        const path = join(evidence,role+'.json');
        put(path,{ schema: 1, role, subject, result });
        if (existsSync(path+'.sig')) unlinkSync(path+'.sig');
        cli(ok,'attest',role,source,evidence,pem(role));
        expect(existsSync(path+'.sig')).toBe(ok);
      }
      const o = p.origin;
      attest('provenance',target,{ ...o, base: 'main', head: p.revision, mergeable: true, workflowChanges: false });
      if (!i) {
        attest('build',{...target,filesSha256: sha('lie')},p.build.map(success),false);
        const log = join(logs,sha(p.build[0]));
        writeFileSync(log,'wrong');
        attest('build',target,p.build.map(success),false);
        writeFileSync(log,p.build[0]);
        attest('owner',target,{authorized:false},false);
        attest('runtime',target,{ ...runtimeResult(p,evidence,target),clientSha256:sha('keyless') },false);
      }
      const report = bytes({ schema: 1, subject: target, managed: true, profile: 'release',
        ciHead: p.revision, requiredChecks: 'passed', buildLogSha256: sha('synthetic build'), ciLogSha256: sha('synthetic CI') });
      for (const log of [report,Buffer.from('synthetic build'),Buffer.from('synthetic CI')]) put(join(logs,sha(log)),log);
      const build = p.build.map(success);
      build.at(-1)!.logSha256 = sha(report);
      attest('build',target,build);
      attest('review',target,{ pr: o.pr, reviewer: o.reviewer, approved: true, decisions: p.decisions });
      attest('owner',target,{ authorized: true });
      sign(false);
      expect(existsSync(signed)).toBe(false);
      attest('runtime',target,runtimeResult(p,evidence,target));
      if (!i) cli(false,'sign',candidate,evidence,pem('review'),signed);
      sign(true);
      const prepare = (ok: boolean) => cli(ok,'prepare-feed',signed,evidence,feed);
      prepare(false);
      const frozen = cli(true,'inspect-signed',signed,evidence);
      expect(frozen.filesSha256).not.toEqual(target.filesSha256);
      const copy = join(base,prefix,'first install');
      cpSync(join(signed,'install'),copy,{ recursive: true });
      cli(true,'verify-install',signed,evidence,copy);
      cli(false,'verify-install',signed,evidence,join(signed,'install'));
      writeFileSync(join(copy,'AliasModeUpdate.exe'),'tampered');
      cli(false,'verify-install',signed,evidence,copy);
      if (!i) {
        expect(frozen.previousSha256).toBeNull();
        attest('matrix',frozen,p.matrix.map(success),false);
        prepare(false);
      } else {
        attest('matrix',frozen,p.matrix.map(success),false,candidate);
        attest('matrix',frozen,p.matrix.slice(1).map(success),false);
        prepare(false);
        attest('matrix',frozen,p.matrix.map(success));
        expect(cli(true,'verify',signed,evidence)).toEqual(frozen);
        const network = dir(prefix+'publisher');
        for (const module of ['trusted-release','cleanliness','authority','filesystem','installation','metadata','package',
          'auto-publish','github','install-zip','fake-github']) {
          copyFileSync(join(import.meta.dir,module+'.mjs'),join(network,module+'.mjs'));
        }
        const delivery = dir(prefix+'delivery'), control = join(base,prefix,'control.json');
        for (const [source,name] of [[authority,'trust'],[signed,'signed'],[evidence,'evidence']] as const) {
          cpSync(source,join(delivery,name),{ recursive:true });
        }
        const state = dir(prefix+'state');
        put(control,{ policySha256:p.pin,revision:p.revision,baseSha:o.baseSha,
          revocationsSha256:input.revocationsSha256,expiresAt:Date.now()+600000 });
        const run = (store: string, success: boolean) => {
          const r = spawnSync('node',['--input-type=module','-e',`
            import { automatic } from './auto-publish.mjs';
            import { fakeGitHub } from './fake-github.mjs';
            import { readFileSync, renameSync } from 'node:fs';
            import { join } from 'node:path';
            import assert from 'node:assert/strict';
            const [control,root,state,wait] = process.argv.slice(1);
            const get = name => JSON.parse(readFileSync(join(root,'trust',name)));
            const p = get('policy.json');
            const gh = fakeGitHub(p,p.previous.visibility === 'public' ? get('previous/bundle/manifest.json') : null);
            try {
              if (wait === 'yes') {
                renameSync(root,root+'-pending');
                setTimeout(() => renameSync(root+'-pending',root),50);
              }
              const result = await automatic([control,root,state],'synthetic',gh.send);
              assert.equal(result.revision,p.revision);
              assert.equal(gh.calls.at(-1),'PATCH /releases/42');
              assert.equal(gh.assets.length,7);
              console.log(JSON.stringify(gh.assets.map(a => a.name)));
            } catch (e) {
              if (gh.calls.length) throw e;
              console.error(e);
              process.exitCode = 2;
            }
          `,control,delivery,store,success && i === 1 ? 'yes' : 'no'],{ cwd:network,encoding:'utf8',windowsHide:true,env,timeout:60000 });
          if (r.status !== (success ? 0 : 2)) throw new Error('publisher '+r.status+' '+r.stderr+' '+r.stdout);
          if (success) return JSON.parse(r.stdout);
        };
        const pkg = next.manifest.package.fileName;
        const zip = pkg.replace(/\.amupkg$/,'.zip');
        const published = join(state,'portable-beta-'+(i+1));
        expect(run(state,true).sort()).toEqual([pkg,'manifest.json','manifest.json.sig','revocations.json',
          'revocations.json.sig',zip,zip+'.sha256'].sort());
        expect(readFileSync(join(published,zip+'.sha256'),'utf8')).toBe(sha(readFileSync(join(published,zip)))+'  '+zip+'\n');
        if (process.platform === 'win32') {
          const extracted = join(base,prefix,'extracted');
          const extract = spawnSync(env.ALIASMODE_TRUSTED_PWSH!,['-NoProfile','-NonInteractive','-Command',
            '[IO.Compression.ZipFile]::ExtractToDirectory($env:ARCHIVE,$env:EXTRACT)'],
            { cwd:network,windowsHide:true,env:{ ...env,ARCHIVE:join(published,zip),EXTRACT:extracted } });
          expect(extract.status).toBe(0);
          cli(true,'verify-install',signed,evidence,extracted);
        }
        run(state,false);
        if (i === 1) {
          writeFileSync(join(delivery,'signed','install','AliasModeUpdate.exe'),'tampered');
          run(dir(prefix+'tamper-state'),false);
        } else {
          unlinkSync(join(delivery,'evidence','matrix.json.sig'));
          run(dir(prefix+'missing-matrix-state'),false);
        }
        if (i === 2) {
          policyPin = sha('untrusted');
          prepare(false);
          policyPin = p.pin;
          const extra = join(signed,'install','local-api-key.json');
          writeFileSync(extra,'synthetic-only');
          prepare(false);
          unlinkSync(extra);
          if (process.platform === 'win32') {
            for (const file of [join(signed,'install','AliasModePortable.exe'),join(authority,'policy.json'),join(evidence,'matrix.json')]) {
              writeFileSync(file+':extra','synthetic-only');
              prepare(false);
              unlinkSync(file+':extra');
            }
          }
          for (const path of ['manifest.json.sig','installation.json','installation.json.sig','revocations.json.sig','policy.json.sig',
            next.manifest.package.fileName,'install/AliasModePortable.exe','install/aliasmode-cli.exe',
            'install/aliasmode-mcp.exe','install/AliasModeUpdate.exe']) {
            const full = join(signed,path), data = readFileSync(full);
            const corrupt = Buffer.from(data);
            corrupt[corrupt.length-1] = corrupt[corrupt.length-1]! ^ 1;
            put(full,corrupt);
            prepare(false);
            put(full,data);
          }
          for (const path of ['bundle/manifest.json.sig','baseline.json.sig','evidence/runtime.json.sig']) {
            const prevSig = join(authority,'previous',path), original = readFileSync(prevSig);
            copyFileSync(join(signed,'manifest.json.sig'),prevSig);
            prepare(false);
            put(prevSig,original);
          }
        }
        expect(existsSync(feed)).toBe(false);
        prepare(true);
        expect(readdirSync(feed).sort()).toEqual(['manifest.json','manifest.json.sig','revocations.json','revocations.json.sig',
          next.manifest.package.fileName].sort());
        const trust = parseAndValidateTrustConfig(JSON.stringify(cases[i-1]!.input.client));
        const verify = () => verifyUpdatePackage({ rootPath: join(prior!.signed,'install'), host, trust, manifestPath: join(feed,'manifest.json'),
          manifestSigPath: join(feed,'manifest.json.sig'), packagePath: join(feed,next.manifest.package.fileName),
          revocationPath: join(feed,'revocations.json'), revocationSigPath: join(feed,'revocations.json.sig') });
        expect(verify().manifestSha256).toBe(next.manifestSha256);
        writeFileSync(join(feed,next.manifest.package.fileName),'tampered');
        expect(verify).toThrow();
      }
      prior = { signed, authority, evidence, pin: p.pin, filesSha256: frozen.filesSha256 };
    }
  } finally { rmSync(base,{ recursive: true, force: true }); }
}, 300000);
