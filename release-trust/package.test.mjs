import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { deflateRawSync } from 'node:zlib';
import { bytes, sha } from './authority.mjs';
import { allowed, appPath, MiB, revocations, upgrade } from './metadata.mjs';
import { inspectPackage } from './package.mjs';

test('independent reader checks frames, paths, index, payload and uncompressed hashes', t => {
  const dir = mkdtempSync(join(tmpdir(), 'amupkg-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const path = join(dir,'test.amupkg');
  function run(compressed, raw, mutate = () => {}) {
    const file = { path: 'playwright/a.js', size: raw.length, sha256: sha(raw) };
    const chunks = [];
    for (let i=0; i<raw.length; i+=MiB) {
      const part = raw.subarray(i,i+MiB);
      if (compressed) {
        const z = deflateRawSync(part), length = Buffer.alloc(4);
        length.writeUInt32LE(z.length);
        chunks.push(length,z);
      } else chunks.push(part);
    }
    const header = Buffer.alloc(32);
    header.write('AMUPKG01');
    header.writeUInt32LE(1,8);
    header.writeUInt32LE(+compressed,12);
    header.writeUInt32LE(1,16);
    const entry = { ...file, offset: 0, storedSize: Buffer.concat(chunks).length };
    mutate(header,entry,chunks,file);
    const index = bytes([entry]);
    header.writeUInt32LE(index.length,20);
    header.writeBigUInt64LE(BigInt(Buffer.concat(chunks).length),24);
    const data = Buffer.concat([header,index,...chunks]);
    writeFileSync(path,data);
    inspectPackage(path, { files: [file], package: { compression: compressed ? 'deflate-1m-v1' : 'raw',
      size: data.length, sha256: sha(data) } });
  }
  for (const mode of [true,false]) {
    const data = Buffer.alloc(MiB+200,65);
    run(mode,data);
    run(mode,Buffer.alloc(0));
    for (const mutate of [h => h[0]++, (h,e) => e.offset++, (h,e,c) => c[0][0] ^= 64,
      (h,e,c,f) => e.sha256 = f.sha256 = sha('other'), (h,e,c) => c.push(Buffer.from('junk'))]) {
      assert.throws(() => run(mode,data,mutate));
    }
    data.write('-----BEGIN PRIVATE KEY-----',MiB-8);
    assert.throws(() => run(mode,data), /секрет/);
  }
  assert.throws(() => run(true, Buffer.alloc(20), (h,e,c) => {
    c[0].writeUInt32LE(c[1].length+1);
    c.push(Buffer.alloc(1));
    e.storedSize++;
  }), /deflate/);
  for (const path of ['../foo','firefox/nul.txt','firefox/../x','playwright/x:y','firefox/SETUP.EXE',
    'firefox/local-api-key.json','firefox/cache/x','firefox/p.pem','playwright/.env','firefox/foo.sqlite-wal']) {
    assert.throws(() => appPath(path));
  }
});

test('release selectors, revocation time, key, sequence and upgrade order', () => {
  const m = { forkBuild: 2, appVersion: '1.0.0', package: { sha256: sha('pkg') }, minRevocationSequence: 4 };
  const time = delta => new Date(Date.now()+delta).toISOString().replace(/\.\d{3}Z$/, 'Z');
  const r = { schema: 1, kind: 'aliasmode-portable-revocation-list', repository: 'l0pac/AliasModePortable',
    publisher: 'l0pac', product: 'AliasModePortable', channel: 'beta', sequence: 4,
    issuedAt: time(-60000), expiresAt: time(60000), revokedKeys: [], revokedReleases: [] };
  const run = () => allowed(m, revocations(bytes(r), { channel: 'beta', minSequence: 1, revocationsSha256: sha(bytes(r)),
    keys: { release: { id: sha('key') } } }));
  run();
  const reason = { revokedAt: r.issuedAt, reason: 'test' };
  for (const fields of [{ forkBuild: 2 }, { manifestSha256: sha(bytes(m)) }, { appVersion: '1.0.0', packageSha256: sha('pkg') }]) {
    r.revokedReleases = [{ ...fields, ...reason }];
    assert.throws(run);
  }
  r.revokedReleases = [{ forkBuild: 1, appVersion: '1.0.0', ...reason }];
  run();
  r.revokedKeys = [{ keyId: sha('key'), ...reason }];
  assert.throws(run);
  r.revokedKeys = [];
  r.sequence--;
  assert.throws(run);
  r.sequence++;
  r.expiresAt = time(-1000);
  assert.throws(run);
  upgrade({ forkBuild: 1, appVersion: '1.0.0-beta.82' },m);
  assert.throws(() => upgrade(m,{ forkBuild: 3, appVersion: '1.0.0-beta.82' }));
});
