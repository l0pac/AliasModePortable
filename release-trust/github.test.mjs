import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { beforeSigning, bytes, runtimeChecks, sha, subject } from './authority.mjs';
import { publicBuild } from './auto-publish.mjs';
import { attest, fixture, pre, put, success } from './fixtures.mjs';
import { fakeGitHub } from './fake-github.mjs';
import { publish } from './github.mjs';

const p = fixture().load();
p.channel = 'beta';

test('signed build log binds actual release profile, CI head, protocols and counters', t => {
  const dir = mkdtempSync(join(tmpdir(),'release-evidence-'));
  t.after(() => rmSync(dir,{ recursive:true,force:true }));
  const { input,load,history,privateKeys } = fixture();
  input.extraBuild = ['release-profile-and-ci'];
  const policy = load(), target = subject(policy,[]);
  history(dir);
  const logs = join(dir,'logs');
  mkdirSync(logs);
  for (const log of [...policy.build,...runtimeChecks,'build','ci']) writeFileSync(join(logs,sha(log)),log);
  pre(dir,policy,privateKeys,[]);
  const verify = (change = {},counts = {}) => {
    const report = bytes({ schema:1,subject:target,managed:true,profile:'release',ciHead:policy.revision,
      requiredChecks:'passed',buildLogSha256:sha('build'),ciLogSha256:sha('ci'),...change });
    put(join(logs,sha(report)),report);
    const rows = policy.build.map(success);
    Object.assign(rows.at(-1),{ logSha256:sha(report) },counts);
    attest(dir,policy,privateKeys,'build',target,rows);
    beforeSigning(policy,dir,[]);
  };
  verify();
  for (const change of [{ profile:'debug' },{ managed:false },{ ciHead:'b'.repeat(40) },{ requiredChecks:'failed' },
    { ciLogSha256:sha('missing') },{ subject:{} }]) assert.throws(() => verify(change));
  for (const key of ['skipped','xfail','xpass','failed','errors']) assert.throws(() => verify({},{ [key]:1 }));
});

test('private N-1, local/debug and incomplete runtime never qualify', () => {
  const m = { gitRevision:p.revision, channel:p.channel, forkBuild:2, appVersion:'1.0.0', files:[],
    package:{ fileName:'AliasModePortable-1.0.0-build.2-win-x64.amupkg',size:100 } };
  for (const change of [{ previous:null },{ channel:'test-local' },{ channel:'test-debug' }]) {
    assert.throws(() => publicBuild({ ...p,...change },{ ...m,...change }),/Непубличный/);
  }
  assert.throws(() => publicBuild(p,{ ...m,appVersion:'1.0.0-debug',
    package:{ ...m.package,fileName:'AliasModePortable-1.0.0-debug-build.2-win-x64.amupkg' } }),/Непубличный/);
  assert.throws(() => publicBuild(p,m),/Неполная/);
});

for (const fail of ['','head','base','conflict','ci','review','dismissed','replay','tag','draft','upload','rename',
  'extra','corrupt','truncated','redirect','race','swap','revoked','local','timeout']) {
  test('GitHub ' + (fail || 'download every asset and publish last'),async t => {
    const dir = mkdtempSync(join(tmpdir(),'publish-'));
    t.after(() => rmSync(dir,{ recursive:true,force:true }));
    const files = Array.from({ length:7 },(_,i) => {
      const path = i + '.bin';
      writeFileSync(join(dir,path),fail === 'local' ? 'wrong' : path);
      return { path,size:path.length,sha256:sha(path) };
    });
    const plan = { p, dir, files, tag:'portable-beta-2', title:'Synthetic', baseSha:p.origin.baseSha };
    const { send,calls } = fakeGitHub(p,null,fail);
    let count = 0;
    const run = () => publish(plan,'synthetic',() => {
      if (++count === 3 && fail === 'revoked') throw new Error('revoked');
    },send);
    if (!fail) {
      assert.equal((await run()).revision,p.revision);
      assert.equal(calls.filter(s => s.startsWith('GET /releases/assets/')).length,7);
    } else await assert.rejects(run,fail === 'timeout' ? /неизвестен/ : undefined);
    const patch = calls.filter(s => s.startsWith('PATCH'));
    assert.equal(patch.length,!fail || fail === 'timeout' ? 1 : 0);
    if (patch.length) assert.equal(calls.at(-1),patch[0]);
    assert.ok(!calls.some(s => s.startsWith('DELETE')));
    if (['head','base','conflict','ci','review','replay','tag'].includes(fail)) {
      assert.ok(!calls.some(s => s.startsWith('POST')));
    }
  });
}
