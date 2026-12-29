import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterSigning, beforeSigning, bytes, policy, runtimeChecks, subject, sha } from './authority.mjs';
import { attest, commit, fixture, pre, put, success } from './fixtures.mjs';

test('policy pin, role and reviewer separation', () => {
  const { input, load } = fixture();
  assert.throws(() => policy(bytes(input), sha('untrusted')));
  input.origin.reviewer = input.origin.author;
  assert.throws(load);
  input.origin.reviewer = 'reviewer';
  input.keys.review = input.keys.build;
  assert.throws(load);
});

test('pre and post attestations are separate, exact, authenticated and complete', t => {
  const dir = mkdtempSync(join(tmpdir(), 'trust-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const { load, privateKeys, history } = fixture(), p = load();
  history(dir);
  mkdirSync(join(dir,'logs'));
  for (const name of [...p.build,...p.matrix,...runtimeChecks]) writeFileSync(join(dir,'logs',sha(name)),name);
  const files = ['unsigned'], frozen = ['signed'], old = ['old'];
  pre(dir, p, privateKeys, files);
  beforeSigning(p, dir, files);
  assert.throws(() => beforeSigning(p, dir, frozen));
  const post = () => afterSigning(p, dir, frozen);
  assert.throws(post);
  const target = { ...subject(p, frozen), previousSha256: sha(bytes(old)) };
  const matrix = rows => attest(dir, p, privateKeys, 'matrix', target, rows);
  const rows = p.matrix.map(success);
  matrix(rows);
  post();
  const log = join(dir,'logs',rows[0].logSha256);
  writeFileSync(log,'tamper');
  assert.throws(post);
  writeFileSync(log,rows[0].name);
  assert.throws(() => afterSigning(p, dir, files));
  assert.throws(() => afterSigning({ ...p, previous: { ...p.previous, filesSha256: sha('different') } }, dir, frozen));
  matrix(rows.slice(1));
  assert.throws(post);
  for (const delta of [{ name: rows[1].name }, { xpass: 1 }, { skipped: undefined }, { errors: false },
    { failed: 1 }, { xfail: 1 }, { passed: 0 }, { status: 'skipped' }]) {
    matrix([{ ...rows[0], ...delta }, ...rows.slice(1)]);
    assert.throws(post);
  }
  matrix(rows);
  put(join(dir, 'matrix.json'), { pinnedRootSpkiBase64: 'self' });
  assert.throws(post);
  for (const [role, result] of [['review', { pr: 1, reviewer: p.origin.author, approved: true }],
    ['owner', { authorized: false }], ['build', p.build.slice(1).map(success)], ['provenance', { mergeable: false }]]) {
    pre(dir, p, privateKeys, files);
    attest(dir, p, privateKeys, role, subject(p, files), result);
    assert.throws(() => beforeSigning(p, dir, files));
  }
});


test('verify actual import parents and every Git object through fork-only and import heads', t => {
  const dir = mkdtempSync(join(tmpdir(),'git-origin-'));
  t.after(() => rmSync(dir,{recursive:true,force:true}));
  const {input,load,history,privateKeys} = fixture();
  history(dir);
  const o = input.origin;
  const verify = () => {
    const p = load();
    pre(dir,p,privateKeys,[]);
    beforeSigning(p,dir,[]);
  };
  mkdirSync(join(dir,'logs'));
  for (const name of [...load().build,...runtimeChecks]) writeFileSync(join(dir,'logs',sha(name)),name);
  verify();
  const original = input.revision;
  const extra = commit([original],'additional commit');
  put(join(dir,'commits',extra.id),extra.data);
  o.lineage.push(extra.id);
  input.revision = extra.id;
  verify();
  o.forkBaseSha = null;
  verify();
  o.lineage.splice(1,1);
  assert.throws(verify,/родители/);
  o.lineage = [o.importSha];
  input.revision = o.importSha;
  verify();
  o.forkBaseSha = original;
  assert.throws(load);
  o.forkBaseSha = null;
  [o.upstreamSha,o.baseSha] = [o.baseSha,o.upstreamSha];
  assert.throws(verify,/родители/);
  put(join(dir,'commits',o.importSha),extra.data);
  assert.throws(verify,/Git/);
});

test('only CLI and MCP may share portable-console bytes, with both paths still required', () => {
  const {input,load} = fixture();
  const rows = input.roots;
  for (const [i,a] of rows.entries()) {
    for (const b of rows.slice(i+1)) {
      const original = b.sha256;
      b.sha256 = a.sha256;
      if (a.path === 'aliasmode-cli.exe' && b.path === 'aliasmode-mcp.exe') {
        assert.deepEqual(load().roots,rows);
      } else assert.throws(load,/совпадение/);
      b.sha256 = original;
    }
  }
  rows[3].sha256 = rows[2].sha256;
  for (const [i,other] of [[2,3],[3,2]]) {
    input.roots = rows.filter((_,index) => index !== i);
    assert.throws(load);
    input.roots = rows.map((row,index) => index === i ? rows[other] : row);
    assert.throws(load);
  }
  input.roots = rows;
  rows[0].sha256 = rows[2].sha256;
  assert.throws(load,/совпадение/);
});

test('reject duplicate root names, missing trust and noncanonical or cross-role backups', () => {
  const {input,load} = fixture();
  const rows = input.roots;
  input.roots = [rows[0],...rows.slice(0,3)];
  assert.throws(load);
  input.roots = rows;
  const k = input.client.keys.pop();
  assert.throws(load);
  input.client.keys.push(k);
  load();
  k.roles.push('release');
  assert.throws(load);
});
