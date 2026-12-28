import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterSigning, beforeSigning, bytes, policy, runtimeChecks, subject, sha } from './authority.mjs';
import { attest, fixture, pre, put, success } from './fixtures.mjs';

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
