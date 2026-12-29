import { createHash, generateKeyPairSync } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { attestationDomain, bytes, detached, launchers, policy, repository, runtimeChecks, sha, subject } from './authority.mjs';

export const put = (path, data) => writeFileSync(path, Buffer.isBuffer(data) ? data : bytes(data));
export const revision = s => sha(s).slice(0, 40);
export function commit(parents, label) {
  const who = 'Fixture <fixture@example.invalid> 1700000000 +0000';
  const data = Buffer.from(['tree '+revision(label),...parents.map(id => 'parent '+id),
    'author '+who,'committer '+who,'',label,''].join('\n'));
  const id = createHash('sha1').update('commit '+data.length+'\0').update(data).digest('hex');
  return { data,id };
}

export function clientKey(keys,role) {
  const spkiBase64 = keys[role];
  return { keyId: sha(Buffer.from(spkiBase64,'base64')),spkiBase64,roles: [role] };
}

export function fixture(label = 'head') {
  /** @type {Record<string, string>} */
  const keys = {};
  /** @type {Record<string, import('node:crypto').KeyObject>} */
  const privateKeys = {};
  for (const role of ['provenance','build','runtime','review','owner','matrix','release','revocation']) {
    const pair = generateKeyPairSync('ed25519');
    keys[role] = pair.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
    privateKeys[role] = pair.privateKey;
  }
  const source = commit([revision('base'),revision('upstream')],'import');
  const head = commit([source.id],label);
  const input = {
    schema: 2, repository, channel: 'test-isolated-unit', revision: head.id,
    manifestSha256: sha('manifest'), revocationsSha256: sha('revocations'), inventorySha256: sha('inventory'),
    minSequence: 1, origin: { pr: 1, upstreamTag: 'v1', upstreamSha: revision('upstream'), importSha: source.id,
      baseSha: revision('base'), patchHashes: [], author: 'importer', reviewer: 'independent',
      forkBaseSha: source.id, lineage: [source.id,head.id] },
    previous: { visibility: 'private', policySha256: sha('previous'), filesSha256: sha(bytes(['old'])), revoked: false },
    keys, extraBuild: [], extraMatrix: [], decisions: [],
    roots: [...launchers.keys()].map(path => ({ path, sha256: sha(path) })),
    client: { schema: 1, repository, publisher: 'l0pac', product: 'AliasModePortable', channel: 'test-isolated-unit',
      minRevocationSequence: 1, keys: ['release','revocation'].map(role => clientKey(keys,role)).sort((a,b) => a.keyId.localeCompare(b.keyId)) },
    baselineSha256: sha('baseline'),
  };
  return { input, privateKeys, history: dir => {
    mkdirSync(join(dir,'commits'),{recursive:true});
    for (const c of [source,head]) put(join(dir,'commits',c.id),c.data);
  }, load: () => policy(bytes(input), sha(bytes(input))) };
}

export const success = name => ({ name, status: 'passed', passed: 1, failed: 0, skipped: 0, xfail: 0,
  xpass: 0, errors: 0, logSha256: sha(name) });

export function attest(dir, p, keys, role, target, result) {
  const raw = bytes({ schema: 1, role, subject: target, result });
  put(join(dir, role + '.json'), raw);
  put(join(dir, role + '.json.sig'), detached(attestationDomain(role), raw, p.keys[role], keys[role]));
}

export function runtimeResult(p,dir,target) {
  const checks = runtimeChecks.map(name => {
    const raw = bytes({ schema: 1, subject: target, manifestSha256: p.manifestSha256, clientSha256: sha(bytes(p.client)),
      roots: p.roots, name, isolated: true, status: 'passed', protocolSha256: sha(name) });
    put(join(dir,'logs',sha(raw)),raw);
    return { ...success(name), logSha256: sha(raw) };
  });
  return { manifestSha256: p.manifestSha256, clientSha256: sha(bytes(p.client)), roots: p.roots, checks };
}

export function pre(dir, p, keys, files) {
  const o = p.origin;
  const target = subject(p, files);
  attest(dir, p, keys, 'runtime', target, runtimeResult(p,dir,target));
  attest(dir, p, keys, 'provenance', target, { ...o,
    base: 'main', head: p.revision, mergeable: true, workflowChanges: false });
  attest(dir, p, keys, 'build', target, p.build.map(success));
  attest(dir, p, keys, 'review', target, { pr: o.pr, reviewer: o.reviewer, approved: true, decisions: p.decisions });
  attest(dir, p, keys, 'owner', target, { authorized: true });
}
