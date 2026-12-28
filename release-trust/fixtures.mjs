import { generateKeyPairSync } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { attestationDomain, bytes, detached, policy, repository, sha, subject } from './authority.mjs';

export const put = (path, data) => writeFileSync(path, Buffer.isBuffer(data) ? data : bytes(data));
export const revision = s => sha(s).slice(0, 40);
export function fixture() {
  /** @type {Record<string, string>} */
  const keys = {};
  /** @type {Record<string, import('node:crypto').KeyObject>} */
  const privateKeys = {};
  for (const role of ['provenance','build','review','owner','matrix','release','revocation']) {
    const pair = generateKeyPairSync('ed25519');
    keys[role] = pair.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
    privateKeys[role] = pair.privateKey;
  }
  const input = {
    schema: 1, repository, channel: 'test-isolated-unit', revision: revision('head'),
    manifestSha256: sha('manifest'), revocationsSha256: sha('revocations'), inventorySha256: sha('inventory'),
    minSequence: 1, origin: { pr: 1, upstreamTag: 'v1', upstreamSha: revision('upstream'), importSha: revision('import'),
      baseSha: revision('base'), patchHashes: [], author: 'importer', reviewer: 'independent' },
    previous: { visibility: 'private', manifestSha256: sha('previous') }, keys, extraBuild: [], extraMatrix: [], decisions: [],
  };
  return { input, privateKeys, load: () => policy(bytes(input), sha(bytes(input))) };
}

export const success = name => ({ name, status: 'passed', passed: 1, failed: 0, skipped: 0, xfail: 0,
  xpass: 0, errors: 0, logSha256: sha(name) });

export function attest(dir, p, keys, role, target, result) {
  const raw = bytes({ schema: 1, role, subject: target, result });
  put(join(dir, role + '.json'), raw);
  put(join(dir, role + '.json.sig'), detached(attestationDomain(role), raw, p.keys[role], keys[role]));
}

export function pre(dir, p, keys, files) {
  const o = p.origin;
  const target = subject(p, files);
  attest(dir, p, keys, 'provenance', target, { ...o, parents: [o.baseSha, o.upstreamSha],
    base: 'main', head: p.revision, mergeable: true, workflowChanges: false });
  attest(dir, p, keys, 'build', target, p.build.map(success));
  attest(dir, p, keys, 'review', target, { pr: o.pr, reviewer: o.reviewer, approved: true, decisions: p.decisions });
  attest(dir, p, keys, 'owner', target, { authorized: true });
}
