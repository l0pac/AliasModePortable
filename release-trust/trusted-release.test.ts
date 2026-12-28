import { describe, expect, test } from 'bun:test';
import { createHash, generateKeyPairSync, sign as signBytes } from 'node:crypto';
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { checkEvidence, inspectBundle, signBundle, verifyBundle, verifySignedMatrix, prepareFeed, REQUIRED_SIGNED_MATRIX } from './trusted-release.mjs';

const hash = (x: Buffer | string) => createHash('sha256').update(x).digest('hex');
const sha = (x: string) => hash(x).slice(0, 40);
const put = (p: string, value: string | Buffer) => writeFileSync(p, value);

describe('isolated release trust gates', () => {
  test('accepts a pinned candidate, signs exact bytes with one-shot keys, and verifies all signatures', () => {
    const dir = mkdtempSync(join(tmpdir(), 'aliasmode-release-trust-'));
    try {
      const bundle = join(dir, 'bundle'); mkdirSync(bundle);
      const release = generateKeyPairSync('ed25519'), root = generateKeyPairSync('ed25519'), owner = generateKeyPairSync('ed25519');
      const releasePem = join(dir, 'release.pem'), rootPem = join(dir, 'root.pem'), ownerPem = join(dir, 'owner-public.pem');
      put(releasePem, release.privateKey.export({ type: 'pkcs8', format: 'pem' }));
      put(rootPem, root.privateKey.export({ type: 'pkcs8', format: 'pem' }));
      put(ownerPem, owner.publicKey.export({ type: 'spki', format: 'pem' }));
      const spki = release.publicKey.export({ type: 'spki', format: 'der' });
      const packageBytes = Buffer.from('synthetic package, never executed'); put(join(bundle, 'package.amupkg'), packageBytes);
      const manifest = { schema: 1, kind: 'aliasmode-portable-update-manifest', repository: 'l0pac/AliasModePortable', platform: 'win32', arch: 'x64', channel: 'stable', appVersion: '1.0.0', forkBuild: 2, minRevocationSequence: 1, gitRevision: sha('candidate'), package: { fileName: 'package.amupkg', sha256: hash(packageBytes) } };
      put(join(bundle, 'manifest.json'), JSON.stringify(manifest));
      put(join(bundle, 'revocations.json'), JSON.stringify({ schema: 1, kind: 'aliasmode-portable-revocation-list', channel: 'stable', sequence: 1, revokedKeys: [], revokedReleases: [] }));
      put(join(bundle, 'root-keys.json'), JSON.stringify({ schema: 1, kind: 'aliasmode-portable-root-key-bundle', keys: [{ keyId: hash(spki), spkiBase64: spki.toString('base64'), status: 'active' }] }));
      put(join(bundle, 'components.json'), JSON.stringify([{ name: 'synthetic', version: '1', source: 'fixture', sha256: hash('synthetic'), redistribution: 'confirmed' }]));
      const listed = ['components.json', 'manifest.json', 'package.amupkg', 'revocations.json', 'root-keys.json'].sort().map((n) => `${hash(readFileSync(join(bundle, n)))}  ${n}`).join('\n') + '\n';
      put(join(bundle, 'SHA256SUMS.txt'), listed);
      const cleanCounts = { skipped: 0, xfail: 0, xpass: 0, errors: 0 };
      const evidence = { schema: 1, repository: 'l0pac/AliasModePortable', upstreamTag: 'v0.1.0-beta.99', upstreamSha: sha('upstream'), importSha: sha('import'), importBaseSha: sha('base'), importParents: [sha('upstream'), sha('base')], candidateSha: sha('candidate'), patchHashes: [hash('patch')], pr: { state: 'open', headSha: sha('candidate'), base: 'main', mergeable: true, importAuthor: 'importer', workflowChanges: false }, review: { state: 'approved', commitSha: sha('candidate'), reviewer: 'independent' }, requiredChecks: ['offline-build', 'offline-tests'], checks: [{ name: 'offline-build', sha: sha('candidate'), conclusion: 'success', counts: cleanCounts }, { name: 'offline-tests', sha: sha('candidate'), conclusion: 'success', counts: cleanCounts }], revoked: false };
      const approvalPath = join(dir, 'owner-approval.json');
      const approval = { schema: 1, candidateSha: evidence.candidateSha, manifestSha256: hash(readFileSync(join(bundle, 'manifest.json'))), reviewCommitSha: evidence.candidateSha, authorized: true };
      const ownerMessage = Buffer.concat([Buffer.from('aliasmode-portable-owner-approval-v1\0'), Buffer.from(JSON.stringify(approval))]);
      put(approvalPath, JSON.stringify({ approval, signature: signBytes(null, ownerMessage, owner.privateKey).toString('hex') }));
      expect(inspectBundle(bundle, evidence).manifest.gitRevision).toBe(evidence.candidateSha);
      signBundle(bundle, evidence, approvalPath, ownerPem, releasePem, rootPem);
      const pinnedRootSpkiBase64 = root.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
      expect(verifyBundle(bundle, pinnedRootSpkiBase64)).toBe(true);
      const manifestSha256 = hash(readFileSync(join(bundle, 'manifest.json'))), packageSha256 = hash(readFileSync(join(bundle, 'package.amupkg')));
      const names = [...REQUIRED_SIGNED_MATRIX];
      const matrix = { schema: 1, pinnedRootSpkiBase64, manifestSha256, packageSha256, required: names, results: names.map((name) => ({ name, manifestSha256, packageSha256, status: 'passed' })) };
      expect(verifySignedMatrix(bundle, matrix)).toBe(true);
      expect(prepareFeed(bundle, matrix, join(dir, 'feed'))).toHaveLength(5);
      matrix.results[0].xfail = true; expect(() => verifySignedMatrix(bundle, matrix)).toThrow('проверка подписанного пакета'); delete matrix.results[0].xfail;
      expect(() => signBundle(bundle, evidence, approvalPath, ownerPem, releasePem, rootPem)).toThrow('подпись уже существует');
      put(join(bundle, 'package.amupkg'), Buffer.from('tampered'));
      expect(() => inspectBundle(bundle, evidence)).toThrow('SHA пакета');
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

  test('rejects foreign SHA, skipped/xfail checks, conflicted imports, and missing independent approval', () => {
    const e: any = { schema: 1, repository: 'l0pac/AliasModePortable', upstreamTag: 'v0.1.0-beta.99', upstreamSha: sha('u'), importSha: sha('i'), importBaseSha: sha('b'), importParents: [sha('u'), sha('b')], candidateSha: sha('c'), patchHashes: [hash('p')], pr: { state: 'open', headSha: sha('c'), base: 'main', mergeable: true, importAuthor: 'one', workflowChanges: false }, review: { state: 'approved', commitSha: sha('c'), reviewer: 'two' }, requiredChecks: ['test'], checks: [{ name: 'test', sha: sha('c'), conclusion: 'success', counts: { skipped: 0, xfail: 0, xpass: 0, errors: 0 } }] };
    expect(checkEvidence(e)).toBe(true);
    e.patchHashes = []; expect(checkEvidence(e)).toBe(true); e.patchHashes = [hash('p')];
    e.checks.push({ ...e.checks[0] }); expect(() => checkEvidence(e)).toThrow('sha/conclusion'); e.checks.pop();
    e.checks[0].xfail = true; expect(() => checkEvidence(e)).toThrow('skipped/xfail'); delete e.checks[0].xfail;
    e.review.commitSha = sha('other'); expect(() => checkEvidence(e)).toThrow('независимого'); e.review.commitSha = sha('c');
    e.pr.mergeable = false; expect(() => checkEvidence(e)).toThrow('конфликтует');
  });
});
