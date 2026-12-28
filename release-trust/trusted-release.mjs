#!/usr/bin/env node
// Standalone release authority. Copy this directory outside every candidate checkout
// and verify its pinned SHA before use. This file never imports or executes candidate code.
import { createHash, createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { existsSync, lstatSync, readFileSync, readdirSync, writeFileSync, copyFileSync, mkdirSync } from 'node:fs';
import { basename, join, resolve } from 'node:path';

const MANIFEST_DOMAIN = 'aliasmode-portable-manifest-v1';
const REVOCATION_DOMAIN = 'aliasmode-portable-revocation-v1';
export const REQUIRED_SIGNED_MATRIX = Object.freeze([
  'win10-x64-clean-offline', 'win11-x64-clean-offline', 'portable-move-path',
  'removable-ntfs', 'previous-public-version', 'private-signed-predecessor',
  'signature-and-revocation', 'archive-cleanliness-and-license-rights',
]);
const sha = (b) => createHash('sha256').update(b).digest('hex');
const fail = (message) => { throw new Error(`Выпуск заблокирован: ${message}`); };
const json = (p) => JSON.parse(readFileSync(p, 'utf8'));
const hashFile = (p) => sha(readFileSync(p));
const exactSha = (v) => typeof v === 'string' && /^[a-f0-9]{40}$/.test(v);
const exactHash = (v) => typeof v === 'string' && /^[a-f0-9]{64}$/.test(v);

function tree(root) {
  const out = [];
  function walk(dir, rel = '') {
    for (const name of readdirSync(dir).sort()) {
      const path = join(dir, name), key = rel ? `${rel}/${name}` : name, st = lstatSync(path);
      if (st.isSymbolicLink()) fail(`ссылка в архиве: ${key}`);
      if (st.isDirectory()) walk(path, key);
      else if (st.isFile()) out.push({ path: key, size: st.size, sha256: hashFile(path) });
      else fail(`недопустимый объект: ${key}`);
    }
  }
  walk(root); return out;
}

export function checkEvidence(e) {
  if (!e || e.schema !== 1 || e.repository !== 'l0pac/AliasModePortable') fail('неподтверждённое происхождение');
  if (!exactSha(e.upstreamSha) || !/^v\d+\.\d+\.\d+-beta\.\d+$/.test(e.upstreamTag ?? '') ||
      !exactSha(e.importSha) || !exactSha(e.candidateSha) || !exactSha(e.importBaseSha) ||
      !Array.isArray(e.importParents) || !e.importParents.includes(e.upstreamSha) || !e.importParents.includes(e.importBaseSha))
    fail('не совпадают точный upstream tag/SHA, import SHA или база кандидата');
  if (!Array.isArray(e.patchHashes) || e.patchHashes.some((x) => !exactHash(x)))
    fail('некорректный перечень SHA патчей');
  if (!e.pr || e.pr.state !== 'open' || e.pr.headSha !== e.candidateSha || e.pr.base !== 'main' || e.pr.mergeable !== true || e.pr.workflowChanges)
    fail('PR закрыт, конфликтует или содержит другой SHA');
  if (!e.review || e.review.state !== 'approved' || e.review.commitSha !== e.candidateSha ||
      !e.review.reviewer || e.review.reviewer === e.pr.importAuthor)
    fail('нет независимого одобрения exact SHA');
  if (!Array.isArray(e.checks) || !e.requiredChecks?.length) fail('неполный список обязательных проверок');
  for (const name of e.requiredChecks) {
    const matches = e.checks.filter((c) => c.name === name);
    const c = matches.length === 1 ? matches[0] : null;
    if (!c || c.sha !== e.candidateSha || c.conclusion !== 'success' || c.skipped || c.xfail || c.xpass || c.errors)
      fail(`проверка ${name} отсутствует, sha/conclusion неверны или есть skipped/xfail/xpass/errors`);
    if (!c.counts || ['skipped', 'xfail', 'xpass', 'errors'].some((k) => c.counts[k] !== 0))
      fail(`проверка ${name} не опубликовала подтверждённые нулевые skipped/xfail/xpass/errors`);
  }
  if (e.revoked === true) fail('кандидат или ключ отозван');
  return true;
}

function ghJson(endpoint, jq) {
  const args = ['api', endpoint];
  if (jq) args.push('--jq', jq);
  return JSON.parse(execFileSync('gh', args, { encoding: 'utf8', windowsHide: true }));
}
function ghRows(endpoint, jq) {
  const raw = execFileSync('gh', ['api', '--paginate', endpoint, '--jq', jq], { encoding: 'utf8', windowsHide: true });
  return raw.split(/\r?\n/).filter(Boolean).map((line) => JSON.parse(line));
}
export function collectGithubEvidence(prNumber, requiredChecks) {
  if (!Number.isSafeInteger(prNumber) || prNumber < 1 || !Array.isArray(requiredChecks) || !requiredChecks.length) fail('укажите номер PR и закреплённый список проверок');
  const pr = ghJson(`repos/l0pac/AliasModePortable/pulls/${prNumber}`);
  const head = pr.head?.sha, importer = pr.user?.login;
  if (!exactSha(head) || pr.base?.ref !== 'main') fail('PR не основан на main или SHA некорректен');
  const info = ghJson(`repos/l0pac/AliasModePortable/contents/UPSTREAM_IMPORT.json?ref=${head}`);
  const stamp = JSON.parse(Buffer.from(info.content, 'base64').toString('utf8'));
  if (stamp.upstreamRepository !== 'aliasmode/aliasmode' || !/^v\d+\.\d+\.\d+-beta\.\d+$/.test(stamp.upstreamTag ?? '')) fail('неподтверждённая upstream запись');
  const tagRef = ghJson(`repos/aliasmode/aliasmode/git/ref/tags/${encodeURIComponent(stamp.upstreamTag)}`);
  let upstreamSha = tagRef.object.sha;
  if (tagRef.object.type === 'tag') upstreamSha = ghJson(`repos/aliasmode/aliasmode/git/tags/${upstreamSha}`).object.sha;
  if (upstreamSha !== stamp.upstreamSha) fail('upstream тег указывает на другой SHA');
  const history = ghRows(`repos/l0pac/AliasModePortable/commits?sha=${head}&per_page=100`, '.[] | @json');
  const imports = history.filter((c) => c.parents?.some((p) => p.sha === stamp.baseSha) && c.parents?.some((p) => p.sha === stamp.upstreamSha));
  if (imports.length !== 1) fail('не найден ровно один upstream merge commit с закреплёнными родителями');
  const importSha = imports[0].sha;
  const importedInfo = ghJson(`repos/l0pac/AliasModePortable/contents/UPSTREAM_IMPORT.json?ref=${importSha}`);
  if (Buffer.from(importedInfo.content, 'base64').toString('utf8') !== Buffer.from(info.content, 'base64').toString('utf8'))
    fail('PR изменил UPSTREAM_IMPORT.json после доверенного импорта');
  const importCommit = ghJson(`repos/l0pac/AliasModePortable/commits/${importSha}`);
  const reviews = ghRows(`repos/l0pac/AliasModePortable/pulls/${prNumber}/reviews?per_page=100`, '.[] | @json');
  if (reviews.some((r) => r.state === 'CHANGES_REQUESTED' && r.commit_id === head)) fail('reviewer запросил изменения для этого SHA');
  const approvals = reviews.filter((r) => r.state === 'APPROVED' && r.commit_id === head && r.user?.login !== importer);
  const runs = ghRows(`repos/l0pac/AliasModePortable/commits/${head}/check-runs?per_page=100`, '.check_runs[] | @json');
  const files = ghRows(`repos/l0pac/AliasModePortable/pulls/${prNumber}/files?per_page=100`, '.[] | @json');
  const checks = runs.map((r) => {
    const match = /release-gate:\s*(\{[^\r\n]+\})/.exec(r.output?.summary ?? '');
    let counts;
    try { counts = match ? JSON.parse(match[1]) : null; } catch { counts = null; }
    return { name: r.name, sha: r.head_sha, conclusion: r.conclusion,
      skipped: r.conclusion === 'skipped', xfail: false, xpass: false, errors: r.conclusion === 'failure' ? 1 : 0, counts };
  });
  return { schema: 1, repository: 'l0pac/AliasModePortable', upstreamTag: stamp.upstreamTag,
    upstreamSha: stamp.upstreamSha, importSha, importBaseSha: stamp.baseSha,
    importParents: importCommit.parents.map((p) => p.sha), candidateSha: head,
    patchHashes: stamp.patchHashes.map((p) => p.sha256),
    pr: { state: pr.state, headSha: head, base: pr.base.ref, mergeable: pr.mergeable === true,
      importAuthor: importer, workflowChanges: files.some((f) => f.filename.startsWith('.github/workflows/')) },
    review: approvals.length ? { state: 'approved', commitSha: head, reviewer: approvals.at(-1).user.login } : null,
    requiredChecks, checks, revoked: false };
}

export function inspectBundle(bundleDir, evidence) {
  checkEvidence(evidence);
  const root = resolve(bundleDir), files = tree(root);
  const byPath = new Map(files.map((f) => [f.path, f]));
  const allowed = new Set(['manifest.json', 'manifest.json.sig', 'revocations.json', 'revocations.json.sig', 'root-keys.json', 'root-keys.json.sig', 'components.json', 'SHA256SUMS.txt', 'package.amupkg']);
  for (const f of files) if (!allowed.has(f.path)) fail(`лишний файл в комплекте: ${f.path}`);
  for (const name of ['manifest.json', 'revocations.json', 'root-keys.json', 'components.json', 'package.amupkg'])
    if (!byPath.has(name)) fail(`отсутствует ${name}`);
  const manifest = json(join(root, 'manifest.json'));
  const revocations = json(join(root, 'revocations.json'));
  const keys = json(join(root, 'root-keys.json'));
  const components = json(join(root, 'components.json'));
  if (typeof manifest.package?.fileName !== 'string' || basename(manifest.package.fileName) !== manifest.package.fileName || !manifest.package.fileName.endsWith('.amupkg')) fail('имя пакета в manifest небезопасно');
  allowed.add(manifest.package.fileName);
  if (manifest.schema !== 1 || manifest.kind !== 'aliasmode-portable-update-manifest' ||
      manifest.repository !== 'l0pac/AliasModePortable' || manifest.platform !== 'win32' || manifest.arch !== 'x64' ||
      manifest.gitRevision !== evidence.candidateSha || manifest.package?.sha256 !== hashFile(join(root, manifest.package.fileName))) fail('manifest или SHA пакета не соответствует кандидату');
  if (!Array.isArray(components) || !components.length || components.some((c) => !c.name || !c.version || !c.source || !exactHash(c.sha256) || c.redistribution !== 'confirmed'))
    fail('права распространения или состав компонентов не подтверждены');
  if (keys.schema !== 1 || keys.kind !== 'aliasmode-portable-root-key-bundle' || !Array.isArray(keys.keys) || !keys.keys.length)
    fail('неверный корневой комплект ключей');
  const sums = files.filter((f) => f.path !== 'SHA256SUMS.txt' && !f.path.endsWith('.sig')).map((f) => `${f.sha256}  ${f.path}`).join('\n') + '\n';
  if (readFileSync(join(root, 'SHA256SUMS.txt'), 'utf8') !== sums) fail('SHA256SUMS не совпадает с байтами');
  return { root, manifest, revocations, keys, files };
}

function signature(payload, domain, privateKey, keyId) {
  const key = createPrivateKey(readFileSync(privateKey));
  if (key.asymmetricKeyType !== 'ed25519') fail('ключ должен быть Ed25519');
  const signature = sign(null, Buffer.concat([Buffer.from(domain + '\0'), payload]), key);
  return Buffer.from(JSON.stringify({ schema: 1, domain, algorithm: 'ed25519', keyId, payloadSha256: sha(payload), signature: signature.toString('hex') }));
}

export function signBundle(bundleDir, evidence, approvalFile, ownerPublicKeyPath, privateKeyPath, rootPrivateKeyPath) {
  const resolved = resolve(bundleDir);
  for (const name of ['manifest.json.sig', 'revocations.json.sig', 'root-keys.json.sig'])
    if (existsSync(join(resolved, name))) fail(`подпись уже существует: ${name}`);
  const b = inspectBundle(bundleDir, evidence);
  const approvalDocument = json(approvalFile), approval = approvalDocument.approval;
  if (approval.schema !== 1 || approval.candidateSha !== evidence.candidateSha || approval.manifestSha256 !== hashFile(join(b.root, 'manifest.json')) || approval.reviewCommitSha !== evidence.candidateSha || approval.authorized !== true)
    fail('отдельное разрешение владельца не относится к этим exact SHA/manifest');
  const ownerPayload = Buffer.from(JSON.stringify(approval));
  if (!/^[a-f0-9]{128}$/.test(approvalDocument.signature ?? '') ||
      !verify(null, Buffer.concat([Buffer.from('aliasmode-portable-owner-approval-v1\0'), ownerPayload]),
        createPublicKey(readFileSync(ownerPublicKeyPath)), Buffer.from(approvalDocument.signature, 'hex')))
    fail('подпись владельца для exact SHA не прошла проверку');
  const keys = b.keys.keys;
  const pub = createPublicKey(createPrivateKey(readFileSync(privateKeyPath)));
  const spki = pub.export({ type: 'spki', format: 'der' });
  const keyId = sha(spki);
  const rootPrivate = createPrivateKey(readFileSync(rootPrivateKeyPath));
  const rootKeyId = sha(createPublicKey(rootPrivate).export({ type: 'spki', format: 'der' }));
  if (rootKeyId === keyId) fail('корневой и релизный ключи должны быть разными');
  if (!keys.some((k) => k.keyId === keyId && k.spkiBase64 === spki.toString('base64') && k.status === 'active')) fail('ключ отсутствует или отозван в root-keys.json');
  for (const [name, domain, signingKey] of [['manifest.json', MANIFEST_DOMAIN, privateKeyPath], ['revocations.json', REVOCATION_DOMAIN, privateKeyPath], ['root-keys.json', 'aliasmode-portable-root-keys-v1', rootPrivateKeyPath]]) {
    const out = join(b.root, name + '.sig');
    if (existsSync(out)) fail(`подпись уже существует: ${basename(out)}`);
    const rootKey = createPrivateKey(readFileSync(signingKey));
    const rootId = sha(createPublicKey(rootKey).export({ type: 'spki', format: 'der' }));
    writeFileSync(out, signature(readFileSync(join(b.root, name)), domain, signingKey, name === 'root-keys.json' ? rootId : keyId), { flag: 'wx' });
  }
  return true;
}

export function verifyBundle(bundleDir, pinnedRootSpkiBase64) {
  if (!pinnedRootSpkiBase64) fail('для проверки нужен внеполосный закреплённый корневой ключ');
  const root = resolve(bundleDir), keys = json(join(root, 'root-keys.json'));
  for (const [name, domain] of [['manifest.json', MANIFEST_DOMAIN], ['revocations.json', REVOCATION_DOMAIN], ['root-keys.json', 'aliasmode-portable-root-keys-v1']]) {
    const payload = readFileSync(join(root, name)), sig = json(join(root, name + '.sig'));
    const rootBundle = name === 'root-keys.json';
    const k = rootBundle ? { spkiBase64: pinnedRootSpkiBase64 } : keys.keys.find((x) => x.keyId === sig.keyId && x.status === 'active');
    if (rootBundle && sig.keyId !== sha(Buffer.from(pinnedRootSpkiBase64, 'base64'))) fail('root bundle подписан незакреплённым ключом');
    if (!k || sig.domain !== domain || sig.algorithm !== 'ed25519' || sig.payloadSha256 !== sha(payload) ||
      !verify(null, Buffer.concat([Buffer.from(domain + '\0'), payload]), createPublicKey({ key: Buffer.from(k.spkiBase64, 'base64'), format: 'der', type: 'spki' }), Buffer.from(sig.signature, 'hex')))
      fail(`подпись или статус ключа не прошли проверку: ${name}`);
  }
  const manifest = json(join(root, 'manifest.json')), revocations = json(join(root, 'revocations.json'));
  if (revocations.sequence < manifest.minRevocationSequence || revocations.channel !== manifest.channel) fail('список отзывов устарел или имеет другой канал');
  const revoked = revocations.revokedReleases?.some((r) =>
    (r.forkBuild === undefined || r.forkBuild === manifest.forkBuild) &&
    (r.appVersion === undefined || r.appVersion === manifest.appVersion) &&
    (r.manifestSha256 === undefined || r.manifestSha256 === sha(readFileSync(join(root, 'manifest.json')))) &&
    (r.packageSha256 === undefined || r.packageSha256 === manifest.package.sha256));
  if (revoked) fail('релиз отозван');
  const activeKeyId = json(join(root, 'manifest.json.sig')).keyId;
  if (revocations.revokedKeys?.some((k) => k.keyId === activeKeyId)) fail('ключ подписи отозван');
  return true;
}

export function verifySignedMatrix(bundleDir, matrix) {
  verifyBundle(bundleDir, matrix?.pinnedRootSpkiBase64);
  const root = resolve(bundleDir), manifestSha256 = hashFile(join(root, 'manifest.json'));
  const manifest = json(join(root, 'manifest.json'));
  const packageSha256 = hashFile(join(root, manifest.package.fileName));
  if (!matrix || matrix.schema !== 1 || matrix.manifestSha256 !== manifestSha256 || matrix.packageSha256 !== packageSha256 ||
      !Array.isArray(matrix.required) || JSON.stringify([...matrix.required].sort()) !== JSON.stringify([...REQUIRED_SIGNED_MATRIX].sort()))
    fail('матрица относится к другим подписанным байтам или не содержит полный закреплённый набор');
  for (const name of matrix.required) {
    const r = matrix.results?.find((x) => x.name === name);
    if (!r || r.manifestSha256 !== manifestSha256 || r.packageSha256 !== packageSha256 || r.status !== 'passed' ||
        r.skipped || r.xfail || r.xpass || r.errors) fail(`проверка подписанного пакета ${name} не пройдена полностью`);
  }
  return true;
}

export function prepareFeed(bundleDir, matrix, outputDir) {
  verifySignedMatrix(bundleDir, matrix);
  const source = resolve(bundleDir), out = resolve(outputDir);
  if (existsSync(out) && readdirSync(out).length) fail('каталог целевой ленты должен быть новым и пустым');
  mkdirSync(out, { recursive: true });
  const manifest = json(join(source, 'manifest.json'));
  const names = ['manifest.json', 'manifest.json.sig', 'revocations.json', 'revocations.json.sig', manifest.package.fileName];
  for (const name of names) copyFileSync(join(source, name), join(out, name), 1);
  for (const name of names) if (hashFile(join(source, name)) !== hashFile(join(out, name))) fail(`байты ленты изменились: ${name}`);
  return names;
}

if (import.meta.url === `file://${process.argv[1]?.replaceAll('\\', '/')}`) {
  try {
    const [cmd, dir, evidencePath, approval, key] = process.argv.slice(2);
    if (cmd === 'inspect') console.log(JSON.stringify(inspectBundle(dir, json(evidencePath)), null, 2));
    else if (cmd === 'sign') {
      const freshEvidence = collectGithubEvidence(Number(dir), json(evidencePath));
      console.log(JSON.stringify(signBundle(process.argv[5], freshEvidence, process.argv[6], process.argv[7], process.argv[8], process.argv[9])));
    }
    else if (cmd === 'collect') console.log(JSON.stringify(collectGithubEvidence(Number(dir), json(evidencePath)), null, 2));
    else if (cmd === 'verify') { verifyBundle(dir, process.argv[4]); console.log('Подписи и SHA-256 подтверждены'); }
    else fail('использование: inspect <bundle> <evidence.json> | collect <PR-number> <required-checks.json> | sign <PR-number> <required-checks.json> <bundle> <owner-approval.json> <owner-approval-public-key.pem> <release-private-key.pem> <root-private-key.pem> | verify <bundle> <pinned-root-spki-base64>');
  } catch (e) { console.error(e.message); process.exitCode = 1; }
}
