import { createHash, createPublicKey, sign, verify } from 'node:crypto';
import { closeSync, fstatSync, lstatSync, openSync, readSync } from 'node:fs';
import { join } from 'node:path';

export const bytes = x => Buffer.from(JSON.stringify(x));
export const sha = x => createHash('sha256').update(x).digest('hex');
export const digest = s => typeof s === 'string' && /^[a-f0-9]{64}$/.test(s);
export const revision = s => typeof s === 'string' && /^[a-f0-9]{40}$/.test(s);
export const positive = n => Number.isSafeInteger(n) && n > 0;
export const repository = 'l0pac/AliasModePortable';
export const manifestDomain = 'aliasmode-portable-manifest-v1';
export const revocationDomain = 'aliasmode-portable-revocation-v1';
export const installDomain = 'aliasmode-portable-installation-v1';

export function check(ok, reason) {
  if (!ok) throw new Error(reason);
}

export function exact(value, fields) {
  check(value && typeof value === 'object' && !Array.isArray(value) &&
    JSON.stringify(Object.keys(value)) === JSON.stringify(fields.split(' ')), 'Неверные поля или порядок JSON');
}

export function parse(raw) {
  const value = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(raw));
  check(bytes(value).equals(raw), 'Неканонический JSON');
  return value;
}

export function plain(path, dir = false) {
  const stat = lstatSync(path, { bigint: true });
  check(dir ? stat.isDirectory() : stat.isFile() && stat.nlink === 1n, 'Ссылка или особый файл');
  return stat;
}

// Recheck the opened object and path, including changes while reading.
export function readFile(path, limit, consume) {
  const before = plain(path);
  const same = s => ['dev', 'ino', 'size', 'mtimeNs', 'ctimeNs'].every(k => before[k] === s[k]);
  check(before.size <= BigInt(limit), 'Превышен размер файла');
  const fd = openSync(path, 'r');
  try {
    check(same(fstatSync(fd, { bigint: true })), 'Подмена при открытии');
    let left = Number(before.size);
    const result = consume(n => {
      check(Number.isSafeInteger(n) && n >= 0 && n <= left, 'Неожиданный конец файла');
      const buf = Buffer.allocUnsafe(n);
      for (let i = 0; i < n;) {
        const got = readSync(fd, buf, i, n - i, null);
        check(got > 0, 'Короткое чтение');
        i += got;
      }
      left -= n;
      return buf;
    }, left);
    check(left === 0 && same(fstatSync(fd, { bigint: true })) && same(plain(path)), 'Файл изменился или не прочитан полностью');
    return result;
  } finally { closeSync(fd); }
}

export const small = (path, limit = 1024 * 1024) => readFile(path, limit, (read, size) => read(size));

// Keep logs and legal documents outside the distribution. A signed hash
// without the corresponding local record is insufficient for this gate.
export function record(dir, id) {
  check(digest(id), 'Неверный SHA-256 документа');
  plain(dir, true);
  readFile(join(dir,id), 1024 * 1024 * 1024, (read, size) => {
    check(size > 0, 'Нет подтверждающего документа');
    const hash = createHash('sha256');
    while (size) {
      const block = read(Math.min(size, 1024 * 1024));
      hash.update(block);
      size -= block.length;
    }
    check(hash.digest('hex') === id, 'Подмена подтверждающего документа');
  });
}
const message = (domain, raw) => Buffer.concat([Buffer.from(domain + '\0'), raw]);
const prefix = (domain, raw, key) => ({
  schema: 1, domain, algorithm: 'ed25519', keyId: key.id, payloadSha256: sha(raw),
});

export function authenticate(domain, raw, signature, key) {
  const { signature: hex } = parse(signature);
  check(typeof hex === 'string' && /^[0-9a-f]{128}$/.test(hex) &&
    bytes({ ...prefix(domain, raw, key), signature: hex }).equals(signature) &&
    verify(null, message(domain, raw), key.publicKey, Buffer.from(hex, 'hex')), 'Неверная подпись ' + domain);
}

export function detached(domain, raw, key, privateKey) {
  check(privateKey.asymmetricKeyType === 'ed25519' && createPublicKey(privateKey).equals(key.publicKey),
    'Ключ не соответствует закрепленной роли');
  const signature = sign(null, message(domain, raw), privateKey).toString('hex');
  const result = bytes({ ...prefix(domain, raw, key), signature });
  authenticate(domain, raw, result, key);
  return result;
}

const roles = 'provenance build runtime review owner matrix release revocation';
export const launchers = new Map([
  ['AliasModePortable.exe',2], ['AliasModeUpdate.exe',3], ['aliasmode-cli.exe',3], ['aliasmode-mcp.exe',3],
]);
export const buildChecks = Object.freeze(['isolated-build', 'isolated-tests', 'secret-isolation']);
export const matrixChecks = Object.freeze([
  'win10-x64-clean-offline', 'win11-x64-clean-offline', 'portable-move-path', 'removable-ntfs',
  ...['win10', 'win11'].flatMap(os => ['local', 'removable'].map(disk => os + '-x64-' + disk + '-ntfs-clean-offline')),
  'entrypoints-no-appdata-hkcu', 'optional-engines-webview2', 'secret-reauth',
  'explicit-import-source-integrity', 'local-api-key-isolation', 'migration-and-rollback',
  'shutdown-and-admission', 'failure-every-phase', 'power-loss-disk-full-locks', 'recovery-and-cleanup',
  'signature-and-revocation', 'downgrade-and-tampering', 'manual-rollback-data', 'neighbor-isolation',
  'network-sync-refusal', 'removable-drive-change', 'archive-cleanliness-and-license-rights', 'release-gate-failures',
]);

function required(base, extra) {
  check(Array.isArray(extra) && extra.every(s => typeof s === 'string' && /^[a-z0-9][a-z0-9._-]{0,95}$/.test(s)),
    'Неверный список проверок');
  const names = [...base, ...extra];
  check(new Set(names).size === names.length, 'Повтор проверки');
  return names;
}

function publicIdentity(encoded) {
  check(typeof encoded === 'string', 'Нужен открытый ключ');
  const der = Buffer.from(encoded, 'base64');
  const publicKey = createPublicKey({ key: der, type: 'spki', format: 'der' });
  check(publicKey.asymmetricKeyType === 'ed25519' &&
    publicKey.export({ type: 'spki', format: 'der' }).toString('base64') === encoded, 'Неверный SPKI');
  return { publicKey, id: sha(der) };
}

export function accepts(client,role,key) {
  return client.keys.some(k => k.keyId === key.id && k.roles[0] === role);
}

function checkClient(p,keys) {
  const c = p.client;
  const dated = Object.hasOwn(c,'minRevocationIssuedAt');
  exact(c,'schema repository publisher product channel minRevocationSequence' + (dated ? ' minRevocationIssuedAt' : '') + ' keys');
  check(c.schema === 1 && c.repository === repository && c.publisher === 'l0pac' && c.product === 'AliasModePortable' &&
    c.channel === p.channel && c.minRevocationSequence === p.minSequence &&
    Array.isArray(c.keys) && c.keys.length <= 8,'Неверное доверие клиента');
  if (dated) check(new Date(c.minRevocationIssuedAt).toISOString().replace('.000Z','Z') === c.minRevocationIssuedAt,
    'Неверная дата порога');
  let last = '';
  for (const k of c.keys) {
    exact(k,'keyId spkiBase64 roles');
    check(k.keyId === publicIdentity(k.spkiBase64).id && k.keyId > last && Array.isArray(k.roles) &&
      k.roles.length === 1 && ['release','revocation'].includes(k.roles[0]) &&
      !Object.entries(keys).some(([role,key]) => key.id === k.keyId && role !== k.roles[0]), 'Недопустимый ключ клиента');
    last = k.keyId;
  }
  for (const role of ['release','revocation']) check(accepts(c,role,keys[role]),'Клиент не доверяет подписи');
}

export function policy(raw, pin) {
  check(digest(pin) && sha(raw) === pin, 'Нет внешнего закрепления политики');
  const p = parse(raw);
  exact(p, 'schema repository channel revision manifestSha256 revocationsSha256 inventorySha256 minSequence origin previous keys extraBuild extraMatrix decisions roots client baselineSha256');
  check(p.schema === 2 && p.repository === repository && typeof p.channel === 'string' &&
    /^(stable|beta|test-[a-z0-9][a-z0-9-]{1,47})$/.test(p.channel) && revision(p.revision) &&
    [p.manifestSha256, p.revocationsSha256, p.inventorySha256].every(digest) && positive(p.minSequence), 'Неверная политика');
  const o = p.origin;
  exact(o, 'pr upstreamTag upstreamSha importSha baseSha patchHashes author reviewer forkBaseSha lineage');
  check(Array.isArray(o.lineage) && o.lineage.length > 0 && o.lineage.length <= 4096 &&
    o.lineage.every(revision) && new Set(o.lineage).size === o.lineage.length &&
    o.lineage[0] === o.importSha && o.lineage.at(-1) === p.revision &&
    !o.lineage.includes(o.baseSha) && !o.lineage.includes(o.upstreamSha) &&
    (o.forkBaseSha === null || o.lineage.slice(0,-1).includes(o.forkBaseSha)), 'Нет цепочки от импорта');
  check(positive(o.pr) && typeof o.upstreamTag === 'string' && /^v[0-9][0-9A-Za-z.-]{0,63}$/.test(o.upstreamTag) &&
    [o.upstreamSha, o.importSha, o.baseSha].every(revision) && new Set([o.upstreamSha,o.baseSha,o.importSha]).size === 3 &&
    ![o.upstreamSha,o.baseSha].includes(p.revision) && Array.isArray(o.patchHashes) && o.patchHashes.every(digest) &&
    [o.author, o.reviewer].every(x => typeof x === 'string' && /^[a-z0-9-]{1,39}$/.test(x)) &&
    o.author !== o.reviewer, 'Нет проверяемого происхождения или независимого ревью');
  if (p.previous !== null) {
    exact(p.previous, 'visibility policySha256 filesSha256 revoked');
    check(['private','public'].includes(p.previous.visibility) && digest(p.previous.policySha256) &&
      typeof p.previous.revoked === 'boolean' && digest(p.previous.filesSha256) && digest(p.baselineSha256),'Неверный предшественник');
  } else check(p.baselineSha256 === null, 'Неверное начало истории');
  check(Array.isArray(p.roots) && p.roots.length === launchers.size, 'Неполный набор загрузчиков');
  const rootHashes = new Map();
  for (const [i,path] of [...launchers.keys()].entries()) {
    const row = p.roots[i];
    exact(row,'path sha256');
    check(row.path === path && digest(row.sha256),'Неверное закрепление загрузчика');
    // The managed build copies portable-console.exe to both console entry points.
    const first = rootHashes.get(row.sha256);
    check(!first || (first === 'aliasmode-cli.exe' && path === 'aliasmode-mcp.exe'),
      'Недопустимое совпадение хэшей загрузчиков');
    rootHashes.set(row.sha256,path);
  }
  exact(p.keys, roles);
  const keys = Object.fromEntries(Object.entries(p.keys).map(([role,encoded]) => [role,publicIdentity(encoded)]));
  checkClient(p,keys);
  check(new Set(Object.values(keys).map(k => k.id)).size === roles.split(' ').length, 'Роли должны иметь разные ключи');
  const previous = p.previous?.visibility === 'private' ? 'private-signed-predecessor' : 'previous-public-version';
  return { ...p, pin, keys, build: required(buildChecks, p.extraBuild), matrix: required([...matrixChecks, previous, ...(p.previous?.revoked ? ['repair-revoked-source','reject-revoked-rollback'] : [])], p.extraMatrix) };
}

export function subject(p, files) {
  return { policySha256: p.pin, revision: p.revision, filesSha256: sha(bytes(files)) };
}

export const attestationDomain = role => 'aliasmode-portable-evidence-' + role + '-v1';

function evidence(p, dir, role, target) {
  const path = join(dir, role + '.json');
  const raw = small(path,8*1024*1024);
  authenticate(attestationDomain(role), raw, small(path + '.sig', 1024), p.keys[role]);
  validateEvidence(p,dir,role,target,raw);
}

export function validateEvidence(p,dir,role,target,raw) {
  const a = parse(raw);
  exact(a, 'schema role subject result');
  check(a.schema === 1 && a.role === role && bytes(target).equals(bytes(a.subject)), 'Чужая ревизия, политика или файлы');
  const o = p.origin;
  const matches = expected => check(bytes(a.result).equals(bytes(expected)), 'Не подтверждена проверка ' + role);
  switch (role) {
    case 'provenance':
      matches({ ...o, base: 'main', head: p.revision, mergeable: true, workflowChanges: false });
      return history(dir,o);
    case 'build': {
      passed(a.result,p.build,dir);
      // Optional for historical/offline policies. Mandatory for publication.
      const row = a.result.find(r => r.name === 'release-profile-and-ci');
      if (row) {
        const log = small(join(dir,'logs',row.logSha256));
        const { buildLogSha256, ciLogSha256 } = parse(log);
        check(sha(log) === row.logSha256 && log.equals(bytes({ schema: 1, subject: target,
          managed: true, profile: 'release', ciHead: p.revision, requiredChecks: 'passed', buildLogSha256, ciLogSha256 })) &&
          buildLogSha256 !== ciLogSha256,'Не подтверждён профиль release или CI');
        for (const id of [buildLogSha256,ciLogSha256]) record(join(dir,'logs'),id);
      }
      return;
    }
    case 'runtime': {
      exact(a.result,'manifestSha256 clientSha256 roots checks');
      matches({ manifestSha256: p.manifestSha256, clientSha256: sha(bytes(p.client)), roots: p.roots,
        checks: a.result.checks });
      passed(a.result.checks,runtimeChecks,dir);
      for (const row of a.result.checks) {
        const raw = small(join(dir,'logs',row.logSha256));
        const { protocolSha256 } = parse(raw);
        check(sha(raw) === row.logSha256 && raw.equals(bytes({ schema: 1, subject: target,
          manifestSha256: p.manifestSha256, clientSha256: sha(bytes(p.client)), roots: p.roots,
          name: row.name, isolated: true, status: 'passed', protocolSha256 })), 'Чужой результат проверки загрузчиков');
        record(join(dir,'logs'),protocolSha256);
      }
      return;
    }
    case 'review': return matches({ pr: o.pr, reviewer: o.reviewer, approved: true, decisions: p.decisions });
    case 'owner': return matches({ authorized: true });
    case 'matrix':
      check(p.previous && target.previousSha256 === p.previous.filesSha256,'Нет подписанной пары');
      return passed(a.result,p.matrix,dir);
    default: throw new Error('Неверная роль');
  }
}

function passed(results, names, dir) {
  check(Array.isArray(results) && results.length === names.length, 'Неполная матрица');
  const missing = new Set(names);
  const logs = new Set();
  for (const r of results) {
    exact(r, 'name status passed failed skipped xfail xpass errors logSha256');
    check(missing.delete(r.name) && r.status === 'passed' && positive(r.passed) && digest(r.logSha256) &&
      [r.failed, r.skipped, r.xfail, r.xpass, r.errors].every(x => x === 0), 'Проверка отсутствует или не прошла полностью');
    logs.add(r.logSha256);
  }
  for (const id of logs) record(join(dir,'logs'),id);
}

export const runtimeChecks = Object.freeze(['isolated-gui','isolated-cli','isolated-mcp','isolated-updater',
  'embedded-trust-exact','accept-trusted-update','reject-foreign-update','reject-keyless-and-stubs']);

function history(dir,o) {
  const commits = join(dir,'commits');
  plain(commits,true);
  for (const [i,id] of o.lineage.entries()) {
    const data = small(join(commits,id));
    check(createHash('sha1').update('commit ' + data.length + '\0').update(data).digest('hex') === id,
      'Подмена объекта Git');
    const text = data.toString('latin1');
    const end = text.indexOf('\n\n');
    check(end > 0 && !/[\0\r]/.test(text.slice(0,end)), 'Поврежденный объект Git');
    const lines = text.slice(0,end).split('\n');
    const parents = i ? [o.lineage[i-1]] : [o.baseSha,o.upstreamSha];
    check(/^tree [0-9a-f]{40}$/.test(lines[0]) &&
      parents.every((parent,n) => lines[n+1] === 'parent ' + parent) &&
      lines.filter(l => /^parent\b/.test(l)).length === parents.length &&
      lines[parents.length+1]?.startsWith('author ') && lines[parents.length+2]?.startsWith('committer '),
      'Неверные родители импорта или разрыв истории');
  }
}

export function beforeSigning(p, dir, files) {
  for (const role of ['provenance','build','runtime','review','owner']) evidence(p,dir,role,subject(p,files));
}

export function afterSigning(p, dir, signedFiles) {
  check(p.previous,'Непубличный предшественник');
  evidence(p,dir,'matrix',{ ...subject(p,signedFiles), previousSha256: p.previous.filesSha256 });
}
