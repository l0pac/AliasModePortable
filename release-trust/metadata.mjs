import { bytes, check, digest, exact, parse, positive, repository, revision, sha } from './authority.mjs';
import { publicText } from './cleanliness.mjs';

export const MiB = 1024 * 1024;
const product = { repository, publisher: 'l0pac', product: 'AliasModePortable' };
const reserved = /^(?:con|prn|aux|nul|com\d|lpt\d)(?:\.|$)/i;
const blocked = /^(?:unins\d*\.exe|uninstall\.exe|setup\.exe|install\.exe|aliasmode-portable\.json|aliasmodeportable\.exe|aliasmodeupdate\.exe|aliasmode-cli\.exe|(?:current|journal)\.json(?:\.tmp)?|revocation-state\.json|update\.block|portable(?:\.txt)?|pending-sync\.key|storage-location\.json|agent-runtime\.json|data|profiles?|cookies?|cache|logs?|secrets?|\.env(?:\..*)?|\.git|\.ssh|id_rsa|id_ed25519|credentials?|logins\.json|key[34]\.db|cert[89]\.db)$/i;
const extensions = /\.(?:msi|msp|msix|appx|nsis|cab|iss|lock|sqlite.*|pfx|p12|p7b|pem|cer|der|crt|key|kdbx|log|dmp|pdb)$/i;
const sensitive = /(?:^|[_.-])(?:local-api-key|api[-_]?key|secrets?|passwords?|credentials?|tokens?|private[-_]?key|cookies?)(?:[_.-]|$)/i;
export const native = new Map([
  ['aliasmode.exe', 2], ['aliasmode-mcp.exe', 3], ['aliasmode-sidecar.exe', 3],
  ['firefox/aliasmode.exe', 2], ['playwright/node/node.exe', 3], ['playwright/agent/managed-host.node', 'dll'],
]);
const mandatory = [...native.keys(), 'fork-release.json', 'playwright/worker.mjs', 'playwright/playwright-worker.mjs',
  'playwright/firefox-worker.mjs', 'playwright/agent/mcp-host.mjs', 'playwright/agent/managed-host.mjs'];

// Only code and documentation at known module locations can be reviewed.
// Never exempt a directory, extension or arbitrary descendant from checks.
const runtimeNames = [
  /^firefox\/addons\/UBO\/js\/(?:resources\/cookie|trusted-tokens)\.js$/,
  /^playwright\/node_modules\/cookie(?:-signature)?\/(?:index\.js|LICENSE|package\.json|README\.md|Readme\.md|SECURITY\.md|History\.md)$/,
  /^playwright\/node_modules\/hono\/dist\/(?:(?:types|cjs)\/)?(?:utils\/cookie|helper\/cookie\/index|middleware\/cache\/index)\.(?:js|d\.ts)$/,
  /^playwright\/node_modules\/jose\/dist\/(?:webapi|types)\/key\/generate_secret\.(?:js|d\.ts)$/,
  /^playwright\/node_modules\/@modelcontextprotocol\/sdk\/dist\/(?:esm|cjs)\/server\/auth\/handlers\/token\.(?:js|d\.ts)(?:\.map)?$/,
];

export function appPath(path) {
  check(typeof path === 'string' && path.length <= 240, 'Неверный путь');
  const parts = path.split('/');
  check(parts.length <= 32 && (parts.length === 1 ? mandatory.includes(path) : ['firefox', 'playwright'].includes(parts[0])),
    'Недопустимый путь приложения');
  const runtime = runtimeNames.some(re => re.test(path));
  for (const name of parts) {
    check(/^[A-Za-z0-9._@+-]{1,128}$/.test(name) && !name.endsWith('.') && !reserved.test(name) &&
      !extensions.test(name) && (runtime || (!blocked.test(name) && !sensitive.test(name))), 'Запрещенное имя или секрет');
  }
  publicText(parts.join(' '));
  return runtime;
}

function timestamp(s) {
  check(typeof s === 'string' && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(s) &&
    new Date(s).toISOString() === s.slice(0, -1) + '.000Z', 'Неверная дата');
  return Date.parse(s);
}

function version(s) {
  check(typeof s === 'string' && s.length <= 64 && /^\d+\.\d+\.\d+(?:-[0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*)?$/.test(s),
    'Неверная версия');
  publicText(s);
  const [main, pre] = s.split(/-(.*)/);
  const number = x => {
    check(Number.isSafeInteger(+x) && String(+x) === x, 'Неверное число версии');
    return +x;
  };
  return [...main.split('.').map(number), ...(pre ? pre.split('.').map(x => /^\d+$/.test(x) ? number(x) : x) : [Infinity])];
}

function atLeast(candidate, minimum) {
  const a = version(minimum), b = version(candidate);
  for (let i = 0; i < a.length; i++) {
    if (a[i] === b[i]) continue;
    return i < b.length && (b[i] === Infinity || (a[i] !== Infinity &&
      (typeof a[i] === typeof b[i] ? a[i] < b[i] : typeof a[i] === 'number')));
  }
  return true;
}

export function upgrade(old, next) {
  check(old.forkBuild < next.forkBuild, 'Немонотонный номер сборки');
  check(atLeast(next.appVersion, old.appVersion), 'Понижение версии');
}

export function manifest(raw, channel) {
  const m = parse(raw);
  exact(m, 'schema kind repository publisher product channel platform arch launcherProtocol appVersion forkBuild gitRevision publishedAt minRevocationSequence package files');
  const { appVersion, forkBuild, gitRevision, minRevocationSequence, publishedAt, package: pkg, files } = m;
  const identity = { schema: 1, ...product, channel, platform: 'win32', arch: 'x64', launcherProtocol: 2,
    appVersion, forkBuild, gitRevision, minRevocationSequence, publishedAt };
  check(m.kind === 'aliasmode-portable-update-manifest' && Object.entries(identity).every(([k,v]) => m[k] === v) &&
    positive(forkBuild) && revision(gitRevision) && positive(minRevocationSequence), 'Неверный выпуск');
  const syncRequired = atLeast(appVersion, '0.1.0-beta.82');
  timestamp(publishedAt);
  exact(pkg, 'fileName format compression size sha256 totalUnpackedBytes fileCount');
  const name = pkg.fileName;
  check(typeof name === 'string' && /^[A-Za-z0-9][A-Za-z0-9._+-]*\.amupkg$/.test(name) && name.length <= 160 &&
    !reserved.test(name) && !name.includes('..') && pkg.format === 'amupkg-v1' &&
    ['raw','deflate-1m-v1'].includes(pkg.compression) && positive(pkg.size) && pkg.size > 32 && pkg.size <= 2048 * MiB && digest(pkg.sha256) &&
    Array.isArray(files) && files.length <= 32768 && pkg.fileCount === files.length, 'Неверный формат пакета');

  publicText(name);
  let total = 0, last = '';
  const seen = new Set(), dirs = new Map(), missing = new Set(mandatory);
  for (const f of files) {
    exact(f, 'path size sha256');
    appPath(f.path);
    const folded = f.path.toLowerCase();
    check(f.path > last && !seen.has(folded) && !dirs.has(folded) && digest(f.sha256) &&
      Number.isSafeInteger(f.size) && f.size >= 0 && f.size <= 2048 * MiB, 'Коллизия пути или неверный файл');
    for (let i = f.path.indexOf('/'); i >= 0; i = f.path.indexOf('/', i + 1)) {
      const prefix = folded.slice(0,i), dir = f.path.slice(0,i);
      check(!seen.has(prefix) && (!dirs.has(prefix) || dirs.get(prefix) === dir), 'Коллизия каталога');
      dirs.set(prefix, dir);
    }
    seen.add(folded);
    last = f.path;
    total += f.size;
    missing.delete(f.path);
    if (f.path === 'fork-release.json') {
      check(f.sha256 === sha(bytes(identity)) && f.size === bytes(identity).length, 'Подмена идентичности приложения');
    }
  }
  check(!missing.size && total === pkg.totalUnpackedBytes, 'Неполный пакет');
  if (syncRequired) check(files.some(f => f.path === 'playwright/synchronizer-worker.mjs' && f.size > 0),
    'Отсутствует synchronizer-worker.mjs');
  return m;
}

const selectors = ['forkBuild','appVersion','manifestSha256','packageSha256'];
export function revocations(raw, p, historical = false) {
  const r = parse(raw);
  exact(r, 'schema kind repository publisher product channel sequence issuedAt expiresAt revokedKeys revokedReleases');
  const start = timestamp(r.issuedAt), end = timestamp(r.expiresAt), now = Date.now();
  check(sha(raw) === p.revocationsSha256 && r.schema === 1 && r.kind === 'aliasmode-portable-revocation-list' &&
    Object.entries(product).every(([k,v]) => r[k] === v) && r.channel === p.channel && positive(r.sequence) &&
    r.sequence >= p.minSequence && start >= Date.parse(p.client?.minRevocationIssuedAt ?? '1970-01-01T00:00:00Z') &&
    start <= now && (historical || now < end) && end > start && end - start <= 30 * 86400000, 'Список отзывов недействителен');
  for (const [entries, key] of [[r.revokedKeys, true],[r.revokedReleases, false]]) {
    check(Array.isArray(entries) && entries.length <= (key ? 1024 : 4096), 'Неверный список отзывов');
    let last = '';
    for (const e of entries) {
      const fields = key ? ['keyId'] : selectors.filter(s => Object.hasOwn(e,s));
      check(fields.length > 0, 'Нет селектора');
      exact(e, [...fields, 'revokedAt', 'reason'].join(' '));
      for (const field of fields) {
        if (field === 'appVersion') version(e[field]);
        else check(field === 'forkBuild' ? positive(e[field]) : digest(e[field]), 'Неверный селектор');
      }
      timestamp(e.revokedAt);
      const id = key ? e.keyId : selectors.map(s => e[s] ?? '*').join('|');
      check(id > last && typeof e.reason === 'string' && /^[A-Za-z0-9][A-Za-z0-9 .,:;_/()-]{0,119}$/.test(e.reason),
        'Неверная запись отзыва');
      publicText(e.reason);
      last = id;
      if (key) check(!Object.values(p.keys).some(k => k.id === id), 'Ключ отозван');
    }
  }
  return r;
}

export function advance(prior,list) {
  check(list.sequence >= prior.sequence && list.issuedAt >= prior.issuedAt &&
    (list.sequence !== prior.sequence || bytes(list).equals(bytes(prior))), 'Регрессия или конфликт списка отзывов');
  for (const field of ['revokedKeys','revokedReleases']) {
    const current = new Set(list[field].map(e => JSON.stringify(e)));
    check(prior[field].every(e => current.has(JSON.stringify(e))), 'Утрачена запись отзыва');
  }
}

export function revoked(m,list) {
  const target = { forkBuild: m.forkBuild, appVersion: m.appVersion, manifestSha256: sha(bytes(m)), packageSha256: m.package.sha256 };
  return list.revokedReleases.some(e =>
    selectors.every(k => !Object.hasOwn(e,k) || e[k] === target[k]));
}

export function allowed(m,list) {
  check(list.sequence >= m.minRevocationSequence && !revoked(m,list), 'Выпуск отозван или список устарел');
}
