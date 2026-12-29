import { createHash } from 'node:crypto';
import { readdirSync } from 'node:fs';
import { join } from 'node:path';
import { bytes, check, digest, exact, launchers, parse, plain, readFile, record, sha, small } from './authority.mjs';
import { publicText } from './cleanliness.mjs';
import { MiB } from './metadata.mjs';
import { content } from './package.mjs';

const licenses = ['LICENSE','NOTICE','firefox-data/LICENSE','web/fonts/Inter-LICENSE.txt'];

export function names(dir, expected) {
  plain(dir, true);
  check(bytes(readdirSync(dir).sort()).equals(bytes([...expected].sort())), 'Неполный набор или посторонние файлы');
}

function checkTree(dir, paths, emptyDir) {
  const tree = new Map([['', new Set()]]);
  for (const path of [...paths, emptyDir]) {
    const parts = path.split('/');
    let prefix = '';
    for (const part of parts) {
      if (!tree.has(prefix)) tree.set(prefix, new Set());
      tree.get(prefix).add(part);
      prefix = prefix ? prefix + '/' + part : part;
    }
  }
  tree.set(emptyDir,new Set());
  for (const [prefix, entries] of tree) names(join(dir,prefix),entries);
}

function rights(row) {
  exact(row, 'path size sha256 component version source license redistribution rightsSha256');
  for (const field of [row.component, row.version, row.source, row.license]) {
    check(typeof field === 'string' && field.trim() === field && field.length > 0 && field.length <= 512 &&
      !/[\u0000-\u001f]|^(?:-|unknown|none|noassertion|n\/a|tbd|pending|unverified|неизвестно)$/i.test(field),
      'Нет проверенных данных о компоненте');
    publicText(field);
  }
  check(row.redistribution === 'confirmed' && digest(row.rightsSha256) && digest(row.sha256) &&
    Number.isSafeInteger(row.size) && row.size >= 0 && row.size <= 2048 * MiB, 'Нет подтверждения прав или неверный SHA-256');
}

// The external inventory is also the exact detached-signature payload for first install.
// Each app row covers BOTH its on-disk bytes and its uncompressed archive entry.
export function installation(dir, raw, p, m, trust, report) {
  check(sha(raw) === p.inventorySha256, 'Инвентарь не закреплен');
  const inventory = parse(raw);
  exact(inventory, 'schema revision manifestSha256 set files');
  const { set, files } = inventory;
  check(inventory.schema === 1 && inventory.revision === m.gitRevision &&
    inventory.manifestSha256 === p.manifestSha256 && typeof set === 'string' && /^[a-f0-9]{32}$/.test(set) &&
    Array.isArray(files), 'Инвентарь другого выпуска');
  for (const row of files) rights(row);
  for (const id of new Set(files.map(f => f.rightsSha256))) record(join(trust,'rights'),id);
  for (const root of p.roots) {
    check(files.find(f => f.path === root.path)?.sha256 === root.sha256, 'Загрузчик другого выпуска');
  }
  const actual = inspectTree(dir,set,m,report,p.client);
  check(files.length === actual.length, 'Неверное число компонентов');
  for (const [i,row] of files.entries()) {
    const f = actual[i];
    check(row.path === f.path && row.size === f.size && row.sha256 === f.sha256, 'Нет точного соответствия инвентарю');
  }
  return actual.map(f => ({ ...f, path: 'install/' + f.path }));
}

// Diagnostic inspection does not create an inventory or assert redistribution rights.
export function inspectTree(dir,set,m,report,client) {
  check(typeof set === 'string' && /^[a-f0-9]{32}$/.test(set), 'Неверная пара');
  const pair = 'sets/' + set;
  const payload = JSON.stringify({ schema: 1, active: { key: set }, tx: null });
  const expected = new Map([
    ['aliasmode-portable.json', bytes({ product: 'AliasModePortable', schema: 2 })],
    ['current.json', bytes({ pair })], ['journal.json', bytes({ payload, checksum: sha(payload) })],
    ...['gate.lock','session.lock','access.lock'].map(name => [name, Buffer.alloc(0)]),
    [pair + '/package-origin.json', bytes({ schema: 1, kind: 'bootstrap',
      releaseSha256: m.files.find(f => f.path === 'fork-release.json').sha256 })],
  ]);
  const app = new Map(m.files.map(f => [pair + '/app/' + f.path, f]));
  const paths = [...launchers.keys(), ...licenses, ...expected.keys(), ...app.keys()].sort();
  checkTree(dir, paths, pair + '/data');
  return paths.map(path => {
    const full = join(dir,path);
    if (expected.has(path)) {
      const data = expected.get(path);
      check(small(full,1024).equals(data), 'Изменено состояние установки');
      return { path, size: data.length, sha256: sha(data) };
    }
    const f = app.get(path);
    if (f) {
      readFile(full, f.size, read => content(f,read,undefined,undefined,report));
      return { ...f, path };
    }
    const size = Number(plain(full).size);
    check(size > 0 && size <= 2048 * MiB, 'Неверный размер компонента');
    const sha256 = readFile(full,size,read => {
      const hash = createHash('sha256');
      for (let left = size; left > 0; left -= MiB) hash.update(read(Math.min(left,MiB)));
      return hash.digest('hex');
    });
    readFile(full,size,read => content({ path: 'install/' + path, size, sha256 },read,launchers.get(path),
      undefined,report,path === 'AliasModeUpdate.exe' ? client : undefined));
    return { path, size, sha256 };
  });
}
