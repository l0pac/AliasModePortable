import { createHash } from 'node:crypto';
import { inflateRawSync } from 'node:zlib';
import { bytes, check, parse, readFile } from './authority.mjs';
import { carry, finding, scan } from './cleanliness.mjs';
import { appPath, MiB, native } from './metadata.mjs';

function image(head, kind, appVersion, rootSize) {
  check(head.length >= 512 && head.readUInt16LE(0) === 0x5a4d, 'Нет MZ');
  const pe = head.readUInt32LE(60), opt = pe + 24;
  check(pe >= 64 && pe + 264 <= head.length && head.readUInt32LE(pe) === 0x4550 &&
    head.readUInt16LE(pe+4) === 0x8664 && head.readUInt16LE(opt) === 0x20b, 'Нужен PE32+ x64');
  const count = head.readUInt16LE(pe+6), size = head.readUInt16LE(pe+20);
  check(size >= 144 && opt + size + 40*count <= head.length &&
    Boolean(head.readUInt16LE(pe+22) & 0x2000) === (kind === 'dll') &&
    (kind === 'dll' || head.readUInt16LE(opt+68) === kind), 'Неверный тип PE');
  if (rootSize) {
    const entry = head.readUInt32LE(opt+16);
    let executable = false;
    for (let i=0; i<count; i++) {
      const section = opt + size + 40*i;
      const delta = entry - head.readUInt32LE(section+12);
      const n = head.readUInt32LE(section+16);
      if (entry && delta >= 0 && delta < n && head.readUInt32LE(section+20) + n <= rootSize &&
        (head.readUInt32LE(section+36) & 0x20000000)) executable = true;
    }
    check(executable,'Нет исполняемой точки входа');
  }
  if (!appVersion) return;
  const rva = head.readUInt32LE(opt+128), length = head.readUInt32LE(opt+132);
  check(head.readUInt32LE(opt+108) >= 3 && rva && length, 'Нет .rsrc');
  for (let i = 0; i < count; i++) {
    const s = opt + size + 40*i;
    const delta = rva - head.readUInt32LE(s+12), raw = head.readUInt32LE(s+16);
    if (delta < 0 || delta >= raw) continue;
    const start = head.readUInt32LE(s+20) + delta, n = Math.min(length, raw - delta);
    check(start && n <= 2 * MiB, 'Неверный размер .rsrc');
    return { start, data: Buffer.alloc(n) };
  }
  throw new Error('Отсутствует секция ресурсов');
}

function productVersion(data) {
  const marker = Buffer.from('ProductVersion\0','utf16le');
  const i = data.indexOf(marker);
  check(i >= 0, 'Нет ProductVersion');
  let start = i + marker.length;
  while (start + 1 < data.length && !data.readUInt16LE(start)) start += 2;
  for (let end = start; end + 1 < data.length; end += 2) {
    if (!data.readUInt16LE(end)) return data.toString('utf16le', start, end).trim();
  }
}

export function content(file, next, kind, appVersion, report, trust) {
  const hash = createHash('sha256');
  let embedded = !trust;
  const markers = trust && [bytes(trust), bytes(JSON.stringify(trust)).subarray(1,-1)];
  let suffix = Buffer.alloc(0);
  let offset = 0, tail = Buffer.alloc(0), resource;
  check(!kind || file.size >= 512, 'Пустой PE');
  while (offset < file.size) {
    const size = Math.min(MiB, file.size - offset);
    const chunk = next(size);
    check(chunk.length === size, 'Размер блока не совпадает');
    hash.update(chunk);
    const sample = Buffer.concat([tail, chunk]);
    scan(file,sample,offset-tail.length,offset+size === file.size,report);
    if (!embedded) {
      const probe = Buffer.concat([suffix,chunk]);
      embedded = markers.some(marker => probe.includes(marker));
      suffix = Buffer.from(probe.subarray(-markers[1].length));
    }
    tail = carry(sample);
    if (kind && offset === 0) resource = image(chunk.subarray(0,4096), kind, appVersion, file.path.startsWith('install/') && file.size);
    if (resource) {
      const { start, data } = resource;
      const from = Math.max(start, offset), to = Math.min(start + data.length, offset + size);
      if (from < to) chunk.copy(data, from - start, from - offset, to - offset);
    }
    offset += size;
  }
  check(embedded, 'Не найдено точное встроенное доверие updater');
  if (resource) check(resource.start + resource.data.length <= offset && productVersion(resource.data) === appVersion,
    'Неверная версия PE');
  check(hash.digest('hex') === file.sha256, 'SHA-256 файла не совпадает');
}

export function inspectPackage(path, m, report) {
  const pkg = m.package, compressed = pkg.compression === 'deflate-1m-v1';
  readFile(path, pkg.size, (take, size) => {
    const hash = createHash('sha256');
    const read = n => {
      const block = take(n);
      hash.update(block);
      return block;
    };
    const h = read(32), indexLength = h.readUInt32LE(20);
    const payload = size - 32 - indexLength;
    check(size === pkg.size && h.subarray(0,8).equals(Buffer.from('AMUPKG01')) && h.readUInt32LE(8) === 1 &&
      h.readUInt32LE(12) === Number(compressed) && h.readUInt32LE(16) === m.files.length &&
      indexLength >= 2 && indexLength <= 16 * MiB && h.readBigUInt64LE(24) === BigInt(payload), 'Заголовок amupkg поврежден');
    const index = parse(read(indexLength));
    check(Array.isArray(index) && index.length === m.files.length, 'Неверная длина индекса');
    let offset = 0;
    for (const [i, f] of m.files.entries()) {
      const { storedSize } = index[i];
      check(Number.isSafeInteger(storedSize) && storedSize >= 0 && storedSize <= payload-offset &&
        bytes(index[i]).equals(bytes({ ...f, offset, storedSize })), 'Подмена индекса');
      let left = storedSize;
      function frame(n) {
        check(n <= left, 'Выход за границу файла');
        left -= n;
        return read(n);
      }
      if (appPath(f.path)) finding(f,'runtime-name',0,false,report);
      content(f, n => {
        if (!compressed) return frame(n);
        const length = frame(4).readUInt32LE();
        check(length > 0 && length <= n + 65536, 'Неверная длина deflate');
        const result = inflateRawSync(frame(length), { maxOutputLength: n, info: true });
        check(result.engine.bytesWritten === length, 'Лишние байты в deflate');
        return result.buffer;
      }, native.get(f.path), f.path === 'aliasmode.exe' ? m.appVersion : undefined, report);
      check(!left, 'Лишние байты файла');
      offset += storedSize;
    }
    check(offset === payload && hash.digest('hex') === pkg.sha256, 'Неверный SHA-256 пакета');
  });
}
