import { createHash } from 'node:crypto';
import { closeSync, fsyncSync, openSync, writeSync } from 'node:fs';
import { join } from 'node:path';
import { crc32 } from 'node:zlib';
import { check, parse, readFile, sha } from './authority.mjs';
import { MiB } from './metadata.mjs';

// ZIP32 STORE only. No timestamps from the host, attributes from the source,
// extra fields, comments, descriptors, encryption or path discovery.
function header(name, size, crc, offset) {
  const local = Buffer.alloc(30 + name.length);
  local.writeUInt32LE(0x04034b50);
  local.writeUInt16LE(20,4);
  local.writeUInt16LE(0x800,6);
  local.writeUInt16LE(33,12); // 1980-01-01
  local.writeUInt32LE(crc,14);
  local.writeUInt32LE(size,18);
  local.writeUInt32LE(size,22);
  local.writeUInt16LE(name.length,26);
  name.copy(local,30);
  const central = Buffer.alloc(46 + name.length);
  central.writeUInt32LE(0x02014b50);
  central.writeUInt16LE(20,4);
  local.copy(central,6,4,30);
  if (name.at(-1) === 47) central.writeUInt32LE(16,38);
  central.writeUInt32LE(offset,42);
  name.copy(central,46);
  return { local, central };
}

function member(f, read, emit) {
  const hash = createHash('sha256');
  let crc = 0;
  for (let left = f.size; left > 0; left -= MiB) {
    const data = read(Math.min(MiB,left));
    crc = crc32(data,crc);
    hash.update(data);
    emit(data);
  }
  check(hash.digest('hex') === f.sha256,'Подмена файла установки в ZIP');
  return crc;
}

// Input paths and hashes come only from the verified installation inventory.
export function installZip(dir, inv, target) {
  const { files, set } = parse(inv);
  files.push({ path: 'sets/' + set + '/data/', size: 0, sha256: sha('') });
  const entries = files.map(f => ({ f, name: Buffer.from(f.path) }));
  const size = entries.reduce((n,e) => n + 76 + 2 * e.name.length + e.f.size,22);
  check(entries.length < 65535 && size < 2048 * MiB,'Превышен размер ZIP');
  const fd = openSync(target,'wx',0o600);
  const end = Buffer.alloc(22);
  try {
    let position = 0;
    const write = (buf, at = position) => {
      check(writeSync(fd,buf,0,buf.length,at) === buf.length,'Неполная запись ZIP');
      position = Math.max(position,at + buf.length);
    };
    for (const e of entries) {
      const { f, name } = e;
      const offset = position;
      position += 30 + name.length;
      const crc = f.path.endsWith('/') ? 0 :
        readFile(join(dir,f.path),f.size,read => member(f,read,write));
      Object.assign(e,header(name,f.size,crc,offset),{ crc });
      write(e.local,offset);
    }
    const offset = position;
    for (const e of entries) write(e.central);
    end.writeUInt32LE(0x06054b50);
    end.writeUInt16LE(entries.length,8);
    end.writeUInt16LE(entries.length,10);
    end.writeUInt32LE(size - offset - end.length,12);
    end.writeUInt32LE(offset,16);
    write(end);
    fsyncSync(fd);
  } finally { closeSync(fd); }

  return readFile(target,size,(read,actual) => {
    check(actual === size,'Неверный размер ZIP');
    const hash = createHash('sha256');
    const expect = buf => {
      check(read(buf.length).equals(buf),'Повреждён заголовок ZIP');
      hash.update(buf);
    };
    for (const e of entries) {
      expect(e.local);
      check(member(e.f,read,data => hash.update(data)) === e.crc,'Неверная CRC ZIP');
    }
    for (const e of entries) expect(e.central);
    expect(end);
    return { size, sha256: hash.digest('hex') };
  });
}
