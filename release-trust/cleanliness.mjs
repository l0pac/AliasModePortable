import { bytes, check, digest, exact } from './authority.mjs';

// Offsets are byte offsets in the uncompressed file. Never disclose a match.
// An approval is an external policy decision co-signed by independent review.
export function decisions(rows) {
  check(Array.isArray(rows), 'Нет списка решений по чистоте');
  const pending = new Set();
  for (const row of rows) {
    exact(row, 'path sha256 rule offset');
    const id = bytes(row).toString();
    check(typeof row.path === 'string' && digest(row.sha256) && typeof row.rule === 'string' &&
      Number.isSafeInteger(row.offset) && row.offset >= 0 && !pending.has(id), 'Неверное решение');
    pending.add(id);
  }
  const known = new Set(pending);
  return {
    report(finding, hard) {
      const id = bytes(finding).toString();
      check(!hard && known.has(id), 'Обнаружен секрет, путь сборщика или неодобренная находка');
      pending.delete(id);
    },
    finish() { check(!pending.size, 'Лишнее или устаревшее решение'); },
  };
}

export function finding(file, rule, offset, hard, report) {
  check(report, 'Обнаружен секрет, сертификат или путь сборщика');
  report({ path: file.path, sha256: file.sha256, rule, offset }, hard);
}

// Keep strong indicators separate from ambiguous runtime literals. In
// particular, no review may authorize a key, credential or build path.
const drive = /[a-z]:[\\/]{1,2}(?:users|builds?|workspace|actions-runner|agent|projects|src|dev|repos|work|temp)[\\/]{1,2}/gi;
const unix = /\/(?:home|Users|builds|workspace|tmp|build)\/[a-z0-9_.-]+\//gi;
const installer = /NullsoftInst|Nullsoft\.NSIS\.exehead|Inno Setup Setup Data/g;
const pem = /-----BEGIN [A-Z0-9 ]{0,48}(?:PRIVATE KEY|CERTIFICATE)-----/gi;
const token = /(?:gh[pousr]_|github_pat_)[a-z0-9_]{24}|(?:AKIA|ASIA)[a-z0-9]{16}/gi;
const assignment = /(?:api[_-]?key|access[_-]?token|password|client[_-]?secret|private[_-]?key|authorization)["']?\s{0,24}[:=]\s{0,24}(["'\x60]?)([^\s"'\x60$,;{}]{8,96})/gi;
const overlap = 1024;

export function scan(file, sample, start, final, report) {
  const end = start + sample.length - (final ? 0 : overlap);
  const binary = /\.(?:exe|dll|node|ja)$/i.test(file.path);
  for (const [encoding, shift, width] of [['latin1',0,1],['utf16le',0,2],['utf16le',1,2]]) {
    const text = sample.toString(encoding, shift);
    for (const pattern of [drive,unix,pem,token,assignment,installer]) {
      for (const m of text.matchAll(pattern)) {
        const pos = start + shift + m.index * width;
        if (pos >= end) break;
        const before = text[m.index-1] ?? '';
        const after = text[m.index+m[0].length] ?? '';
        let rule, hard;
        if (pattern === installer) {
          if (!binary) continue;
          hard = !(file.path === 'install/AliasModeUpdate.exe' && text.slice(m.index-13,m.index) === 'Buffer.from("' && after === '"');
          rule = hard ? 'installer' : 'installer-detector';
        } else if (pattern === drive || pattern === unix) {
          // A bare prefix or URL route still requires review. A user,
          // workspace or source path is never approvable.
          const prefix = !after || /[\x00-\x20"'<>\\/]/.test(after);
          const route = pattern === unix && /[a-z0-9.]/i.test(before);
          hard = !prefix && !route;
          rule = hard ? 'build-path' : 'path-fragment';
        } else if (pattern === pem) {
          const marker = /["'\x60]/.test(before) && after === before;
          hard = !marker && !(binary && m[0].endsWith(' CERTIFICATE-----'));
          rule = hard ? 'pem' : 'runtime-pem';
        } else if (pattern === token) {
          const encoded = binary && /[A-Za-z0-9+/]{40}$/.test(text.slice(Math.max(0,m.index-40),m.index)) &&
            /^[A-Za-z0-9+/]{40}/.test(text.slice(m.index+20,m.index+60));
          hard = /^(?:gh[pousr]_|github_pat_)/i.test(m[0]) || (!encoded && /^(?:AKIA|ASIA)[A-Z0-9]{16}$/.test(m[0]));
          rule = hard ? 'credential' : 'token-fragment';
        } else {
          const value = m[2];
          const expression = !m[1] && (/^(?:[a-zA-Z_$][\w$]*[.(?]|[=/<])/.test(value) ||
            (/^[a-zA-Z_$][\w$]*$/.test(value) && /[,;}\s]/.test(after)));
          const label = /[a-z0-9_]/i.test(before) || /^(?:[A-Z]+[_-])+[A-Z]+$/.test(value) ||
            /^(?:[a-z]+-){2,}[a-z]+$/.test(value) || /^[\x80-\xff]+$/.test(value);
          hard = !(expression || label) || /(?:test|example|dummy|secret|password)/i.test(value) && !expression;
          rule = hard ? 'credential' : 'runtime-label';
        }
        finding(file,rule,pos,hard,report);
      }
    }
  }
}

export function carry(sample) {
  return Buffer.from(sample.subarray(-overlap));
}
