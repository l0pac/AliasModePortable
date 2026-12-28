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
const drive = /[a-z]:[\\/]{1,2}(?:users|builds?|workspace|actions-runner|agent|projects|src|dev|repos|work|temp)[\\/]{1,2}|(?<![\w])[a-z]:(?:\\{1,2}|\/(?!\/))[^\\/\x00-\x1f:"<>|?*]{1,128}[\\/]{1,2}/gi;
const unix = /\/(?:home|Users|builds|workspace|tmp|build)\/[^/\x00-\x1f:"<>|?*]{1,128}\//gi;
const bearer = /(?:\bBearer\s+[a-z0-9._~+\/-]{12,}|\bsk[_-](?:live[_-]|test[_-]|proj-)[a-z0-9_-]{6,}|\bsk-[a-z0-9_-]{20,})/gi;
const installer = /NullsoftInst|Nullsoft\.NSIS\.exehead|Inno Setup Setup Data/g;
const pem = /-----BEGIN [A-Z0-9 ]{0,48}(?:PRIVATE KEY|CERTIFICATE)-----/gi;
const token = /(?:gh[pousr]_|github_pat_)[a-z0-9_]{24}|(?:AKIA|ASIA)[a-z0-9]{16}/gi;
const assignment = /(?:api[_-]?key|access[_-]?token|password|client[_-]?secret|private[_-]?key|authorization)["']?\s{0,24}[:=]\s{0,24}(["'\x60]?)([^\s"'\x60$,;{}]{8,96}|(?:test|dummy|fake|sample|fixture|example)(?=[-_\d"' \x60]|$))/gi;
const overlap = 1024;
const context = 320;

export function scan(file, sample, start, final, report) {
  const end = start + sample.length - (final ? 0 : overlap);
  const binary = /\.(?:exe|dll|node|ja)$/i.test(file.path);
  for (const [encoding, shift, width] of [['latin1',0,1],['utf16le',0,2],['utf16le',1,2]]) {
    const text = sample.toString(encoding, shift);
    for (const pattern of [drive,unix,pem,bearer,token,assignment,installer]) {
      for (const m of text.matchAll(pattern)) {
        const pos = start + shift + m.index * width;
        if (pos >= end) break;
        if (start && pos < start + context) continue;
        const before = text[m.index-1] ?? '';
        const after = text[m.index+m[0].length] ?? '';
        let rule, hard;
        if (pattern === bearer) {
          hard = true;
          rule = 'credential';
        } else if (pattern === installer) {
          if (!binary) continue;
          hard = !(file.path === 'install/AliasModeUpdate.exe' && text.slice(m.index-13,m.index) === 'Buffer.from("' && after === '"');
          rule = hard ? 'installer' : 'installer-detector';
        } else if (pattern === drive || pattern === unix) {
          // A bare prefix or URL route still requires review. A user,
          // workspace or source path is never approvable.
          const template = pattern === drive && /^[a-z]:\\users\\\\AppData\\/i.test(text.slice(m.index,m.index+20));
          const prefix = template || !after || /[\x00-\x20"'<>\\/]/.test(after);
          const route = pattern === unix && /(?:https?:\/\/[\w.-]+|\.)$/i.test(text.slice(Math.max(0,m.index-150),m.index));
          const system = /^[a-z]:[\\/]{1,2}(?:Windows|Program Files(?: \(x86\))?|ProgramData)[\\/]/i.test(m[0]);
          hard = !prefix && !route && !system;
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
          const code = binary || /\.(?:[cm]?js|ts|map)$/.test(file.path);
          const expression = !m[1] && (/^(?:[a-zA-Z_$][\w$]*(?:[.(?\[]|::)|[=!/<.]|0x[\da-f]+$)/i.test(value) ||
            (/^[a-zA-Z_$][\w$]*$/.test(value) && /[,;}\s]/.test(after)));
          const label = /^[A-Z_]+[:=\s]/.test(m[0]) &&
            /^(?:[A-Z]+[_-])+[A-Z]+$|^[a-z]+(?:[-_][a-z]+)+$/.test(value);
          const metadata = /[a-z0-9_]/i.test(before) || /^[\x80-\xff]+$/.test(value) ||
            /^(?:password|privateKey|accessToken|clientSecret)$/.test(value) && /^(?:PASSWORD|PRIVATE_KEY|ACCESS_TOKEN|CLIENT_SECRET)/.test(m[0]);
          const testKey = /^(?:test|dummy|fake|sample|fixture|example)$|(?:test|example|dummy|fixture|sample)[-_]?(?:api|key|token|password|secret)|(?:test|dummy)[-_]/i.test(value);
          const resource = binary && !m[1] && (/[:\r\n]/.test(value) || /[\r\n]/.test(m[0]) ||
            /^[A-Z_]+\$?\d*$/.test(value) || /^_[A-Z][a-z]+$/.test(value));
          const localized = binary && /^(?:[a-z]+-){2,}[a-z]+$/.test(value) &&
            /(?:password|token|label|prompt|field|input|message|login|dialog|header|button|title)/.test(value);
          hard = testKey || !code || !(expression || label || metadata || resource || localized);
          rule = hard ? 'credential' : 'runtime-label';
        }
        finding(file,rule,pos,hard,report);
      }
    }
  }
}

export function carry(sample) {
  return Buffer.from(sample.subarray(-overlap-context));
}


export function publicText(value) {
  // Free-form license fields and revocation reasons must be safe in their
  // decoded form too, even if the JSON representation escapes separators.
  scan({path:'metadata.json'},Buffer.from(value),0,true);
}
