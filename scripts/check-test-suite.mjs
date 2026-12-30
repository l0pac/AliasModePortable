import { appendFileSync, readFileSync } from 'node:fs';

const options = Object.fromEntries(process.argv.slice(2).reduce((pairs, value, index, args) => {
  if (!value.startsWith('--')) return pairs;
  pairs.push([value.slice(2), args[index + 1]]);
  return pairs;
}, []));

const platform = options.platform;
const mode = options.mode ?? 'strict';
const reportPath = options.report;
const logPath = options.log;
if (!['linux', 'windows'].includes(platform) || !['strict', 'isolated', 'scans'].includes(mode) || (!reportPath && !logPath) || (!logPath && mode !== 'scans')) {
  throw new Error('Usage: node scripts/check-test-suite.mjs --platform linux|windows (--report FILE --log FILE | --log FILE) [--mode strict|isolated|scans]');
}
if (mode === 'scans' && platform !== 'windows') throw new Error('Scan-only mode is for Windows');

const policy = JSON.parse(readFileSync(new URL('./windows-test-exclusions.json', import.meta.url), 'utf8'));
const log = logPath ? readFileSync(logPath, 'utf8') : '';
const decodeXml = (value) => value.replace(/&quot;/g, '"').replace(/&apos;/g, "'")
  .replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
const attributes = (text) => Object.fromEntries([...text.matchAll(/([\w-]+)="([^"]*)"/g)]
  .map((match) => [match[1], decodeXml(match[2])]));
let rows;
if (reportPath) {
  const xml = readFileSync(reportPath, 'utf8');
  const root = /<testsuites\b([^>]*)>/.exec(xml);
  rows = [...xml.matchAll(/<testcase\b([^>]*?)(?:\/>|>([\s\S]*?)<\/testcase>)/g)]
    .map((match) => ({ ...attributes(match[1]), skipped: /<skipped\b/.test(match[2] ?? '') }));
  if (!root) throw new Error('Missing Bun JUnit testsuites root');
  const summary = attributes(root[1]);
  const failures = Number(summary.failures ?? 0) + Number(summary.errors ?? 0);
  const skipped = rows.filter((row) => row.skipped).length;
  if (!rows.length || Number(summary.tests) !== rows.length || failures !== 0 || Number(summary.skipped ?? 0) !== skipped || skipped !== 0) {
    throw new Error('Inconsistent, failed, or skipped Bun tests');
  }
} else {
  let file = '';
  rows = [];
  for (const line of log.split(/\r?\n/)) {
    const header = /^(.+\.(?:test|integration)\.(?:ts|tsx|js|mjs)):$/.exec(line);
    if (header) { file = header[1].replaceAll('\\', '/').split('/').at(-1); continue; }
    const passed = /^\(pass\) (.*?)(?: \[\d+(?:\.\d+)?ms\])?$/.exec(line);
    if (passed && file) rows.push({ file, name: passed[1], skipped: false });
  }
  if (!rows.length) throw new Error('Could not read Bun test cases from console log');
}
if (/\b(?:xfail|xpass)\b/i.test(log)) throw new Error('Bun log contains xfail or xpass');

function count(label, optional = false) {
  const pattern = new RegExp(`^\\s*(\\d+) ${label}\\s*$`);
  const found = log.split(/\r?\n/).map((line) => pattern.exec(line)).filter(Boolean);
  if (optional && found.length === 0) return 0;
  if (found.length !== 1) throw new Error(`Missing or ambiguous Bun ${label} count`);
  return Number(found[0][1]);
}
if (logPath && (count('fail') !== 0 || count('pass') !== rows.length || count('skip(?:ped)?', true) !== 0)) {
  throw new Error('Failed or inconsistent Bun log counters');
}

const key = (item) => `${item.file} | ${item.name}`;
const present = new Map();
for (const row of rows) {
  const k = `${row.file} | ${row.name}`;
  present.set(k, (present.get(k) ?? 0) + 1);
}
const required = platform === 'linux' ? policy.linuxRequired : policy.windowsRequired;
const otherPlatform = platform === 'linux' ? policy.windowsRequired : policy.linuxRequired;
for (const item of required) {
  if (present.get(key(item)) !== 1) throw new Error(`Required ${platform} test missing or duplicated: ${key(item)}`);
}
for (const item of otherPlatform) {
  if (present.has(key(item))) throw new Error(`Wrong-platform test appeared on ${platform}: ${key(item)}`);
}
for (const item of [...policy.optIn, ...policy.environmentConditional]) {
  if (present.has(key(item)) && present.get(key(item)) !== 1) throw new Error(`Conditional test duplicated: ${key(item)}`);
}
for (const item of policy.optIn) {
  if (present.has(key(item))) throw new Error(`Opt-in test ran in standard suite: ${key(item)}`);
}
if (mode === 'scans' && rows.length !== policy.windowsRequired.length) {
  throw new Error(`Expected exactly ${policy.windowsRequired.length} Windows process scans`);
}

const lines = [
  `Bun tests passed ${rows.length}, failed 0, skipped 0 (${platform}, ${mode})`,
  `Required ${platform} tests passed: ${required.length}`,
  `Opt-in tests outside standard suite: ${policy.optIn.length}`,
  ...policy.optIn.map((item) => `- ${key(item)} - ${item.reason}`),
  `Environment-conditional tests: ${policy.environmentConditional.length}`,
  ...policy.environmentConditional.map((item) => `- ${key(item)} - ${item.reason}`),
];
for (const line of lines) console.log(line);
if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${lines.join('\n')}\n`);
