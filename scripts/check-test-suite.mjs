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
if (!['linux', 'windows'].includes(platform) || !['strict', 'isolated', 'scans'].includes(mode) || !reportPath || (!logPath && mode !== 'scans')) {
  throw new Error('Usage: node scripts/check-test-suite.mjs --platform linux|windows --report FILE [--log FILE] [--mode strict|isolated|scans]');
}
if (mode === 'scans' && platform !== 'windows') throw new Error('Scan-only mode is for Windows');

const policy = JSON.parse(readFileSync(new URL('./windows-test-exclusions.json', import.meta.url), 'utf8'));
const log = logPath ? readFileSync(logPath, 'utf8') : '';
const decodeXml = (value) => value.replace(/&quot;/g, '"').replace(/&apos;/g, "'")
  .replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
const attributes = (text) => Object.fromEntries([...text.matchAll(/\s([\w-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g)]
  .map((match) => [match[1], decodeXml(match[2] ?? match[3])]));
const xml = readFileSync(reportPath, 'utf8').replace(/<!--[\s\S]*?-->|<!\[CDATA\[[\s\S]*?\]\]>/g, '');
const root = /<testsuites\b([^>]*)>/.exec(xml);
if (!root) throw new Error('Missing Bun JUnit testsuites root');
if (/<(?:[\w.-]+:)?(?:failure|error)\b/.test(xml)) throw new Error('JUnit contains a failure or error');
for (const match of xml.matchAll(/<testsuites?\b([^>]*)>/g)) {
  const suite = attributes(match[1]);
  if (Number(suite.failures ?? 0) !== 0 || Number(suite.errors ?? 0) !== 0) {
    throw new Error('JUnit contains a failed suite');
  }
}
const summary = attributes(root[1]);
const cases = [...xml.matchAll(/<testcase\b([^>]*?)(?:\/>|>([\s\S]*?)<\/testcase>)/g)]
  .map((match) => ({ ...attributes(match[1]), skipped: /<skipped\b/.test(match[2] ?? '') }));
const rows = cases.filter((row) => !row.skipped);
const filtered = cases.length - rows.length;
// Bun 1.2.21 records cases excluded by -t as skipped in JUnit and filtered out in the log.
if (!rows.length || Number(summary.tests) !== cases.length || Number(summary.skipped ?? 0) !== filtered ||
    (filtered && (mode !== 'scans' || !logPath || cases.some(row => row.file !== 'launcher.test.ts')))) {
  throw new Error('Inconsistent or skipped Bun tests');
}
if (/\b(?:xfail|xpass)\b/i.test(log)) throw new Error('Bun log contains xfail or xpass');

function count(label, optional = false) {
  const pattern = new RegExp(`^\\s*(\\d+) ${label}\\s*$`);
  const found = log.split(/\r?\n/).map((line) => pattern.exec(line)).filter(Boolean);
  if (optional && found.length === 0) return 0;
  if (found.length !== 1) throw new Error(`Missing or ambiguous Bun ${label} count`);
  return Number(found[0][1]);
}
if (logPath && (count('fail') !== 0 || count('pass') !== rows.length || count('skip(?:ped)?', true) !== 0 ||
    count('filtered out', true) !== filtered)) {
  throw new Error('Failed or inconsistent Bun log counters');
}

const key = (item) => `${item.file} | ${item.name}`;
const present = new Map();
for (const row of cases) {
  const k = key(row);
  present.set(k, (present.get(k) ?? 0) + 1);
}
const platformTests = platform === 'linux' ? policy.linuxRequired : policy.windowsRequired;
const otherPlatform = platform === 'linux' ? policy.windowsRequired : policy.linuxRequired;
const required = mode === 'scans' ? policy.windowsRequired : [...platformTests, ...policy.commonRequired];
for (const item of required) {
  if (present.get(key(item)) !== 1) throw new Error(`Required ${platform} test missing or duplicated: ${key(item)}`);
}
if (platform === 'windows') {
  for (const scan of policy.windowsRequired) {
    const row = rows.find(row => key(row) === key(scan));
    if (!/^[1-9]\d*$/.test(row?.assertions)) throw new Error(`Windows scan needs assertions: ${key(scan)}`);
  }
}
for (const item of otherPlatform) {
  if (present.has(key(item))) throw new Error(`Wrong-platform test appeared on ${platform}: ${key(item)}`);
}
for (const item of policy.optIn) {
  if (present.has(key(item))) throw new Error(`Opt-in test ran in standard suite: ${key(item)}`);
}
if (mode === 'scans' && rows.length !== policy.windowsRequired.length) {
  throw new Error(`Expected exactly ${policy.windowsRequired.length} Windows process scans`);
}
const minimum = policy.minimumPassed[platform];
if (mode !== 'scans' && (!Number.isSafeInteger(minimum) || rows.length < minimum)) {
  throw new Error(`Expected at least ${minimum} passing tests for the full ${platform} suite`);
}

const lines = [
  `Bun tests passed ${rows.length}, failed 0, skipped 0 (${platform}, ${mode})`,
  `Required ${platform} tests passed: ${required.length}`,
  `Opt-in tests outside standard suite: ${policy.optIn.length}`,
  ...policy.optIn.map((item) => `- ${key(item)} - ${item.reason}`),
  ...(filtered ? [`Filtered out by the Windows scan selector: ${filtered}`] : []),
];
for (const line of lines) console.log(line);
if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${lines.join('\n')}\n`);
