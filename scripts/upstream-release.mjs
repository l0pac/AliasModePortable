// Run from the trusted checkout. Read public releases, never download release assets.
import { execFileSync, spawnSync } from 'node:child_process';
import { appendFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { resolve } from 'node:path';

const repo = 'aliasmode/aliasmode';
const api = 'https://api.github.com/repos/' + repo;
const remote = 'https://github.com/' + repo;
const beta = /^v(\d+)\.(\d+)\.(\d+)-beta\.(\d+)$/;
const sha = /^[a-f0-9]{40}$/;
const anchor = '7043b5b81a4ade0e65c1ab478c8fcf4c61a2fea0';
const anchorTag = 'v0.1.0-beta.82';

async function request(path) {
  const response = await fetch(api + path, { redirect: 'error', signal: AbortSignal.timeout(30000) });
  if (!response.ok) throw new Error('Upstream API HTTP ' + response.status);
  return response.json();
}

function compare(a, b) {
  const left = beta.exec(a), right = beta.exec(b);
  if (!left || !right) throw new Error('Invalid beta version');
  for (let i = 1; i <= 4; i++) {
    const diff = BigInt(left[i]) - BigInt(right[i]);
    if (diff) return diff > 0n ? 1 : -1;
  }
  return 0;
}

export async function published(get = request) {
  const tags = new Set();
  for (let page = 1; ; page++) {
    const rows = await get('/releases?per_page=100&page=' + page);
    if (!Array.isArray(rows) || page > 100) throw new Error('Invalid releases response');
    for (const row of rows) {
      if (row.draft !== false || !row.published_at || !beta.test(row.tag_name)) continue;
      if (typeof row.tag_name !== 'string' || row.html_url !== remote + '/releases/tag/' + row.tag_name ||
          !Number.isFinite(Date.parse(row.published_at))) throw new Error('Invalid upstream release origin');
      tags.add(row.tag_name);
    }
    if (rows.length < 100) break;
  }
  if (!tags.size) throw new Error('No published upstream beta');
  return [...tags].sort(compare);
}

export async function resolveTag(tag, get = request) {
  if (!beta.test(tag)) throw new Error('Invalid upstream tag');
  const ref = await get('/git/ref/tags/' + tag);
  if (ref.ref !== 'refs/tags/' + tag || ref.url !== api + '/git/refs/tags/' + tag) throw new Error('Wrong tag origin');
  let object = ref.object;
  // A lightweight tag points directly to a commit. Peel annotated tags via the same repository.
  for (let depth = 0; depth < 8; depth++) {
    if (!sha.test(object.sha) || object.url !== api + '/git/' + object.type + 's/' + object.sha) break;
    if (object.type === 'commit') return object.sha;
    if (object.type !== 'tag') break;
    const annotated = await get('/git/tags/' + object.sha);
    if (annotated.sha !== object.sha || (!depth && annotated.tag !== tag)) break;
    object = annotated.object;
  }
  throw new Error('Invalid upstream tag target');
}

const options = { encoding: 'utf8', windowsHide: true };
function git(...args) {
  return execFileSync('git', ['--no-replace-objects', ...args], options).trim();
}
function ancestor(parent, child) {
  const result = spawnSync('git', ['--no-replace-objects', 'merge-base', '--is-ancestor', parent, child], options);
  if (result.status !== 0 && result.status !== 1) throw new Error('Cannot determine upstream ancestry');
  return result.status === 0;
}
function version(commit) {
  return 'v' + JSON.parse(git('show', commit + ':package.json')).version;
}

// No fetch or ref writes here. Missing history, a moved tag or a version-only match is not a skip.
export function classify(base, tag, upstream, currentTag, currentSha) {
  if (![base, upstream, currentSha].every(s => sha.test(s)) || !beta.test(tag) || !beta.test(currentTag) ||
      version(base) !== currentTag || version(currentSha) !== currentTag || version(upstream) !== tag ||
      !ancestor(currentSha, base)) throw new Error('Cannot prove imported version on main');
  if (ancestor(upstream, base)) return 'included';
  if (compare(tag, currentTag) <= 0 || !ancestor(currentSha, upstream)) throw new Error('Unrelated or moved upstream release');
  return 'new';
}

async function main() {
  const base = git('rev-parse', 'HEAD');
  const currentTag = version(base);
  if (base !== process.env.GITHUB_SHA || process.env.GITHUB_REF !== 'refs/heads/main') throw new Error('Expected pinned main');
  const tags = await published();
  if (!tags.includes(currentTag)) throw new Error('Current release is not published upstream');
  const tag = process.env.CHECK_CURRENT === 'true' ? currentTag : tags.at(-1);
  appendFileSync(process.env.GITHUB_OUTPUT, 'tag=' + tag + '\n');
  const currentSha = await resolveTag(currentTag);
  if (!ancestor(anchor, currentSha) || (currentTag === anchorTag && currentSha !== anchor)) throw new Error('Unexpected beta.82 lineage');
  const upstream = tag === currentTag ? currentSha : await resolveTag(tag);
  // Cross-check the API with the commit fetched from the canonical Git remote.
  const ref = 'refs/upstream-import/' + tag;
  git('fetch', '--no-tags', '--no-recurse-submodules', remote + '.git', 'refs/tags/' + tag + ':' + ref);
  if (git('rev-parse', ref + '^{commit}') !== upstream) throw new Error('Fetched upstream tag SHA mismatch');
  const state = classify(base, tag, upstream, currentTag, currentSha);
  appendFileSync(process.env.GITHUB_OUTPUT, 'upstream=' + upstream + '\nstate=' + state + '\n');
  console.log(tag, upstream, state);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) await main();
