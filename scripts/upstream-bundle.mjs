// Consume only the source bundle bound to the read-only discovery job's outputs.
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { createReadStream, mkdirSync } from 'node:fs';
import { resolve } from 'node:path';

const { EXPECTED_SHA: head, GITHUB_SHA: base, TAG: tag, UPSTREAM_SHA: upstream,
  BUNDLE_SHA256: digest, IMPORT_STATE: state } = process.env;
const current = state === 'included';
if ((!current && state !== 'new') || ![base, head, upstream].every(value => /^[a-f0-9]{40}$/.test(value)) ||
    !/^v\d+\.\d+\.\d+-beta\.\d+$/.test(tag) || current !== (base === head)) throw new Error('Invalid candidate identity');
const branch = 'refs/heads/' + (current ? 'upstream-current/' : 'upstream-import/') + tag;
const bundle = resolve(process.argv[2]);
const hash = createHash('sha256');
for await (const chunk of createReadStream(bundle)) hash.update(chunk);
if (hash.digest('hex') !== digest) throw new Error('Bundle SHA-256 mismatch');
mkdirSync('source');
const git = (...args) => execFileSync('git', ['--no-replace-objects', '-C', 'source', ...args], {
  encoding: 'utf8', windowsHide: true, maxBuffer: 16 * 1024 * 1024,
}).trimEnd();
git('init', '-q');
git('bundle', 'verify', bundle);
if (git('bundle', 'list-heads', bundle) !== head + ' ' + branch) throw new Error('Unexpected bundle heads');
git('fetch', '--no-tags', '--no-recurse-submodules', bundle, branch);
if (git('rev-parse', 'FETCH_HEAD') !== head || git('cat-file', '-t', head) !== 'commit') throw new Error('Wrong bundle commit');
if (current) {
  git('merge-base', '--is-ancestor', upstream, base);
} else {
  if (git('show', '-s', '--format=%P', head) !== base + ' ' + upstream) throw new Error('Unexpected import parents');
  const metadata = JSON.parse(git('show', head + ':UPSTREAM_IMPORT.json'));
  if (metadata.schema !== 1 || metadata.upstreamRepository !== 'aliasmode/aliasmode' || metadata.upstreamTag !== tag ||
      metadata.upstreamSha !== upstream || metadata.baseSha !== base || !Array.isArray(metadata.patchHashes) ||
      !/^100644 blob /.test(git('ls-tree', head, 'UPSTREAM_IMPORT.json'))) throw new Error('Invalid import metadata');
  const diff = git('diff-tree', '--no-commit-id', '--no-renames', '-r', '--name-only', '-z', base, head);
  if (diff.split('\0').some(path => /^\.github[. ]*(?:[/\\]|$)/i.test(path))) throw new Error('Candidate changes .github');
}
git('checkout', '--detach', head);
if (git('rev-parse', 'HEAD') !== head) throw new Error('Wrong checkout');
