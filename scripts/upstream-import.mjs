#!/usr/bin/env node
// Build an upstream import as Git objects only. No upstream file is checked out
// and this process never runs code from the imported tree.
import { createHash } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';

const root = resolve(process.argv[2] ?? '.');
const tag = process.argv[3];
const testUpstream = process.env.ALIASMODE_TEST_UPSTREAM === '1' && process.env.ALIASMODE_UPSTREAM_REPOSITORY?.startsWith('file://');
const upstreamRepository = testUpstream ? process.env.ALIASMODE_UPSTREAM_REPOSITORY : 'https://github.com/aliasmode/aliasmode.git';
const sha40 = /^[a-f0-9]{40}$/;
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const configDir = mkdtempSync(join(tmpdir(), 'aliasmode-upstream-config-'));
const globalConfig = join(configDir, 'empty.gitconfig');
writeFileSync(globalConfig, '', { flag: 'wx' });
process.once('exit', () => rmSync(configDir, { recursive: true, force: true }));
function git(args, { input, ok = [0], env = {}, encoding = input ? 'buffer' : 'utf8' } = {}) {
  const result = spawnSync('git', ['-c', 'credential.helper=', ...args], { cwd: root, input, encoding, windowsHide: true,
    env: { ...process.env, ...env, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: globalConfig, GIT_TERMINAL_PROMPT: '0' } });
  if (!ok.includes(result.status)) {
    if (result.status === 1 && ['merge-tree', 'apply'].includes(args[0])) {
      console.error(`Import conflict during git ${args[0]}`);
      process.exit(2);
    }
    throw new Error(`git ${args[0]} failed (${result.status})`);
  }
  return encoding === 'buffer' ? result.stdout : (result.stdout ?? '').trim();
}
function nulPaths(bytes) {
  if (!bytes.length) return [];
  if (bytes.at(-1) !== 0) throw new Error('Malformed NUL-delimited Git path list');
  return bytes.toString('utf8').slice(0, -1).split('\0');
}
function githubPath(path) {
  return /^\.github(?:[. ]*)(?:[/\\]|$)/i.test(path);
}
if (!/^v\d+\.\d+\.\d+-beta\.\d+$/.test(tag ?? '')) throw new Error('Expected an upstream beta tag');
const baseSha = git(['rev-parse', '--verify', 'HEAD^{commit}']);
if (!sha40.test(baseSha) || git(['status', '--porcelain'])) throw new Error('Importer checkout must be clean and pinned');
const requestedBase = process.argv[4] ?? baseSha;
if (!sha40.test(requestedBase)) throw new Error('Base must be a full commit SHA');
const baseCheck = spawnSync('git', ['merge-base', '--is-ancestor', requestedBase, baseSha], { cwd: root, windowsHide: true,
  env: { ...process.env, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: globalConfig } });
if (baseCheck.status !== 0 || git(['cat-file', '-t', requestedBase]) !== 'commit') throw new Error('Import base must be a Git commit in the trusted main history');
const importBase = requestedBase;
const ref = `refs/upstream-import/${tag}`;
git(['fetch', '--no-tags', '--no-recurse-submodules', upstreamRepository, `refs/tags/${tag}:${ref}`]);
const upstreamSha = git(['rev-parse', '--verify', `${ref}^{commit}`]);
if (!sha40.test(upstreamSha)) throw new Error('Cannot resolve exact upstream commit');
if (process.argv[5] !== undefined && process.argv[5] !== upstreamSha) throw new Error('Upstream tag SHA changed');

// merge-tree writes only Git objects, never the candidate tree into a privileged
// checkout. Every nonzero status, including unusual non-conflict failures, blocks.
const mergedTree = git(['merge-tree', '--write-tree', '--no-messages', importBase, upstreamSha]);
if (!/^[a-f0-9]{40}$/.test(mergedTree)) throw new Error('Git did not produce a clean merge tree');
const changed = nulPaths(git(['diff-tree', '--no-renames', '--no-commit-id', '-r', '--name-only', '-z', importBase, mergedTree], { encoding: 'buffer' }));
const forbiddenGithub = changed.filter(githubPath);
if (forbiddenGithub.length) throw new Error(`Imported .github changes block import: ${forbiddenGithub.map(JSON.stringify).join(', ')}`);

// Apply only trusted fork patches to an isolated temporary index. No worktree
// exists in this operation; paths remain Git index entries, including symlinks.
const indexDir = mkdtempSync(join(configDir, 'index-'));
const indexPath = join(indexDir, 'index');
try {
  const indexEnv = { GIT_INDEX_FILE: indexPath };
  git(['read-tree', mergedTree], { env: indexEnv });
  const entries = nulPaths(git(['ls-tree', '-r', '--name-only', '-z', importBase, '--', 'patches/upstream'], { env: {}, encoding: 'buffer' }))
    .filter(path => path.startsWith('patches/upstream/') && path.endsWith('.patch')).sort();
  const patchHashes = [];
  for (const path of entries) {
    const bytes = git(['show', `${importBase}:${path}`], { encoding: 'buffer' });
    git(['apply', '--cached', '--3way', '-'], { input: bytes, env: indexEnv });
    patchHashes.push({ name: path.slice('patches/upstream/'.length), sha256: sha256(bytes) });
  }
  const tree = git(['write-tree'], { env: indexEnv });
  const stagedPaths = nulPaths(git(['diff-tree', '--no-renames', '--no-commit-id', '-r', '--name-only', '-z', importBase, tree], { encoding: 'buffer' }));
  if (stagedPaths.some(githubPath)) throw new Error('Trusted patch modified .github; import blocked');
  const stamp = { schema: 1, upstreamRepository: 'aliasmode/aliasmode', upstreamTag: tag, upstreamSha, baseSha: importBase, patchHashes };
  const stampBytes = Buffer.from(JSON.stringify(stamp, null, 2) + '\n');
  const blob = git(['hash-object', '-w', '--stdin'], { input: stampBytes, encoding: 'utf8' });
  if (!sha40.test(blob)) throw new Error('Could not create import metadata blob');
  git(['update-index', '--add', '--cacheinfo', `100644,${blob},UPSTREAM_IMPORT.json`], { env: indexEnv });
  const finalTree = git(['write-tree'], { env: indexEnv });
  const identity = { GIT_AUTHOR_NAME: 'AliasMode upstream importer', GIT_AUTHOR_EMAIL: 'upstream-import@users.noreply.github.com',
    GIT_COMMITTER_NAME: 'AliasMode upstream importer', GIT_COMMITTER_EMAIL: 'upstream-import@users.noreply.github.com',
    GIT_AUTHOR_DATE: git(['show', '-s', '--format=%cI', upstreamSha]), GIT_COMMITTER_DATE: git(['show', '-s', '--format=%cI', upstreamSha]) };
  const importSha = git(['commit-tree', finalTree, '-p', importBase, '-p', upstreamSha], { input: Buffer.from(`Import AliasMode ${tag}\n`), env: identity, encoding: 'utf8' });
  if (!sha40.test(importSha)) throw new Error('Invalid import SHA');
  const branch = `refs/heads/upstream-import/${tag}`;
  const existing = git(['for-each-ref', '--format=%(objectname)', branch]);
  if (existing && existing !== importSha) throw new Error(`Existing import ref differs from reproducible candidate: ${existing}`);
  if (!existing) git(['update-ref', branch, importSha, '']);
  console.log(JSON.stringify({ branch: branch.slice('refs/heads/'.length), upstreamTag: tag, upstreamSha, baseSha: importBase, importSha, patchHashes }, null, 2));
} finally {
  rmSync(indexDir, { recursive: true, force: true });
}
