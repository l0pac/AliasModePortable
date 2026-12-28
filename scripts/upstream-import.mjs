#!/usr/bin/env node
// Trusted importer run only from the default-branch scheduled workflow. It never
// executes upstream code. A PR is created only after a conflict-free source merge.
import { createHash } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { resolve, join } from 'node:path';
import { spawnSync } from 'node:child_process';

const root = resolve(process.argv[2] ?? '.');
const tag = process.argv[3];
const upstreamRepository = process.env.ALIASMODE_UPSTREAM_REPOSITORY ?? 'https://github.com/aliasmode/aliasmode.git';
const run = (args, ok = [0]) => {
  const r = spawnSync('git', args, { cwd: root, encoding: 'utf8', windowsHide: true });
  if (!ok.includes(r.status)) throw new Error(`git ${args[0]} failed: ${(r.stderr || r.stdout).trim()}`);
  return (r.stdout ?? '').trim();
};
const sha256 = (b) => createHash('sha256').update(b).digest('hex');
const sha40 = /^[a-f0-9]{40}$/;
if (!/^v\d+\.\d+\.\d+-beta\.\d+$/.test(tag ?? '')) throw new Error('Expected an upstream beta tag');
const baseSha = run(['rev-parse', 'HEAD']);
if (!sha40.test(baseSha) || run(['status', '--porcelain'])) throw new Error('Importer checkout must be clean and pinned');
const ref = `refs/upstream-import/${tag}`;
run(['fetch', '--no-tags', upstreamRepository, `refs/tags/${tag}:${ref}`]);
const upstreamSha = run(['rev-parse', `${ref}^{commit}`]);
if (!sha40.test(upstreamSha)) throw new Error('Cannot resolve exact upstream commit');
const branch = `upstream-import/${tag}`;
run(['switch', '--create', branch, baseSha]);
run(['merge', '--no-ff', '--no-commit', upstreamSha], [0, 1]);
const conflicts = run(['diff', '--name-only', '--diff-filter=U']);
if (conflicts) throw new Error(`Upstream merge conflict blocks import:\n${conflicts}`);
const changed = run(['diff', '--cached', '--name-only']);
const forbiddenWorkflow = changed.split(/\r?\n/).filter((p) => p.startsWith('.github/workflows/'));
if (forbiddenWorkflow.length) throw new Error(`Imported workflow changes block import: ${forbiddenWorkflow.join(', ')}`);
const patchEntries = run(['ls-tree', '-r', '--name-only', baseSha, 'patches/upstream']).split(/\r?\n/).filter((p) => p && p.endsWith('.patch')).sort();
const patchHashes = [];
for (const path of patchEntries) {
  const patchRead = spawnSync('git', ['show', `${baseSha}:${path}`], { cwd: root, encoding: 'buffer', windowsHide: true });
  if (patchRead.status !== 0) throw new Error(`Cannot read trusted patch from base: ${path}`);
  const patchBytes = patchRead.stdout;
  const result = spawnSync('git', ['apply', '--3way', '--index', '-'], { cwd: root, input: patchBytes, encoding: 'utf8', windowsHide: true });
  if (result.status !== 0) throw new Error(`Upstream patch conflict blocks import: ${path}`);
  patchHashes.push({ name: path.slice('patches/upstream/'.length), sha256: sha256(patchBytes) });
}
const staged = run(['diff', '--cached', '--name-only']);
if (staged.split(/\r?\n/).some((p) => p.startsWith('.github/workflows/'))) throw new Error('Patch modified workflow; import blocked');
const stamp = { schema: 1, upstreamRepository: 'aliasmode/aliasmode', upstreamTag: tag, upstreamSha, baseSha,
  patchHashes, importedAt: new Date().toISOString() };
writeFileSync(join(root, 'UPSTREAM_IMPORT.json'), JSON.stringify(stamp, null, 2) + '\n', { flag: 'w' });
run(['add', '--', 'UPSTREAM_IMPORT.json']);
run(['-c', 'user.name=github-actions[bot]', '-c', 'user.email=41898282+github-actions[bot]@users.noreply.github.com', 'commit', '-m', `Import AliasMode ${tag}`]);
const importSha = run(['rev-parse', 'HEAD']);
if (!sha40.test(importSha)) throw new Error('Invalid import SHA');
console.log(JSON.stringify({ branch, upstreamTag: tag, upstreamSha, importSha, patchHashes }, null, 2));
