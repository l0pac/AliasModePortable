import { describe, expect, test } from 'bun:test';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

const git = (cwd: string, ...args: string[]) => execFileSync('git', args, { cwd, encoding: 'utf8', windowsHide: true }).trim();
function makeRepo(path: string) {
  mkdirSync(path, { recursive: true }); git(path, 'init', '-b', 'main');
  git(path, 'config', 'user.name', 'Synthetic'); git(path, 'config', 'user.email', 'synthetic@example.invalid');
}
function cloneRepo(source: string, destination: string) {
  execFileSync('git', ['clone', '--branch', 'main', source, destination], { encoding: 'utf8', windowsHide: true });
  git(destination, 'config', 'user.name', 'Synthetic'); git(destination, 'config', 'user.email', 'synthetic@example.invalid');
}
function importer(root: string, upstream: string) {
  return spawnSync(process.execPath, ['scripts/upstream-import.mjs', root, 'v1.2.3-beta.1'], {
    cwd: process.cwd(), encoding: 'utf8', windowsHide: true,
    env: { ...process.env, ALIASMODE_TEST_UPSTREAM: '1', ALIASMODE_UPSTREAM_REPOSITORY: pathToFileURL(upstream).href },
  });
}

describe('isolated upstream import', () => {
  test('records exact tag and SHA in a merge commit without executing imported code', () => {
    const dir = mkdtempSync(join(tmpdir(), 'aliasmode-import-'));
    try {
      const base = join(dir, 'base'), upstream = join(dir, 'upstream'); makeRepo(base);
      writeFileSync(join(base, 'base.txt'), 'fork'); git(base, 'add', '.'); git(base, 'commit', '-m', 'base');
      cloneRepo(base, upstream);
      writeFileSync(join(upstream, 'source.txt'), 'source payload'); git(upstream, 'add', '.'); git(upstream, 'commit', '-m', 'upstream'); git(upstream, 'tag', 'v1.2.3-beta.1');
      const expectedUpstream = git(upstream, 'rev-parse', 'HEAD');
      const result = importer(base, upstream); expect(result.status, result.stderr).toBe(0);
      const stamp = JSON.parse(git(base, 'show', 'refs/heads/upstream-import/v1.2.3-beta.1:UPSTREAM_IMPORT.json'));
      expect(stamp.upstreamSha).toBe(expectedUpstream); expect(stamp.upstreamTag).toBe('v1.2.3-beta.1');
      const importSha = git(base, 'rev-parse', 'refs/heads/upstream-import/v1.2.3-beta.1');
      expect(git(base, 'show', '-s', '--format=%P', importSha).split(' ')).toContain(expectedUpstream);
      const retry = importer(base, upstream); expect(retry.status, retry.stderr).toBe(0);
      expect(git(base, 'rev-parse', 'refs/heads/upstream-import/v1.2.3-beta.1')).toBe(importSha);
      expect(git(base, 'status', '--porcelain')).toBe('');
    } finally { rmSync(dir, { recursive: true, force: true }); }
  }, 30000);

  test('keeps metadata and imported paths out of the checkout worktree', () => {
    const dir = mkdtempSync(join(tmpdir(), 'aliasmode-import-link-'));
    try {
      const base = join(dir, 'base'), upstream = join(dir, 'upstream'), outside = join(dir, 'outside.txt');
      makeRepo(base); writeFileSync(outside, 'owner data');
      git(base, 'config', 'core.symlinks', 'false');
      writeFileSync(join(base, 'UPSTREAM_IMPORT.json'), '../outside.txt');
      git(base, 'add', '-A');
      const linkBlob = execFileSync('git', ['hash-object', '-w', '--stdin'], { cwd: base, input: Buffer.from('../outside.txt'), encoding: 'utf8' }).trim();
      git(base, 'update-index', '--add', '--cacheinfo', `120000,${linkBlob},UPSTREAM_IMPORT.json`);
      git(base, 'commit', '-m', 'base with metadata symlink'); cloneRepo(base, upstream);
      writeFileSync(join(upstream, 'source payload with spaces.txt'), 'untrusted content');
      git(upstream, 'add', '.'); git(upstream, 'commit', '-m', 'upstream'); git(upstream, 'tag', 'v1.2.3-beta.1');
      const result = importer(base, upstream); expect(result.status, result.stderr).toBe(0);
      expect(readFileSync(outside, 'utf8')).toBe('owner data');
      expect(readFileSync(join(base, 'UPSTREAM_IMPORT.json'), 'utf8')).toBe('../outside.txt');
      expect(git(base, 'ls-tree', 'HEAD', 'UPSTREAM_IMPORT.json')).toContain('120000');
      expect(git(base, 'ls-tree', 'refs/heads/upstream-import/v1.2.3-beta.1', 'UPSTREAM_IMPORT.json')).toContain('100644');
      expect(existsSync(join(base, 'source payload with spaces.txt'))).toBe(false);
      expect(git(base, 'show', 'refs/heads/upstream-import/v1.2.3-beta.1:UPSTREAM_IMPORT.json')).toContain('"upstreamSha"');
      expect(git(base, 'status', '--porcelain')).toBe('');
    } finally { rmSync(dir, { recursive: true, force: true }); }
  }, 30000);

  test('applies and hashes only patch bytes stored in the pinned fork base', () => {
    const dir = mkdtempSync(join(tmpdir(), 'aliasmode-import-patch-'));
    try {
      const base = join(dir, 'base'), upstream = join(dir, 'upstream'), patchPath = join(dir, 'patch');
      makeRepo(base); writeFileSync(join(base, 'fork.txt'), 'fork original\n');
      git(base, 'add', '.'); git(base, 'commit', '-m', 'base');
      writeFileSync(join(base, 'fork.txt'), 'fork patched\n');
      writeFileSync(patchPath, execFileSync('git', ['diff', '--', 'fork.txt'], { cwd: base, encoding: 'utf8' }));
      writeFileSync(join(base, 'fork.txt'), 'fork original\n');
      mkdirSync(join(base, 'patches', 'upstream'), { recursive: true });
      writeFileSync(join(base, 'patches', 'upstream', 'trusted patch.patch'), readFileSync(patchPath));
      git(base, 'add', '.'); git(base, 'commit', '-m', 'add trusted patch'); cloneRepo(base, upstream);
      writeFileSync(join(upstream, 'source.txt'), 'source payload');
      git(upstream, 'add', '.'); git(upstream, 'commit', '-m', 'upstream'); git(upstream, 'tag', 'v1.2.3-beta.1');
      const result = importer(base, upstream); expect(result.status, result.stderr).toBe(0);
      const importSha = git(base, 'rev-parse', 'refs/heads/upstream-import/v1.2.3-beta.1');
      expect(git(base, 'show', `${importSha}:fork.txt`)).toBe('fork patched');
      const stamp = JSON.parse(git(base, 'show', `${importSha}:UPSTREAM_IMPORT.json`));
      expect(stamp.patchHashes).toEqual([{ name: 'trusted patch.patch', sha256: createHash('sha256').update(readFileSync(patchPath)).digest('hex') }]);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  }, 30000);

  test('blocks source conflicts and imported workflow changes', () => {
    const dir = mkdtempSync(join(tmpdir(), 'aliasmode-import-block-'));
    try {
      const conflictBase = join(dir, 'conflict-base'), conflictUpstream = join(dir, 'conflict-upstream');
      makeRepo(conflictBase);
      writeFileSync(join(conflictBase, 'same.txt'), 'fork'); git(conflictBase, 'add', '.'); git(conflictBase, 'commit', '-m', 'base');
      cloneRepo(conflictBase, conflictUpstream);
      writeFileSync(join(conflictUpstream, 'same.txt'), 'upstream'); git(conflictUpstream, 'add', '.'); git(conflictUpstream, 'commit', '-m', 'upstream'); git(conflictUpstream, 'tag', 'v1.2.3-beta.1');
      writeFileSync(join(conflictBase, 'same.txt'), 'fork changed'); git(conflictBase, 'add', '.'); git(conflictBase, 'commit', '-m', 'fork diverged');
      const conflict = importer(conflictBase, conflictUpstream); expect(conflict.status).toBe(2); expect(conflict.stderr).toContain('conflict');

      const workflowBase = join(dir, 'workflow-base'), workflowUpstream = join(dir, 'workflow-upstream');
      makeRepo(workflowBase);
      writeFileSync(join(workflowBase, 'base.txt'), 'fork'); git(workflowBase, 'add', '.'); git(workflowBase, 'commit', '-m', 'base');
      cloneRepo(workflowBase, workflowUpstream);
      mkdirSync(join(workflowUpstream, '.github', 'workflows'), { recursive: true });
      writeFileSync(join(workflowUpstream, '.github', 'workflows', 'evil workflow.yml'), 'name: imported');
      git(workflowUpstream, 'add', '.'); git(workflowUpstream, 'commit', '-m', 'upstream'); git(workflowUpstream, 'tag', 'v1.2.3-beta.1');
      const workflow = importer(workflowBase, workflowUpstream); expect(workflow.status).toBe(1); expect(workflow.stderr).toContain('workflow');

      // Construct a case variant in the Git index even on case-insensitive Windows.
      git(workflowUpstream, 'rm', '-r', '.github');
      const payload = git(workflowUpstream, 'rev-parse', 'HEAD:base.txt');
      git(workflowUpstream, 'update-index', '--add', '--cacheinfo', `100644,${payload},.GiTHuB/notes`);
      git(workflowUpstream, 'commit', '-m', 'case variant');
      git(workflowUpstream, 'tag', '-f', 'v1.2.3-beta.1');
      const variant = importer(workflowBase, workflowUpstream);
      expect(variant.status).toBe(1);
      expect(variant.stderr).toContain('Imported .github changes');
    } finally { rmSync(dir, { recursive: true, force: true }); }
  }, 30000);

  test('blocks a retry base outside trusted main history and any imported .github path', () => {
    const dir = mkdtempSync(join(tmpdir(), 'aliasmode-import-trust-'));
    try {
      const base = join(dir, 'base'), upstream = join(dir, 'upstream'); makeRepo(base);
      writeFileSync(join(base, 'base.txt'), 'trusted'); git(base, 'add', '.'); git(base, 'commit', '-m', 'trusted main');
      const trusted = git(base, 'rev-parse', 'HEAD');
      writeFileSync(join(base, 'base.txt'), 'untrusted branch'); git(base, 'commit', '-am', 'untrusted');
      const untrusted = git(base, 'rev-parse', 'HEAD');
      git(base, 'checkout', '--detach', trusted);
      cloneRepo(base, upstream);
      writeFileSync(join(upstream, 'source.txt'), 'source payload'); git(upstream, 'add', '.'); git(upstream, 'commit', '-m', 'upstream'); git(upstream, 'tag', 'v1.2.3-beta.1');
      const rejected = spawnSync(process.execPath, ['scripts/upstream-import.mjs', base, 'v1.2.3-beta.1', untrusted], {
        cwd: process.cwd(), encoding: 'utf8', windowsHide: true,
        env: { ...process.env, ALIASMODE_TEST_UPSTREAM: '1', ALIASMODE_UPSTREAM_REPOSITORY: pathToFileURL(upstream).href },
      });
      expect(rejected.status).not.toBe(0);
      expect(rejected.stderr).toContain('trusted main history');
      expect(git(base, 'rev-parse', 'HEAD')).toBe(trusted);
      git(base, 'update-ref', 'refs/heads/upstream-import/v1.2.3-beta.1', untrusted);
      const mismatchedRetry = importer(base, upstream);
      expect(mismatchedRetry.status).not.toBe(0);
      expect(mismatchedRetry.stderr).toContain('Existing import ref differs');

      const githubBase = join(dir, 'github-base'), githubUpstream = join(dir, 'github-upstream');
      makeRepo(githubBase); writeFileSync(join(githubBase, 'base.txt'), 'trusted'); git(githubBase, 'add', '.'); git(githubBase, 'commit', '-m', 'trusted main');
      cloneRepo(githubBase, githubUpstream);
      mkdirSync(join(githubUpstream, '.github', 'notes'), { recursive: true });
      writeFileSync(join(githubUpstream, '.github', 'notes', 'not-a-workflow.txt'), 'untrusted automation metadata');
      git(githubUpstream, 'add', '.'); git(githubUpstream, 'commit', '-m', 'github change'); git(githubUpstream, 'tag', 'v1.2.3-beta.1');
      const githubChange = importer(githubBase, githubUpstream);
      expect(githubChange.status).not.toBe(0);
      expect(githubChange.stderr).toContain('.github');
    } finally { rmSync(dir, { recursive: true, force: true }); }
  }, 30000);
});
