import { describe, expect, test } from 'bun:test';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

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
    env: { ...process.env, ALIASMODE_UPSTREAM_REPOSITORY: upstream },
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
      const result = importer(base, upstream); expect(result.status).toBe(0);
      const stamp = JSON.parse(readFileSync(join(base, 'UPSTREAM_IMPORT.json'), 'utf8'));
      expect(stamp.upstreamSha).toBe(expectedUpstream); expect(stamp.upstreamTag).toBe('v1.2.3-beta.1');
      expect(git(base, 'show', '-s', '--format=%P', 'HEAD').split(' ')).toContain(expectedUpstream);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

  test('blocks source conflicts and imported workflow changes', () => {
    const dir = mkdtempSync(join(tmpdir(), 'aliasmode-import-block-'));
    try {
      const conflictBase = join(dir, 'conflict-base'), conflictUpstream = join(dir, 'conflict-upstream');
      makeRepo(conflictBase);
      writeFileSync(join(conflictBase, 'same.txt'), 'fork'); git(conflictBase, 'add', '.'); git(conflictBase, 'commit', '-m', 'base');
      cloneRepo(conflictBase, conflictUpstream);
      writeFileSync(join(conflictUpstream, 'same.txt'), 'upstream'); git(conflictUpstream, 'add', '.'); git(conflictUpstream, 'commit', '-m', 'upstream'); git(conflictUpstream, 'tag', 'v1.2.3-beta.1');
      writeFileSync(join(conflictBase, 'same.txt'), 'fork changed'); git(conflictBase, 'add', '.'); git(conflictBase, 'commit', '-m', 'fork diverged');
      const conflict = importer(conflictBase, conflictUpstream); expect(conflict.status).not.toBe(0); expect(conflict.stderr).toContain('conflict');

      const workflowBase = join(dir, 'workflow-base'), workflowUpstream = join(dir, 'workflow-upstream');
      makeRepo(workflowBase);
      writeFileSync(join(workflowBase, 'base.txt'), 'fork'); git(workflowBase, 'add', '.'); git(workflowBase, 'commit', '-m', 'base');
      cloneRepo(workflowBase, workflowUpstream);
      mkdirSync(join(workflowUpstream, '.github', 'workflows'), { recursive: true });
      writeFileSync(join(workflowUpstream, '.github', 'workflows', 'evil.yml'), 'name: imported');
      git(workflowUpstream, 'add', '.'); git(workflowUpstream, 'commit', '-m', 'upstream'); git(workflowUpstream, 'tag', 'v1.2.3-beta.1');
      const workflow = importer(workflowBase, workflowUpstream); expect(workflow.status).not.toBe(0); expect(workflow.stderr).toContain('workflow');
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });
});
