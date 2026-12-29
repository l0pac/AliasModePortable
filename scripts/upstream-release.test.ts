import { expect, test } from 'bun:test';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { published, resolveTag } from './upstream-release.mjs';

const repo = 'https://github.com/aliasmode/aliasmode';
const api = 'https://api.github.com/repos/aliasmode/aliasmode';
const tag = 'v1.0.0-beta.10', current = 'v1.0.0-beta.9';
const release = (tag_name: string) => ({
  tag_name, draft: false, published_at: '2026-01-01T00:00:00Z', html_url: repo + '/releases/tag/' + tag_name,
});

test('scans all release pages, ignores drafts and unpublished tags and orders beta numbers numerically', async () => {
  const page = [release(tag), ...Array(99).fill(release('v1.0.0'))];
  const rows = [release(current), { ...release('v2.0.0-beta.1'), draft: true }, { ...release('v2.0.0-beta.2'), published_at: null }];
  expect(await published(async path => path.endsWith('page=1') ? page : rows)).toEqual([current, tag]);
  await expect(published(async () => [])).rejects.toThrow('No published');
  await expect(published(async () => [{ ...release(tag), html_url: 'https://example.invalid' }])).rejects.toThrow('origin');
});

test('resolves lightweight and annotated tags only in the canonical repository', async () => {
  const commit = { type: 'commit', sha: 'a'.repeat(40), url: api + '/git/commits/' + 'a'.repeat(40) };
  const ref = { ref: 'refs/tags/' + tag, url: api + '/git/refs/tags/' + tag, object: commit };
  expect(await resolveTag(tag, async () => ref)).toBe(commit.sha);
  const object = { type: 'tag', sha: 'b'.repeat(40), url: api + '/git/tags/' + 'b'.repeat(40) };
  expect(await resolveTag(tag, async path => path.includes('/git/ref/') ? { ...ref, object } :
    { object: commit, tag, sha: object.sha })).toBe(commit.sha);
  await expect(resolveTag(tag, async () => ({ ...ref, ref: 'refs/heads/' + tag }))).rejects.toThrow('origin');
  await expect(resolveTag(tag, async () => ({ ...ref, object: { ...commit, url: 'https://example.invalid' } }))).rejects.toThrow('target');
});

test('verified source-only bundle round trips in isolation, refuses substitution and never creates an import for a current check', () => {
  const dir = mkdtempSync(join(tmpdir(), 'upstream-bundle-'));
  const root = join(dir, 'fork'), upstream = join(dir, 'upstream');
  const git = (cwd: string, ...args: string[]) => execFileSync('git', args, { cwd, encoding: 'utf8', windowsHide: true }).trim();
  const configure = (cwd: string) => {
    git(cwd, 'config', 'user.name', 'Fixture');
    git(cwd, 'config', 'user.email', 'test@example.invalid');
  };
  const commit = (cwd: string, version: string) => {
    writeFileSync(join(cwd, 'package.json'), JSON.stringify({ version: version.slice(1) }));
    git(cwd, 'add', 'package.json');
    git(cwd, 'commit', '-qm', version);
    return git(cwd, 'rev-parse', 'HEAD');
  };
  try {
    mkdirSync(root);
    git(root, 'init', '-b', 'main');
    configure(root);
    const old = commit(root, current);
    git(dir, 'clone', '-q', root, upstream);
    configure(upstream);
    const next = commit(upstream, tag);
    git(upstream, 'tag', '-a', tag, '-m', 'annotated');
    git(root, 'commit', '--allow-empty', '-qm', 'fork only');
    const base = git(root, 'rev-parse', 'HEAD');
    const classify = (version: string, sha: string, prior: string) => spawnSync('node', ['--input-type=module', '-e',
      'import {classify} from "' + new URL('./upstream-release.mjs', import.meta.url).href + '"; console.log(classify(...process.argv.slice(1)))',
      base, version, sha, current, prior], { cwd: root, encoding: 'utf8', windowsHide: true });
    expect(classify(current, old, old).stdout.trim()).toBe('included');
    expect(classify(current, old, next).status).not.toBe(0);
    const file = join(dir, 'candidate.bundle');
    const make = (branch: string) => {
      git(root, 'bundle', 'create', file, 'refs/heads/' + branch);
      return createHash('sha256').update(readFileSync(file)).digest('hex');
    };
    const consume = (name: string, version: string, sha: string, expected: string, digest: string) => {
      const cwd = join(dir, name);
      mkdirSync(cwd);
      return spawnSync('node', [join(import.meta.dir, 'upstream-bundle.mjs'), file], {
        cwd, windowsHide: true, encoding: 'utf8',
        env: { ...process.env, EXPECTED_SHA: expected, GITHUB_SHA: base, TAG: version, UPSTREAM_SHA: sha,
          BUNDLE_SHA256: digest, IMPORT_STATE: version === current ? 'included' : 'new' },
      });
    };
    git(root, 'branch', 'upstream-current/' + current, base);
    const baseline = consume('existing', current, old, base, make('upstream-current/' + current));
    expect(baseline.status, baseline.stderr).toBe(0);
    expect(git(join(dir, 'existing/source'), 'rev-parse', 'HEAD')).toBe(base);
    expect(git(root, 'branch', '--list', 'upstream-import/*')).toBe('');

    const importer = (pin: string) => spawnSync('node', [join(import.meta.dir, 'upstream-import.mjs'), root, tag, base, pin], {
      encoding: 'utf8', windowsHide: true, env: { ...process.env, ALIASMODE_TEST_UPSTREAM: '1',
        ALIASMODE_UPSTREAM_REPOSITORY: pathToFileURL(upstream).href },
    });
    expect(importer(old).stderr).toContain('tag SHA changed');
    expect(classify(tag, next, old).stdout.trim()).toBe('new');
    expect(classify(tag, next, next).status).not.toBe(0);
    const result = importer(next);
    expect(result.status, result.stderr).toBe(0);
    const { branch, importSha } = JSON.parse(result.stdout);
    const digest = make(branch);
    const accepted = consume('new', tag, next, importSha, digest);
    expect(accepted.status, accepted.stderr).toBe(0);
    expect(git(join(dir, 'new/source'), 'rev-parse', 'HEAD')).toBe(importSha);
    expect(consume('digest', tag, next, importSha, 'f'.repeat(64)).stderr).toContain('SHA-256 mismatch');
    expect(consume('head', tag, next, old, digest).stderr).toContain('Unexpected bundle heads');
    expect(consume('parent', tag, old, importSha, digest).stderr).toContain('Unexpected import parents');
    expect(git(root, 'rev-parse', 'HEAD')).toBe(base);
    expect(git(root, 'status', '--porcelain')).toBe('');
  } finally { rmSync(dir, { recursive: true, force: true }); }
}, 30000);
