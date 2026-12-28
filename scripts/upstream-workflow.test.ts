import { describe, expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';

const workflow = (name: string) => readFileSync(new URL(`../.github/workflows/${name}`, import.meta.url), 'utf8');

describe('upstream automation trust boundary', () => {
  test('import stays disabled by default, read-only while assembling and targets only the test branch', () => {
    const source = workflow('upstream-import.yml');
    expect(source).toContain("if: vars.UPSTREAM_IMPORT_ENABLED == 'true'");
    expect(source).toContain('persist-credentials: false');
    expect(source).toContain('contents: read');
    expect(source).toContain('--base upstream-candidate');
    expect(source).toContain('--ref main');
    expect(source).not.toContain('--base main');
    expect(source).not.toContain('pull_request_target');
    expect(source).toContain('git bundle verify');
    expect(source).toContain('git rev-parse FETCH_HEAD');
  });

  test('candidate workflow uses trusted main and a pinned PR SHA on disposable Windows without write scopes', () => {
    const source = workflow('upstream-candidate-check.yml');
    expect(source).toContain('workflow_dispatch:');
    expect(source).toContain('head_sha:');
    expect(source).toContain("$env:GITHUB_REF -cne 'refs/heads/main'");
    expect(source).toContain('ref: main');
    expect(source).toContain('ref: ${{ inputs.head_sha }}');
    expect(source).toContain('runs-on: windows-2022');
    expect(source).toContain('contents/UPSTREAM_IMPORT.json?ref=$head');
    expect(source).toContain('repos/$head_repo/git/commits/$head');
    expect(source).toContain('[[ "$branch" == upstream-import/* ]]');
    expect(source).toContain(".schema == 1 and .baseSha == $p1 and .upstreamSha == $p2");
    expect(source).toContain('branches:');
    expect(source).toContain('main');
    expect(source).toContain('Build managed Windows package from exact SHA');
    expect(source).toContain('skipped');
    expect(source).toContain('xfail');
    expect(source).toContain('pull-requests: read');
    expect(source).not.toContain('contents: write');
    expect(source).not.toContain('pull_request_target');
    expect(source).not.toContain('secrets.');
  });

  test('import writes Git objects and an isolated index, never merges into the checkout', () => {
    const source = readFileSync(new URL('./upstream-import.mjs', import.meta.url), 'utf8');
    expect(source).toContain("'merge-tree', '--write-tree'");
    expect(source).toContain("'commit-tree'");
    expect(source).toContain('GIT_INDEX_FILE: indexPath');
    expect(source).toContain("'--cached', '--3way'");
    expect(source).toContain("'--name-only', '-z'");
    expect(source).toContain('credential.helper=');
    expect(source).toContain('GIT_CONFIG_GLOBAL: globalConfig');
    expect(source).not.toContain("'merge', '--no-ff'");
    expect(source).toContain("writeFileSync(globalConfig, '', { flag: 'wx' })");
    expect(source).not.toContain("writeFileSync(join(root");
    expect(source).not.toContain("'switch'");
  });
});
