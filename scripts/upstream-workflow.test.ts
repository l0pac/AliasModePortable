import { describe, expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';

const workflow = (name: string) => readFileSync(new URL(`../.github/workflows/${name}`, import.meta.url), 'utf8');

describe('upstream automation trust boundary', () => {
  test('import retries use an ancestor Git object and never checkout existing import content', () => {
    const source = workflow('upstream-import.yml');
    expect(source).toContain("if: vars.UPSTREAM_IMPORT_ENABLED == 'true'");
    expect(source).toContain('persist-credentials: false');
    expect(source).toContain('contents: read');
    expect(source).toContain('--base upstream-candidate');
    expect(source).toContain('--ref main');
    expect(source).not.toContain('--base main');
    expect(source).not.toContain('pull_request_target');
    expect(source).toContain('git merge-base --is-ancestor "$base" "$GITHUB_SHA"');
    expect(source).toContain('node scripts/upstream-import.mjs "$GITHUB_WORKSPACE" "$TAG" "$BASE_SHA"');
    expect(source).not.toContain('git checkout --detach');
    expect(source).toContain('while IFS= read -r -d');
    expect(source).not.toContain('tr -d');
    expect(source).toContain('git bundle verify');
    expect(source).toContain('git rev-parse FETCH_HEAD');
    expect(source).toContain("if [[ \"$path\" == .github || \"$path\" == .github/* ]]");
  });

  test('candidate validation recreates import before passing its SHA to isolated Windows checks', () => {
    const source = workflow('upstream-candidate-check.yml');
    expect(source).toContain('workflow_dispatch:');
    expect(source).toContain('head_sha:');
    expect(source).toContain('types: [opened, synchronize, reopened, edited]');
    expect(source).toContain('test "$GITHUB_REF" = refs/heads/main');
    expect(source).toContain('git merge-base --is-ancestor "$base" "$GITHUB_SHA"');
    expect(source).toContain('node scripts/upstream-import.mjs');
    expect(source).toContain("test \"$(jq -er '.importSha' \"$RUNNER_TEMP/recreated-import.json\")\" = \"$EXPECTED_SHA\"");
    expect(source).toContain('ref: ${{ needs.validate-candidate.outputs.verified_sha }}');
    expect(source).toContain('runs-on: windows-2022');
    expect(source).toContain('contents/UPSTREAM_IMPORT.json?ref=$head');
    expect(source).toContain('repos/$head_repo/git/commits/$head');
    expect(source).toContain('[[ "$branch" =~ ^upstream-import/');
    expect(source).toContain('.upstreamRepository == "aliasmode/aliasmode"');
    expect(source).toContain('if-no-files-found: error');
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
    expect(source).toContain('Import base must be a Git commit in the trusted main history');
    expect(source).toContain("const testUpstream = process.env.ALIASMODE_TEST_UPSTREAM === '1' && process.env.ALIASMODE_UPSTREAM_REPOSITORY?.startsWith('file://')");
    expect(source).toContain("path === '.github' || path.startsWith('.github/')");
    expect(source).not.toContain("writeFileSync(join(root");
    expect(source).not.toContain("'switch'");
  });
});
