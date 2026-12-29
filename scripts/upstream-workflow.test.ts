import { describe, expect, test } from 'bun:test';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const workflow = (name: string) => readFileSync(new URL(`../.github/workflows/${name}`, import.meta.url), 'utf8');

describe('upstream automation trust boundary', () => {
  test('local test workflow uploads a directly downloadable ZIP from the exact event commit', () => {
    const source = workflow('portable-package.yml');
    expect(source).toContain('workflow_call:');
    expect(source).toContain('steps.upload.outputs.artifact-id');
    expect(source).toContain('steps.package.outputs.hash');
    expect(source).toContain('jobs.package.outputs.zip_sha256');
    expect(source).toContain('jobs.package.outputs.artifact_id');
    expect(source).toContain('permissions:\n  contents: read');
    expect(source).toContain('ref: ${{ github.sha }}');
    expect(source).toContain('persist-credentials: false');
    expect(source).toContain('ALIASMODE_FORK_CHANNEL: test-local');
    expect(source).toContain("$args = @('--managed', '--debug', '--record-tree', '--output-name', $name)");
    expect(source).toContain("if ('${{ inputs.slim }}' -ne 'false') { $args += '--slim' }");
    expect(source).toContain('default: true');
    expect(source).toContain("if ('${{ inputs.slim }}' -eq 'false') {");
    expect(source).toContain("$packageArgs = @($name, $env:GITHUB_SHA)");
    expect(source).toContain('& $bun scripts/package-managed.ts @packageArgs');
    expect(source).toContain('Get-FileHash');
    expect(source).toContain('GITHUB_STEP_SUMMARY');
    expect(source).toContain('actions/upload-artifact@v7');
    expect(source).toContain('archive: false');
    expect(source).not.toMatch(/secrets\.|: write|--update-trust-file|gh release|git push|pull_request/);
  });

  test('only the fork push signer has write permissions and it verifies the exact raw artifact', () => {
    const ci = workflow('ci.yml');
    const push = workflow('portable-test-local.yml');
    expect(push).toContain('push:\n    branches: [main, feat/portable-launcher]');
    expect(push).toContain('workflow_dispatch:');
    expect(push).toContain("if: github.event_name == 'push' || github.ref == 'refs/heads/main'");
    expect(push).toContain('uses: ./.github/workflows/portable-package.yml');
    expect(ci).not.toContain('portable_test_zip');
    expect(push).not.toMatch(/workflow_call|pull_request|secrets\./);
    const [builder, signer] = push.split('\n  attest:\n');
    for (const caller of [builder!]) {
      expect(caller).toContain('uses: ./.github/workflows/portable-package.yml');
      expect(caller).not.toContain(': write');
    }
    expect(signer).toContain("github.event_name == 'push' && github.repository == 'l0pac/AliasModePortable' && (github.ref == 'refs/heads/main' || github.ref == 'refs/heads/feat/portable-launcher')");
    expect(signer).toContain('needs: package');
    expect(signer).toContain('runs-on: ubuntu-latest');
    expect(signer!.match(/[\w-]+: write/g)).toEqual(['id-token: write', 'attestations: write']);
    expect(signer!.match(/uses: \S+/g)).toEqual(['uses: actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6']);
    expect(signer).not.toMatch(/checkout|unzip|gh run download|git clone/);
    for (const binding of ['needs.package.outputs.artifact_id', 'needs.package.outputs.zip_sha256',
      'actions/artifacts/$ARTIFACT_ID', '.name == $name', '.workflow_run.head_sha == $sha',
      'gh api "$endpoint/zip"', 'sha256sum --check --strict', 'subject-path: ${{ steps.download.outputs.name }}',
      'gh attestation verify "$ZIP_NAME" --repo "$GITHUB_REPOSITORY"', '--source-digest "$GITHUB_SHA"',
      '--signer-workflow "$GITHUB_REPOSITORY/.github/workflows/portable-test-local.yml"', '--signer-digest "$GITHUB_SHA"']) {
      expect(signer).toContain(binding);
    }
  });

  test('PR portable workflow keeps the original Windows check and also verifies Slim with baseline Bun', () => {
    const source = workflow('portable.yml');
    expect(source).toContain('pull_request:');
    expect(source).toContain('ref: ${{ github.sha }}');
    expect(source).toContain('node scripts/verify-tracked.mjs $env:GITHUB_SHA');
    expect(source).toContain('node scripts/verify-tracked.mjs $env:GITHUB_SHA --after-cargo');
    expect(source).toContain('bun-windows-x64-baseline.zip');
    expect(source).toContain('23f2df1f40d963e5b6104e1a565df992aab8968da5004f460617073843b8b8be');
    expect(source).toContain('if ($bun -cne $env:ALIASMODE_BUN_BASELINE_PATH)');
    expect(source).toContain('bun run portable:build --debug');
    expect(source).toContain('pwsh -NoProfile -File scripts/test-portable.ps1');
    expect(source).toContain('bun run portable:build --managed --slim --debug --record-tree --output-name $name');
    expect(source).toContain('bun scripts/package-managed.ts $name $env:GITHUB_SHA --slim');
    expect(source).toContain('scripts/test-portable.ps1 -Managed -Package "dist\\$name.unpacked" -Slim');
    expect(source.indexOf('bun scripts/package-managed.ts $name $env:GITHUB_SHA --slim'))
      .toBeLessThan(source.indexOf('scripts/test-portable.ps1 -Managed -Package "dist\\$name.unpacked"'));
    expect(source).toContain('GIT_CONFIG_KEY_0: core.autocrlf');
    expect(source).toContain('GIT_CONFIG_VALUE_0: "false"');
  });

  test('import retries use an ancestor Git object and never checkout existing import content', () => {
    const source = workflow('upstream-import.yml');
    const gates = source.match(/^    if: .+$/gm);
    const gate = "    if: vars.UPSTREAM_IMPORT_ENABLED == 'true' && github.ref == 'refs/heads/main'";
    expect(gates).toEqual([gate, gate + " && needs.import.result == 'success'"]);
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
    const writer = source.split(/^      - /m).find(step => step.includes('echo "verified_sha=$EXPECTED_SHA"'));
    expect(writer).toContain('id: recreate');
    expect(source).toContain('verified_sha: ${{ steps.recreate.outputs.verified_sha }}');
    expect(source).toContain('tag: ${{ steps.validate.outputs.tag }}');
    expect(source).toMatch(/bun install --frozen-lockfile[\s\S]*node \.\.\/checks\/scripts\/verify-tracked\.mjs[\s\S]*Assert-ExactTree\s+bun test/);
    expect(source).toContain('bun ../checks/scripts/package-managed.ts "upstream-$env:EXPECTED_SHA" $env:EXPECTED_SHA');
    const upload = source.split('      - name: Upload managed package')[1]!;
    expect(upload).not.toContain('always()');
    expect(upload).toContain('verified_sha }}.zip');
    expect(source).toContain('runs-on: windows-2022');
    expect(source).toContain('contents/UPSTREAM_IMPORT.json?ref=$head');
    expect(source).toContain('repos/$head_repo/git/commits/$head');
    expect(source).toContain('repos/$head_repo/git/trees/$tree');
    expect(source).toContain("metadata_count=\"$(jq -er 'length' <<< \"$metadata_entries\")\"");
    expect(source).toContain('if [[ "$metadata_count" == 1 ]]; then');
    expect(source).toContain("jq -e '.truncated == false and (.tree | type == \"array\")'");
    expect(source).toContain("metadata_entries=\"$(jq -c '[.tree[] | select(.path == \"UPSTREAM_IMPORT.json\")]'");
    expect(source).toContain(".[0].type == \"blob\" and .[0].mode == \"100644\"");
    expect(source).toContain("(.baseSha | test(\"^[0-9a-f]{40}$\"))");
    expect(source).toContain("(.patchHashes | type == \"array\" and all(.[];");
    expect(source).toContain("Invalid or ambiguous UPSTREAM_IMPORT.json metadata.");
    expect(source).toContain("Duplicate UPSTREAM_IMPORT.json tree entries.");
    expect(source).toContain("Cannot safely inspect the merge commit tree.");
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

  test('actual tracked bytes are checked even when an install hides an edit from Git', () => {
    const cwd = mkdtempSync(join(tmpdir(), 'tracked-'));
    const git = (...args: string[]) => execFileSync('git', args, { cwd, encoding: 'utf8', windowsHide: true }).trim();
    try {
      git('init', '-q');
      git('config', 'core.autocrlf', 'false');
      const file = 'source with spaces.ts';
      writeFileSync(join(cwd, file), 'original\n');
      git('add', '--', file);
      git('-c', 'user.name=Fixture', '-c', 'user.email=test@example.invalid', 'commit', '-qm', 'fixture');
      const sha = git('rev-parse', 'HEAD');
      const verify = () => spawnSync('node', [join(import.meta.dir, 'verify-tracked.mjs'), sha],
        { cwd, encoding: 'utf8', windowsHide: true });
      expect(verify().status).toBe(0);
      git('update-index', '--skip-worktree', file);
      writeFileSync(join(cwd, file), 'modified\n');
      expect(git('status', '--porcelain')).toBe('');
      const result = verify();
      expect(result.status).not.toBe(0);
      expect(result.stderr).toContain('Tracked bytes changed: ' + file);
    } finally { rmSync(cwd, { recursive: true, force: true }); }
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
