import { describe, expect, test } from 'bun:test';
import { createHash } from 'node:crypto';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';

const workflow = (name: string) => readFileSync(new URL(`../.github/workflows/${name}`, import.meta.url), 'utf8');
const shell = Bun.which('pwsh') ?? (process.platform === 'win32' ? 'powershell.exe' : 'pwsh');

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

  test('daily and manual discovery have no publication path or PR dependency', () => {
    const source = workflow('upstream-import.yml');
    expect(workflow('portable.yml')).not.toContain('schedule:');
    expect(source).toContain("cron: '17 6 * * *'");
    expect(source).toContain("github.ref == 'refs/heads/main' && (github.event_name == 'workflow_dispatch' || vars.UPSTREAM_IMPORT_ENABLED == 'true')");
    expect(source).toContain("steps.release.outputs.state == 'new' || (github.event_name == 'workflow_dispatch' && inputs.check_current)");
    expect(source).not.toMatch(/: write|secrets\.|persist-credentials: true|git push|gh pr|gh workflow|pull_request|publish:|self-hosted|continue-on-error/);
    const [prepare, candidate] = source.split('\n  candidate:\n');
    expect(prepare).toContain('node scripts/upstream-import.mjs "$GITHUB_WORKSPACE" "$TAG" "$GITHUB_SHA" "$UPSTREAM_SHA"');
    expect(prepare).toContain('git bundle create "$file" "$branch"');
    expect(prepare).toContain('sha256sum');
    expect(prepare).not.toMatch(/bun (install|test)|git checkout|cargo build/);
    expect(candidate).toContain("needs.import.result == 'success' && needs.import.outputs.sha != ''");
    expect(candidate).toContain('runs-on: windows-2022');
    expect(candidate).toContain('BUNDLE_SHA256: ${{ needs.import.outputs.digest }}');
    expect(candidate).toContain('node checks/scripts/upstream-bundle.mjs');
    expect(candidate).toContain('../checks/scripts/upstream-windows.ps1 -Mode isolated');
    expect(candidate).toContain('Upload test-only Windows Slim ZIP\n        if: success()');
    for (const job of [prepare, candidate]) {
      expect(job).toContain('contents: read');
      expect(job).toContain('persist-credentials: false');
      expect(job).toContain('::error');
      expect(job).toContain('GITHUB_STEP_SUMMARY');
      expect(job).toContain('actions/runs/');
    }
  });

  test('fork CI changes exercise the full isolated build at the PR head without publication', () => {
    const source = workflow('isolated-windows-pr.yml');
    expect(source).toContain('pull_request:\n    branches: [main]');
    expect(source).toContain("github.repository == 'l0pac/AliasModePortable'");
    expect(source).toContain('github.event.pull_request.head.repo.full_name == github.repository');
    expect(source).toContain("!startsWith(github.head_ref, 'upstream-import/')");
    for (const path of ['.github/workflows/isolated-windows-pr.yml', '.github/workflows/portable.yml',
      '.github/workflows/upstream-*.yml', 'scripts/upstream-*', 'scripts/windows-test-temp.ps1',
      'scripts/check-windows-tests.ps1', 'scripts/check-test-suite.mjs', 'scripts/windows-test-exclusions.json',
      'scripts/upstream-windows.ps1', 'scripts/verify-tracked.mjs']) {
      expect(source).toContain('      - ' + path);
    }
    expect(source).toContain('permissions:\n  contents: read');
    expect(source).toContain('runs-on: windows-2022');
    expect(source).toContain('EXPECTED_SHA: ${{ github.event.pull_request.head.sha }}');
    for (const path of ['checks', 'source']) {
      expect(source).toContain('ref: ${{ github.event.pull_request.head.sha }}\n          path: ' + path + '\n          persist-credentials: false');
    }
    expect(source).toContain('working-directory: source');
    expect(source).toContain('../checks/scripts/upstream-windows.ps1 -Mode isolated');
    expect(source).not.toMatch(/github\.sha|: write|secrets\.|persist-credentials: true|pull_request_target|workflow_dispatch|push:|git push|gh pr|upload-artifact|self-hosted|continue-on-error/);
    const script = readFileSync(join(import.meta.dir, 'upstream-windows.ps1'), 'utf8');
    expect(script).toContain("if ($env:GITHUB_EVENT_NAME -ceq 'pull_request') { $sha } else { $env:GITHUB_SHA }");
    expect(script).toContain('node $verify $checksSha');
  });

  test('Windows gates use a fresh physical runner directory and a bounded Bun timeout', () => {
    const script = readFileSync(join(import.meta.dir, 'upstream-windows.ps1'), 'utf8');
    const portable = workflow('portable.yml');
    for (const source of [script, portable]) {
      expect(source).toContain('windows-test-temp.ps1');
      expect(source.indexOf('windows-test-temp.ps1')).toBeLessThan(source.indexOf('bun install --frozen-lockfile'));
    }
    expect(script).toMatch(/bun test --reporter=junit .*--timeout 30000 /);
    expect(portable).toContain('"TEMP=$env:TEMP", "TMP=$env:TMP", "TMPDIR=$env:TMPDIR" | Add-Content $env:GITHUB_ENV');
    expect(portable.match(/bun test --timeout 30000 /g)).toHaveLength(3);
    const root = mkdtempSync(join(tmpdir(), 'runner temp-'));
    try {
      const probe = spawnSync(shell, ['-NoProfile', '-NonInteractive', '-Command',
        '& ./scripts/windows-test-temp.ps1; if (!$?) { exit 1 }; $env:TEMP, $env:TMP, $env:TMPDIR | ConvertTo-Json -Compress'],
        { windowsHide: true, encoding: 'utf8', cwd: join(import.meta.dir, '..'), env: { ...process.env, RUNNER_TEMP: root } });
      expect(probe.status, probe.stderr).toBe(0);
      const paths = JSON.parse(probe.stdout);
      const physical = realpathSync.native(paths[0]);
      expect(paths).toEqual([physical, physical, physical]);
      expect(dirname(physical)).toBe(realpathSync.native(root));
    } finally { rmSync(root, { recursive: true, force: true }); }
  }, 30000);

  test('both Windows gates verify the baseline, run the full suite and smoke the extracted Slim ZIP', () => {
    const script = readFileSync(new URL('./upstream-windows.ps1', import.meta.url), 'utf8');
    for (const step of ['bun-windows-x64-baseline.zip', '23f2df1f40d963e5b6104e1a565df992aab8968da5004f460617073843b8b8be',
      'rustc -Vv', 'rustup show active-toolchain', 'bun install --frozen-lockfile', 'bun test --reporter=junit',
      'check-windows-tests.ps1', 'bun run typecheck', 'bun run i18n:locales:check', 'desktop:prepare',
      'cargo fmt', "foreach ($feature in 'managed-portable', 'managed-portable-slim')",
      'cargo test --locked --manifest-path src-tauri/Cargo.toml --features $feature', 'Assert-ExactTree --after-cargo',
      'bun run portable:build --managed --slim', '--record-tree', 'package-managed.ts" $name $sha --slim',
      'test-portable.ps1" -Managed -Package "dist/$name.unpacked" -Slim', 'ZIP changed after verification']) {
      expect(script).toContain(step);
    }
    const pin = JSON.parse(readFileSync(new URL('../portable/slim-browser.json', import.meta.url), 'utf8')).firefox;
    for (const source of [script, workflow('portable.yml'), workflow('portable-package.yml'), workflow('firefox-compatibility.yml')]) {
      expect(source).toContain('aliasmode-runtime-' + pin.version + '-r3');
    }
    const portable = workflow('portable.yml');
    expect(portable).toContain('check-windows-tests.ps1 -Report');
    for (const feature of ['portable', 'managed-portable-slim']) {
      expect(portable).toContain('cargo test --manifest-path src-tauri/Cargo.toml --locked --features ' + feature + '\n');
    }
    const cargo = readFileSync(join(import.meta.dir, '../src-tauri/Cargo.toml'), 'utf8');
    const linux = cargo.split(`[target.'cfg(target_os = "linux")'.dependencies]`)[1]?.split('[')[0];
    expect(linux).toMatch(/^tar = "0\.4\.\d+"$/m);
    const slim = readFileSync(join(import.meta.dir, '../src-tauri/src/slim.rs'), 'utf8');
    const hash = /const WEBGL_DATA_SHA256: &str = "([a-f0-9]{64})"/.exec(slim)?.[1];
    expect(hash).toBeDefined();
    const smoke = readFileSync(join(import.meta.dir, 'test-portable.ps1'), 'utf8');
    expect(smoke).toContain(`'webgl_data.db' = '${hash}'`);
    expect(smoke).toContain("Open-RuntimeTestWriter $file 'Append'");
  });

  test('Firefox allocates Windows and Linux automatically, keeping the complete manual matrix', () => {
    const source = workflow('firefox-compatibility.yml');
    expect(source).toMatch(/on:\n  push:[\s\S]+\n  pull_request:[\s\S]+\n  workflow_dispatch:/);
    expect(source).toContain('  windows:\n    runs-on: windows-latest');
    expect(source).toContain('runs-on: ${{ matrix.runner }}');
    const selection = /include: >-\s+\$\{\{ fromJSON\(github.event_name == 'workflow_dispatch' &&\s*'([^']+)' \|\|\s*'([^']+)'\) \}\}/.exec(source)!;
    const manual = JSON.parse(selection[1]!);
    const automatic = JSON.parse(selection[2]!);
    expect(automatic).toEqual([manual[0]]);
    expect(manual.map((row: any) => [row.runner, row.platform, row.architecture])).toEqual([
      ['ubuntu-24.04', 'linux', 'x86_64'], ['macos-15', 'darwin', 'arm64'], ['macos-15-intel', 'darwin', 'x86_64'],
    ]);
    expect(source).not.toContain('continue-on-error');
  });

  test('import retries use an ancestor Git object and never checkout existing import content', () => {
    const source = workflow('upstream-import-pr.yml');
    expect(source).not.toContain('schedule:');
    const gates = source.match(/^    if: .+$/gm);
    const gate = "    if: vars.UPSTREAM_IMPORT_ENABLED == 'true' && vars.UPSTREAM_PR_ENABLED == 'true' && github.ref == 'refs/heads/main'";
    expect(gates).toEqual([gate, gate + " && needs.import.result == 'success' && needs.import.outputs.import_sha != ''"]);
    expect(source).toContain('persist-credentials: false');
    expect(source).toContain('contents: read');
    expect(source).toContain('--base upstream-candidate');
    expect(source).toContain('--ref main');
    expect(source).not.toContain('--base main');
    expect(source).not.toContain('pull_request_target');
    expect(source).toContain('git merge-base --is-ancestor "$base" "$GITHUB_SHA"');
    expect(source).toContain('test "$sha" = "$EXISTING_SHA"');
    expect(source).toContain('node scripts/upstream-import.mjs "$GITHUB_WORKSPACE" "$TAG" "$BASE_SHA" "$UPSTREAM_SHA"');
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
    expect(source).toContain('../checks/scripts/upstream-windows.ps1 -Mode strict');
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
    expect(source).toContain('upstream-slim-test-');
    expect(source).toContain('pull-requests: read');
    expect(source).not.toContain('contents: write');
    expect(source).not.toContain('pull_request_target');
    expect(source).not.toContain('secrets.');
  });

  test('platform suite policy rejects partial runs and distinguishes scan filters from skips', () => {
    const script = join(import.meta.dir, 'check-test-suite.mjs');
    const policy = JSON.parse(readFileSync(join(import.meta.dir, 'windows-test-exclusions.json'), 'utf8'));
    expect(policy.linuxRequired).toHaveLength(23);
    expect(policy.windowsRequired).toHaveLength(2);
    expect(policy.optIn).toHaveLength(7);
    expect(policy.commonRequired.map((item: { file: string }) => item.file)).toEqual(['ports.test.ts', 'proxy-relay.test.ts']);
    expect(policy.minimumPassed).toEqual({ windows: 2554, linux: 2575 });
    const identities = [...policy.linuxRequired, ...policy.windowsRequired, ...policy.optIn, ...policy.commonRequired]
      .map(({ file, name }: { file: string; name: string }) => `${file} | ${name}`);
    expect(new Set(identities).size).toBe(identities.length);
    const platformIdentities = [...policy.linuxRequired, ...policy.windowsRequired]
      .map(({ file, name }: { file: string; name: string }) => `${file} | ${name}`).sort();
    expect(createHash('sha256').update(platformIdentities.join('\n')).digest('hex'))
      .toBe('53013423a118148d3596c682e3cb104d31c3369e82d58abd1140183601be14e5');
    expect(readFileSync(script, 'utf8')).toContain('xfail|xpass');
    for (const file of ['launcher.test.ts', 'pending-sync.test.ts', 'store.test.ts', 'playwright-runtime.test.ts',
      'autofill-browser.test.ts', 'proxy-live.test.ts', 'ports.test.ts', 'proxy-relay.test.ts']) {
      expect(readFileSync(join(import.meta.dir, '..', file), 'utf8')).not.toMatch(/test\.skip|skipIf/);
    }
    const ci = workflow('ci.yml');
    expect(ci).toContain('--platform linux');
    expect(ci).toContain('check-windows-tests.ps1 -Report $report -Mode strict -Log $log');
    const cwd = mkdtempSync(join(tmpdir(), 'windows-suite-'));
    const report = join(cwd, 'report.xml'), log = join(cwd, 'suite.log');
    type Entry = { file: string; name: string };
    const scans: Entry[] = policy.windowsRequired;
    const full = (platform: 'windows' | 'linux'): Entry[] => {
      const required = [...policy[platform + 'Required'], ...policy.commonRequired];
      return [...required, ...Array.from({ length: policy.minimumPassed[platform] - required.length },
        (_, index) => ({ file: 'fixture.test.ts', name: 'case ' + index }))];
    };
    const env = { ...process.env, GITHUB_STEP_SUMMARY: '' };
    const run = (platform: string, mode: string, passed: Entry[], options: {
      skipped?: Entry; suffix?: string; edit?: (xml: string) => string;
    } = {}) => {
      const rows = passed.map(({ file, name }) => `<testcase file="${file}" name="${name}" assertions="1"/>`);
      const skipped = options.skipped;
      if (skipped) rows.push(`<testcase file="${skipped.file}" name="${skipped.name}"><skipped /></testcase>`);
      const xml = `<testsuites tests="${rows.length}" failures="0" errors="0" skipped="${Number(!!skipped)}"><testsuite><testsuite>${rows.join('')}</testsuite></testsuite></testsuites>`;
      writeFileSync(report, options.edit ? options.edit(xml) : xml);
      writeFileSync(log, `${passed.length} pass\n0 fail\n${options.suffix ?? ''}`);
      return spawnSync(process.execPath, [script, '--platform', platform, '--mode', mode, '--report', report, '--log', log],
        { cwd, encoding: 'utf8', windowsHide: true, env });
    };
    try {
      // Stand in for a candidate checkout with its own checker and policy.
      mkdirSync(join(cwd, 'scripts'));
      writeFileSync(join(cwd, 'scripts/check-test-suite.mjs'), 'process.exit(37)');
      writeFileSync(join(cwd, 'scripts/windows-test-exclusions.json'), '{}');
      const filtered = { file: 'launcher.test.ts', name: 'unrelated' };
      const ok = run('windows', 'scans', scans, { skipped: filtered, suffix: '1 filtered out' });
      expect(ok.status, ok.stderr).toBe(0);
      const wrapper = spawnSync(shell, ['-NoProfile', '-NonInteractive', '-File', join(import.meta.dir, 'check-windows-tests.ps1'),
        '-Report', report, '-Mode', 'scans', '-Log', log], { cwd, encoding: 'utf8', windowsHide: true, env });
      expect(wrapper.status, wrapper.stderr).toBe(0);
      expect(wrapper.stdout).toContain('Bun tests passed 2');
      expect(run('windows', 'scans', scans, { skipped: filtered }).status).not.toBe(0);
      expect(run('windows', 'scans', scans).status).toBe(0);
      expect(run('windows', 'scans', scans.slice(1)).status).not.toBe(0);
      expect(run('windows', 'scans', [...scans, filtered]).status).not.toBe(0);
      for (const mode of ['strict', 'isolated']) {
        expect(run('windows', mode, scans).status).not.toBe(0);
      }
      for (const platform of ['windows', 'linux'] as const) {
        const suite = full(platform);
        const result = run(platform, 'strict', suite);
        expect(result.status, result.stderr).toBe(0);
        expect(run(platform, 'strict', suite.slice(0, -1)).status).not.toBe(0);
        expect(run(platform, 'strict', suite.slice(1).concat(filtered)).status).not.toBe(0);
        for (const network of policy.commonRequired) {
          const missing = suite.filter(item => item !== network).concat(filtered);
          expect(run(platform, 'strict', missing).status).not.toBe(0);
          expect(run(platform, 'strict', [...suite, network]).status).not.toBe(0);
        }
      }
      const windows = full('windows');
      expect(run('windows', 'isolated', windows).status).toBe(0);
      expect(run('windows', 'isolated', windows.slice(0, -1)).status).not.toBe(0);
      expect(run('windows', 'strict', [...windows, policy.linuxRequired[0]]).status).not.toBe(0);
      expect(run('windows', 'strict', [...windows, policy.optIn[0]]).status).not.toBe(0);
      expect(run('windows', 'strict', windows, { skipped: filtered, suffix: '1 filtered out' }).status).not.toBe(0);
      for (const suffix of ['XPASS', 'xfail', '1 fail', '1 skip']) {
        expect(run('windows', 'isolated', windows, { suffix }).status).not.toBe(0);
      }
      for (const edit of [
        (xml: string) => xml.replace('assertions="1"', 'assertions="0"'),
        (xml: string) => xml.replace('assertions="1"', ''),
        (xml: string) => xml.replace(`name="${scans[1]!.name}" assertions="1"`, `name="${scans[1]!.name}" assertions="0"`),
        (xml: string) => xml.replace('/>', '><failure message="failed"/></testcase>'),
        (xml: string) => xml.replace('</testsuite>', '<error/></testsuite>'),
        (xml: string) => xml.replace('<testsuite>', '<testsuite errors="1">'),
      ]) {
        expect(run('windows', 'scans', scans, { edit }).status).not.toBe(0);
        expect(run('windows', 'strict', windows, { edit }).status).not.toBe(0);
      }
      writeFileSync(log, ['launcher.test.ts:', ...scans.map(item => '(pass) ' + item.name), '2 pass', '0 fail'].join('\n'));
      expect(spawnSync(process.execPath, [script, '--platform', 'windows', '--mode', 'strict', '--log', log],
        { cwd, encoding: 'utf8', windowsHide: true, env }).status).not.toBe(0);
    } finally { rmSync(cwd, { recursive: true, force: true }); }
  }, 60000);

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
    expect(source).toContain('changed.filter(githubPath)');
    expect(source).toContain('stagedPaths.some(githubPath)');
    expect(source).not.toContain("writeFileSync(join(root");
    expect(source).not.toContain("'switch'");
  });
});
