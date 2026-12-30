// Windows x64, isolated synthetic PE files. No executable from the fixture runs.
import { expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { buildSyntheticCleanManagedRoot, markBootstrap, syntheticPeX64, TEST_CHANNEL, TEST_GIT_SHA } from "../portable/update/test-fixtures.ts";
import { treeHash } from "../portable/update/tree.ts";
import { checkPackage } from "./package-managed.ts";
import { checkNoticeInputs, writeNotices } from "./portable-notices.ts";

test("reject placeholders and dirty sets, preserve the complete clean tree across ZIP extraction", () => {
  const lockLine = readFileSync(resolve("bun.lock"), "utf8")
    .split("\n")
    .find(line => line.includes('"camoufox-js": ["camoufox-js@0.12.0"'));
  expect(lockLine).toBeDefined();
  const integrity = lockLine!.match(/"(sha512-[^"]+)"\s*\]/)?.[1];
  expect(integrity).toBeDefined();
  const lockedArchiveSha = Buffer.from(integrity!.slice("sha512-".length), "base64").toString("hex");
  expect(readFileSync(resolve("src-tauri/src/slim.rs"), "utf8"))
    .toContain(`const CAMOUFOX_ARCHIVE_SHA512: &str = "${lockedArchiveSha}";`);

  const testParent = resolve("dist");
  mkdirSync(testParent, { recursive: true });
  const cwd = realpathSync.native(mkdtempSync(join(testParent, "pm-")));
  try {
    const dist = join(cwd, "dist");
    mkdirSync(dist);
    writeFileSync(join(dist, "only.txt"), "not a package");
    expect(() => checkPackage(dist, TEST_GIT_SHA)).toThrow("Missing or unexpected");
    const { root, appDir, dataDir } = buildSyntheticCleanManagedRoot(dist);
    const release = join(appDir, "fork-release.json");
    writeFileSync(release, readFileSync(release, "utf8").replace(TEST_CHANNEL, "test-local"));
    markBootstrap(release);
    const updater = join(root, "AliasModeUpdate.exe");
    writeFileSync(updater, syntheticPeX64({}));
    for (const path of [
      join(appDir, "playwright/synchronizer-worker.mjs"),
      join(root, "firefox-data/LICENSE"), join(root, "web/fonts/Inter-LICENSE.txt"),
      ...["firefox/xul.dll", "firefox/omni.ja", "firefox/browser/omni.ja"].map(f => join(appDir, f)),
      ...["import-schema.json", "script-runner.mjs", "script-runner.py", "playwright-proxy.mjs",
        "playwright-runner.mjs", "runtime-client.mjs"].map(f => join(appDir, "playwright/agent", f)),
      ...["playwright", "playwright-core", "ws", "@modelcontextprotocol/sdk", "@playwright/mcp"]
        .map(f => join(appDir, "playwright/node_modules", f, "package.json")),
    ]) {
      mkdirSync(dirname(path), { recursive: true });
      writeFileSync(path, "{}");
    }
    const check = () => checkPackage(root, TEST_GIT_SHA);
    expect(check).toThrow();
    expect(() => checkNoticeInputs(appDir)).toThrow("Bun or Node");
    const bytes = Buffer.from("Synthetic license");
    const key = createHash("sha256").update(bytes).digest("hex");
    writeNotices(appDir, {
      components: ["cargo-windows", "npm-build", "npm-staged", "firefox"].map(scope => ({
        scope, name: "fixture", version: "1", license: "fixture", source: "fixture", notices: { LICENSE: key },
      })),
      texts: new Map([[key, bytes]]),
    });
    check();
    expect(() => checkPackage(root, TEST_GIT_SHA, true)).toThrow("Missing or unexpected");
    for (const name of ["node-22.23.2-LICENSE.txt", "firefox-LICENSE.txt", "bun-LICENSE.md.txt",
      "webkit-JavaScriptCore-COPYING.LIB.txt", "texts/" + key + ".txt"]) {
      const file = join(appDir, "playwright/licenses", name);
      const before = readFileSync(file);
      writeFileSync(file, "tampered");
      expect(check).toThrow();
      writeFileSync(file, before);
    }
    expect(() => checkPackage(root, "0".repeat(40))).toThrow("test-local");
    for (const path of [join(dataDir, ".hidden"), join(root, "sets", "b".repeat(32)), join(root, "data")]) {
      mkdirSync(path);
      expect(check).toThrow();
      rmSync(path, { recursive: true });
    }
    for (const path of [updater, join(root, "aliasmode-portable.json"), join(appDir, "aliasmode-sidecar.exe")]) {
      const bytes = readFileSync(path);
      unlinkSync(path);
      expect(check).toThrow();
      writeFileSync(path, "placeholder");
      expect(check).toThrow();
      writeFileSync(path, bytes);
    }
    const digest = treeHash(root);
    writeFileSync(root + ".tree-sha256", digest);
    const pack = () => Bun.spawnSync([process.execPath, join(import.meta.dir, "package-managed.ts"),
      "managed-root", TEST_GIT_SHA], { cwd });
    const extra = join(appDir, "firefox", "extra.txt");
    writeFileSync(extra, "injected");
    expect(pack().stderr.toString()).toContain("Package changed since assembly");
    unlinkSync(extra);
    const result = pack();
    expect(result.exitCode, result.stderr.toString()).toBe(0);
    expect(treeHash(root + ".unpacked")).toBe(digest);
    mkdirSync(join(root, "slim"));
    for (const name of ["AliasModeUpdate.js", "fingerprint-network-definition.zip",
      "input-network-definition.zip", "header-network-definition.zip"]) {
      writeFileSync(join(root, "slim", name), "fixture");
    }
    writeFileSync(join(appDir, "playwright/agent/sidecar.js"), "fixture");
    rmSync(join(appDir, "firefox"), { recursive: true });
    const checkSlim = () => checkPackage(root, TEST_GIT_SHA, true);
    expect(checkSlim).toThrow("Unexpected Slim runtime layout");
    rmSync(join(appDir, "playwright/node"), { recursive: true });
    checkSlim();
    const externalAsset = join(root, "slim/webgl_data.db");
    writeFileSync(externalAsset, "fixture");
    expect(checkSlim).toThrow("Missing or unexpected");
    unlinkSync(externalAsset);
    const sync = join(appDir, "playwright/synchronizer-worker.mjs");
    const worker = readFileSync(sync);
    unlinkSync(sync);
    expect(checkSlim).toThrow();
    writeFileSync(sync, worker);
    for (const name of ["bun.exe", "Node.exe", "firefox.exe", "playwright-core.exe", "playwright-core.bunx"]) {
      const file = join(appDir, "playwright/agent", name);
      writeFileSync(file, syntheticPeX64({}));
      expect(checkSlim).toThrow();
      unlinkSync(file);
    }
    expect(check).toThrow();
    expect(pack().stderr.toString()).toContain("Use a new output name");
  } finally { rmSync(cwd, { recursive: true, force: true }); }
}, 30000);
