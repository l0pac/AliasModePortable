/** Produce one directly extractable Windows x64 test ZIP. Never run its contents here. */
import { constants, copyFileSync, mkdtempSync, readdirSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { marker } from "../portable/layout.ts";
import { select } from "../portable/managed-contract.ts";
import {
  inspectPeFileOnDisk, parseForkReleaseIdentity, REQUIRED_APP_FILES, REQUIRED_NATIVE_BINARIES,
  validateRelativeAppPath,
} from "../portable/update/contract.ts";
import { bootstrapOrigin, originFile } from "../portable/update/origin.ts";
import { inventory, treeHash } from "../portable/update/tree.ts";
import { hashFileOnDisk } from "../portable/update/verify.ts";
import { windowsHostFs as host } from "../portable/update/windows.ts";
import { checkNotices } from "./portable-notices.ts";

function exact(dir: string, names: string[]) {
  host.plain(dir, true);
  if (JSON.stringify(readdirSync(dir).sort()) !== JSON.stringify(names.sort())) {
    throw new Error("Missing or unexpected portable components in " + dir);
  }
}

const launchers = ["AliasModePortable.exe", "AliasModeUpdate.exe", "aliasmode-cli.exe", "aliasmode-mcp.exe"];
const locks = ["access.lock", "gate.lock", "session.lock"];

export function checkPackage(root: string, sha: string, slim = false) {
  host.physicalPath(root, true);
  exact(root, [...launchers, ...(slim ? ["slim"] : []), ...locks, marker, "current.json", "journal.json", "sets", "LICENSE", "NOTICE", "firefox-data", "web"]);
  exact(join(root, "firefox-data"), ["LICENSE"]);
  exact(join(root, "web"), ["fonts"]);
  exact(join(root, "web/fonts"), ["Inter-LICENSE.txt"]);
  for (const file of ["LICENSE", "NOTICE", "firefox-data/LICENSE", "web/fonts/Inter-LICENSE.txt"]) {
    if (!host.plain(join(root, file), false)) throw new Error("Empty " + file);
  }
  for (const lock of locks) if (host.plain(join(root, lock), false)) throw new Error("Dirty " + lock);
  const sets = join(root, "sets");
  host.plain(sets, true);
  const [key] = readdirSync(sets);
  if (!key || !/^[0-9a-f]{32}$/.test(key)) throw new Error("Missing managed set");
  exact(sets, [key]);
  const { app, data, pair } = select(root, join(sets, key, "app"), (path, dir = false) => host.plain(path, dir), slim);
  exact(pair, ["app", "data", originFile]);
  exact(data, []);
  exact(app, ["aliasmode.exe", "aliasmode-mcp.exe", "aliasmode-sidecar.exe", "fork-release.json", "playwright", ...(slim ? [] : ["firefox"])]);
  // Playwright ships protocol drivers named chromium/firefox; reject engine payloads,
  // not those source files. The exact app root above also forbids engine directories.
  const entries = inventory(app);
  if (slim && entries.some(entry => /(?:^|\/)(?:chrome|firefox)\.exe$|(?:^|\/)(?:xul\.dll|omni\.ja|chrome_elf\.dll)$/i.test(entry.path))) {
    throw new Error("Slim package contains a browser engine");
  }
  if (slim) {
    const assets = ["AliasModeUpdate.js", "fingerprint-network-definition.zip",
      "input-network-definition.zip", "header-network-definition.zip", "webgl_data.db"];
    exact(join(root, "slim"), assets);
    if (assets.some(file => !host.plain(join(root, "slim", file), false)) ||
        !host.plain(join(app, "playwright/agent/sidecar.js"), false) ||
        host.exists(join(app, "playwright/node")) ||
        entries.some(entry => /(?:^|\/)\.bin(?:\/|$)|\.bunx$|^playwright\/.*\.exe$/i.test(entry.path))) {
      throw new Error("Unexpected Slim runtime layout");
    }
    // A Bun standalone image alone exceeds this limit. Only the small
    // Cargo-built helpers and their separate JS bundles are allowed here.
    for (const helper of [join(root, "AliasModeUpdate.exe"), join(app, "aliasmode-sidecar.exe")]) {
      if (host.plain(helper, false) >= 32 * 1024 * 1024) throw new Error("Oversized Slim helper");
    }
  }
  const release = host.readSmallFile(join(app, "fork-release.json"), 4096);
  const identity = parseForkReleaseIdentity(release);
  if (identity.channel !== "test-local" || identity.gitRevision !== sha ||
      host.readSmallFile(join(pair, originFile), 1024).toString() !== bootstrapOrigin(release)) {
    throw new Error("Expected fresh test-local package at " + sha);
  }
  for (const entry of entries) {
    if (!entry.dir) validateRelativeAppPath(entry.path);
  }
  checkNotices(app, slim);
  for (const file of [
    "playwright/synchronizer-worker.mjs",
    ...REQUIRED_APP_FILES.filter(file => !slim || (!file.startsWith("firefox/") && file !== "playwright/node/node.exe")),
    ...(slim ? [] : ["firefox/xul.dll", "firefox/omni.ja", "firefox/browser/omni.ja"]),
    ...["import-schema.json", "script-runner.mjs", "script-runner.py", "playwright-proxy.mjs",
      "playwright-runner.mjs", "runtime-client.mjs"].map(name => "playwright/agent/" + name),
    ...["playwright", "playwright-core", "ws", "@modelcontextprotocol/sdk", "@playwright/mcp"]
      .map(name => "playwright/node_modules/" + name + "/package.json"),
  ]) {
    if (!host.plain(join(app, file), false)) throw new Error("Empty " + file);
  }
  for (const file of launchers) {
    const path = join(root, file);
    host.plain(path, false);
    inspectPeFileOnDisk(path, { isDll: false, subsystem: file === "AliasModePortable.exe" ? 2 : 3 });
  }
  for (const [file, requirement] of REQUIRED_NATIVE_BINARIES) {
    if (slim && (file.startsWith("firefox/") || file === "playwright/node/node.exe")) continue;
    inspectPeFileOnDisk(join(app, file), requirement, identity.appVersion);
  }
}

export function packageManaged(name: string, sha: string, slim = false) {
  if (!/^[a-z0-9][a-z0-9_-]*$/i.test(name) || !/^[0-9a-f]{40}$/.test(sha)) {
    throw new Error("Usage: bun scripts/package-managed.ts <dist-directory-name> <full-commit-sha>");
  }
  const root = resolve("dist", name);
  const zip = root + ".zip";
  if ([zip, zip + ".sha256", root + ".unpacked"].some(path => host.exists(path))) {
    throw new Error("Use a new output name");
  }
  checkPackage(root, sha, slim);
  const expected = host.readSmallFile(root + ".tree-sha256", 64).toString();
  if (treeHash(root) !== expected) throw new Error("Package changed since assembly");
  const scratch = mkdtempSync(resolve("dist", ".zip-"));
  const archive = join(scratch, "package.zip");
  const extracted = join(scratch, "unpacked");
  try {
    // ZipFile preserves empty directories including sets/<id>/data and hidden files.
    const run = Bun.spawnSync(["pwsh", "-NoProfile", "-NonInteractive", "-Command", [
      "$ErrorActionPreference = 'Stop'",
      "[IO.Compression.ZipFile]::CreateFromDirectory($env:SOURCE_DIR, $env:ZIP_FILE, 'Fastest', $false)",
      "[IO.Compression.ZipFile]::ExtractToDirectory($env:ZIP_FILE, $env:EXTRACT_DIR)",
    ].join("\n")], {
      env: { ...process.env, SOURCE_DIR: root, ZIP_FILE: archive, EXTRACT_DIR: extracted },
      stdout: "inherit", stderr: "inherit",
    });
    if (run.exitCode !== 0) throw new Error("ZIP round trip failed");
    checkPackage(extracted, sha, slim);
    if (treeHash(extracted) !== expected) throw new Error("Extracted tree differs from build");
    host.publishDirectory(extracted, root + ".unpacked");
    copyFileSync(archive, zip, constants.COPYFILE_EXCL);
    const digest = hashFileOnDisk(zip);
    if (digest !== hashFileOnDisk(archive)) throw new Error("Saved ZIP differs from verified archive");
    const line = digest + "  " + name + ".zip\n";
    writeFileSync(zip + ".sha256", line, { flag: "wx" });
    console.log("Verified " + sha + "\n" + line);
  } finally { host.removeStagingTree(scratch); }
}

if (import.meta.main) packageManaged(process.argv[2] ?? "", process.argv[3] ?? "", process.argv.includes("--slim"));
