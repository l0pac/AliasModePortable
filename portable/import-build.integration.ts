/** Pass the name of a fresh keyless managed debug build. Never run from dist. */
import { expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { basename, join } from "node:path";
import { assertNoInstallerMarkers, sha256Hex } from "./update/contract.ts";
import { journal } from "./managed-contract.ts";
import { ProfileStore } from "../store.ts";
import { ALIASMODE_VERSION } from "../version.ts";
import { checkDatabase, legacy } from "./import-source.ts";
import { source } from "./recovery/sidecar.ts";
import { discard, treeHash } from "./update/tree.ts";
import { openSource, windowsHostFs as fs } from "./update/windows.ts";

test("root CLI selects only the named beta.80, probes the copy and preserves both originals", () => {
  const name = process.env.ALIASMODE_IMPORT_BUILD;
  if (!name || !/^[a-z0-9][a-z0-9_-]*$/i.test(name)) throw new Error("Specify ALIASMODE_IMPORT_BUILD under dist");
  const dir = mkdtempSync(join(import.meta.dir, "../target/managed-import-"));
  const root = join(dir, "Копия"), old = join(dir, "portable 80"), current = join(dir, "Local 81");
  const build = fs.physicalPath(join(import.meta.dir, "../dist", name), true);
  const read = (file: string) => readFileSync(file, "utf8");
  const pointer = (base = root) => join(base, JSON.parse(read(join(base, "current.json"))).pair);
  expect(readdirSync(join(pointer(build), "data"))).toEqual([]);
  const env = { ...process.env, APPDATA: join(dir, "roaming"), LOCALAPPDATA: join(dir, "local"),
    TEMP: join(dir, "temp"), TMP: join(dir, "temp"), TMPDIR: join(dir, "temp") };
  for (const folder of [env.APPDATA, env.LOCALAPPDATA, env.TEMP]) mkdirSync(folder);
  cpSync(build, root, { recursive: true, errorOnExist: true });
  const clean = pointer();
  const secret = "synthetic-import-key-do-not-print";
  const helper = "AliasModeUpdate.exe";
  const status = () => JSON.parse(run(["status"], 0, helper));
  for (const name of ["import.block.tmp", "current.json.tmp", "update.block.tmp"]) {
    const path = join(root, name);
    writeFileSync(path, "{");
    expect(status()).toMatchObject({ recoveryRequired: true, importPending: name === "import.block.tmp", phase: "temporary" });
    expect(read(path)).toBe("{");
    expect(JSON.parse(run(["recover"], 0, helper)).result).toBe("idle");
    expect(existsSync(path)).toBe(false);
    expect(pointer()).toBe(clean);
  }
  assertNoInstallerMarkers(readFileSync(join(clean, "app", "aliasmode-sidecar.exe")), "managed sidecar");
  const oldApp = source(80);
  cpSync(join(oldApp, "app"), join(old, "app"), { recursive: true, errorOnExist: true });
  cpSync(join(oldApp, "aliasmode-portable.json"), join(old, "aliasmode-portable.json"));
  function run(args: string[], expected = 0, exe = "aliasmode-cli.exe", base = root) {
    const proc = Bun.spawnSync([join(base, exe), ...args], { cwd: base, env, windowsHide: true,
      stdin: "ignore", stdout: "pipe", stderr: "pipe" });
    const text = proc.stdout.toString() + proc.stderr.toString();
    expect(text.includes(secret)).toBe(false);
    console.log(exe, args[0], proc.pid, proc.exitCode);
    if (proc.exitCode !== expected) console.log(text.slice(0, 360));
    expect(proc.exitCode).toBe(expected);
    return text;
  }
  run(["list"], 0, "app/aliasmode-sidecar.exe", old);
  const from = join(old, "data");
  mkdirSync(current);
  new ProfileStore(join(current, "profiles.sqlite")).close();
  for (const [data, id] of [[current, "unselected"], [from, "chosen"]] as const) {
    mkdirSync(join(data, "profiles", id), { recursive: true });
    writeFileSync(join(data, "profiles", id, "first_party_sets.db-journal"), "");
    writeFileSync(join(data, "config.json"), '{"version":1,"mode":"local"}');
    const db = new Database(join(data, "profiles.sqlite"));
    db.query("INSERT INTO profiles(id,fingerprint_seed) VALUES(?,1)").run(id);
    db.close();
  }
  const key = join(from, "local-api-key.json");
  writeFileSync(key, secret);
  const before = [treeHash(from), treeHash(current)];
  const chosen = ["--from", from, "--version", legacy];
  const other = ["--from", current, "--version", ALIASMODE_VERSION];
  const cmd = "portable-import";
  const list = JSON.parse(run([cmd, "--preview", ...chosen, ...other]));
  expect(list[0]).toMatchObject({ from, version: legacy, localApiKey: true });
  expect(list[0].reason).toContain("--skip-local-api-key");
  expect(list[1]).toMatchObject({ from: current, localApiKey: false, reason: null });
  expect(list[1].bytes).toBeGreaterThan(0);
  expect(list[1].modified).toBeTruthy();
  run([cmd, ...chosen], 1);
  expect(read(join(root, "import-result.json")).includes(secret)).toBe(false);
  expect(pointer()).toBe(clean);
  expect(readdirSync(join(clean, "data"))).toEqual([]);
  const release = openSource(key);
  try { run([cmd, ...chosen, "--skip-local-api-key"]); } finally { release(); }
  const data = join(pointer(), "data");
  expect(pointer()).not.toBe(clean);
  expect(checkDatabase(data, ALIASMODE_VERSION)).toEqual(["chosen"]);
  expect(read(join(data, "profiles", "chosen", "first_party_sets.db-journal"))).toBe("");
  expect(existsSync(join(data, "local-api-key.json"))).toBe(false);
  expect(read(join(data, "import-manifest.json")).includes(secret)).toBe(false);
  expect([treeHash(from), treeHash(current)]).toEqual(before);
  // Recreate a committed crash before journal reconciliation. No test hooks
  // or alternate admission paths in the keyless helper.
  const previous = basename(clean);
  const archive = join(root, "archive-" + previous);
  const payload = JSON.stringify({ schema: 1, old: previous, next: basename(pointer()),
    source: treeHash(archive), floor: null, previous: null, workspace: "1", destination: treeHash(pointer()) });
  fs.atomicWrite(join(root, "import.block"), JSON.stringify({ payload, checksum: sha256Hex(payload) }));
  fs.atomicWrite(join(root, "journal.json"), journal(previous));
  fs.publishDirectory(archive, clean);
  expect(status()).toMatchObject({ importPending: true, kind: "import", phase: "committed" });
  expect(run(["list"])).toContain("chosen");
  expect(existsSync(join(root, "import.block"))).toBe(false);
  expect(read(join(root, "journal.json"))).toBe(journal(basename(pointer())));
  run([cmd, ...other], 1);
  run(["recover"], 0, "AliasModeUpdate.exe");
  expect(status()).toMatchObject({ recoveryRequired: false, importPending: false, trustedKeyIds: [] });
  for (const args of [["check"], ["apply"], ["rollback", "--confirm"], ["check-revocations"]]) {
    expect(run(args, 1, helper)).toContain("UNTRUSTED_BUILD");
  }
  for (const path of [env.APPDATA, env.LOCALAPPDATA]) expect(readdirSync(path)).toEqual([]);
  discard(dir);
}, 600_000);
