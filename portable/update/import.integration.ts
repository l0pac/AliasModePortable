/** Stop the in-process writer at durable boundaries, restore the real I/O
 * methods, then run recovery twice. No production fault flags or PID kills. */
import { afterEach, expect, spyOn, test } from "bun:test";
import * as windows from "./windows.ts";
import { Database } from "bun:sqlite";
import { baseline, legacy, importSchemaDescriptor, importSchemaFile } from "../import-schema.ts";
import { basename, join } from "node:path";
import { closeSync, existsSync, mkdirSync, mkdtempSync, openSync, readFileSync, readdirSync,
  renameSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import { ProfileStore } from "../../store.ts";
import { ALIASMODE_VERSION } from "../../version.ts";
import { journal, launchContext, pendingWrites, pointer, select } from "../managed-contract.ts";
import { managedImport, recoverImport } from "./import-transaction.ts";
import { buildSyntheticCleanManagedRoot, markBootstrap } from "./test-fixtures.ts";
import { discard, treeHash } from "./tree.ts";
import { windowsHostFs as fs } from "./windows.ts";

const roots: string[] = [];
const context = ["ALIASMODE_PORTABLE_RUN", "ALIASMODE_PORTABLE_APP", "ALIASMODE_PORTABLE_DATA"];
const saved = context.map(name => process.env[name]);
afterEach(() => {
  context.forEach((name, i) => { if (saved[i] === undefined) delete process.env[name]; else process.env[name] = saved[i]; });
  for (const dir of roots.splice(0)) discard(dir);
});

function fixture() {
  mkdirSync(join(import.meta.dir, "../../target"), { recursive: true });
  const parent = mkdtempSync(join(import.meta.dir, "../../target/import-"));
  roots.push(parent);
  const { root, appDir: app, activeKey: old, dataDir: data } = buildSyntheticCleanManagedRoot(parent, ALIASMODE_VERSION);
  writeFileSync(join(app, importSchemaFile), importSchemaDescriptor());
  markBootstrap(join(app, "fork-release.json"));
  const file = (name: string) => join(root, name);
  const read = (name: string) => readFileSync(file(name), "utf8");
  const check = () => select(root, app, (path, dir = false) => fs.plain(path, dir));
  writeFileSync(file("AliasModeUpdate.exe"), "helper");
  for (const name of context) delete process.env[name];
  launchContext(check(), true);
  const from = join(parent, "source");
  mkdirSync(join(from, "profiles"), { recursive: true });
  new ProfileStore(join(from, "profiles.sqlite")).close();
  writeFileSync(join(from, "config.json"), '{"version":1,"mode":"local"}');
  const args = ["--from", from, "--version", ALIASMODE_VERSION];
  const scan = () => ({ records: [], incomplete: false });
  const run = () => managedImport(root, args, scan, undefined);
  const recover = () => recoverImport(root, undefined);
  function cut(boundary: string) {
    const { atomicWrite, publishDirectory, readSmallFile } = fs;
    let interrupted = false, records = 0;
    function reach(phase: string) {
      if (phase !== boundary) return;
      interrupted = true;
      throw new Error("interrupted");
    }
    fs.atomicWrite = (path, bytes) => {
      atomicWrite(path, bytes);
      if (path === file("import.block")) reach("record" + ++records);
      if (path === file(basename(path))) reach(basename(path));
      if (basename(path) === "import-manifest.json") reach("manifest");
    };
    fs.publishDirectory = (from, to) => {
      publishDirectory.call(fs, from, to);
      reach(to.includes("archive-") ? "archive" : "publish");
    };
    fs.readSmallFile = (path, limit) => {
      if (interrupted) throw new Error("offline");
      return readSmallFile(path, limit);
    };
    try { expect(run).toThrow(); }
    finally { Object.assign(fs, { atomicWrite, publishDirectory, readSmallFile }); }
    expect(interrupted).toBe(true);
    expect(check).toThrow();
  }
  return { root, from, old, file, read, data, check, run, cut, recover, args };
}

for (const boundary of ["record1", "record2", "manifest", "record3", "publish", "current.json", "journal.json", "archive", "import-result.json"]) {
  test("interruption after " + boundary, () => {
    const f = fixture();
    const before = treeHash(f.from);
    f.cut(boundary);
    const committed = f.read("current.json") !== pointer(f.old);
    expect(committed).toBe(["current.json", "journal.json", "archive", "import-result.json"].includes(boundary));
    expect(f.recover()).toBe(committed ? "committed" : "restored");
    expect(f.recover()).toBe("idle");
    const keys = readdirSync(f.file("sets"));
    expect(keys.length).toBe(1);
    expect(f.read("journal.json")).toBe(journal(keys[0]!));
    expect(f.read("current.json")).toBe(pointer(keys[0]!));
    expect(existsSync(f.file("update-work"))).toBe(false);
    if (committed) expect(existsSync(f.file("sets/" + keys[0] + "/data/profiles.sqlite"))).toBe(true);
    else expect(readdirSync(f.check().data)).toEqual([]);
    expect(treeHash(f.from)).toBe(before);
  }, 30000);
}

test.each(["access.lock", "session.lock", "gate.lock", "feed.lock"])("busy %s prevents import and recovery", name => {
  const f = fixture();
  if (name === "feed.lock") writeFileSync(f.file(name), "");
  for (const action of [f.run, f.recover]) {
    const held = openSync(f.file(name), "r");
    try { expect(action).toThrow(); } finally { closeSync(held); }
  }
  expect(readdirSync(f.data)).toEqual([]);
});

test("reject insufficient space, unrelated work, injected updates and existing profiles", () => {
  const f = fixture();
  const free = fs.availableBytes;
  fs.availableBytes = () => 0;
  try { expect(f.run).toThrow("Insufficient"); } finally { fs.availableBytes = free; }
  for (const path of ["data", "app", "update-work", "update.block", "update.block.tmp", "current.json.tmp", "sets/foreign", "sets/" + f.old + "/data/other"]) {
    writeFileSync(f.file(path), "foreign");
    expect(f.run).toThrow();
    expect(f.read(path)).toBe("foreign");
    unlinkSync(f.file(path));
  }
  expect(f.check().data).toBe(f.data);
});

test.each(["substitute", "injected", "junction", "journal", "foreign", "modified", "mixed"])("recovery fails closed on %s", kind => {
  const f = fixture();
  f.cut("publish");
  const key = readdirSync(f.file("sets")).find(name => name !== f.old)!;
  const dir = f.file("update-work");
  if (kind === "substitute") {
    renameSync(dir, f.file("original"));
    mkdirSync(dir);
    writeFileSync(join(dir, "foreign"), "foreign");
  }
  if (kind === "junction") symlinkSync(f.from, join(dir, "link"), "junction");
  if (kind === "injected") writeFileSync(join(dir, "foreign"), "foreign");
  if (kind === "journal") writeFileSync(f.file("import.block"), "{}");
  if (kind === "mixed") writeFileSync(f.file("update.block"), "{}");
  if (kind === "foreign") mkdirSync(f.file("sets/foreign"));
  if (kind === "modified") writeFileSync(f.file("sets/" + key + "/data/foreign"), "foreign");
  try {
    expect(f.recover).toThrow();
    expect(f.read("current.json")).toBe(pointer(f.old));
    expect(existsSync(dir)).toBe(true);
    expect(existsSync(f.file("sets/" + key))).toBe(true);
  } finally { if (kind === "junction") unlinkSync(join(dir, "link")); }
});

test("a late source mutation restores the old pair and discards only staged data", () => {
  const f = fixture();
  const { publishDirectory } = fs;
  const path = join(f.from, "config.json");
  fs.publishDirectory = (from, to) => {
    publishDirectory.call(fs, from, to);
    if (to.startsWith(f.file("sets"))) writeFileSync(path, '{"version":1,"mode":"other"}');
  };
  try { expect(f.run).toThrow("changed"); } finally { fs.publishDirectory = publishDirectory; }
  expect(f.check().data).toBe(f.data);
  expect(readdirSync(f.data)).toEqual([]);
  expect(readdirSync(f.file("sets"))).toEqual([f.old]);
  expect(existsSync(f.file("update-work"))).toBe(false);
  expect(readFileSync(path, "utf8")).toContain("other");
});

test("torn first write never authorizes cleaning a workspace", () => {
  const f = fixture();
  writeFileSync(f.file("import.block.tmp"), "{");
  expect(f.recover()).toBe("idle");
  writeFileSync(f.file("import.block.tmp"), "{");
  mkdirSync(f.file("update-work"));
  expect(f.recover).toThrow();
  expect(existsSync(f.file("update-work"))).toBe(true);
});

test("a missing or stale destination descriptor blocks import before staging", () => {
  const f = fixture();
  const descriptor = join(f.check().app, importSchemaFile);
  unlinkSync(descriptor);
  expect(f.run).toThrow("destination profile schema");
  writeFileSync(descriptor, '{"schema":1,"profiles":"9dba5353c3b354d8c0b9a1cdc18cf27dce74334be3d3399b21154cde3e282eeb"}');
  expect(f.run).toThrow("destination profile schema");
  expect(existsSync(f.file("import.block"))).toBe(false);
  expect(readdirSync(f.data)).toEqual([]);
});

function legacyFixture(version = legacy) {
  const f = fixture();
  const db = new Database(join(f.from, "profiles.sqlite"));
  db.exec("DROP TABLE proxy_exits; DROP TABLE proxy_links; ALTER TABLE profiles DROP COLUMN ip_check_proxy");
  if (version === legacy) db.exec("ALTER TABLE profiles DROP COLUMN notes; ALTER TABLE profiles DROP COLUMN cloud_version");
  db.close();
  f.args[3] = version;
  return f;
}

test.each([legacy, baseline])("a still-stopping %s migration preserves the workspace and reason", version => {
  const f = legacyFixture(version);
  const before = treeHash(f.from);
  const probe = spyOn(windows, "runProbe").mockImplementation(() => {
    throw new windows.ProbeStillStopping("CANDIDATE_TIMEOUT", "still stopping");
  });
  try { expect(f.run).toThrow("still stopping"); } finally { probe.mockRestore(); }
  expect(existsSync(f.file("update-work/aliasmode-cli.exe"))).toBe(true);
  expect(f.read("current.json")).toBe(pointer(f.old));
  expect(f.recover()).toBe("restored");
  expect(f.recover()).toBe("idle");
  expect(treeHash(f.from)).toBe(before);
  expect(JSON.parse(f.read("import-result.json")).reason).toBe("CANDIDATE_TIMEOUT");
});

test.each(["transient", "persistent"])("migration refusal survives %s workspace access denial", kind => {
  const f = legacyFixture();
  // CreateProcessW refuses this non-executable. No test hooks in the helper.
  writeFileSync(f.file("aliasmode-cli.exe"), "invalid image");
  const { atomicWrite, plain } = fs;
  let failed = false, checks = 0;
  fs.atomicWrite = (path, bytes) => {
    atomicWrite(path, bytes);
    if (path === f.file("import.block") && String(bytes).includes("CANDIDATE_FAILED")) failed = true;
  };
  fs.plain = (path, dir) => {
    if (failed && path === f.file("update-work") && (++checks === 1 || kind === "persistent")) {
      throw Object.assign(new Error("locked"), { code: "EACCES" });
    }
    return plain(path, dir);
  };
  try { expect(f.run).toThrow(expect.objectContaining({ code: "CANDIDATE_FAILED" })); }
  finally { Object.assign(fs, { atomicWrite, plain }); }
  expect(checks).toBeGreaterThan(1);
  expect(existsSync(f.file("update-work"))).toBe(kind === "persistent");
  expect(f.recover()).toBe(kind === "persistent" ? "restored" : "idle");
  expect(JSON.parse(f.read("import-result.json"))).toMatchObject({ outcome: "restored", reason: "CANDIDATE_FAILED" });
  expect(f.check().data).toBe(f.data);
}, 15000);

test("keyless idle cleanup never promotes temporary bytes or processes an update", () => {
  const f = fixture();
  for (const name of pendingWrites) writeFileSync(f.file(name), pointer("f".repeat(32)));
  const held = openSync(f.file("revocation-state.json.tmp"), "r");
  try { expect(f.recover).toThrow(); } finally { closeSync(held); }
  for (const name of ["update.block", "import.block.tmp", "revocation-state.json"]) {
    writeFileSync(f.file(name), "{}");
    expect(f.recover).toThrow();
    expect(f.read(name)).toBe("{}");
    unlinkSync(f.file(name));
  }
  for (const name of pendingWrites) expect(existsSync(f.file(name))).toBe(true);
  expect(f.recover()).toBe("idle");
  for (const name of pendingWrites) expect(existsSync(f.file(name))).toBe(false);
  expect(f.read("current.json")).toBe(pointer(f.old));
  expect(f.read("journal.json")).toBe(journal(f.old));
  expect(existsSync(f.file("revocation-state.json"))).toBe(false);
});

test("recover a partial pointer but preserve unrelated temp bytes", () => {
  const f = fixture();
  f.cut("publish");
  writeFileSync(f.file("current.json.tmp"), "unrelated");
  expect(f.recover).toThrow();
  expect(f.read("current.json.tmp")).toBe("unrelated");
  writeFileSync(f.file("current.json.tmp"), '{"pair":');
  expect(f.recover()).toBe("restored");
  expect(f.check().data).toBe(f.data);
});
