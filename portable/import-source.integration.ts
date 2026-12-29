import { afterEach, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { linkSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { baseline } from "./import-schema.ts";
import { ProfileStore } from "../store.ts";
import { ALIASMODE_VERSION as current } from "../version.ts";
import { checkDatabase, legacy, parseImport, withSource } from "./import-source.ts";
import { treeHash } from "./update/tree.ts";
import { openSource } from "./update/windows.ts";

const roots: string[] = [];
afterEach(() => {
  for (const dir of roots.splice(0)) rmSync(dir, { recursive: true, force: true });
});

const stopped = () => ({ records: [], incomplete: false });
function fixture(old = false) {
  mkdirSync(join(import.meta.dir, "../target"), { recursive: true });
  const dir = mkdtempSync(join(import.meta.dir, "../target/source-"));
  roots.push(dir);
  const root = join(dir, "root"), from = join(dir, "данные"), stage = join(dir, "stage");
  mkdirSync(root);
  mkdirSync(stage);
  writeFileSync(join(root, "aliasmode-cli.exe"), "");
  mkdirSync(join(from, "profiles", "example"), { recursive: true });
  const file = join(from, "profiles", "example", "test");
  const db = join(from, "profiles.sqlite");
  writeFileSync(file, "test");
  writeFileSync(join(from, "config.json"), '{"version":1,"mode":"local"}');
  new ProfileStore(db).close();
  function sql(statement: string) {
    const d = new Database(db);
    try { d.exec(statement); } finally { d.close(); }
  }
  sql("INSERT INTO profiles(id,fingerprint_seed) VALUES('example',1)");
  if (old) sql("DROP TABLE proxy_exits; DROP TABLE proxy_links; ALTER TABLE profiles DROP COLUMN ip_check_proxy; ALTER TABLE profiles DROP COLUMN notes; ALTER TABLE profiles DROP COLUMN cloud_version");
  const candidate = { from, version: old ? legacy : current };
  const run = (skip = false) => withSource(root, candidate, skip, stopped, source => {
    source.copy(stage);
    source.verify();
  });
  return { dir, root, from, db, sql, file, stage, candidate, run };
}

test("historical import layouts retain their exact schema digests", () => {
  const digest = (schema: "beta80" | "beta81") =>
    createHash("sha256").update(ProfileStore.referenceSchema(schema)).digest("hex");
  expect(digest("beta80")).toBe("33bc8c461767a1180520268abb3c1dbbf727bf798c5f80412799e0cf3faa2403");
  expect(digest("beta81")).toBe("9dba5353c3b354d8c0b9a1cdc18cf27dce74334be3d3399b21154cde3e282eeb");
});

test.each([legacy, baseline, current])("require exact declared source schema for %s", version => {
  const f = fixture(version === legacy);
  if (version === baseline) f.sql("DROP TABLE proxy_exits; DROP TABLE proxy_links; ALTER TABLE profiles DROP COLUMN ip_check_proxy");
  const before = treeHash(f.from);
  for (const label of [legacy, baseline, current]) {
    if (version === label) expect(checkDatabase(f.from, label)).toEqual(["example"]);
    else expect(() => checkDatabase(f.from, label)).toThrow("schema");
  }
  expect(treeHash(f.from)).toBe(before);
});

test("multiple explicit sources only for preview", () => {
  const one = ["--from", "C:\\data", "--version", current];
  expect(parseImport(["--preview", ...one, ...one]).candidates.length).toBe(2);
  for (const args of [[], ["--preview"], [...one, ...one], [...one, "--skip-key"], ["--auto"]]) {
    expect(() => parseImport(args)).toThrow();
  }
});

test.each([true, false])("schema, copy, explicit key skip and read-only inventory, old=%s", old => {
  const { from, run, stage, db } = fixture(old);
  const key = "local-api-key.json";
  writeFileSync(join(from, key), "synthetic");
  const before = treeHash(from);
  expect(() => run()).toThrow("skip-local-api-key");
  expect(() => checkDatabase(from, old ? current : legacy)).toThrow("schema");
  expect(() => checkDatabase(from, "0.1.0-beta.83")).toThrow("Unsupported");
  run(true);
  expect(readdirSync(stage)).not.toContain(key);
  expect(readFileSync(join(stage, "profiles.sqlite"))).toEqual(readFileSync(db));
  expect(treeHash(from)).toBe(before);
});

test.each([
  "ALTER TABLE profiles ADD COLUMN notes TEXT",
  "CREATE TRIGGER t AFTER INSERT ON profiles BEGIN SELECT 1; END",
  "DROP TABLE proxy_pool",
  "INSERT INTO launches(profile_id,pid,debug_port,ws,started_at) VALUES('example',42,1,'',0)",
  "INSERT INTO profiles(id,fingerprint_seed) VALUES('EXAMPLE',2)",
  "INSERT INTO extensions(id,load_dir) VALUES('x','../x')",
])("refuse unsafe legacy store %s", sql => {
  const f = fixture(true);
  f.sql(sql);
  expect(f.run).toThrow();
  expect(readdirSync(f.stage)).toEqual([]);
});

test.each(["-wal", "-shm", "-journal", "link", "junction", "key", "ads", "foreign", "live"])("refuse %s", kind => {
  const { from, file, db, run, stage } = fixture();
  const other = join(from, "profiles", "example", "other");
  if (kind.startsWith("-")) writeFileSync(db + kind, "");
  if (kind === "link") linkSync(file, other);
  if (kind === "junction") symlinkSync(stage, other, "junction");
  if (kind === "ads") writeFileSync(file + ":stream", "synthetic");
  if (kind === "key") writeFileSync(join(other, "../LOCAL-API-KEY.JSON"), "synthetic");
  if (kind === "foreign") mkdirSync(join(from, "profiles", "foreign"));
  const live = kind === "live" ? new Database(db) : undefined;
  try { expect(() => run(true)).toThrow(); } finally { live?.close(); }
  expect(readdirSync(stage)).toEqual([]);
});

test("reject path aliases, overlap and same-length source mutations", () => {
  const { root, from, candidate, file } = fixture();
  for (const path of [".", root, from + "\\..\\данные", from + ":stream", "\\\\?\\C:\\bad", "\\data"]) {
    expect(() => withSource(root, { from: path, version: current }, false, stopped, () => {})).toThrow();
  }
  expect(() => withSource(root, candidate, true, stopped, s => {
    writeFileSync(file, "edit");
    s.verify();
  })).toThrow("changed");
});

test.each(["zero", "nonempty", "live", "ads", "hardlink", "root", "extension", "wal", "other", "directory"])(
  "Chromium TRUNCATE journal under a closed profile: %s", kind => {
    const { from, stage, run, file } = fixture();
    const sub = kind === "root" ? "" : kind === "extension" ? "extensions/example" : "profiles/example";
    mkdirSync(join(from, sub), { recursive: true });
    const name = kind === "other" ? "other.db-journal" : "first_party_sets.db-journal";
    const path = join(from, sub, name);
    const db = join(from, sub, "first_party_sets.db");
    writeFileSync(db, "fixture");
    if (kind === "directory") mkdirSync(path);
    else writeFileSync(path, kind === "nonempty" ? "x" : "");
    if (kind === "ads") writeFileSync(path + ":hidden", "");
    if (kind === "hardlink") linkSync(path, file + "-linked");
    if (kind === "wal") writeFileSync(db + "-wal", "");
    if (kind === "zero") {
      const before = treeHash(from);
      run();
      expect(treeHash(from)).toBe(before);
      expect(readFileSync(join(stage, sub, name)).length).toBe(0);
    } else {
      const release = kind === "live" ? openSource(db) : undefined;
      try { expect(() => run()).toThrow(); } finally { release?.(); }
      expect(readdirSync(stage)).toEqual([]);
    }
  });
