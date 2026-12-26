import { afterEach, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ALIASMODE_VERSION } from "../version.ts";
import { ProfileStore } from "../store.ts";
import { marker } from "./layout.ts";
import { importLocal } from "./import.ts";

const created: string[] = [];
afterEach(() => {
  for (const root of created.splice(0)) rmSync(root, { force: true, recursive: true });
});
const stopped = async () => ({ records: [], incomplete: false });

function fixture() {
  const tmp = mkdtempSync(join(tmpdir(), "portable-import-"));
  created.push(tmp);
  const pkg = join(tmp, "Чистая копия");
  const app = join(pkg, "app");
  const exe = join(app, "aliasmode-sidecar.exe");
  const source = join(tmp, "Старые данные");
  const data = join(pkg, "data");
  mkdirSync(app, { recursive: true });
  cpSync(join(import.meta.dir, marker), join(pkg, marker));
  mkdirSync(join(source, "profiles", "example"), { recursive: true });
  writeFileSync(join(source, "config.json"), JSON.stringify({ version: 1, mode: "local" }));
  const database = join(source, "profiles.sqlite");
  new ProfileStore(database).close();
  const db = new Database(database);
  db.exec("INSERT INTO profiles (id, fingerprint_seed) VALUES ('example', 1)");
  db.close();
  writeFileSync(join(source, "profiles", "example", "fixture"), "test");
  const run = () => importLocal(exe, source, ALIASMODE_VERSION, stopped);
  return { pkg, exe, source, database, data, run };
}

test("Local import checks the staged database and never merges, edits the source or transfers runtime files", async () => {
  const { source, data, database, run } = fixture();
  const before = readFileSync(database);
  writeFileSync(join(source, "pending-sync.key"), "dummy");
  expect(await run()).toBe(1);
  expect(readFileSync(database)).toEqual(before);
  expect(readFileSync(join(data, "profiles.sqlite"))).toEqual(before);
  expect(readFileSync(join(data, "profiles", "example", "fixture"), "utf8")).toBe("test");
  expect(existsSync(join(data, "pending-sync.key"))).toBe(false);
  await expect(run()).rejects.toThrow("never merges");
});

test("incompatible, busy and inconclusive sources fail without touching the destination", async () => {
  const { exe, source, data } = fixture();
  await expect(importLocal(exe, source, "0.0.0", stopped)).rejects.toThrow("versions");
  await expect(importLocal(exe, source, ALIASMODE_VERSION, async () => null)).rejects.toThrow("confirm");
  await expect(importLocal(exe, source, ALIASMODE_VERSION, async () => ({
    incomplete: false, records: [{ pid: 1234567, executablePath: null, commandLine: "--state-root " + source }],
  }))).rejects.toThrow("Close");
  expect(existsSync(data)).toBe(false);
});

test("changes during staging abort the import and discard only its temporary copy", async () => {
  const { pkg, source, exe } = fixture();
  let scans = 0;
  await expect(importLocal(exe, source, ALIASMODE_VERSION, async () => {
    if (++scans === 2) writeFileSync(join(source, "profiles", "example", "fixture"), "edit");
    return stopped();
  })).rejects.toThrow("changed");
  expect(readdirSync(pkg).sort()).toEqual([marker, "app"]);
  expect(readFileSync(join(source, "profiles", "example", "fixture"), "utf8")).toBe("edit");
});

test("linked folders, active keys, pending writes, Cloud state and corrupt copies are rejected", async () => {
  for (const kind of ["link", "key", "wal", "cloud", "corrupt"]) {
    const { source, pkg, database, run } = fixture();
    if (kind === "link") symlinkSync(pkg, join(source, "profiles", "redirect"), process.platform === "win32" ? "junction" : "dir");
    if (kind === "key") writeFileSync(join(source, "local-api-key.json"), "dummy");
    if (kind === "wal") writeFileSync(database + "-wal", "pending");
    if (kind === "cloud") writeFileSync(join(source, "config.json"), '{"version":1,"mode":"cloud","cloudUrl":"https://example.org"}');
    if (kind === "corrupt") writeFileSync(database, "invalid SQLite");
    await expect(run()).rejects.toThrow();
    expect(readdirSync(pkg).sort()).toEqual([marker, "app"]);
  }
});
