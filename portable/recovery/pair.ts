import { Database } from "bun:sqlite";
import { hash, id } from "./journal";
import { mkdirSync, readdirSync } from "node:fs";
import { join } from "node:path";
import source from "./fixture";
import { create, lock, move, plain, read, requireLab } from "./windows";

export const marker = JSON.stringify({ product: "synthetic-recovery-lab", schema: 1 });

function release(version: number) {
  requireLab([1, 2, 3].includes(version), "VERSION");
  const code = "const VERSION = " + version + ";\n" + source.replaceAll("\r\n", "\n");
  const resource = "synthetic-v" + version;
  const manifest = JSON.stringify({
    product: "synthetic-recovery-lab", arch: "win32-x64", version,
    program: hash(code), resource: hash(resource),
  });
  return { "fixture.js": code, "resource.txt": resource, "manifest.json": manifest };
}

function exact(dir: string, names: string[]) {
  plain(dir, true);
  requireLab(JSON.stringify(readdirSync(dir).sort()) === JSON.stringify(names.sort()), "INVENTORY");
}

export function buildPackage(dir: string, version: number) {
  mkdirSync(dir);
  for (const [file, text] of Object.entries(release(version))) create(join(dir, file), text);
}

export function verifyPackage(dir: string, version: number) {
  const expected = release(version);
  exact(dir, Object.keys(expected));
  for (const [file, text] of Object.entries(expected)) {
    requireLab(read(join(dir, file)).equals(Buffer.from(text)), "PACKAGE");
  }
}

function initialData() {
  const db = new Database(":memory:");
  try {
    db.exec("CREATE TABLE demo(name TEXT, generation INTEGER); INSERT INTO demo VALUES ('synthetic',1); PRAGMA user_version=1");
    return db.serialize();
  } finally { db.close(); }
}

function verifyData(bytes: Buffer, version: number) {
  const db = Database.deserialize(bytes, true);
  try {
    db.exec("PRAGMA trusted_schema = OFF");
    requireLab(JSON.stringify(db.query("PRAGMA integrity_check").values()) === '[["ok"]]' &&
      db.query("PRAGMA user_version").values()[0]?.[0] === version &&
      JSON.stringify(db.query("SELECT * FROM demo").values()) === JSON.stringify([["synthetic", version]]),
      "DATABASE");
  } finally { db.close(); }
}

const files = ["app/fixture.js","app/resource.txt","app/manifest.json","data/demo.sqlite","data/note.txt"];
export function stopped(dir: string) {
  exact(dir, ["app", "data"]);
  exact(join(dir, "app"), Object.keys(release(1)));
  exact(join(dir, "data"), ["demo.sqlite", "note.txt"]);
  for (const file of files) lock(join(dir, file), "FILE_BUSY")();
}

export function inspect(dir: string, version: number) {
  exact(dir, ["app", "data"]);
  verifyPackage(join(dir, "app"), version);
  const data = join(dir, "data");
  exact(data, ["demo.sqlite", "note.txt"]);
  const bytes = read(join(data, "demo.sqlite"));
  verifyData(bytes, version);
  const note = read(join(data, "note.txt")).toString();
  requireLab(/^synthetic-\d{1,8}$/.test(note), "NOTE");
  const inventory = files.map(file => {
    const content = read(join(dir, file));
    return [file, content.length, hash(content)];
  });
  return { seal: hash(JSON.stringify(inventory)), database: hash(bytes), note };
}

export function seed(dir: string) {
  mkdirSync(dir);
  buildPackage(join(dir, "app"), 1);
  mkdirSync(join(dir, "data"));
  create(join(dir, "data/demo.sqlite"), initialData());
  create(join(dir, "data/note.txt"), "synthetic-0");
  return inspect(dir, 1);
}

function copy(source: string, target: string) {
  const bytes = read(source);
  create(target, bytes);
  requireLab(read(target).equals(bytes), "COPY");
}

export function snapshot(from: string, to: string, version: number, seal: string, partial: () => void) {
  requireLab(inspect(from, version).seal === seal, "SNAPSHOT");
  mkdirSync(to);
  mkdirSync(join(to, "app"));
  mkdirSync(join(to, "data"));
  for (const file of files) {
    copy(join(from, file), join(to, file));
    if (file === files[0]) partial();
  }
  requireLab(inspect(to, version).seal === seal && inspect(from, version).seal === seal, "COPY");
}

export type Fault = "timeout" | "crash" | "corrupt" | "no-space" | "wrong-path" | "migration-crash";
export async function runFixture(root: string, relative: string, version: number,
  mode: "check" | "migrate", fault?: Fault) {
  const dir = join(root, relative);
  const app = join(dir, "app");
  const data = join(dir, "data");
  plain(dir, true);
  verifyPackage(app, version);
  exact(data, ["demo.sqlite", "note.txt"]);
  const code = release(version)["fixture.js"];
  const request = {
    root, relative, app, data: fault === "wrong-path" ? app : data, marker, mode, fault,
    database: hash(read(join(data, "demo.sqlite"))), run: id(), hash: hash(code),
  };
  // No executable, module or command line is selected by the package. Orphaned
  // workers can read but cannot publish migration results or change the journal.
  const child = Bun.spawn([process.execPath, "--no-install", "-e", code], {
    cwd: import.meta.dir, stdin: "ignore", stdout: "pipe", stderr: "ignore",
    env: { LAB_REQUEST: JSON.stringify(request), SystemRoot: process.env.SystemRoot,
      APPDATA: join(root, "roaming"), LOCALAPPDATA: join(root, "local") },
  });
  const output = new Response(child.stdout).text();
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    child.kill();
  }, fault === "timeout" ? 350 : 5000);
  try {
    const [exit, text] = await Promise.all([child.exited, output]);
    requireLab(!timedOut, "TIMEOUT");
    requireLab(exit === 0, "CHILD_FAILED");
    const result = JSON.parse(text);
    requireLab(result.run === request.run && result.version === version &&
      result.hash === request.hash && result.mode === mode, "HANDSHAKE");
    if (mode === "migrate") {
      const bytes = Buffer.from(result.migrated, "base64");
      verifyData(bytes, version);
      const tmp = join(data, "migrated.tmp");
      create(tmp, bytes);
      move(tmp, join(data, "demo.sqlite"), true);
      requireLab(read(join(data, "demo.sqlite")).equals(bytes), "COPY");
    }
    return request.run;
  } finally { clearTimeout(timer); }
}

export async function stageUpdate(root: string, from: string, key: string, version: number,
  partial: () => void, migrate: () => void, fault?: Fault) {
  const pkg = join(root, "packages", String(version));
  verifyPackage(pkg, version);
  const relative = "staging/" + key;
  const dir = join(root, relative);
  mkdirSync(dir);
  mkdirSync(join(dir, "app"));
  for (const name of Object.keys(release(version))) copy(join(pkg, name), join(dir, "app", name));
  partial();
  mkdirSync(join(dir, "data"));
  for (const name of ["demo.sqlite","note.txt"]) copy(join(from, "data", name), join(dir, "data", name));
  migrate();
  await runFixture(root, relative, version, "migrate", fault === "migration-crash" ? fault : undefined);
  requireLab(read(join(dir, "data/note.txt")).equals(read(join(from, "data/note.txt"))), "COPY");
}
