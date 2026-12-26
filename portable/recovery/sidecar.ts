// Local integration fixture only. No package argument or application entry point.
import { Database } from "bun:sqlite";
import { createHash } from "node:crypto";
import {
  closeSync, constants, copyFileSync, mkdirSync, openSync, readSync, readdirSync,
  rmdirSync, statfsSync, unlinkSync,
} from "node:fs";
import { basename, dirname, join } from "node:path";
import { hash, id, pairPath, pointer, save, type Cut } from "./journal";
import { replaceDatabase, type PairOps } from "./transaction";
import { create, exists, labRoot, lock, move, plain, read, removeTree, requireLab } from "./windows";

const exe = "app/aliasmode-sidecar.exe";
const marker = "aliasmode-portable.json";
const manifest = '{"product":"AliasModePortable","schema":1}\n';
const database = "data/profiles.sqlite";
const labMarker = "synthetic-sidecar-lab-1";
const dirs = ["sets", "staging", "archives", "sandbox"];
const releases = new Map([
  [80, { folder: "AliasModePortable-beta80-debug", size: 124922368,
    sha: "c7ddd98a5cd69f46ee7888f5378ea1e0792d6f033c87a655b122849ff0a29416" }],
  [81, { folder: "AliasModePortable-debug", size: 125295616,
    sha: "2ee58a582a5865f8aa8318cb99e3220db0ca2afa6b22d8ca3aa3bccb8ca1d447" }],
]);

export function exact(dir: string, ...names: string[]) {
  plain(dir, true);
  requireLab(JSON.stringify(readdirSync(dir).sort()) === JSON.stringify(names.sort()), "INVENTORY");
}

function validateLab(root: string) {
  const name = basename(root).slice("lab-".length);
  requireLab(root === labRoot(name) && read(join(root, "lab.json")).toString() === labMarker, "MARKER");
  for (const dir of dirs) plain(join(root, dir), true);
}

function program(dir: string, version: number) {
  const release = releases.get(version);
  requireLab(release, "VERSION");
  plain(dir, true);
  plain(join(dir, "app"), true);
  requireLab(read(join(dir, marker)).equals(Buffer.from(manifest)), "MARKER");
  const file = join(dir, exe);
  requireLab(plain(file, false) === release.size, "SIDECAR");
  requireLab(fileHash(file) === release.sha, "SIDECAR");
  return release.sha;
}

export function fileHash(file: string, chunk = Buffer.alloc(1024 * 1024)) {
  const digest = createHash("sha256");
  const fd = openSync(file, "r");
  try {
    let count;
    while ((count = readSync(fd, chunk, 0, chunk.length, null))) digest.update(chunk.subarray(0, count));
  } finally { closeSync(fd); }
  return digest.digest("hex");
}

export function source(version: number) {
  const release = releases.get(version);
  requireLab(release, "VERSION");
  const dist = join(import.meta.dir, "../../dist");
  plain(dist, true);
  const dir = join(dist, release.folder);
  program(dir, version);
  requireLab(!exists(join(dir, "data")), "USED_BUILD");
  return dir;
}

function copyProgram(from: string, to: string) {
  mkdirSync(to);
  mkdirSync(join(to, "app"));
  mkdirSync(join(to, "data"));
  for (const name of [exe, marker]) copyFileSync(join(from, name), join(to, name), constants.COPYFILE_EXCL);
}

export function inspectDatabase<T>(bytes: Buffer, version: number, inspect: (db: Database) => T) {
  // A closed WAL database has no side files here. SQLite deserialize needs
  // rollback format in memory. Never open the sealed file or edit its header.
  requireLab(bytes[18] === 2 && bytes[19] === 2, "WAL_FORMAT");
  const image = Buffer.from(bytes);
  image[18] = image[19] = 1;
  const db = Database.deserialize(image, true);
  try {
    db.exec("PRAGMA trusted_schema = OFF");
    const rows = (sql: string) => db.query(sql).values();
    requireLab(JSON.stringify(rows("PRAGMA integrity_check")) === '[["ok"]]', "INTEGRITY");
    const columns = rows("SELECT name,type FROM pragma_table_info('profiles') " +
      "WHERE name IN ('notes','cloud_version') ORDER BY name");
    requireLab(JSON.stringify(columns) === (version === 80 ? "[]" :
      '[["cloud_version","INTEGER"],["notes","TEXT"]]'), "SCHEMA");
    return inspect(db);
  } finally { db.close(); }
}

function checkDatabase(bytes: Buffer, version: number) {
  return inspectDatabase(bytes, version, db => {
    const profiles = db.query(version === 80 ? "SELECT id,fingerprint_seed,NULL,NULL FROM profiles" :
      "SELECT id,fingerprint_seed,notes,cloud_version FROM profiles").values();
    const row = profiles[0];
    requireLab(profiles.length === 1 && row && row[0] === "example" && row[1] === 1 &&
      (row[2] === null || typeof row[2] === "string") && row[3] === null, "PROFILE");
    return row[2];
  });
}

export function inspectSidecar(dir: string, version: number) {
  exact(dir, marker, "app", "data");
  exact(join(dir, "app"), "aliasmode-sidecar.exe");
  exact(join(dir, "data"), "profiles.sqlite");
  const sha = program(dir, version);
  const bytes = read(join(dir, database));
  const digest = hash(bytes);
  return { database: digest, seal: hash(JSON.stringify([sha, hash(manifest), digest])),
    note: checkDatabase(bytes, version) };
}

function snapshot(from: string, to: string, version: number, seal: string, partial: () => void) {
  requireLab(inspectSidecar(from, version).seal === seal, "SNAPSHOT");
  copyProgram(from, to);
  partial();
  create(join(to, database), read(join(from, database)));
  requireLab(inspectSidecar(to, version).seal === seal &&
    inspectSidecar(from, version).seal === seal, "COPY");
}

export function isolated(root: string) {
  const home = join(root, "sandbox");
  plain(home, true);
  return { SystemRoot: process.env.SystemRoot, USERPROFILE: home, HOME: home, APPDATA: home,
    LOCALAPPDATA: home, TEMP: home, TMP: home, TMPDIR: home };
}

// Both binaries read these paths before command dispatch, even for list.
// Generate inert metadata and empty files only. No worker or browser can run.
function prepareList(dir: string) {
  const runtime = join(dir, "app/playwright");
  mkdirSync(runtime);
  mkdirSync(join(runtime, "node"));
  create(join(runtime, "node/node.exe"), "");
  create(join(runtime, "worker.mjs"), "");
  mkdirSync(join(runtime, "node_modules"));
  for (const [name, version] of [["playwright-core", "1.58.2"], ["ws", "8.21.0"]] as const) {
    const pkg = join(runtime, "node_modules", name);
    mkdirSync(pkg);
    create(join(pkg, "package.json"), JSON.stringify({ name, version }));
  }
  // Suppress best-effort file logging by reserving the directory name.
  create(join(dir, "data/logs"), "");
}

async function list(root: string, dir: string, version: number, empty = false, failCheck = false) {
  validateLab(root);
  requireLab(dirname(dir) === join(root, empty ? "sets" : "staging") &&
    /^[a-f0-9]{32}$/.test(basename(dir)), "UNSAFE_PATH");
  exact(dir, marker, "app", "data");
  exact(join(dir, "app"), "aliasmode-sidecar.exe");
  exact(join(dir, "data"), ...(empty ? [] : ["profiles.sqlite"]));
  if (!empty) read(join(dir, database));
  prepareList(dir);
  if (failCheck) unlinkSync(join(dir, "app/playwright/worker.mjs"));
  program(dir, version);
  const child = Bun.spawn([join(dir, exe), "list"], {
    cwd: dir, env: isolated(root), stdin: "ignore", stdout: "pipe", stderr: "ignore",
  });
  let timedOut = false;
  const timer = setTimeout(() => { timedOut = true; child.kill(); }, 10000);
  try {
    const [exit, output] = await Promise.all([child.exited, new Response(child.stdout).text()]);
    requireLab(!timedOut, "TIMEOUT");
    requireLab(exit === 0 && (empty ? output === "" :
      /^example\t\tseed=1\t[^\r\n]+\r?\n$/.test(output)), "LIST");
  } finally { clearTimeout(timer); }

  removeTree(join(dir, "app/playwright"));
  unlinkSync(join(dir, "data/logs"));
  for (const sub of ["browser", "cloud-cache/profiles", "cloud-cache", "extensions",
    "inbox", "profiles", "reports", "tmp"]) {
    const path = join(dir, "data", sub);
    plain(path, true);
    rmdirSync(path);
  }
  exact(join(dir, "data"), "profiles.sqlite");
  read(join(dir, database));
}

export function sidecarOps(failCheck = false): PairOps {
  return {
    inspect: inspectSidecar,
    snapshot,
    async stage(root, from, key, version, partial, migrate) {
      validateLab(root);
      requireLab(/^[a-f0-9]{32}$/.test(key), "UNSAFE_PATH");
      requireLab(version === 81, "VERSION");
      const dir = join(root, "staging", key);
      copyProgram(source(version), dir);
      partial();
      create(join(dir, database), read(join(from, database)));
      migrate();
      await list(root, dir, version);
      requireLab(inspectSidecar(dir, version).note === null, "MIGRATION");
    },
    async check(root, relative, version) {
      validateLab(root);
      requireLab(/^sets\/[a-f0-9]{32}$/.test(relative), "UNSAFE_PATH");
      requireLab(read(join(root, "current.json")).toString() === JSON.stringify({ pair: relative }), "POINTER");
      // Even list can write to SQLite. Check a byte-identical disposable pair.
      const current = join(root, relative);
      const before = inspectSidecar(current, version);
      const run = id();
      const probe = join(root, "staging", run);
      snapshot(current, probe, version, before.seal, () => {});
      try {
        await list(root, probe, version, false, failCheck);
        requireLab(inspectSidecar(probe, version).note === before.note, "CHECK");
        return run;
      } finally { removeTree(probe); }
    },
  };
}

function write(file: string, sql: string) {
  plain(file, false);
  const db = new Database(file, { readwrite: true, create: false });
  try {
    db.exec("PRAGMA trusted_schema = OFF");
    requireLab(db.run(sql).changes === 1, "WRITE");
  } finally { db.close(); }
}

export function editNote(root: string, cut: Cut) {
  validateLab(root);
  const temp = join(root, "staging", id());
  requireLab(!exists(temp), "COLLISION");
  try {
    return replaceDatabase(root, sidecarOps(), dir => {
      const file = join(dir, database);
      create(temp, read(file));
      write(temp, "UPDATE profiles SET notes='after update' WHERE id='example'");
      requireLab(!exists(temp + "-wal") && !exists(temp + "-shm"), "OPEN_DATABASE");
      const bytes = read(temp);
      requireLab(checkDatabase(bytes, 81) === "after update", "NOTE");
      return { database: hash(bytes), publish: () => move(temp, file, true) };
    }, cut);
  } finally {
    if (exists(temp)) {
      plain(temp, false);
      unlinkSync(temp);
    }
  }
}

export async function initializeSidecar(name: string) {
  const root = labRoot(name, true);
  mkdirSync(root);
  try {
    const disk = statfsSync(root);
    requireLab(disk.bavail * disk.bsize >= 768 * 1024 * 1024, "NO_SPACE");
    for (const dir of dirs) mkdirSync(join(root, dir));
    create(join(root, "lab.json"), labMarker);
    create(join(root, "exclusive"), "");
    const key = id();
    const dir = join(root, pairPath(key));
    const initial = source(80);
    source(81);
    copyProgram(initial, dir);
    await list(root, dir, 80, true);
    write(join(dir, database), "INSERT INTO profiles(id,fingerprint_seed) VALUES('example',1)");
    const report = inspectSidecar(dir, 80);
    create(join(root, "current.json"), pointer(key));
    save(root, { schema: 1, active: { key, version: 80, database: report.database, run: null },
      undo: null, tx: null });
    return root;
  } catch (error) {
    removeTree(root);
    throw error;
  }
}

export async function withSidecar<T>(name: string, task: (root: string) => Promise<T> | T) {
  const root = labRoot(name);
  validateLab(root);
  const release = lock(join(root, "exclusive"));
  try { return await task(root); }
  finally { release(); }
}
