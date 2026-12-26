// Explicit Windows integration test. There is deliberately no command or package parameter.
import { Database } from "bun:sqlite";
import { expect, test } from "bun:test";
import { mkdirSync, readdirSync, rmdirSync, statfsSync, symlinkSync, unlinkSync } from "node:fs";
import { join } from "node:path";
import { isSafeProfileId } from "../../profile-id";
import { copyTree, treeHash, walk } from "./build-tree";
import { closeDesktop, listeners, observeSidecar } from "./desktop-windows";
import { hash, id, load, pairPath, pointer, save } from "./journal";
import { exact, inspectDatabase, isolated, source } from "./sidecar";
import { change, recover, verifyActive, type PairOps } from "./transaction";
import { create, exists, localDirectory, lock, plain, read, requireLab } from "./windows";

const builds = new Map([
  [80, "a6cd65d0d201763faf26da4becb14a9ab29f42fc2933b6a4e953ff984f0acf48"],
  [81, "40cc0334509bf9dd5eb1541e5988bd1d45b1e31b7e484d92f88f71fa3472beb2"],
]);
const settings = ["config.json", "tray.json", "profiles", "extensions"];
const retained = [...settings, "profiles.sqlite"];
const name = "PortableFixture";
const group = "Recovery";
const temp = "C:\\temp";
const pass = () => {};

function disposable() {
  localDirectory(temp);
  const token = id().slice(0, 16);
  const root = join(temp, "am-" + token);
  mkdirSync(root);
  return { root, token, running: false };
}

function removeDisposable({ root, token, running }: ReturnType<typeof disposable>) {
  requireLab(!running, "SHUTDOWN_UNCONFIRMED_" + root);
  requireLab(/^[a-f0-9]{16}$/.test(token) && root === join(temp, "am-" + token), "UNSAFE_PATH");
  localDirectory(root);
  // walk checks every component, including links, before descending. Reverse
  // its preorder only after the entire tree has passed validation.
  const plan: [string, boolean][] = [];
  walk(root, (name, dir) => plan.push([join(root, name), dir]));
  for (const [path, dir] of plan.reverse()) {
    if (dir) rmdirSync(path);
    else unlinkSync(path);
  }
  rmdirSync(root);
}

// Keep the first failure (including its stack) even if a later check or cleanup fails.
function finish(errors: unknown[], ...steps: (() => void)[]) {
  for (const step of steps) {
    try { step(); }
    catch (error) { errors.push(error); }
  }
  for (const error of errors.slice(1)) console.error("Secondary failure", error);
  if (errors.length) throw errors[0];
}

function resource(version: number) {
  const sha256 = builds.get(version);
  requireLab(sha256, "VERSION");
  return JSON.stringify({ build: "beta." + version, sha256 });
}

function verifySources() {
  for (const [version, pin] of builds) {
    expect(treeHash(source(version))).toBe(pin);
    console.log("Verified source beta." + version, pin);
  }
}

// Shutdown can leave committed pages in the WAL. Only checkpoint a stopped,
// disposable desktop, never a pair, backup, archive or source.
function checkpoint(data: string) {
  const file = join(data, "profiles.sqlite");
  plain(data, true);
  plain(file, false);
  requireLab(!exists(file + "-journal"), "HOT_JOURNAL");
  for (const suffix of ["-wal", "-shm"]) if (exists(file + suffix)) plain(file + suffix, false);
  const db = new Database(file, { readwrite: true, create: false });
  try {
    expect(db.query("PRAGMA wal_checkpoint(TRUNCATE)").values()).toEqual([[0, 0, 0]]);
  } finally { db.close(); }
}

function inspectData(data: string, version: number, profileId: string) {
  plain(data, true);
  const file = join(data, "profiles.sqlite");
  for (const suffix of ["-wal", "-shm", "-journal"]) requireLab(!exists(file + suffix), "OPEN_DATABASE");
  const bytes = read(file);
  const profile = inspectDatabase(bytes, version, db => {
    const rows = db.query("SELECT * FROM profiles").all() as Record<string, unknown>[];
    const row = rows[0];
    requireLab(rows.length === 1 && row && row.id === profileId && row.name === name &&
      row.group === group && Number.isSafeInteger(row.fingerprint_seed), "PROFILE");
    requireLab(!db.query("SELECT 1 FROM launches LIMIT 1").get(), "BROWSER");
    if (version === 81) {
      requireLab(row.notes === null && row.cloud_version === null, "MIGRATION");
      delete row.notes;
      delete row.cloud_version;
    }
    return hash(JSON.stringify(row, Object.keys(row).sort()));
  });
  const database = hash(bytes);
  const files = treeHash(data, settings);
  return { database, profile, files, seal: hash(JSON.stringify([resource(version), files, database])) };
}

function checkListener(port: number, pid: number) {
  const owners = listeners(port);
  requireLab(owners.length === 1 && owners[0] === pid, "WRONG_LISTENER");
}

async function desktop(run: string, version: number, status: { running: boolean }, existing?: string) {
  const app = join(run, "app");
  const data = join(run, "data");
  const marker = join(data, "agent-runtime.json");
  const home = join(run, "sandbox");
  const env = { ...isolated(run), SystemDrive: "C:", WINDIR: process.env.SystemRoot,
    PATH: join(process.env.SystemRoot!, "System32"), APPDATA: join(home, "Roaming"),
    LOCALAPPDATA: join(home, "Local"), BUN_INSTALL_CACHE_DIR: join(home, "cache") };
  for (const dir of [env.APPDATA, env.LOCALAPPDATA, env.BUN_INSTALL_CACHE_DIR]) mkdirSync(dir);
  const options = { cwd: home, env, windowsHide: true, stdin: "ignore", stderr: "ignore" } as const;
  requireLab(!exists(marker) && !listeners(50401).length, "PORT_BUSY");
  const child = Bun.spawn([join(app, "aliasmode.exe"), "--background"], { ...options, stdout: "ignore" });
  status.running = true;
  const errors: unknown[] = [];
  let waitSidecar: (() => void) | undefined;
  let profileId: string;
  try {
    const deadline = Date.now() + 45000;
    while (!exists(marker) && child.exitCode === null && Date.now() < deadline) await Bun.sleep(200);
    requireLab(exists(marker), "NOT_READY_" + child.exitCode);
    const r = JSON.parse(read(marker).toString());
    requireLab(r.desktopPid === child.pid && r.readiness === "local" &&
      r.appVersion === "0.1.0-beta." + version && Number.isInteger(r.sidecarPid) &&
      Number.isInteger(r.port) && r.port > 0 && r.port <= 65535, "DESCRIPTOR");
    waitSidecar = observeSidecar(r.sidecarPid, join(app, "aliasmode-sidecar.exe"));
    async function mcp(action: "create" | "list") {
      requireLab(child.exitCode === null, "DESKTOP_GONE");
      checkListener(50401, r.sidecarPid);
      checkListener(r.port, r.sidecarPid);
      const args = action === "create" ? ["create", "--name", name, "--group", group] : ["list"];
      const helper = Bun.spawn([join(app, "aliasmode-mcp.exe"), "profiles", ...args],
        { ...options, stdout: "pipe" });
      const timeout = setTimeout(() => helper.kill(), 30000);
      try {
        const [exit, output] = await Promise.all([helper.exited, new Response(helper.stdout).text()]);
        requireLab(exit === 0, "MCP_" + action);
        const reply = JSON.parse(output);
        requireLab(reply.ok === true, "MCP_REPLY");
        return reply.result;
      } finally { clearTimeout(timeout); }
    }
    plain(join(data, "webview"), true);
    plain(join(data, "webview/EBWebView"), true);
    profileId = existing ?? (await mcp("create")).id;
    requireLab(isSafeProfileId(profileId), "PROFILE_ID");
    const { profiles } = await mcp("list");
    requireLab(profiles.length === 1 && profiles[0].id === profileId && profiles[0].name === name &&
      profiles[0].group === group && profiles[0].running === false, "MCP_PROFILE");
  } catch (error) { errors.push(error); }
  let closed = false;
  try { await closeDesktop(child); closed = true; }
  catch (error) { errors.push(error); }
  finish(errors, () => {
    waitSidecar?.();
    requireLab(closed && waitSidecar && !exists(marker) && !listeners(50401).length, "UNCLEAN_EXIT");
    status.running = false;
    console.log("Closed beta." + version, child.pid);
  });
  return profileId!;
}

async function exercise(root: string, status: { running: boolean }) {
  // All runs get a fresh full copy, even self-checks. Nothing in a pair selects an executable.
  async function launch(version: number, from?: string, existing?: string) {
    const run = join(root, id().slice(0, 8));
    const data = join(run, "data");
    copyTree(source(version), run);
    expect(treeHash(run)).toBe(builds.get(version)!);
    mkdirSync(join(run, "sandbox"));
    if (from) {
      copyTree(from, data, retained);
      expect(treeHash(data)).toBe(treeHash(from, retained));
    } else {
      mkdirSync(data);
      create(join(data, "config.json"), JSON.stringify({ version: 1, mode: "local", localAnalytics: false }));
      create(join(data, "tray.json"), JSON.stringify({ version: 1, closeToTray: false }));
    }
    const profileId = await desktop(run, version, status, existing);
    checkpoint(data);
    return { data, profileId };
  }

  const first = await launch(80);
  const { profileId } = first;
  // No browser launch. Add inert user files to exercise non-empty directory transfer.
  const profile = join(first.data, "profiles", profileId);
  if (!exists(profile)) mkdirSync(profile);
  create(join(profile, "example.txt"), "synthetic profile");
  create(join(first.data, "extensions/example.txt"), "synthetic extension data");
  const original = inspectData(first.data, 80, profileId);
  function checked(data: string, version: number) {
    const result = inspectData(data, version, profileId);
    expect(result.profile).toBe(original.profile);
    expect(result.files).toBe(original.files);
    return result;
  }

  function inspect(dir: string, version: number) {
    exact(dir, "build.json", "data");
    requireLab(read(join(dir, "build.json")).toString() === resource(version), "BUILD");
    exact(join(dir, "data"), ...retained);
    return checked(join(dir, "data"), version);
  }

  function pair(data: string, to: string, version: number, partial: () => void) {
    mkdirSync(to);
    create(join(to, "build.json"), resource(version));
    partial();
    copyTree(data, join(to, "data"), retained);
    expect(inspect(to, version)).toEqual(checked(data, version));
  }

  const ops: PairOps = {
    inspect,
    snapshot(from, to, version, seal, partial) {
      expect(inspect(from, version).seal).toBe(seal);
      pair(join(from, "data"), to, version, partial);
      expect(inspect(to, version).seal).toBe(seal);
    },
    async stage(base, from, key, version, partial, migrate) {
      requireLab(base === root && version === 81, "STAGE");
      expect(inspect(from, 80)).toEqual(original);
      migrate();
      const { data } = await launch(81, join(from, "data"), profileId);
      pair(data, join(root, "staging", key), version, partial);
      expect(inspect(from, 80)).toEqual(original);
    },
    async check(base, relative, version) {
      requireLab(base === root && /^sets\/[a-f0-9]{32}$/.test(relative) &&
        read(join(root, "current.json")).toString() === JSON.stringify({ pair: relative }), "POINTER");
      const dir = join(root, relative);
      inspect(dir, version);
      const { data } = await launch(version, join(dir, "data"), profileId);
      checked(data, version);
      return id();
    },
  };

  const key = id();
  pair(first.data, join(root, pairPath(key)), 80, pass);
  create(join(root, "current.json"), pointer(key));
  save(root, { schema: 1, active: { key, version: 80, database: original.database, run: null },
    undo: null, tx: null });
  function ready(version: number) {
    const state = recover(root, ops, pass);
    expect(state).toEqual(load(root));
    expect(state.active.version).toBe(version);
    expect(state.active.run).not.toBeNull();
    exact(join(root, "staging"));
    exact(join(root, "sets"), state.active.key, ...(state.undo ? [state.undo.key] : []));
    return verifyActive(root, state, ops);
  }
  await change(root, ops, "update", pass);
  const migrated = ready(81);
  expect(migrated.database).not.toBe(original.database);
  expect(load(root).undo?.seal).toBe(original.seal);
  exact(join(root, "archives"));
  await change(root, ops, "rollback", pass);
  expect(ready(80)).toEqual(original);
  expect(load(root).undo).toBeNull();
  const archives = join(root, "archives");
  const [archive] = readdirSync(archives);
  requireLab(archive && archive.endsWith("-" + migrated.seal), "ARCHIVE");
  exact(archives, archive);
  expect(migrated).toEqual(inspect(join(archives, archive), 81));
  console.log("Restored 80 and archived 81", original.seal, migrated.seal);
}

test("disposable cleanup refuses another root, unconfirmed shutdown and nested junctions before deletion", () => {
  const owned = disposable();
  const other = disposable();
  const witness = join(other.root, "witness");
  const folder = join(owned.root, "node_modules/@scope/package/EBWebView/Default/Code Cache/js/index-dir/sub");
  const early = join(owned.root, "a file");
  const link = join(folder, "redirect");
  const errors: unknown[] = [];
  try {
    create(witness, "outside");
    create(early, "inside");
    mkdirSync(folder, { recursive: true });
    expect(() => removeDisposable({ ...owned, root: other.root })).toThrow("UNSAFE_PATH");
    expect(() => removeDisposable({ ...owned, running: true })).toThrow("SHUTDOWN_UNCONFIRMED");
    const deep = join(owned.root, "d/".repeat(65));
    mkdirSync(deep, { recursive: true });
    try { expect(() => removeDisposable(owned)).toThrow("UNSAFE_PATH"); }
    finally { rmdirSync(deep); }
    symlinkSync(other.root, link, "junction");
    try {
      expect(() => removeDisposable(owned)).toThrow("UNSAFE_PATH");
      expect(read(early).toString()).toBe("inside");
      expect(read(witness).toString()).toBe("outside");
    } finally { rmdirSync(link); }
  } catch (error) { errors.push(error); }
  finish(errors, () => removeDisposable(owned), () => removeDisposable(other));
});

test("complete Portable desktops transfer Local via 80 -> 81 -> 80 and archive 81", async () => {
  requireLab(Bun.version === "1.2.21", "BUN_VERSION");
  localDirectory(temp);
  localDirectory(import.meta.dir);
  const disk = statfsSync(temp);
  requireLab(disk.bavail * disk.bsize >= 4 * 1024 ** 3, "NO_SPACE");
  requireLab(!listeners(50401).length, "PORT_BUSY");
  verifySources();
  const status = disposable();
  const { root } = status;
  const errors: unknown[] = [];
  console.log("Disposable root", root);
  try {
    for (const sub of ["sets", "staging", "archives"]) mkdirSync(join(root, sub));
    create(join(root, "exclusive"), "");
    const release = lock(join(root, "exclusive"));
    try { await exercise(root, status); }
    finally { release(); }
  } catch (error) { errors.push(error); }
  finish(errors, verifySources, () => removeDisposable(status));
}, 900000);
