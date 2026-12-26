import { afterAll, afterEach, beforeAll, expect, test } from "bun:test";
import {
  existsSync, linkSync, mkdirSync, readdirSync, readFileSync, renameSync, rmdirSync,
  symlinkSync, unlinkSync, writeFileSync,
} from "node:fs";
import { dirname, join } from "node:path";
import { treeHash } from "./build-tree";
import { id, load, pairPath, pointer, save } from "./journal";
import { execute } from "./lab";
import { inspect } from "./pair";
import { operationPaths } from "./transaction";
import { labRoot, lock, removeTree } from "./windows";

const names: string[] = [];
const cli = join(import.meta.dir, "cli.ts");
const env = { APPDATA: process.env.APPDATA, LOCALAPPDATA: process.env.LOCALAPPDATA };
let sandbox: string;

beforeAll(() => {
  sandbox = labRoot(id(), true);
  mkdirSync(sandbox);
  for (const key of ["APPDATA", "LOCALAPPDATA"] as const) {
    process.env[key] = join(sandbox, key);
    mkdirSync(process.env[key]!);
  }
});
afterEach(() => {
  for (const name of names.splice(0)) removeTree(labRoot(name));
});
afterAll(() => {
  for (const key of ["APPDATA", "LOCALAPPDATA"] as const) {
    if (env[key] === undefined) delete process.env[key];
    else process.env[key] = env[key];
  }
  removeTree(sandbox);
  const parent = dirname(sandbox);
  if (!readdirSync(parent).length) rmdirSync(parent);
});

async function fresh() {
  const name = id();
  await execute(name, "init");
  names.push(name);
  return { name, root: labRoot(name) };
}
function invoke(name: string, ...args: string[]) {
  const result = Bun.spawnSync([process.execPath, cli, name, ...args], { stdin: "ignore" });
  return { exit: result.exitCode, out: result.stdout.toString().trim(), err: result.stderr.toString().trim() };
}
function crash(name: string, phase: string, ...args: string[]) {
  expect(invoke(name, ...args, "--crash=" + phase)).toEqual({ exit: 86, out: "", err: "" });
}
function active(root: string) { return join(root, pairPath(load(root).active.key)); }
function consistent(root: string, version: number, note = "synthetic-0") {
  const state = load(root);
  expect(state.tx).toBeNull();
  expect(state.active.version).toBe(version);
  expect(readFileSync(join(root, "current.json"), "utf8")).toBe(pointer(state.active.key));
  const result = inspect(active(root), version);
  expect(result.database).toBe(state.active.database);
  expect(result.note).toBe(note);
  expect(readdirSync(join(root, "staging"))).toEqual([]);
  expect(readdirSync(join(root, "sets")).sort()).toEqual(
    [state.active.key, ...(state.undo ? [state.undo.key] : [])].sort());
  if (state.undo) expect(inspect(join(root, pairPath(state.undo.key)), state.undo.version).seal).toBe(state.undo.seal);
}

const before = ["gate", "stopped", "exclusive", "copying-flushed", "copying", "partial-copy",
  "staging", "partial-stage", "migrating", "publishing", "published", "switching", "pointer-flushed",
  "selected", "checking", "checked", "committed-flushed"];
const after = ["committed", "cleaning-flushed", "cleaning", "retired", "ready-flushed", "ready"];
test.each([...before, ...after])("process loss at %s and a fresh launcher", async phase => {
  const { root, name } = await fresh();
  crash(name, phase, "update", "2");
  const version = before.includes(phase) ? 1 : 2;
  const launch = invoke(name, "launch");
  expect(launch.exit).toBe(0);
  expect(JSON.parse(launch.out).version).toBe(version);
  consistent(root, version);
});

// Include empty directories and all file bytes, even partial copies and temp
// files. Only the diagnostic log may change while admission is refused.
async function busyRecovery(name: string, root: string, files: string[]) {
  const contents = () => treeHash(root, readdirSync(root).filter(entry => entry !== "events.log"));
  const before = contents();
  for (const file of files) {
    const phases: string[] = [];
    const close = lock(file);
    try {
      await expect(execute(name, "launch", { cut: phase => phases.push(phase) })).rejects.toThrow("FILE_BUSY");
      expect(phases).toEqual(["gate"]);
    } finally { close(); }
    expect(contents()).toBe(before);
  }
}

test.each(["partial-copy", "partial-stage", "committed-flushed", "cleaning-flushed"])(
  "locked update recovery at %s leaves all files intact until retry", async phase => {
    const { root, name } = await fresh();
    await execute(name, "update", { version: 2 });
    await execute(name, "edit");
    const initial = load(root);
    crash(name, phase, "update", "3");
    const state = load(root);
    const tx = state.tx!;
    const { old, previous, copy, stage, target } = operationPaths(root, state, tx);
    const files = [join(old, "data/demo.sqlite"), join(previous!, "data/note.txt"), join(copy, "app/fixture.js")];
    if (phase === "partial-stage") files.push(join(stage, "app/resource.txt"));
    if (phase.endsWith("-flushed")) {
      files.push(join(target, "data/demo.sqlite"), join(root, "journal.json"), join(root, "current.json"));
      for (const file of ["current.json.tmp", "note.tmp"]) writeFileSync(join(root, file), "leftover");
      files.push(...["journal.json.tmp", "current.json.tmp", "note.tmp"].map(file => join(root, file)));
    }
    await busyRecovery(name, root, files);
    await execute(name, "launch");
    consistent(root, tx.success ? 3 : 2, "synthetic-1");
    if (tx.success) {
      expect(load(root).active.key).toBe(tx.target);
      expect(load(root).undo?.seal).toBe(tx.originalSeal);
    } else expect(load(root)).toEqual(initial);
    expect(readdirSync(root).filter(file => file.endsWith(".tmp"))).toEqual([]);
  }, 15000);

test.each(["committed", "archived"])("rollback recovery at %s probes only its own archive and snapshots", async phase => {
  const { root, name } = await fresh();
  await execute(name, "update", { version: 2 });
  await execute(name, "edit");
  crash(name, phase, "rollback", "--confirm");
  const state = load(root);
  const { old, previous, copy, archive, target } = operationPaths(root, state, state.tx!);
  if (phase === "archived") unlinkSync(join(old, "app/fixture.js")); // interrupted retirement
  await busyRecovery(name, root, [old, previous!, phase === "archived" ? archive : copy, target]
    .map(dir => join(dir, "data/note.txt")));
  const unrelated = join(root, "archives", id());
  mkdirSync(unrelated);
  writeFileSync(join(unrelated, "held"), "unrelated");
  const release = lock(join(unrelated, "held"));
  try { await execute(name, "launch"); }
  finally { release(); }
  consistent(root, 1);
  expect(inspect(archive, 2).seal).toBe(state.tx!.originalSeal);
  expect(load(root).undo).toBeNull();
}, 15000);

test("repeated loss during pre-commit recovery preserves current and previous snapshot", async () => {
  const { root, name } = await fresh();
  await execute(name, "update", { version: 2 });
  await execute(name, "edit");
  const original = load(root);
  crash(name, "checked", "update", "3");
  for (const phase of ["reverting", "selected", "discarded", "ready-flushed"]) {
    crash(name, phase, "launch");
    expect(existsSync(join(root, pairPath(original.active.key)))).toBe(true);
    expect(existsSync(join(root, pairPath(original.undo!.key)))).toBe(true);
  }
  await execute(name, "launch");
  expect(load(root)).toEqual(original);
  consistent(root, 2, "synthetic-1");
}, 15000);

test("two updates retain only one rollback and confirmed rollback archives edited data exactly once", async () => {
  const { root, name } = await fresh();
  await execute(name, "update", { version: 2 });
  await execute(name, "edit");
  await execute(name, "update", { version: 3 });
  consistent(root, 3, "synthetic-1");
  await execute(name, "edit");
  const original = inspect(active(root), 3);
  await expect(execute(name, "rollback")).rejects.toThrow("CONFIRM");
  await expect(execute(name, "rollback", { confirm: true, fault: "no-space" })).rejects.toThrow("NO_SPACE");
  crash(name, "selected", "rollback", "--confirm");
  crash(name, "discarded", "launch");
  await execute(name, "launch");
  consistent(root, 3, "synthetic-2");
  crash(name, "committed", "rollback", "--confirm");
  const target = load(root).tx!.target;
  for (const phase of ["cleaning", "archived", "retired", "retired", "ready-flushed"]) {
    crash(name, phase, "launch");
    expect(inspect(join(root, pairPath(target)), 2).note).toBe("synthetic-1");
  }
  await execute(name, "launch");
  consistent(root, 2, "synthetic-1");
  const archives = join(root, "archives");
  expect(readdirSync(archives)).toHaveLength(1);
  const archive = join(archives, readdirSync(archives)[0]!);
  expect(inspect(archive, 3)).toEqual(original);
  await expect(execute(name, "rollback", { confirm: true })).rejects.toThrow("NO_SNAPSHOT");
  await execute(name, "update", { version: 3 });
  await execute(name, "rollback", { confirm: true });
  expect(readdirSync(archives)).toHaveLength(2);
  expect(inspect(archive, 3)).toEqual(original);
}, 20000);

test.each(["timeout","crash","corrupt","wrong-path","no-space","migration-crash"] as const)(
  "failure %s rejects update and retains the original", async fault => {
    const { name, root } = await fresh();
    const codes = { timeout: "TIMEOUT", crash: "CHILD_FAILED", corrupt: "INVENTORY",
      "wrong-path": "CHILD_FAILED", "no-space": "NO_SPACE", "migration-crash": "CHILD_FAILED" };
    await expect(execute(name, "update", { version: 2, fault })).rejects.toThrow(codes[fault]);
    consistent(root, 1);
    expect(readdirSync(join(root, "archives"))).toEqual([]);
  });

test("gate denies a second process before exclusivity, an uncooperative lease and held database prevent copying", async () => {
  const { name, root } = await fresh();
  const phases: string[] = [];
  const cut = (phase: string) => {
    phases.push(phase);
    if (phase === "gate") {
      expect(invoke(name, "launch").err).toBe("LAUNCH_DENIED");
      lock(join(root, "exclusive"))();
    }
  };
  for (const [file, error] of [["session","SESSION_BUSY"], [join(active(root), "data/demo.sqlite"),"FILE_BUSY"]] as const) {
    const close = lock(file === "session" ? join(root, file) : file);
    try { await expect(execute(name, "update", { version: 2, cut })).rejects.toThrow(error); }
    finally { close(); }
    expect(phases.splice(0)).toEqual(["gate"]);
    consistent(root, 1);
  }
}, 10000);

test("a cooperating application actually exits before takeover", async () => {
  const { name, root } = await fresh();
  const child = Bun.spawn([process.execPath, cli, name, "serve"], { stdout: "pipe", stderr: "ignore" });
  try {
    const line = await child.stdout.getReader().read();
    expect(new TextDecoder().decode(line.value).trim()).toBe("SERVING");
    await execute(name, "update", { version: 2 });
    expect(await child.exited).toBe(0);
    consistent(root, 2);
  } finally { if (child.exitCode === null) child.kill(); }
}, 10000);

test.each(["committed-flushed", "committed"])("exception at %s follows the persisted decision", async phase => {
  const { root, name } = await fresh();
  const cut = (at: string) => {
    if (at === phase) throw new Error("SENSITIVE_PROBE");
  };
  await expect(execute(name, "update", { version: 2, cut })).rejects.toThrow("SENSITIVE_PROBE");
  expect(readFileSync(join(root, "events.log"), "utf8")).not.toContain("SENSITIVE_PROBE");
  await execute(name, "launch");
  consistent(root, phase === "committed" ? 2 : 1);
});

test("incomplete retirement resumes and never erases an unverified archive or the new active pair", async () => {
  const { root, name } = await fresh();
  await execute(name, "update", { version: 2 });
  await execute(name, "edit");
  const old = active(root);
  crash(name, "archived", "rollback", "--confirm");
  const target = join(root, pairPath(load(root).tx!.target));
  const folder = join(root, "archives");
  const archive = join(folder, readdirSync(folder)[0]!);
  const note = join(archive, "data/note.txt");
  writeFileSync(note, "synthetic-8");
  for (let i = 0; i < 2; i++) {
    await expect(execute(name, "launch")).rejects.toThrow("ARCHIVE");
    expect(inspect(old, 2).note).toBe("synthetic-1");
    expect(inspect(target, 1).note).toBe("synthetic-0");
    expect(inspect(archive, 2).note).toBe("synthetic-8");
  }
  writeFileSync(note, "synthetic-1");
  unlinkSync(join(old, "app/fixture.js"));
  await execute(name, "launch");
  expect(inspect(archive, 2).note).toBe("synthetic-1");
  consistent(root, 1);
});

test("name, marker, journal and pointer cannot redirect a launch", async () => {
  const { root, name } = await fresh();
  for (const input of ["..", "../outside", "c:\\anything", "lab:a", ".\\temp", "\\\\host\\x"]) {
    await expect(execute(input, "init")).rejects.toThrow("LAB_NAME");
  }
  await expect(execute(name, "init")).rejects.toThrow("LAB_EXISTS");
  for (const file of ["lab.json", "current.json", "journal.json"]) {
    const path = join(root, file);
    const original = readFileSync(path);
    unlinkSync(path);
    expect(invoke(name, "launch").exit).toBe(1);
    writeFileSync(path, '{"pair":"../../SENSITIVE_PROBE"}');
    const result = invoke(name, "launch");
    expect(result.exit).toBe(1);
    expect(result.err).not.toContain("SENSITIVE_PROBE");
    expect(result.err).not.toContain(root);
    writeFileSync(path, original);
  }
  const bad = load(root);
  bad.active.key = "../x";
  expect(() => save(root, bad)).toThrow("JOURNAL");
  expect(readFileSync(join(root, "events.log"), "utf8")).not.toContain("SENSITIVE_PROBE");
  consistent(root, 1);
});

test("junctions in staging and nested paths and hard links cannot redirect reads, writes or deletion", async () => {
  const { root, name } = await fresh();
  const outside = join(sandbox, id());
  mkdirSync(outside);
  const witness = join(outside, "witness");
  writeFileSync(witness, "unchanged");
  for (const path of [join(root, "staging"), join(active(root), "data"), join(root, "packages/2")]) {
    const tmp = join(outside, "original");
    renameSync(path, tmp);
    symlinkSync(outside, path, "junction");
    try {
      await expect(execute(name, "update", { version: 2 })).rejects.toThrow("UNSAFE_PATH");
    } finally { rmdirSync(path); renameSync(tmp, path); }
  }
  for (const path of [join(root, "events.log"), join(active(root), "data/note.txt")]) {
    const tmp = join(outside, "original");
    renameSync(path, tmp);
    linkSync(witness, path);
    try { await expect(execute(name, "launch")).rejects.toThrow("UNSAFE_PATH"); }
    finally { unlinkSync(path); renameSync(tmp, path); }
  }
  crash(name, "partial-stage", "update", "2");
  const link = join(root, "staging", load(root).tx!.target, "trap");
  symlinkSync(outside, link, "junction");
  try { await expect(execute(name, "launch")).rejects.toThrow("UNSAFE_PATH"); }
  finally { rmdirSync(link); }
  await execute(name, "launch");
  expect(readFileSync(witness, "utf8")).toBe("unchanged");
  consistent(root, 1);
});

test("rejects foreign metadata, modified program, wrong version and downgrade without running input", async () => {
  const { name, root } = await fresh();
  for (const file of ["manifest.json", "fixture.js", "resource.txt"]) {
    const path = join(root, "packages/2", file);
    const original = readFileSync(path);
    writeFileSync(path, "throw Error('SENSITIVE_PROBE')");
    expect(invoke(name, "update", "2")).toEqual({ exit: 1, out: "", err: "PACKAGE" });
    writeFileSync(path, original);
  }
  await expect(execute(name, "update", { version: 3 })).rejects.toThrow("VERSION");
  await execute(name, "update", { version: 2 });
  await expect(execute(name, "update", { version: 1 })).rejects.toThrow("VERSION");
  await expect(execute(name, "update", { version: 2 })).rejects.toThrow("VERSION");
  expect(readFileSync(join(root, "events.log"), "utf8")).not.toContain("SENSITIVE_PROBE");
  consistent(root, 2);
});

test("corrupt backup and modified active database are refused", async () => {
  const { name, root } = await fresh();
  await execute(name, "update", { version: 2 });
  const backup = join(root, pairPath(load(root).undo!.key));
  writeFileSync(join(backup, "data/note.txt"), "synthetic-8");
  await expect(execute(name, "rollback", { confirm: true })).rejects.toThrow("SNAPSHOT");
  expect(inspect(active(root), 2).note).toBe("synthetic-0");
  expect(readdirSync(join(root, "staging"))).toEqual([]);
  writeFileSync(join(active(root), "data/demo.sqlite"), "SENSITIVE_PROBE");
  const launch = invoke(name, "launch");
  expect(launch.exit).toBe(1);
  expect(launch.err).not.toContain("SENSITIVE_PROBE");
});

test("damaged committed pair blocks cleanup and never silently falls back", async () => {
  const { name, root } = await fresh();
  crash(name, "committed", "update", "2");
  const tx = load(root).tx!;
  const file = join(root, pairPath(tx.target), "app/resource.txt");
  const bytes = readFileSync(file);
  writeFileSync(file, "bad");
  expect(invoke(name, "launch").exit).toBe(1);
  expect(load(root).tx).toEqual(tx);
  expect(readFileSync(join(root, "current.json"), "utf8")).toBe(pointer(tx.target));
  expect(existsSync(active(root))).toBe(true);
  writeFileSync(file, bytes);
  await execute(name, "launch");
  consistent(root, 2);
});

test("moving the entire closed lab changes no relative references", async () => {
  const { name, root } = await fresh();
  crash(name, "committed", "update", "2");
  const next = id();
  const moved = labRoot(next, true);
  renameSync(root, moved);
  names[names.indexOf(name)] = next;
  await execute(next, "launch");
  consistent(moved, 2);
  for (const file of ["journal.json","current.json","events.log"]) {
    expect(readFileSync(join(moved, file), "utf8")).not.toContain(name);
  }
});
