import { appendFileSync, mkdirSync, readdirSync, statfsSync, unlinkSync } from "node:fs";
import { join } from "node:path";
import { id, load, pairPath, pointer, save, type Cut } from "./journal";
import { buildPackage, inspect, marker, runFixture, seed, snapshot, stageUpdate,
  stopped, verifyPackage, type Fault } from "./pair";
import { change, operationPaths, recover, verifyActive, type PairOps } from "./transaction";
import { checkedTree, create, exists, labRoot, lock, move, plain, read, reason, removeTree,
  requireLab, tryLock } from "./windows";

const folders = ["sets", "archives", "staging", "packages", "roaming", "local"];
const locks = ["gate", "session", "exclusive"];
const metadata = ["lab.json", "journal.json", "current.json", "events.log", ...locks];
const temporary = ["journal.json.tmp", "current.json.tmp", "note.tmp"];
const allowed = new Set([...folders, ...metadata, ...temporary]);

function initialize(name: string) {
  const root = labRoot(name, true);
  const fresh = root + "-init-" + id();
  mkdirSync(fresh);
  try {
    for (const dir of folders) mkdirSync(join(fresh, dir));
    for (const file of [...locks, "events.log"]) create(join(fresh, file), "");
    create(join(fresh, "lab.json"), marker);
    for (const v of [2, 3]) buildPackage(join(fresh, "packages", String(v)), v);
    const key = id();
    const { database } = seed(join(fresh, pairPath(key)));
    create(join(fresh, "current.json"), pointer(key));
    save(fresh, { schema: 1, active: { key, version: 1, database, run: null }, undo: null, tx: null });
    move(fresh, root);
    return { version: 1 };
  } catch (error) {
    removeTree(fresh);
    throw error;
  }
}

function validateRoot(root: string) {
  requireLab(read(join(root, "lab.json")).equals(Buffer.from(marker)), "MARKER");
  for (const name of readdirSync(root)) {
    requireLab(allowed.has(name), "ROOT_LAYOUT");
    plain(join(root, name), folders.includes(name));
  }
  for (const dir of folders) plain(join(root, dir), true);
  for (const file of locks) plain(join(root, file), false);
}

function log(root: string, event: string) {
  try {
    const file = join(root, "events.log");
    plain(file, false);
    appendFileSync(file, JSON.stringify({ at: Date.now(), event }) + "\n");
  } catch { /* Diagnostics are not transaction state. */ }
}

function checkStopped(root: string, initial: ReturnType<typeof load>) {
  const { tx } = initial;
  if (!tx) stopped(join(root, pairPath(initial.active.key)));
  else {
    const { old, previous, stage, target, copy, archive } = operationPaths(root, initial, tx);
    const trees = [old, previous, stage, target, copy];
    if (tx.kind === "rollback" && tx.success) trees.push(archive);
    for (const tree of trees) {
      if (!tree) continue;
      for (const [path, dir] of checkedTree(tree)) if (!dir) lock(path, "FILE_BUSY")();
    }
    const current = join(root, "current.json");
    if (exists(current)) lock(current, "FILE_BUSY")();
  }
  const leftovers = temporary.map(file => join(root, file)).filter(exists);
  for (const file of leftovers) lock(file, "FILE_BUSY")();
  return leftovers;
}

function preflight(root: string, fault?: Fault) {
  // Upper bound: five files capped at 1 MiB per pair, two full pairs,
  // one migration result plus metadata, allocation overhead and 64 MiB reserve.
  const disk = statfsSync(root);
  requireLab(fault !== "no-space" && disk.bavail * disk.bsize >= 80 * 1024 * 1024, "NO_SPACE");
}

export type Command = "init" | "launch" | "update" | "rollback" | "edit" | "serve";
export type Options = {
  confirm?: boolean; version?: number; fault?: Fault; cut?: Cut;
};

export async function execute(name: string, command: Command, options: Options = {}) {
  if (command === "init") return initialize(name);
  const root = labRoot(name);
  const cut = options.cut ?? (() => {});
  const changing = command === "update" || command === "rollback";
  const gate = join(root, "gate");
  const session = join(root, "session");
  requireLab(command !== "rollback" || options.confirm, "CONFIRM");
  requireLab(read(join(root, "lab.json")).equals(Buffer.from(marker)), "MARKER");
  // A launch never waits for the updater. Preflight uses no live database.
  if (changing) preflight(root, options.fault);
  const admit = lock(gate, "LAUNCH_DENIED");
  let release: (() => void) | undefined;
  let lease: (() => void) | undefined;
  let gateHeld = true;
  const ops: PairOps = {
    inspect, snapshot,
    async stage(...args) {
      await stageUpdate(...args, options.fault);
      if (options.fault === "corrupt") unlinkSync(join(root, "staging", args[2], "data/note.txt"));
    },
    check: (base, relative, v) => runFixture(base, relative, v, "check", options.fault),
  };
  try {
    validateRoot(root);
    cut("gate");
    // A non-sharing handle would otherwise make load fail as a generic I/O error.
    lock(join(root, "journal.json"), "FILE_BUSY")();
    const initial = load(root);
    if (!initial.tx && command === "update") {
      requireLab(options.version === initial.active.version + 1, "VERSION");
      verifyPackage(join(root, "packages", String(options.version)), options.version);
    }
    const deadline = Date.now() + (changing ? 1500 : 0);
    do {
      lease = tryLock(session) ?? undefined;
      if (lease) break;
      requireLab(Date.now() < deadline, "SESSION_BUSY");
      await Bun.sleep(20);
    } while (true);
    const leftovers = checkStopped(root, initial);
    cut("stopped");
    release = lock(join(root, "exclusive"));
    cut("exclusive");
    for (const file of leftovers) {
      plain(file, false);
      unlinkSync(file);
    }
    if (initial.tx) log(root, initial.tx.success ? "RESUME_CLEANUP" : "RESUME_ROLLBACK");
    let state = recover(root, ops, cut);
    verifyActive(root, state, ops);

    if (changing) {
      if (command === "update") {
        requireLab(options.version === state.active.version + 1, "VERSION");
        verifyPackage(join(root, "packages", String(options.version)), options.version);
      }
      preflight(root, options.fault);
      log(root, command === "update" ? "UPDATE" : "ROLLBACK");
      try {
        state = await change(root, ops, command, cut);
      } catch (error) {
        // Never retry a post-commit cleanup as a new update or rollback.
        if (load(root).tx?.success === null) {
          log(root, "AUTO_ROLLBACK");
          recover(root, ops, cut);
        }
        throw error;
      }
    } else {
      const current = pairPath(state.active.key);
      await ops.check(root, current, state.active.version);
      if (command === "edit") {
        const note = join(root, current, "data/note.txt");
        const n = Number(read(note).toString().slice("synthetic-".length));
        requireLab(n < 99999999, "NOTE");
        const temp = join(root, "note.tmp");
        create(temp, "synthetic-" + (n + 1));
        move(temp, note, true);
      }
    }
    verifyActive(root, state, ops);
    log(root, "OK");
    if (command === "serve") {
      // Model a cooperative application. Hold the session lease after admission
      // and quit when the updater requests shutdown by holding the gate.
      release();
      release = undefined;
      admit();
      gateHeld = false;
      cut("serving");
      const until = Date.now() + 15000;
      while (Date.now() < until) {
        await Bun.sleep(30);
        const probe = tryLock(gate);
        if (!probe) break;
        probe();
      }
    }
    return { version: state.active.version, rollback: !!state.undo };
  } catch (error) {
    log(root, reason(error));
    throw error;
  } finally {
    release?.();
    lease?.();
    if (gateHeld) admit();
  }
}
