import { Database } from "bun:sqlite";
import { expect, test } from "bun:test";
import { readdirSync } from "node:fs";
import { join } from "node:path";
import { id, load, pairPath } from "./journal";
import { editNote, initializeSidecar, inspectSidecar, isolated, sidecarOps, withSidecar } from "./sidecar";
import { change, recover, verifyActive } from "./transaction";
import { exists, removeTree } from "./windows";

const ops = sidecarOps();
const pass = () => {};
const active = (root: string) => join(root, pairPath(load(root).active.key));

async function fresh(task: (root: string, name: string) => Promise<void>) {
  const name = id();
  const root = await initializeSidecar(name);
  try { await task(root, name); }
  finally { removeTree(root); }
}

function ready(root: string, version: number) {
  const state = load(root);
  expect(state.tx).toBeNull();
  expect(state.nextDatabase).toBeUndefined();
  expect(state.active.version).toBe(version);
  verifyActive(root, state, ops);
  expect(readdirSync(join(root, "staging"))).toEqual([]);
  expect(readdirSync(join(root, "sets")).sort()).toEqual(
    [state.active.key, ...(state.undo ? [state.undo.key] : [])].sort());
  if (state.undo) {
    expect(inspectSidecar(join(root, pairPath(state.undo.key)), state.undo.version).seal).toBe(state.undo.seal);
  }
  return inspectSidecar(active(root), version);
}

// A real process exit bypasses finally, including the exclusive lease release.
function worker(root: string, name: string, action: "commit" | "recover" | "edit") {
  const script = `
    import { editNote, sidecarOps, withSidecar } from "./sidecar";
    import { change, recover, verifyActive } from "./transaction";
    await withSidecar(process.env.LAB_NAME, async root => {
      const ops = sidecarOps();
      const cut = phase => { if (phase === "committed") process.exit(86); };
      const state = recover(root, ops, cut);
      verifyActive(root, state, ops);
      if (process.env.ACTION === "commit") await change(root, ops, "update", cut);
      if (process.env.ACTION === "edit") editNote(root, cut);
    });
  `;
  const child = Bun.spawnSync([process.execPath, "--no-install", "-e", script], {
    cwd: import.meta.dir, stdin: "ignore", env: { ...isolated(root), LAB_NAME: name, ACTION: action },
  });
  expect(child.stderr.toString()).toBe("");
  expect(child.exitCode).toBe(action === "commit" ? 86 : 0);
}

test("real list refusal during candidate self-check preserves the original 80 database", () =>
  fresh(async (root, name) => {
    const initial = load(root);
    const original = ready(root, 80);
    await withSidecar(name, async () => {
      await expect(change(root, sidecarOps(true), "update", pass)).rejects.toThrow("LIST");
      const tx = load(root).tx!;
      expect(tx.phase).toBe("checking");
      expect(tx.success).toBeNull();
      expect(inspectSidecar(join(root, pairPath(tx.target)), 81).note).toBeNull();
      expect(recover(root, ops, pass)).toEqual(initial);
      expect(ready(root, 80)).toEqual(original);
      expect(readdirSync(join(root, "archives"))).toEqual([]);
    });
  }), 60000);

test("80 to 81 survives process loss, then rollback archives the exact edited 81 pair", () =>
  fresh(async (root, name) => {
    const initial = ready(root, 80);
    const old = active(root);
    worker(root, name, "commit");
    const tx = load(root).tx!;
    expect(tx.phase).toBe("committed");
    expect(inspectSidecar(old, 80)).toEqual(initial);
    worker(root, name, "recover");
    const migrated = ready(root, 81);
    expect(migrated.seal).toBe(tx.success!.seal);
    expect(migrated.note).toBeNull();
    expect(exists(old)).toBe(false);
    expect(load(root).undo!.seal).toBe(initial.seal);
    worker(root, name, "recover");
    expect(ready(root, 81)).toEqual(migrated);
    worker(root, name, "edit");
    const edited = ready(root, 81);
    expect(edited.note).toBe("after update");
    expect(edited.database).not.toBe(migrated.database);
    await withSidecar(name, () => change(root, ops, "rollback", pass));
    worker(root, name, "recover");
    expect(ready(root, 80)).toEqual(initial);
    expect(load(root).undo).toBeNull();
    const archives = join(root, "archives");
    const names = readdirSync(archives);
    expect(names).toHaveLength(1);
    expect(names[0]!.endsWith("-" + edited.seal)).toBe(true);
    expect(inspectSidecar(join(archives, names[0]!), 81)).toEqual(edited);
  }), 90000);

function unannounced(dir: string) {
  const db = new Database(join(dir, "data/profiles.sqlite"), { readwrite: true, create: false });
  try { db.exec("PRAGMA user_version=987"); }
  finally { db.close(); }
}

test("interrupted note publication accepts only the old or intended database", () =>
  fresh(async (root, name) => withSidecar(name, async () => {
    await change(root, ops, "update", pass);
    const original = ready(root, 81);
    for (const point of ["edit-prepared", "edit-published"]) {
      expect(() => editNote(root, phase => { if (phase === point) throw Error(point); })).toThrow(point);
      const pending = load(root);
      expect(pending.nextDatabase).toBeDefined();
      await expect(change(root, ops, "rollback", pass)).rejects.toThrow("EDIT_PENDING");
      recover(root, ops, pass);
      const current = ready(root, 81);
      if (point === "edit-prepared") expect(current).toEqual(original);
      else {
        expect(current.database).toBe(pending.nextDatabase!);
        expect(current.note).toBe("after update");
      }
    }
    expect(() => editNote(root, phase => { if (phase === "edit-prepared") throw Error("stop"); })).toThrow("stop");
    unannounced(active(root));
    expect(() => recover(root, ops, pass)).toThrow("DATABASE_HASH");
  })), 60000);

test("valid SQLite edits outside the protocol cannot be blessed or restored from a closed snapshot", () =>
  fresh(async (root, name) => withSidecar(name, async () => {
    await change(root, ops, "update", pass);
    const original = load(root);
    unannounced(join(root, pairPath(original.undo!.key)));
    await expect(change(root, ops, "rollback", pass)).rejects.toThrow("SNAPSHOT");
    expect(recover(root, ops, pass)).toEqual(original);
    unannounced(active(root));
    expect(() => editNote(root, pass)).toThrow("DATABASE_HASH");
    await expect(change(root, ops, "rollback", pass)).rejects.toThrow("DATABASE_HASH");
    expect(load(root)).toEqual(original);
    expect(readdirSync(join(root, "archives"))).toEqual([]);
  })), 60000);
