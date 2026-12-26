// The caller owns admission, process shutdown and the exclusive root lease.
// No format, migration SQL, package code or user profile paths belong here.
import { join } from "node:path";
import { checkPointer, id, load, pairPath, save, select,
  type Cut, type Journal, type Operation } from "./journal";
import { exists, move, plain, removeTree, requireLab } from "./windows";

export interface PairOps {
  inspect(dir: string, version: number): { seal: string; database: string };
  snapshot(from: string, to: string, version: number, seal: string, partial: () => void): void;
  stage(root: string, from: string, key: string, version: number,
    partial: () => void, migrate: () => void): Promise<void>;
  check(root: string, relative: string, version: number): Promise<string>;
}

export const operationPaths = (root: string, { active, undo }: Journal, tx: Operation) => ({
  old: join(root, pairPath(active.key)),
  previous: undo && join(root, pairPath(undo.key)),
  stage: join(root, "staging", tx.target),
  target: join(root, pairPath(tx.target)),
  copy: join(root, tx.kind === "update" ? "sets" : "staging", tx.copy),
  archive: join(root, "archives", tx.copy + "-" + tx.originalSeal),
});

export function verifyActive(root: string, state: Journal, ops: PairOps) {
  checkPointer(root, state);
  requireLab(state.nextDatabase === undefined, "EDIT_PENDING");
  const { active } = state;
  const report = ops.inspect(join(root, pairPath(active.key)), active.version);
  requireLab(report.database === active.database, "DATABASE_HASH");
  return report;
}

// Under the same exclusive lease, authorize exactly one prepared database
// replacement. Never learn a new trusted hash from an unannounced disk change.
export function replaceDatabase(root: string, ops: PairOps, prepare: (dir: string) => {
  database: string; publish: () => void;
}, cut: Cut) {
  const state = load(root);
  verifyActive(root, state, ops);
  const prepared = prepare(join(root, pairPath(state.active.key)));
  verifyActive(root, state, ops);
  state.nextDatabase = prepared.database;
  save(root, state);
  cut("edit-prepared");
  prepared.publish();
  cut("edit-published");
  const result = recover(root, ops, cut);
  requireLab(result.active.database === prepared.database, "EDIT_FAILED");
  return result;
}

// Re-read the on-disk decision even in the error handler. An exception after a
// successful rename of the commit record must never enter the rollback branch.
export function recover(root: string, ops: PairOps, cut: Cut) {
  const state = load(root);
  const { active, undo, tx } = state;
  if (!tx) {
    if (state.nextDatabase !== undefined) {
      checkPointer(root, state);
      const { database } = ops.inspect(join(root, pairPath(active.key)), active.version);
      requireLab(database === active.database || database === state.nextDatabase, "DATABASE_HASH");
      active.database = database;
      delete state.nextDatabase;
      save(root, state, cut);
    }
    return state;
  }
  const { old, previous, stage, target, copy, archive } = operationPaths(root, state, tx);
  if (!tx.success) {
    requireLab(ops.inspect(old, active.version).seal === tx.originalSeal, "ORIGINAL");
    tx.phase = "reverting";
    save(root, state, cut);
    select(root, active.key, cut);
    // The old pair and previous undo slot are never touched before commit.
    removeTree(stage);
    removeTree(target);
    cut("discarded");
    removeTree(copy);
  } else {
    const version = tx.kind === "update" ? active.version + 1 : undo!.version;
    const verified = ops.inspect(target, version);
    requireLab(verified.seal === tx.success.seal && verified.database === tx.success.database, "COMMITTED_PAIR");
    tx.phase = "cleaning";
    save(root, state, cut);
    select(root, tx.target, cut);
    if (tx.kind === "rollback") {
      // Publish once, never replace or garbage-collect archives. A second crash
      // between this move and retiring the former active set is harmless.
      if (!exists(archive)) {
        requireLab(ops.inspect(copy, active.version).seal === tx.originalSeal, "ARCHIVE");
        move(copy, archive);
        cut("archived");
      }
      requireLab(!exists(copy) && ops.inspect(archive, active.version).seal === tx.originalSeal, "ARCHIVE");
    } else {
      requireLab(ops.inspect(copy, active.version).seal === tx.originalSeal, "SNAPSHOT");
    }
    removeTree(old);
    cut("retired");
    if (previous) removeTree(previous);
    state.active = { key: tx.target, version, database: verified.database, run: tx.success.run };
    state.undo = tx.kind === "update" ? { key: tx.copy, version: active.version, seal: tx.originalSeal } : null;
  }
  state.tx = null;
  save(root, state, cut);
  return state;
}

export async function change(root: string, ops: PairOps, kind: Operation["kind"], cut: Cut) {
  const state = load(root);
  const { active, undo } = state;
  requireLab(kind !== "rollback" || undo, "NO_SNAPSHOT");
  const original = verifyActive(root, state, ops);
  const tx: Operation = {
    kind, target: id(), copy: id(), originalSeal: original.seal, phase: "copying", success: null,
  };
  const { old, previous, stage, target, copy, archive } = operationPaths(root, state, tx);
  requireLab(![stage, target, copy, archive].some(exists), "COLLISION");
  state.tx = tx;
  function phase(next: Operation["phase"]) {
    tx.phase = next;
    save(root, state, cut);
  }
  phase("copying");
  ops.snapshot(old, copy, active.version, original.seal, () => cut("partial-copy"));
  phase("staging");
  const version = kind === "update" ? active.version + 1 : undo!.version;
  if (kind === "update") {
    await ops.stage(root, copy, tx.target, version, () => cut("partial-stage"), () => phase("migrating"));
  } else {
    ops.snapshot(previous!, stage, version, undo!.seal, () => cut("partial-stage"));
  }
  const candidate = ops.inspect(stage, version);
  phase("publishing");
  plain(stage, true);
  move(stage, target);
  cut("published");
  phase("switching");
  select(root, tx.target, cut);
  phase("checking");
  const run = await ops.check(root, pairPath(tx.target), version);
  cut("checked");
  requireLab(ops.inspect(target, version).seal === candidate.seal &&
    ops.inspect(copy, active.version).seal === original.seal, "VERIFY");
  tx.success = { run, database: candidate.database, seal: candidate.seal };
  phase("committed");
  return recover(root, ops, cut);
}
