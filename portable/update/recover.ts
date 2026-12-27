import { readdirSync, unlinkSync } from "node:fs";
import { join } from "node:path";
import { marker } from "../layout.ts";
import { importPending, journal, pointer, pendingWrites as temps } from "../managed-contract.ts";
import managedMarker from "../managed-marker.json";
import { MAX_STATE_BYTES, REVOCATION_STATE_FILE, sha256Hex } from "./contract.ts";
import { decode, decodeUndo, encode, nextUndo, valid, type Operation, type Undo } from "./operation.ts";
import { discard, inventory, treeHash } from "./tree.ts";
import type { ValidatedTrustConfig } from "./trust.ts";
import { inspectInstalledManagedRoot, verifyPersistedBaseline } from "./verify.ts";
import { probeUnused, windowsHostFs as fs, withStoppedRoot } from "./windows.ts";

export const block = "update.block";
export const work = "update-work";
export const undoFile = "undo.json";
export const launchers = ["AliasModePortable.exe", "aliasmode-cli.exe", "aliasmode-mcp.exe"] as const;
const resultFile = "update-result.json";
export function tornWrite(root: string) {
  return temps.some(name => fs.exists(join(root, name)));
}
const same = (left: Undo | null, right: Undo | null) => JSON.stringify(left) === JSON.stringify(right);

export function readUndo(root: string) {
  const file = join(root, undoFile);
  return fs.exists(file) ? decodeUndo(fs.readSmallFile(file, 4096)) : null;
}

export function idleUndo(root: string, active: string) {
  const undo = readUndo(root);
  valid(!undo || undo.active === active);
  const keys = readdirSync(join(root, "sets"));
  valid(keys.length === 1 && keys[0] === active);
  const backups = readdirSync(root).filter(n => /^undo-/i.test(n));
  valid(undo ? backups.length === 1 && backups[0] === "undo-" + undo.key : !backups.length);
  if (undo) fs.plain(join(root, "undo-" + undo.key), true);
  return undo;
}

export function paths(root: string, tx: Operation) {
  return {
    active: join(root, "sets", tx.old),
    candidate: join(root, "sets", tx.next),
    backup: join(root, (tx.kind === "apply" ? "undo-" : "archive-") + tx.old),
    previous: tx.previous ? join(root, "undo-" + tx.previous.key) : null,
    scratch: join(root, work),
  };
}

export function record(root: string, tx: Operation) {
  const bytes = Buffer.from(encode(tx));
  decode(bytes);
  fs.atomicWrite(join(root, block), bytes);
  valid(fs.readSmallFile(join(root, block), 4096).equals(bytes));
}

export function readOperation(root: string) {
  return decode(fs.readSmallFile(join(root, block), 4096));
}

export function floorHash(root: string) {
  return sha256Hex(fs.readSmallFile(join(root, REVOCATION_STATE_FILE), MAX_STATE_BYTES));
}

function metadata(root: string, tx: Operation) {
  for (const name of importPending) valid(!fs.exists(join(root, name)));
  const read = (file: string) => fs.readSmallFile(join(root, file), 1024).toString();
  valid(read(marker) === JSON.stringify(managedMarker) && floorHash(root) === tx.floor);
  for (const name of ["portable", "portable.txt"]) valid(!fs.exists(join(root, name)));
  for (const name of launchers) fs.plain(join(root, name), false);
  for (const name of ["session.lock", "access.lock", "gate.lock"]) valid(fs.plain(join(root, name), false) === 0);
  fs.plain(join(root, "sets"), true);
  valid(readdirSync(join(root, "sets")).every(key => key === tx.old || key === tx.next));
  for (const name of readdirSync(root).filter(n => /^undo-/i.test(n))) {
    valid((tx.previous && name === "undo-" + tx.previous.key) || (tx.kind === "apply" && name === "undo-" + tx.old));
  }
  const current = read("current.json");
  const idle = read("journal.json");
  const committed = tx.phase === "committed";
  valid(current === pointer(tx.old) ? !committed : current === pointer(tx.next) && (committed || tx.phase === "switch"));
  valid(idle === journal(tx.old) || (committed && idle === journal(tx.next)));
  const undo = readUndo(root);
  valid(same(undo, tx.previous) || (committed && same(undo, nextUndo(tx))));
  return { current, idle, undo };
}

function checkWrites(root: string) {
  for (const name of [block, "current.json", "journal.json", undoFile, resultFile, ...temps]) {
    const path = join(root, name);
    if (!fs.exists(path)) continue;
    fs.plain(path, false);
    probeUnused(path, false);
  }
}

function clearTemps(root: string) {
  for (const name of temps) {
    const file = join(root, name);
    if (fs.exists(file)) unlinkSync(file);
  }
}

/** drain is durable before waiting for session. Nothing else has been touched. */
export function cancelDrain(root: string, reason: Operation["reason"] | "INTERRUPTED" = "INTERRUPTED") {
  const tx = readOperation(root);
  valid(tx.phase === "drain");
  metadata(root, tx);
  const p = paths(root, tx);
  valid(!fs.exists(p.scratch) && !fs.exists(p.backup) && !fs.exists(p.candidate));
  fs.plain(p.active, true);
  fs.plain(join(p.active, "app"), true);
  fs.plain(join(p.active, "data"), true);
  checkWrites(root);
  clearTemps(root);
  fs.atomicWrite(join(root, resultFile), JSON.stringify({
    schema: 1, id: tx.next, kind: tx.kind, result: "restored", reason,
  }));
  unlinkSync(join(root, block));
}

export function preflight(root: string, tx: Operation) {
  const state = metadata(root, tx);
  checkWrites(root);
  const p = paths(root, tx);
  // All affected trees, including partial and inactive ones, before changing
  // a pointer or deleting a single file. An orphan probe also owns these locks.
  for (const path of Object.values(p)) {
    if (path && fs.exists(path)) inventory(path, true);
  }
  return state;
}

/** Must own gate, session and access. Decisions always come from durable
 * bytes, even after an exception while writing the success point. */
export function reconcile(root: string) {
  const tx = readOperation(root);
  valid(tx.phase !== "drain");
  const { current, idle, undo } = preflight(root, tx);
  const p = paths(root, tx);
  const committed = tx.phase === "committed";
  if (committed) {
    valid(treeHash(p.candidate) === tx.destination && treeHash(p.backup) === tx.source);
  } else {
    valid(treeHash(p.active) === tx.source);
    if (p.previous) valid(treeHash(p.previous) === tx.previous!.digest);
    if (tx.phase === "prepare" || tx.phase === "switch") valid(treeHash(p.backup) === tx.source);
  }
  clearTemps(root);
  if (!committed) {
    if (current !== pointer(tx.old)) fs.atomicWrite(join(root, "current.json"), pointer(tx.old));
    // Now even an interruption half way through deleting a verified backup
    // can be distinguished from unexpected loss of that backup before abort.
    if (tx.phase !== "abort") record(root, { ...tx, phase: "abort", destination: null });
    discard(p.candidate);
    discard(p.backup);
  } else {
    if (idle !== journal(tx.next)) fs.atomicWrite(join(root, "journal.json"), journal(tx.next));
    const keep = nextUndo(tx);
    if (!same(undo, keep)) {
      if (keep) fs.atomicWrite(join(root, undoFile), encode(keep));
      else unlinkSync(join(root, undoFile));
    }
    discard(p.active);
    if (p.previous) discard(p.previous);
  }
  discard(p.scratch);
  const active = committed ? tx.next : tx.old;
  idleUndo(root, active);
  valid(fs.readSmallFile(join(root, "current.json"), 1024).toString() === pointer(active));
  valid(fs.readSmallFile(join(root, "journal.json"), 1024).toString() === journal(active));
  // One bounded diagnostic, never include a path, exception text or command line.
  fs.atomicWrite(join(root, resultFile), JSON.stringify({
    schema: 1, id: tx.next, kind: tx.kind, result: committed ? "committed" : "restored",
    reason: committed ? null : tx.reason ?? "INTERRUPTED",
  }));
  unlinkSync(join(root, block));
  return committed ? "committed" : "restored";
}

export function pendingStatus(root: string, trust: ValidatedTrustConfig) {
  const tx = readOperation(root);
  verifyPersistedBaseline(fs.readSmallFile(join(root, REVOCATION_STATE_FILE), MAX_STATE_BYTES), trust);
  metadata(root, tx);
  return { kind: tx.kind, phase: tx.phase };
}

export function recover(root: string, trust: ValidatedTrustConfig) {
  return fs.withGateLock(root, () => {
    if (!fs.exists(join(root, block))) {
      // No published transaction: temporary bytes never authorize promotion,
      // deletion of a tree, or rollback of the last published revocation list.
      if (tornWrite(root)) {
        const ignored = new Set(temps.map(name => join(root, name)));
        const view = { ...fs, exists: (file: string) => !ignored.has(file) && fs.exists(file) };
        const { activeKey } = inspectInstalledManagedRoot(root, trust, view);
        idleUndo(root, activeKey);
        checkWrites(root);
        clearTemps(root);
      }
      const { activeKey } = inspectInstalledManagedRoot(root, trust, fs);
      idleUndo(root, activeKey);
      return "idle";
    }
    if (pendingStatus(root, trust).phase === "drain") {
      cancelDrain(root);
      return "restored";
    }
    return withStoppedRoot(root, () => reconcile(root));
  });
}
