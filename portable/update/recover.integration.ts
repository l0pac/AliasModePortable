/** Windows fault matrix. Construct the exact bytes left by process death;
 * no crash switches or alternative trust inputs in the shipping EXE. */
import { afterEach, expect, test } from "bun:test";
import {
  closeSync, copyFileSync, linkSync, mkdirSync, mkdtempSync, openSync, readFileSync, rmdirSync, symlinkSync, unlinkSync, writeFileSync,
} from "node:fs";
import { join, resolve } from "node:path";
import { journal, pointer } from "../managed-contract.ts";
import { marker } from "../layout.ts";
import managedMarker from "../managed-marker.json";
import { decode, encode, type Operation, type Phase } from "./operation.ts";
import { block, cancelDrain, floorHash, launchers, paths, readUndo, reconcile, record } from "./recover.ts";
import { copyTree, discard, inventory, treeHash } from "./tree.ts";
import { windowsHostFs as fs, withStoppedRoot, runProbe } from "./windows.ts";

const roots: string[] = [];
afterEach(() => { for (const dir of roots.splice(0)) discard(dir); });
const old = "a".repeat(32), next = "b".repeat(32);
function fixture(phase: Phase) {
  const parent = resolve(import.meta.dir, "../../target");
  mkdirSync(parent, { recursive: true });
  const root = mkdtempSync(join(parent, "fault-"));
  roots.push(root);
  const write = (name: string, value: string) => writeFileSync(join(root, name), value);
  const read = (name: string) => readFileSync(join(root, name), "utf8");
  write(marker, JSON.stringify(managedMarker));
  for (const name of ["gate.lock", "access.lock", "session.lock", ...launchers]) write(name, "");
  write("revocation-state.json", "pinned");
  write("journal.json", journal(old));
  write("current.json", pointer(phase === "switch" || phase === "committed" ? next : old));
  const tx: Operation = { schema: 1, kind: "apply", phase, old, next, previous: null, floor: floorHash(root),
    source: null, destination: null };
  const p = paths(root, tx);
  function pair(path: string, version: string) {
    mkdirSync(join(path, "app"), { recursive: true });
    mkdirSync(join(path, "data"));
    writeFileSync(join(path, "app", "version"), version);
    writeFileSync(join(path, "data", "db"), version);
  }
  pair(p.active, "old");
  if (phase !== "drain") {
    tx.source = treeHash(p.active);
    mkdirSync(p.scratch);
    if (phase === "copy" || phase === "abort") mkdirSync(p.backup);
    else copyTree(p.active, p.backup);
    if (phase === "switch" || phase === "committed") {
      pair(p.candidate, "new");
      tx.destination = treeHash(p.candidate);
    }
  }
  record(root, tx);
  const run = () => fs.withGateLock(root, () => withStoppedRoot(root, () => reconcile(root)));
  return { root, p, tx, write, read, run };
}

for (const phase of ["drain", "copy", "prepare", "switch", "abort", "committed"] as const) {
  test("interruption at " + phase, () => {
    const { root, tx, p, write, read, run } = fixture(phase);
    write("update.block.tmp", "{");
    if (phase === "drain") fs.withGateLock(root, () => cancelDrain(root));
    else {
      write("current.json.tmp", "{");
      write("journal.json.tmp", "{");
      if (phase === "committed") unlinkSync(join(p.active, "data", "db"));
      expect(run()).toBe(phase === "committed" ? "committed" : "restored");
    }
    const key = phase === "committed" ? next : old;
    expect(read("current.json")).toBe(pointer(key));
    expect(read("journal.json")).toBe(journal(key));
    expect(fs.exists(join(root, block))).toBe(false);
    expect(fs.exists(p.scratch)).toBe(false);
    if (key === old) expect(fs.exists(p.backup)).toBe(false);
    else expect(readUndo(root)?.digest).toBe(tx.source!);
  });
}

test("busy inactive tree, metadata or access refuses before pointer change, then retries", () => {
  const { root, p, read, run } = fixture("switch");
  for (const path of [join(p.backup, "data", "db"), join(root, "current.json"), join(root, "access.lock")]) {
    const fd = openSync(path, "r+");
    try {
      expect(run).toThrow();
      expect(read("current.json")).toBe(pointer(next));
      expect(fs.exists(p.candidate)).toBe(true);
    } finally { closeSync(fd); }
  }
  expect(run()).toBe("restored");
});

test("junction, hardlink and ADS in partial scratch never authorize cleanup", () => {
  const { root, p, read, run } = fixture("switch");
  const file = join(p.scratch, "unsafe");
  symlinkSync(p.active, file, "junction");
  try { expect(run).toThrow(); } finally { rmdirSync(file); }
  linkSync(join(p.active, "data", "db"), file);
  try { expect(run).toThrow(); } finally { unlinkSync(file); }
  writeFileSync(file, "");
  writeFileSync(file + ":stream", "synthetic");
  try { expect(run).toThrow(); } finally { unlinkSync(file); }
  expect(read("current.json")).toBe(pointer(next));
  expect(run()).toBe("restored");
  expect(fs.exists(join(root, block))).toBe(false);
});

test("corrupt, missing or ambiguous authorities cannot be repaired by guessing", () => {
  const { root, p, write, read, run } = fixture("committed");
  for (const name of [block, marker, "current.json", "journal.json", "revocation-state.json"]) {
    const bytes = read(name);
    unlinkSync(join(root, name));
    expect(run).toThrow();
    write(name, bytes + " ");
    expect(run).toThrow();
    write(name, bytes);
  }
  writeFileSync(join(p.candidate, "data", "db"), "corrupt");
  expect(run).toThrow();
  expect(read("current.json")).toBe(pointer(next));
  expect(fs.exists(p.backup)).toBe(true);
  expect(fs.exists(p.active)).toBe(true);
});

test("strict operation schema even under a recomputed checksum", () => {
  const { tx } = fixture("switch");
  for (const change of [{ kind: "rollback" }, { old: next }, { next: "../escape" }, { phase: "unknown" },
    { extra: true }, { destination: null }, { previous: { active: old, key: next, digest: tx.source } }]) {
    expect(() => decode(Buffer.from(encode({ ...tx, ...change } as Operation)))).toThrow();
  }
});

test("committed rollback keeps a separate verified archive through repeated cleanup", () => {
  const { root, p, tx, write, read, run } = fixture("committed");
  const key = "c".repeat(32);
  const previous = { key, active: old, digest: treeHash(p.candidate) };
  const undo = { active: old, key, digest: previous.digest };
  copyTree(p.candidate, join(root, "undo-" + key));
  fs.publishDirectory(p.backup, join(root, "archive-" + old));
  write("undo.json", encode(undo));
  record(root, { ...tx, previous: undo, kind: "rollback" });
  write("journal.json", journal(next));
  unlinkSync(join(root, "undo.json"));
  unlinkSync(join(root, "undo-" + key, "data", "db"));
  expect(run()).toBe("committed");
  expect(read("current.json")).toBe(pointer(next));
  expect(treeHash(join(root, "archive-" + old))).toBe(tx.source!);
  expect(readUndo(root)).toBeNull();
});

test("incomplete undo or a changed previous set cannot authorize deletion", () => {
  const { root, tx, p, write, run } = fixture("switch");
  const key = "c".repeat(32);
  const previous = { active: old, key, digest: treeHash(p.active) };
  record(root, { ...tx, previous });
  expect(run).toThrow();
  write("undo.json", encode(previous));
  expect(run).toThrow();
  copyTree(p.candidate, join(root, "undo-" + key));
  expect(run).toThrow();
  expect(fs.exists(p.candidate)).toBe(true);
});

test("bounded timeout uses only a disposable child which exits on its own", () => {
  const { root } = fixture("drain");
  const exe = join(root, "sleep.exe");
  copyFileSync(process.execPath, exe);
  // A local script with no imports and a bounded lifetime.
  writeFileSync(join(root, "sleep.js"), "Bun.sleepSync(300)");
  expect(() => runProbe(root, "sleep.exe", ["sleep.js"], 0, 1)).toThrow("timed out");
  const until = performance.now() + 15000;
  for (;;) {
    Bun.sleepSync(100);
    try {
      inventory(root, true);
      break;
    } catch (error) {
      if (performance.now() > until) throw error;
    }
  }
}, 20000);
