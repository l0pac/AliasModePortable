import { join } from "node:path";
import { createHash, randomUUID } from "node:crypto";
import { atomic, read, requireLab } from "./windows";

export const id = () => randomUUID().replaceAll("-", "");
export const hash = (bytes: string | Buffer) => createHash("sha256").update(bytes).digest("hex");
export const pairPath = (key: string) => "sets/" + key;
export const pointer = (key: string) => JSON.stringify({ pair: pairPath(key) });

export type Active = { key: string; version: number; database: string; run: string | null };
export type Backup = { key: string; version: number; seal: string };
export type Operation = {
  kind: "update" | "rollback";
  target: string;
  copy: string;
  originalSeal: string;
  phase: "copying" | "staging" | "migrating" | "publishing" | "switching" | "checking" |
         "committed" | "cleaning" | "reverting";
  success: { run: string; database: string; seal: string } | null;
};
export type Journal = {
  schema: 1; active: Active; undo: Backup | null; tx: Operation | null;
  nextDatabase?: string;
};
export type Cut = (phase: string) => void;

function validId(id: string) { return typeof id === "string" && /^[a-f0-9]{32}$/.test(id); }
function digest(s: string) { return typeof s === "string" && /^[a-f0-9]{64}$/.test(s); }
function version(n: number) { return Number.isSafeInteger(n) && n > 0 && n < 1_000_000; }

function validate({ schema, active, undo, tx, nextDatabase }: Journal) {
  requireLab(schema === 1 && validId(active.key) && version(active.version) && digest(active.database)
    && (active.run === null || validId(active.run)), "JOURNAL");
  requireLab(undo === null || (validId(undo.key) && undo.key !== active.key && digest(undo.seal)
    && version(undo.version) && undo.version + 1 === active.version), "JOURNAL");
  requireLab(nextDatabase === undefined || (tx === null && digest(nextDatabase)), "JOURNAL");
  if (tx === null) return;
  const { target, copy, phase, kind, success } = tx;
  requireLab(validId(target) && validId(copy) && digest(tx.originalSeal) &&
    new Set([active.key, undo?.key, target, copy]).size === 4 &&
    ((kind === "update" && version(active.version + 1)) || (kind === "rollback" && undo !== null)) &&
    ["copying","staging","migrating","publishing","switching","checking","committed","cleaning","reverting"].includes(phase),
    "JOURNAL");
  if (phase === "committed" || phase === "cleaning") {
    requireLab(success && validId(success.run) && digest(success.database) && digest(success.seal), "JOURNAL");
  } else requireLab(success === null, "JOURNAL");
}

export function save(root: string, state: Journal, cut?: Cut) {
  validate(state);
  const payload = JSON.stringify(state);
  const phase = state.tx?.phase ?? "ready";
  atomic(join(root, "journal.json"), JSON.stringify({ payload, checksum: hash(payload) }),
    () => cut?.(phase + "-flushed"));
  cut?.(phase);
}

export function load(root: string): Journal {
  const { payload, checksum } = JSON.parse(read(join(root, "journal.json")).toString());
  requireLab(typeof payload === "string" && hash(payload) === checksum, "JOURNAL");
  const journal = JSON.parse(payload);
  validate(journal);
  return journal;
}

export function select(root: string, key: string, cut: Cut) {
  atomic(join(root, "current.json"), pointer(key), () => cut("pointer-flushed"));
  cut("selected");
}

export function checkPointer(root: string, state: Journal) {
  requireLab(!state.tx && read(join(root, "current.json")).equals(Buffer.from(pointer(state.active.key))), "POINTER");
}
