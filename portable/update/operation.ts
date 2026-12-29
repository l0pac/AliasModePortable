import { updateErrorCodes, type UpdateErrorCode, isSha256Hex, requireUpdate, sha256Hex } from "./contract.ts";

export interface Undo {
  active: string;
  key: string;
  digest: string;
}

export type Phase = "drain" | "copy" | "prepare" | "switch" | "committed" | "abort";
export interface Operation {
  schema: 1;
  kind: "apply" | "rollback";
  phase: Phase;
  old: string;
  next: string;
  previous: Undo | null;
  floor: string;
  source: string | null;
  destination: string | null;
  reason?: UpdateErrorCode | "IO_FAILURE";
}

export function valid(ok: unknown): asserts ok {
  requireUpdate(ok, "INVALID_TRANSACTION", "Invalid update metadata");
}

export function encode(record: Operation | Undo) {
  const payload = JSON.stringify(record);
  return JSON.stringify({ payload, checksum: sha256Hex(Buffer.from(payload)) });
}

function unpack(bytes: Buffer) {
  try {
    valid(bytes.length <= 4096);
    const value = JSON.parse(JSON.parse(bytes.toString()).payload);
    valid(value && typeof value === "object");
    return value;
  } catch { valid(false); }
}

const key = (v: unknown) => typeof v === "string" && /^[0-9a-f]{32}$/.test(v);

function checkedUndo(v: Undo): Undo {
  valid(v && key(v.active) && key(v.key) && v.active !== v.key && isSha256Hex(v.digest));
  return { active: v.active, key: v.key, digest: v.digest };
}

export function decodeUndo(bytes: Buffer) {
  const undo = checkedUndo(unpack(bytes));
  valid(bytes.equals(Buffer.from(encode(undo))));
  return undo;
}

export function decode(bytes: Buffer): Operation {
  const { schema, kind, phase, old, next, previous, floor, source, destination, reason } = unpack(bytes);
  valid(schema === 1 && (kind === "apply" || kind === "rollback"));
  valid(key(old) && key(next) && old !== next && isSha256Hex(floor));
  valid(["drain", "copy", "prepare", "switch", "committed", "abort"].includes(phase));
  const undo = previous === null ? null : checkedUndo(previous);
  valid(!undo || (undo.active === old && undo.key !== next));
  valid(kind !== "rollback" || undo);
  valid(phase === "drain" ? source === null : isSha256Hex(source));
  valid(phase === "switch" || phase === "committed" ? isSha256Hex(destination) : destination === null);
  if (kind === "rollback" && destination !== null) valid(destination === undo?.digest);
  valid(reason === undefined || (phase !== "committed" && phase !== "drain" &&
    (reason === "IO_FAILURE" || updateErrorCodes.includes(reason))));
  const record = { schema, kind, phase, old, next, previous: undo, floor, source, destination, reason };
  valid(bytes.equals(Buffer.from(encode(record))));
  return record;
}

export function nextUndo(tx: Operation): Undo | null {
  if (tx.kind === "rollback") return null;
  valid(tx.source);
  return { active: tx.next, key: tx.old, digest: tx.source };
}
