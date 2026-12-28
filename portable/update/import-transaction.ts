/** Managed import owns the gate, session and access locks throughout.
 * The current.json replacement is the commit point. Never delete a set. */
import { randomUUID } from "node:crypto";
import { lstatSync, mkdirSync, readdirSync, rmdirSync, unlinkSync } from "node:fs";
import { join } from "node:path";
import { ALIASMODE_VERSION } from "../../version.ts";
import { baseline, importSchemaDescriptor, importSchemaFile } from "../import-schema.ts";
import { legacy, parseImport, refusal, withSource, type Preview, type Scan, type Source } from "../import-source.ts";
import { ImportError } from "../import.ts";
import { marker } from "../layout.ts";
import managedMarker from "../managed-marker.json";
import { importPending, journal, launchContext, pendingWrites, pointer } from "../managed-contract.ts";
import { failureCode, isSha256Hex, matchesRevokedRelease, MAX_STATE_BYTES, REVOCATION_STATE_FILE, sha256Hex,
  updateErrorCodes } from "./contract.ts";
import { decodeUndo, encode, valid, type Undo } from "./operation.ts";
import { originFile } from "./origin.ts";
import { block, floorHash, idleUndo, launchers, readUndo, undoFile, work } from "./recover.ts";
import { checkProbePathBudget, initializeWorkspace, verifyReleasedWorkspace } from "./transaction.ts";
import { copyTree, discard, inventory, treeCost, treeHash } from "./tree.ts";
import type { ValidatedTrustConfig } from "./trust.ts";
import { hashFileOnDisk, inspectInstalledManagedRoot, inspectManagedPair, verifyPersistedBaseline,
  type InstalledManagedState } from "./verify.ts";
import { openSource, probeUnused, ProbeStillStopping, runProbe, windowsHostFs as fs, withStoppedRoot } from "./windows.ts";

const [record, temp, resultTemp] = importPending;
const result = "import-result.json";
const manifest = "import-manifest.json";
type Trust = ValidatedTrustConfig | undefined;
type Transaction = {
  schema: 1; old: string; next: string; source: string; floor: string | null;
  previous: Undo | null; workspace: string | null; destination: string | null;
  reason?: ReturnType<typeof failureCode>;
};

function serialize(tx: Transaction) {
  const payload = JSON.stringify(tx);
  return JSON.stringify({ payload, checksum: sha256Hex(payload) });
}

function read(root: string): Transaction {
  const raw = fs.readSmallFile(join(root, record), 4096);
  const { schema, old, next, source, floor, previous, workspace, destination, reason } = JSON.parse(JSON.parse(raw.toString()).payload);
  const key = (v: unknown) => typeof v === "string" && /^[0-9a-f]{32}$/.test(v);
  valid(schema === 1 && key(old) && key(next) && next !== old && isSha256Hex(source));
  valid(floor === null || isSha256Hex(floor));
  valid(workspace === null || (typeof workspace === "string" && /^[1-9][0-9]{0,20}$/.test(workspace)));
  valid(destination === null || (workspace && isSha256Hex(destination)));
  const undo = previous === null ? null : decodeUndo(Buffer.from(encode(previous)));
  valid(!undo || (undo.active === old && undo.key !== next));
  valid(reason === undefined || (workspace && destination === null &&
    (reason === "IO_FAILURE" || updateErrorCodes.includes(reason))));
  const tx = { schema, old, next, source, floor, previous: undo, workspace, destination, reason };
  valid(raw.equals(Buffer.from(serialize(tx))));
  return tx;
}

function save(root: string, tx: Transaction) {
  fs.atomicWrite(join(root, record), serialize(tx));
  valid(serialize(read(root)) === serialize(tx));
}

const floor = (root: string) => fs.exists(join(root, REVOCATION_STATE_FILE)) ? floorHash(root) : null;
const identity = (path: string) => String(lstatSync(path, { bigint: true }).ino);
const absent = (root: string, name: string) => valid(!fs.exists(join(root, name)));

function paths(root: string, tx: Transaction) {
  return {
    active: join(root, "sets", tx.old), candidate: join(root, "sets", tx.next),
    archive: join(root, "archive-" + tx.old), scratch: join(root, work),
    staged: join(root, work, "sets", tx.next),
  };
}

function checkRelease(installed: InstalledManagedState, trust: Trust) {
  const { root, app, pair, origin, appVersion, forkBuild, revocationFloor } = installed;
  valid(readdirSync(pair).sort().join("/") === "app/data/" + originFile);
  for (const name of ["gate.lock", "access.lock", "session.lock"]) valid(fs.plain(join(root, name), false) === 0);
  fs.plain(join(root, "AliasModeUpdate.exe"), false);
  if (origin) {
    valid(origin.manifest.appVersion === appVersion && origin.manifest.forkBuild === forkBuild);
    treeHash(app, origin.manifest);
  }
  if (floor(root) === null) return;
  valid(trust);
  const { list } = verifyPersistedBaseline(fs.readSmallFile(join(root, REVOCATION_STATE_FILE), MAX_STATE_BYTES), trust);
  valid(list.sequence >= revocationFloor.minSequence);
  if (origin) {
    valid(!list.revokedKeys.some(k => k.keyId === origin.signerKeyId));
    valid(!list.revokedReleases.some(rule => matchesRevokedRelease(rule, { appVersion, forkBuild, ...origin })));
  } else {
    valid(!list.revokedKeys.length && !list.revokedReleases.some(rule =>
      (rule.forkBuild === undefined || rule.forkBuild === forkBuild) &&
      (rule.appVersion === undefined || rule.appVersion === appVersion)));
  }
}

// Recovery depends on durable pair identity, never on a migration adapter.
// Only a new import needs a known target schema. Older beta.81 packages
// predate the descriptor. A different target must carry a signed match.
function checkImportSchema({ app, appVersion, origin }: InstalledManagedState) {
  const descriptor = join(app, importSchemaFile);
  const known = '{"schema":1,"profiles":"9dba5353c3b354d8c0b9a1cdc18cf27dce74334be3d3399b21154cde3e282eeb"}';
  if (importSchemaDescriptor() !== known ||
      (!origin && appVersion !== ALIASMODE_VERSION) ||
      (fs.exists(descriptor) ? fs.readSmallFile(descriptor, 512).toString() !== known : appVersion !== baseline)) {
    throw new ImportError("Unsupported destination profile schema.");
  }
}

function checkFeed(root: string) {
  const feed = join(root, "feed.lock");
  if (fs.exists(feed)) openSource(feed)();
}

function ensureStopped(root: string) {
  checkFeed(root);
  for (const name of [block, "portable", "portable.txt", "app", "data", ...pendingWrites.filter(n =>
    n !== "current.json.tmp" && n !== "journal.json.tmp")]) absent(root, name);
  valid(fs.readSmallFile(join(root, marker), 1024).toString() === JSON.stringify(managedMarker));
  fs.plain(join(root, "sets"), true);
}

function checkUndo(root: string, tx: Transaction, committed: boolean) {
  const previous = tx.previous;
  const stored = readUndo(root);
  valid(JSON.stringify(stored) === JSON.stringify(previous) || (committed && !stored));
  const backups = readdirSync(root).filter(name => /^undo-/i.test(name));
  if (!previous) { valid(!backups.length); return; }
  const name = "undo-" + previous.key;
  const original = join(root, name), archive = join(root, "archive-" + previous.key);
  const moved = fs.exists(archive);
  valid(moved ? committed && !backups.length : stored && backups.length === 1 && backups[0] === name);
  const path = moved ? archive : original;
  inventory(path, true);
  valid(treeHash(path) === previous.digest);
  return { original, archive, moved, stored };
}

function report(root: string, outcome: "committed" | "restored" | "refused", reason: string | null) {
  fs.atomicWrite(join(root, result), JSON.stringify({ schema: 1, outcome, reason }));
}

// Never use a path from disk as a cleanup target. Bind the fixed, newly
// created work directory to its NTFS file ID before writing any contents.
function reconcile(root: string, trust: Trust, reason = "INTERRUPTED") {
  ensureStopped(root);
  const tx = read(root);
  const p = paths(root, tx);
  valid(tx.floor === floor(root));
  const current = fs.readSmallFile(join(root, "current.json"), 1024).toString();
  const idle = fs.readSmallFile(join(root, "journal.json"), 1024).toString();
  const committed = current === pointer(tx.next);
  valid(committed ? tx.destination : current === pointer(tx.old));
  valid(idle === journal(tx.old) || (committed && idle === journal(tx.next)));
  const moved = fs.exists(p.archive), published = fs.exists(p.candidate);
  valid(moved ? committed && !fs.exists(p.active) : fs.exists(p.active));
  valid(published ? tx.destination : !committed);
  valid(readdirSync(join(root, "sets")).every(key => key === tx.old || key === tx.next));
  const old = moved ? p.archive : p.active;
  inventory(old, true);
  valid(treeHash(old) === tx.source && !readdirSync(join(old, "data")).length);
  const installed = inspectManagedPair(root, committed ? tx.next : tx.old, trust);
  checkRelease(installed, trust);
  if (published) {
    inventory(p.candidate, true);
    valid(treeHash(p.candidate) === tx.destination);
    valid(treeHash(join(old, "app")) === treeHash(join(p.candidate, "app")) &&
      hashFileOnDisk(join(old, originFile)) === hashFileOnDisk(join(p.candidate, originFile)));
    fs.plain(join(p.candidate, "data", manifest), false);
  }
  const undo = checkUndo(root, tx, committed);
  const scratch = fs.exists(p.scratch);
  if (scratch) {
    fs.plain(p.scratch, true);
    valid(tx.workspace ? identity(p.scratch) === tx.workspace : !readdirSync(p.scratch).length);
    const items = inventory(p.scratch, true);
    const allowed = new Set<string>(["sets", "roaming", "local", "temp", marker, ...launchers,
      ...["current.json", "journal.json", "session.lock", "gate.lock", "access.lock"].flatMap(n => [n, n + ".tmp"])]);
    for (const { path } of items) {
      if (!path) continue;
      const [top, set] = path.split("/");
      valid(allowed.has(top!) && (top !== "sets" || !set || set === tx.next));
    }
    if (published) absent(p.scratch, "sets/" + tx.next);
  }
  if (!committed && published) valid(scratch && tx.workspace);
  const temps = [temp, resultTemp, "current.json.tmp", "journal.json.tmp"];
  for (const [file, expected, possible] of [
    ["current.json.tmp", pointer(tx.next), !committed && published],
    ["journal.json.tmp", journal(tx.next), committed],
  ] as const) {
    if (fs.exists(join(root, file))) {
      const partial = fs.readSmallFile(join(root, file), 1024);
      valid(possible && partial.equals(Buffer.from(expected).subarray(0, partial.length)));
    }
  }
  for (const name of [record, result, undoFile, "current.json", "journal.json", ...temps]) {
    const file = join(root, name);
    if (fs.exists(file)) { fs.plain(file, false); probeUnused(file, false); }
  }
  for (const name of temps) {
    const file = join(root, name);
    if (fs.exists(file)) unlinkSync(file);
  }
  if (!committed) {
    // A prepared set may have moved just before the pointer write. Return
    // only the byte-exact unpublished copy to its own disposable workspace.
    if (published) fs.publishDirectory(p.candidate, p.staged);
  } else {
    if (idle !== journal(tx.next)) fs.atomicWrite(join(root, "journal.json"), journal(tx.next));
    if (!moved) fs.publishDirectory(p.active, p.archive);
    // A pre-import undo snapshot has no imported profiles. Retire it without
    // deleting it. A later update will back up the imported pair normally.
    if (undo && !undo.moved) fs.publishDirectory(undo.original, undo.archive);
    if (undo?.stored) unlinkSync(join(root, undoFile));
  }
  if (scratch) {
    if (!tx.workspace) rmdirSync(p.scratch);
    else { valid(identity(p.scratch) === tx.workspace); discard(p.scratch); }
  }
  const active = committed ? tx.next : tx.old;
  idleUndo(root, active);
  valid(fs.readSmallFile(join(root, "journal.json"), 1024).toString() === journal(active));
  const outcome = committed ? "committed" : "restored";
  report(root, outcome, committed ? null : tx.reason ?? reason);
  unlinkSync(join(root, record));
  return outcome;
}

export function importPendingAt(root: string) {
  return importPending.some(name => fs.exists(join(root, name)));
}

// Inspect the published idle pair independently of torn bytes. Never hide a
// published operation, work directory, conflicting layout or mixed writers.
export function inspectIdleTemps(root: string, trust: Trust) {
  const importing = importPendingAt(root);
  const names = importing ? [temp, resultTemp] : pendingWrites;
  const ignored = new Set(names.map(name => join(root, name)));
  const view = { ...fs, exists: (file: string) => !ignored.has(file) && fs.exists(file) };
  for (const name of ["app", "data"]) absent(root, name);
  const installed = inspectInstalledManagedRoot(root, trust, view);
  checkRelease(installed, trust);
  idleUndo(root, installed.activeKey);
  const files = [...ignored].filter(file => fs.exists(file));
  for (const file of files) fs.plain(file, false);
  return { installed, files };
}

export function pendingImportStatus(root: string, trust: Trust) {
  if (!fs.exists(join(root, record))) {
    inspectIdleTemps(root, trust);
    return "temporary";
  }
  ensureStopped(root);
  const tx = read(root);
  valid(tx.floor === floor(root));
  const current = fs.readSmallFile(join(root, "current.json"), 1024).toString();
  const committed = current === pointer(tx.next);
  valid(committed ? tx.destination : current === pointer(tx.old));
  checkRelease(inspectManagedPair(root, committed ? tx.next : tx.old, trust), trust);
  return committed ? "committed" : "prepare";
}

export function recoverImport(root: string, trust: Trust) {
  return fs.withGateLock(root, () => withStoppedRoot(root, () => {
    if (fs.exists(join(root, record))) return reconcile(root, trust);
    checkFeed(root);
    const { files } = inspectIdleTemps(root, trust);
    for (const file of files) probeUnused(file, false);
    for (const file of files) unlinkSync(file);
    return "idle";
  }, 0));
}

function checkDestination(installed: InstalledManagedState, source: Source) {
  const { root, pair, data } = installed;
  if (readdirSync(data).length) throw new ImportError("Use an unused package. Import never merges profiles.");
  checkProbePathBudget(root);
  const cost = treeCost(pair) + source.bytes * 3 + source.count * 65536 +
    launchers.reduce((sum, n) => sum + fs.plain(join(root, n), false), 0) + 256 * 1024 * 1024;
  if (!Number.isSafeInteger(cost) || fs.availableBytes(root) < cost) throw new ImportError("Insufficient disk space.");
}

function activate(installed: InstalledManagedState, source: Source, trust: Trust) {
  const { root, activeKey, pair } = installed;
  checkDestination(installed, source);
  inventory(pair, true);
  const tx: Transaction = {
    schema: 1, old: activeKey, next: randomUUID().replaceAll("-", ""), source: treeHash(pair),
    floor: floor(root), previous: idleUndo(root, activeKey), workspace: null, destination: null,
  };
  const p = paths(root, tx);
  valid(!fs.exists(p.scratch) && !fs.exists(p.candidate) && !fs.exists(p.archive));
  checkUndo(root, tx, false);
  save(root, tx);
  let probe: "running" | "waiting" | undefined;
  try {
    mkdirSync(p.scratch);
    tx.workspace = identity(p.scratch);
    save(root, tx);
    const staged = initializeWorkspace(root, p.scratch, tx.next);
    valid(copyTree(pair, staged) === tx.source);
    const data = join(staged, "data");
    source.copy(data);
    if (source.version === legacy) {
      probe = "running";
      runProbe(p.scratch, "aliasmode-cli.exe", ["__portable-migrate", installed.appVersion], 42);
      probe = "waiting";
      verifyReleasedWorkspace(p.scratch);
      probe = undefined;
    }
    source.verifyCopy(data);
    valid(readdirSync(data).every(n => ["profiles", "profiles.sqlite", "extensions", "config.json", "tray.json", "tmp"].includes(n)));
    if (fs.exists(join(data, "tmp"))) valid(!readdirSync(join(data, "tmp")).length);
    const appSha256 = treeHash(installed.app);
    const summary = JSON.stringify({
      schema: 1, from: source.version, to: installed.appVersion, entries: source.count, bytes: source.bytes,
      profiles: source.profiles, keySkipped: source.keySkipped, sourceSha256: source.digest,
      dataSha256: treeHash(data), appSha256, originSha256: hashFileOnDisk(join(pair, originFile)),
    });
    fs.atomicWrite(join(data, manifest), summary);
    valid(fs.readSmallFile(join(data, manifest), 4096).toString() === summary);
    valid(treeHash(join(staged, "app")) === appSha256 &&
      hashFileOnDisk(join(staged, originFile)) === hashFileOnDisk(join(pair, originFile)));
    tx.destination = treeHash(staged);
    save(root, tx);
    fs.publishDirectory(staged, p.candidate);
    inventory(p.candidate, true);
    valid(treeHash(p.candidate) === tx.destination && treeHash(pair) === tx.source &&
      !readdirSync(installed.data).length && floor(root) === tx.floor);
    source.verify();
    valid(fs.readSmallFile(join(root, "current.json"), 1024).toString() === pointer(activeKey) &&
      fs.readSmallFile(join(root, "journal.json"), 1024).toString() === journal(activeKey) &&
      serialize(read(root)) === serialize(tx));
    absent(root, "current.json.tmp");
    fs.atomicWrite(join(root, "current.json"), pointer(tx.next));
  } catch (error) {
    if (probe) {
      // Record the primary refusal before attempting cleanup. An unconfirmed
      // job or an exhausted release check leaves the block for later recovery.
      save(root, { ...tx, reason: failureCode(error) });
      if (error instanceof ProbeStillStopping || probe === "waiting") throw error;
      try { verifyReleasedWorkspace(p.scratch); } catch { throw error; }
    }
    if (reconcile(root, trust, refusal(error)) === "committed") return;
    throw error;
  }
  reconcile(root, trust);
}

export function managedImport(root: string, args: string[], scan: Scan, trust: Trust) {
  const { preview, skipKey, candidates } = parseImport(args);
  return fs.withGateLock(root, () => withStoppedRoot(root, () => {
    ensureStopped(root);
    const installed = inspectInstalledManagedRoot(root, trust);
    launchContext(installed, false);
    checkRelease(installed, trust);
    checkImportSchema(installed);
    idleUndo(root, installed.activeKey);
    if (preview) {
      return candidates.map(candidate => {
        const info: Preview = { ...candidate, destination: join(root, "sets", "{new-set}", "data"),
          bytes: null, modified: null, localApiKey: null, reason: null };
        try {
          withSource(root, candidate, skipKey, scan, source => {
            checkDestination(installed, source);
            source.verify();
          }, info, installed.appVersion);
        } catch (error) { info.reason = refusal(error); }
        return info;
      });
    }
    let activated = false;
    try {
      if (readdirSync(installed.data).length) throw new ImportError("Use an unused package. Import never merges profiles.");
      return withSource(root, candidates[0]!, skipKey, scan, source => {
        activated = true;
        activate(installed, source, trust);
        return { imported: source.profiles, version: source.version };
      }, undefined, installed.appVersion);
    } catch (error) {
      if (!activated && !importPendingAt(root)) report(root, "refused", refusal(error));
      throw error;
    }
  }, 0));
}
