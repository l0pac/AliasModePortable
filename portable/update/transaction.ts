import { randomUUID } from "node:crypto";
import { mkdirSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { marker } from "../layout.ts";
import { journal, pointer } from "../managed-contract.ts";
import {
  failureCode, FORK_RELEASE_FILE, matchesRevokedRelease, parseForkReleaseIdentity, MAX_CLOCK_SKEW_MS,
  parseUtcTimestamp, sha256Hex, requireUpdate, REVOCATION_STATE_FILE, MAX_STATE_BYTES, UpdateRefusal,
} from "./contract.ts";
import { originFile, packageOrigin, readOrigin } from "./origin.ts";
import { valid, type Operation, type Undo } from "./operation.ts";
import {
  block, cancelDrain, floorHash, idleUndo, launchers, paths, preflight, readOperation, reconcile, record,
} from "./recover.ts";
import { copyFile, copyTree, inventory, treeCost, treeHash } from "./tree.ts";
import type { ValidatedTrustConfig } from "./trust.ts";
import {
  extractCheckedPackage, hashFileOnDisk, inspectInstalledManagedRoot,
  verifyPersistedBaseline, verifyUpdatePackageAndAdvanceRevocationFloor, verifyUpdatePackageUnderGate,
  type InstalledManagedState, type VerifiedUpdateReport, type VerifyUpdateOptions,
} from "./verify.ts";
import { ProbeStillStopping, runProbe, windowsHostFs as fs, withStoppedRoot } from "./windows.ts";

const MAX_DOS_LAUNCH_PATH = 260;
const MAX_SET_KEY_LENGTH = 32;
const launchedAppPaths = [
  "aliasmode-sidecar.exe",
  "firefox/aliasmode.exe",
  "playwright/node/node.exe",
  "playwright/agent/managed-host.node",
] as const;

// CreateProcessW and several Windows loaders still receive ordinary DOS
// paths. Bound only process and executable paths; data trees continue to use
// the extended-path file APIs and may be deeper than MAX_PATH.
export function checkProbePathBudget(root: string) {
  const scratch = join(root, "update-work");
  const worstSetApp = join(scratch, "sets", "a".repeat(MAX_SET_KEY_LENGTH), "app");
  const launchPaths = [
    scratch,
    ...launchers.map(name => join(scratch, name)),
    worstSetApp,
    ...launchedAppPaths.map(name => join(worstSetApp, name)),
  ];
  requireUpdate(launchPaths.every(path => path.length < MAX_DOS_LAUNCH_PATH),
    "UNSAFE_PATH", "Probe executable path exceeds MAX_PATH");
}

function checkSpace(root: string, pair: string, report: VerifiedUpdateReport | null, undo: Undo | null) {
  checkProbePathBudget(root);
  // Budget full old pair, migrated copy, independent activated copy,
  // isolated launchers, allocation overhead, migration scratch and reserve.
  const old = treeCost(pair);
  const bytes = report
    ? report.manifest.package.totalUnpackedBytes + 65536 * report.manifest.package.fileCount +
      treeCost(join(pair, "data")) + launchers.reduce((n, file) => n + fs.plain(join(root, file), false), 0)
    : treeCost(join(root, "undo-" + undo!.key)) + launchers.reduce((n, file) => n + fs.plain(join(root, file), false), 0);
  const required = old + 3 * bytes + 256 * 1024 * 1024;
  requireUpdate(Number.isSafeInteger(required) && fs.availableBytes(root) >= required,
    "INSUFFICIENT_SPACE", "Insufficient space for backup, activation and reserve");
}

// Before drain, WebView2 can remove profile/cache temp files between directory
// enumeration and inspection. Retry a bounded full measurement; the strict
// post-drain measurement below still rejects every unsafe or unstable tree.
function checkSpaceBeforeDrain(root: string, pair: string, report: VerifiedUpdateReport, undo: Undo | null) {
  const deadline = performance.now() + 1500;
  for (;;) {
    try { checkSpace(root, pair, report, undo); return; }
    catch (error) {
      const code = failureCode(error);
      const missing = error instanceof Error && (error as NodeJS.ErrnoException).code === "ENOENT";
      if ((!missing && code !== "FILE_BUSY") || performance.now() >= deadline) throw error;
      Bun.sleepSync(50);
    }
  }
}

function prepareWorkspace(root: string, tx: Operation) {
  const { scratch } = paths(root, tx);
  mkdirSync(scratch);
  return initializeWorkspace(root, scratch, tx.next);
}

export function initializeWorkspace(root: string, scratch: string, next: string) {
  for (const dir of ["sets", "roaming", "local", "temp"]) mkdirSync(join(scratch, dir));
  for (const name of [marker, ...launchers]) {
    const file = join(scratch, name);
    copyFile(join(root, name), file);
    valid(hashFileOnDisk(file) === hashFileOnDisk(join(root, name)));
  }
  for (const name of ["session.lock", "access.lock", "gate.lock"]) fs.atomicWrite(join(scratch, name), "");
  fs.atomicWrite(join(scratch, "current.json"), pointer(next));
  fs.atomicWrite(join(scratch, "journal.json"), journal(next));
  return join(scratch, "sets", next);
}

// Process exit and even an empty job can briefly precede the last image
// section being released. Retry only the disposable probe tree. Gate,
// session, access and preflight checks keep their separate admission rules.
export function verifyReleasedWorkspace(scratch: string) {
  const deadline = performance.now() + 3000;
  for (;;) {
    try {
      inventory(scratch, true);
      return;
    } catch (error) {
      if (failureCode(error) !== "FILE_BUSY" || performance.now() >= deadline) throw error;
      Bun.sleepSync(50);
    }
  }
}

function stage(root: string, tx: Operation, report: VerifiedUpdateReport, options: VerifyUpdateOptions) {
  const { scratch, candidate, backup } = paths(root, tx);
  const staged = prepareWorkspace(root, tx);
  const { stagingAppDir } = extractCheckedPackage({ ...options, stagingPairDir: staged }, report, fs);
  copyTree(join(backup, "data"), join(staged, "data"));
  const appHash = treeHash(stagingAppDir, report.manifest);
  runProbe(scratch, "aliasmode-cli.exe", ["__portable-migrate", report.manifest.appVersion], 42);
  verifyReleasedWorkspace(scratch);
  valid(treeHash(stagingAppDir, report.manifest) === appHash);
  fs.atomicWrite(join(staged, originFile), packageOrigin(report));
  if (readdirSync(join(backup, "data")).length) return copyTree(staged, candidate);

  // The check may initialize a database and tmp/. Never publish those into a
  // never-started set: portable-import requires a completely empty directory.
  mkdirSync(candidate);
  mkdirSync(join(candidate, "data"));
  valid(copyTree(stagingAppDir, join(candidate, "app")) === appHash);
  copyFile(join(staged, originFile), join(candidate, originFile));
  return treeHash(candidate);
}

function selfCheck(root: string, tx: Operation, report: VerifiedUpdateReport | null, trust: ValidatedTrustConfig) {
  const { scratch, candidate } = paths(root, tx);
  valid(treeHash(candidate) === tx.destination);
  const origin = readOrigin(candidate, fs, trust);
  const app = join(candidate, "app");
  const version = parseForkReleaseIdentity(fs.readSmallFile(join(app, FORK_RELEASE_FILE), 4096)).appVersion;
  const appHash = treeHash(app, origin?.manifest);
  if (report) valid(origin?.manifestSha256 === report.manifestSha256 && origin.signerKeyId === report.manifestSignerKeyId);
  const staged = report ? join(scratch, "sets", tx.next) : prepareWorkspace(root, tx);
  if (!report) {
    valid(copyTree(candidate, staged) === tx.destination);
    // A snapshot can predate the current DB schema. Only the disposable
    // probe copy may migrate. The actual rollback target stays byte-exact.
    runProbe(scratch, "aliasmode-cli.exe", ["__portable-migrate", version], 42);
    verifyReleasedWorkspace(scratch);
  } else if (readdirSync(join(candidate, "data")).length) {
    valid(treeHash(staged) === tx.destination);
  }
  valid(treeHash(join(staged, "app")) === appHash);
  runProbe(scratch, "aliasmode-cli.exe", ["__portable-check", version], 42);
  runProbe(scratch, "aliasmode-mcp.exe", ["version"], 0);
  runProbe(scratch, "AliasModePortable.exe", ["--background", "--portable-update-probe"], 42);
  verifyReleasedWorkspace(scratch);
  valid(treeHash(join(staged, "app")) === appHash);
}

export function checkUndo(installed: InstalledManagedState, undo: Undo, trust: ValidatedTrustConfig, now = Date.now()) {
  const { root, revocationFloor: floor } = installed;
  const dir = join(root, "undo-" + undo.key);
  valid(treeHash(dir) === undo.digest);
  const identity = parseForkReleaseIdentity(fs.readSmallFile(join(dir, "app", FORK_RELEASE_FILE), 4096));
  valid(identity.channel === trust.channel);
  const origin = readOrigin(dir, fs, trust);
  const { list, payloadSha256 } = verifyPersistedBaseline(
    fs.readSmallFile(join(root, REVOCATION_STATE_FILE), MAX_STATE_BYTES), trust);
  const issued = parseUtcTimestamp(list.issuedAt);
  requireUpdate(payloadSha256 === floor.persistedSha256 && issued >= floor.minIssuedAtMs &&
    list.sequence >= Math.max(floor.minSequence, identity.minRevocationSequence),
    "REVOCATION_ROLLBACK", "Revocation floor not met");
  requireUpdate(issued <= now + MAX_CLOCK_SKEW_MS && now < parseUtcTimestamp(list.expiresAt),
    "REVOCATION_STALE", "Refresh revocations before rollback");
  if (origin) {
    requireUpdate(!list.revokedKeys.some(key => key.keyId === origin.signerKeyId),
      "KEY_REVOKED", "Saved signing key revoked");
    requireUpdate(!list.revokedReleases.some(rule => matchesRevokedRelease(rule, {
      ...identity, manifestSha256: origin.manifestSha256, packageSha256: origin.packageSha256,
    })), "RELEASE_REVOKED", "Saved build revoked");
    treeHash(join(dir, "app"), origin.manifest);
  } else {
    // Bootstrap has no authenticated package or signer. A rule is ambiguous
    // unless the known version or build positively excludes it.
    requireUpdate(!list.revokedKeys.length, "KEY_REVOKED", "Unknown bootstrap signing key");
    requireUpdate(!list.revokedReleases.some(rule =>
      (rule.forkBuild === undefined || rule.forkBuild === identity.forkBuild) &&
      (rule.appVersion === undefined || rule.appVersion === identity.appVersion)),
      "RELEASE_REVOKED", "Cannot exclude bootstrap revocation");
  }
  return identity;
}

function execute(root: string, installed: InstalledManagedState, trust: ValidatedTrustConfig,
  report: VerifiedUpdateReport | null, options?: VerifyUpdateOptions, drain?: (app: string) => void) {
  const previous = idleUndo(root, installed.activeKey);
  if (!report) requireUpdate(previous, "NO_UNDO", "No saved update");
  const tx: Operation = {
    schema: 1, kind: report ? "apply" : "rollback", phase: "drain", old: installed.activeKey,
    next: randomUUID().replaceAll("-", ""), previous, floor: floorHash(root), source: null, destination: null,
  };
  const p = paths(root, tx);
  valid(!fs.exists(p.backup) && !fs.exists(p.candidate) && !fs.exists(p.scratch));
  if (report) checkSpaceBeforeDrain(root, p.active, report, previous);
  else checkSpace(root, p.active, report, previous);
  function checkFreshness() {
    if (report) requireUpdate((options?.nowMs ?? Date.now()) < parseUtcTimestamp(report.revocation.expiresAt),
      "REVOCATION_STALE", "Revocations expired during update");
  }
  checkFreshness();
  record(root, tx);
  try {
    // The durable block and exclusive gate precede the GUI shutdown request.
    drain?.(installed.app);
    withStoppedRoot(root, () => {
      try {
        // WebView can release its last file after the desktop process has exited.
        const deadline = performance.now() + (drain ? 5000 : 0);
        for (;;) {
          try { preflight(root, tx); break; }
          catch (error) {
            const missing = error instanceof Error && (error as NodeJS.ErrnoException).code === "ENOENT";
            if ((!missing && failureCode(error) !== "FILE_BUSY") || performance.now() >= deadline) throw error;
            Bun.sleepSync(100);
          }
        }
        checkFreshness();
        valid(readdirSync(p.active).sort().join("/") === "app/data/" + originFile);
        if (installed.origin) treeHash(installed.app, installed.origin.manifest);
        if (previous) {
          if (!report) checkUndo(installed, previous, trust);
          else valid(treeHash(p.previous!) === previous.digest);
        }
        checkSpace(root, p.active, report, previous);
        tx.source = treeHash(p.active);
        tx.phase = "copy";
        record(root, tx);
        valid(copyTree(p.active, p.backup) === tx.source);
        tx.phase = "prepare";
        record(root, tx);
        tx.destination = report ? stage(root, tx, report, options!) : copyTree(p.previous!, p.candidate);
        checkFreshness();
        tx.phase = "switch";
        record(root, tx);
        fs.atomicWrite(join(root, "current.json"), pointer(tx.next));
        valid(fs.readSmallFile(join(root, "current.json"), 1024).toString() === pointer(tx.next));
        selfCheck(root, tx, report, trust);
        valid(preflight(root, tx).current === pointer(tx.next));
        valid(treeHash(p.active) === tx.source && treeHash(p.backup) === tx.source &&
          treeHash(p.candidate) === tx.destination);
        checkFreshness();
        tx.phase = "committed";
        record(root, tx); // Sole success point. Cleanup is resumable from here.
      } catch (error) {
        const durable = readOperation(root);
        if (durable.phase !== "drain") {
          // Persist the original refusal before even probing for cleanup.
          // A retry must retain it through switch -> abort -> restored.
          if (durable.phase !== "committed" && !durable.reason) {
            record(root, { ...durable, reason: failureCode(error) });
          }
          if (!(error instanceof ProbeStillStopping)) reconcile(root);
        }
        throw error;
      }
      reconcile(root);
    });
  } catch (error) {
    if (fs.exists(join(root, block)) && readOperation(root).phase === "drain") {
      cancelDrain(root, failureCode(error));
    }
    throw error;
  }
  return { active: tx.next, archive: report ? null : "archive-" + tx.old };
}

export function decisionDigest(report: VerifiedUpdateReport) {
  return sha256Hex(JSON.stringify(["aliasmode-check-v1", report.installed.activeKey,
    report.manifestSha256, report.manifest.package.sha256, report.manifestSignerKeyId,
    report.revocation.payloadSha256, report.signatureDigest]));
}

export function apply(options: VerifyUpdateOptions & { trust: ValidatedTrustConfig; expectedDigest?: string }, drain?: (app: string) => void) {
  const early = verifyUpdatePackageAndAdvanceRevocationFloor(options);
  const root = early.installed.root;
  const digest = decisionDigest(early);
  requireUpdate(options.expectedDigest === undefined || digest === options.expectedDigest,
    "PINNED_HASH_MISMATCH", "Check decision changed");
  checkSpaceBeforeDrain(root, join(root, "sets", early.installed.activeKey), early, null);
  return fs.withGateLock(root, () => {
    const checked = verifyUpdatePackageUnderGate(options);
    if (digest !== decisionDigest(checked)) {
      throw new UpdateRefusal("PACKAGE_HASH_MISMATCH", "Bundle or active set changed");
    }
    return execute(root, inspectInstalledManagedRoot(root, options.trust), options.trust, checked, options, drain);
  });
}

export function rollback(root: string, trust: ValidatedTrustConfig) {
  return fs.withGateLock(root, () => execute(root, inspectInstalledManagedRoot(root, trust), trust, null));
}
