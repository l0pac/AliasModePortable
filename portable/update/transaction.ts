import { randomUUID } from "node:crypto";
import { mkdirSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { marker } from "../layout.ts";
import { journal, pointer } from "../managed-contract.ts";
import {
  failureCode, FORK_RELEASE_FILE, matchesRevokedRelease, parseForkReleaseIdentity, MAX_CLOCK_SKEW_MS,
  parseUtcTimestamp, requireUpdate, REVOCATION_STATE_FILE, MAX_STATE_BYTES, UpdateRefusal,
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

function checkSpace(root: string, pair: string, report: VerifiedUpdateReport | null, undo: Undo | null) {
  // Budget full old pair, migrated copy, independent activated copy,
  // isolated launchers, allocation overhead, migration scratch and reserve.
  const old = treeCost(pair);
  const bytes = report
    ? report.manifest.package.totalUnpackedBytes + 65536 * report.manifest.package.fileCount +
      treeCost(join(pair, "data")) + launchers.reduce((n, file) => n + fs.plain(join(root, file), false), 0)
    : treeCost(join(root, "undo-" + undo!.key));
  const required = old + 3 * bytes + 256 * 1024 * 1024;
  requireUpdate(Number.isSafeInteger(required) && fs.availableBytes(root) >= required,
    "INSUFFICIENT_SPACE", "Insufficient space for backup, activation and reserve");
}

function stage(root: string, tx: Operation, report: VerifiedUpdateReport, options: VerifyUpdateOptions) {
  const { scratch, candidate, backup } = paths(root, tx);
  mkdirSync(scratch);
  for (const dir of ["sets", "roaming", "local", "temp"]) mkdirSync(join(scratch, dir));
  for (const name of [marker, ...launchers]) {
    const file = join(scratch, name);
    copyFile(join(root, name), file);
    valid(hashFileOnDisk(file) === hashFileOnDisk(join(root, name)));
  }
  for (const name of ["session.lock", "access.lock", "gate.lock"]) fs.atomicWrite(join(scratch, name), "");
  fs.atomicWrite(join(scratch, "current.json"), pointer(tx.next));
  fs.atomicWrite(join(scratch, "journal.json"), journal(tx.next));
  const staged = join(scratch, "sets", tx.next);
  const { stagingAppDir } = extractCheckedPackage({ ...options, stagingPairDir: staged }, report, fs);
  copyTree(join(backup, "data"), join(staged, "data"));
  const appHash = treeHash(stagingAppDir, report.manifest);
  runProbe(scratch, "aliasmode-cli.exe", ["__portable-migrate", report.manifest.appVersion], 42);
  inventory(scratch, true);
  valid(treeHash(stagingAppDir, report.manifest) === appHash);
  fs.atomicWrite(join(staged, originFile), packageOrigin(report));
  return copyTree(staged, candidate);
}

function selfCheck(root: string, tx: Operation, report: VerifiedUpdateReport) {
  const { scratch, candidate } = paths(root, tx);
  const staged = join(scratch, "sets", tx.next);
  valid(treeHash(staged) === tx.destination);
  valid(treeHash(candidate) === tx.destination);
  treeHash(join(candidate, "app"), report.manifest);
  runProbe(scratch, "aliasmode-cli.exe", ["__portable-check", report.manifest.appVersion], 42);
  runProbe(scratch, "aliasmode-mcp.exe", ["version"], 0);
  runProbe(scratch, "AliasModePortable.exe", ["--background", "--portable-update-probe"], 42);
  inventory(scratch, true);
  treeHash(join(staged, "app"), report.manifest);
  treeHash(join(candidate, "app"), report.manifest);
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
  report: VerifiedUpdateReport | null, options?: VerifyUpdateOptions) {
  const previous = idleUndo(root, installed.activeKey);
  if (!report) requireUpdate(previous, "NO_UNDO", "No saved update");
  const tx: Operation = {
    schema: 1, kind: report ? "apply" : "rollback", phase: "drain", old: installed.activeKey,
    next: randomUUID().replaceAll("-", ""), previous, floor: floorHash(root), source: null, destination: null,
  };
  const p = paths(root, tx);
  valid(!fs.exists(p.backup) && !fs.exists(p.candidate) && !fs.exists(p.scratch));
  checkSpace(root, p.active, report, previous);
  record(root, tx);
  try {
    withStoppedRoot(root, () => {
      try {
        preflight(root, tx);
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
        tx.phase = "switch";
        record(root, tx);
        fs.atomicWrite(join(root, "current.json"), pointer(tx.next));
        valid(fs.readSmallFile(join(root, "current.json"), 1024).toString() === pointer(tx.next));
        if (report) selfCheck(root, tx, report);
        valid(preflight(root, tx).current === pointer(tx.next));
        valid(treeHash(p.active) === tx.source && treeHash(p.backup) === tx.source &&
          treeHash(p.candidate) === tx.destination);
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
    if (fs.exists(join(root, block)) && readOperation(root).phase === "drain") cancelDrain(root);
    throw error;
  }
  return { active: tx.next, archive: report ? null : "archive-" + tx.old };
}

export function apply(options: VerifyUpdateOptions & { trust: ValidatedTrustConfig }) {
  const early = verifyUpdatePackageAndAdvanceRevocationFloor(options);
  const root = early.installed.root;
  checkSpace(root, join(root, "sets", early.installed.activeKey), early, null);
  return fs.withGateLock(root, () => {
    const checked = verifyUpdatePackageUnderGate(options);
    if (early.manifestSha256 !== checked.manifestSha256 || early.signatureDigest !== checked.signatureDigest ||
        early.revocation.payloadSha256 !== checked.revocation.payloadSha256 ||
        early.installed.activeKey !== checked.installed.activeKey) {
      throw new UpdateRefusal("PACKAGE_HASH_MISMATCH", "Bundle or active set changed");
    }
    return execute(root, inspectInstalledManagedRoot(root, options.trust), options.trust, checked, options);
  });
}

export function rollback(root: string, trust: ValidatedTrustConfig) {
  return fs.withGateLock(root, () => execute(root, inspectInstalledManagedRoot(root, trust), trust, null));
}
