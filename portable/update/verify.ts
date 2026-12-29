/**
 * Shared update verification and safe staging materialization primitives.
 * Shared by check, apply and release integration tests.
 * Client-safe: never executes candidate code and contains zero private-key APIs.
 */
import { createHash, randomUUID } from "node:crypto";
import { closeSync, fsyncSync, mkdirSync, openSync, readdirSync, readSync, writeSync } from "node:fs";
import { basename, dirname, join, parse, resolve } from "node:path";
import { marker as portableMarkerName } from "../layout.ts";
import { slimPortableBuild } from "../../paths.ts";
import { journal as expectedIdleJournal, pendingWrites, importPending } from "../managed-contract.ts";
import managedMarker from "../managed-marker.json";
import { readOrigin } from "./origin.ts";
import { streamVerifyPackage } from "./archive.ts";
import {
  assertUpgradeAllowed,
  buildForkReleaseIdentity,
  failureCode,
  FORK_RELEASE_FILE,
  inspectPeFileOnDisk,
  MANAGED_LAUNCHER_PROTOCOL,
  MANIFEST_DOMAIN,
  matchesRevokedRelease,
  MAX_CLOCK_SKEW_MS,
  MAX_METADATA_BYTES,
  MAX_REVOCATION_BYTES,
  MAX_SIGNATURE_BYTES,
  MAX_STATE_BYTES,
  parseDetachedSignature,
  parseForkReleaseIdentity,
  parsePersistedRevocationState,
  parseRevocationList,
  parseUpdateManifest,
  parseUtcTimestamp,
  releaseSelectorId,
  REQUIRED_NATIVE_BINARIES,
  requireUpdate,
  REVOCATION_DOMAIN,
  REVOCATION_STATE_FILE,
  sha256Hex,
  UpdateRefusal,
  validatePackageFileName,
  type ForkReleaseIdentity,
  type PersistedRevocationState,
  type RevocationList,
  type UpdateManifest,
} from "./contract.ts";
import { embeddedTrust, verifyDetachedEd25519, type ValidatedTrustConfig } from "./trust.ts";
import { createVerifiedSubdirectories, isSubpathOf, windowsHostFs, type HostFs } from "./windows.ts";

export interface RevocationFloor {
  minSequence: number;
  minIssuedAtMs: number;
  persistedSequence: number | null;
  persistedSha256: string | null;
  revokedKeyIds: ReadonlySet<string>;
  revokedReleaseIds: ReadonlySet<string>;
}

export interface InstalledManagedState {
  root: string;
  activeKey: string;
  pair: string;
  app: string;
  data: string;
  launcherProtocol: typeof MANAGED_LAUNCHER_PROTOCOL;
  appVersion: string;
  forkBuild: number;
  gitRevision: string | null;
  releaseIdentity: ForkReleaseIdentity | null;
  origin: ReturnType<typeof readOrigin>;
  revocationFloor: RevocationFloor;
}

export interface VerifiedRevocation {
  list: RevocationList;
  signerKeyId: string;
  payloadSha256: string;
  revokedKeyIds: ReadonlySet<string>;
  /** Exact source bytes covered by the successful signature decision. */
  revocationBytes: Buffer;
  signatureBytes: Buffer;
}

export interface VerifiedUpdateReport {
  channel: string;
  installed: {
    root: string;
    activeKey: string;
    appVersion: string;
    forkBuild: number;
    gitRevision: string | null;
    launcherProtocol: number;
  };
  manifest: UpdateManifest;
  manifestSha256: string;
  signatureDigest: string;
  manifestSignature: string;
  manifestSignerKeyId: string;
  revocation: {
    sequence: number;
    issuedAt: string;
    expiresAt: string;
    signerKeyId: string;
    payloadSha256: string;
  };
}

export interface VerifyUpdateOptions {
  rootPath: string;
  manifestPath: string;
  manifestSigPath: string;
  /** Omitted for bundles. Resolve only after authenticating the manifest. */
  packagePath?: string;
  revocationPath: string;
  revocationSigPath: string;
  nowMs?: number;
  trust?: ValidatedTrustConfig;
  host?: HostFs;
}

export interface MaterializeVerifiedAppOptions extends VerifyUpdateOptions {
  stagingPairDir: string;
}

export interface MaterializedStagingApp {
  report: VerifiedUpdateReport;
  stagingPairDir: string;
  stagingAppDir: string;
}

const FORBIDDEN_ROOT_ENTRIES = [
  ...importPending,
  "update.block",
  ...pendingWrites,
  "update-work",
  "portable",
  "portable.txt",
] as const;

export function verifyPersistedBaseline(
  rawStateBytes: Uint8Array,
  trust: ValidatedTrustConfig,
): {
  list: RevocationList;
  payloadSha256: string;
} {
  const persisted = parsePersistedRevocationState(rawStateBytes);
  const revBytes = Buffer.from(persisted.revocationJson, "utf8");
  const sigBytes = Buffer.from(persisted.signatureJson, "utf8");
  const { signature, payloadSha256 } = verifyDetachedEd25519(
    revBytes,
    sigBytes,
    REVOCATION_DOMAIN,
    "revocation",
    trust,
  );
  const list = parseRevocationList(revBytes);
  requireUpdate(list.channel === trust.channel, "CHANNEL_MISMATCH", "Persisted revocation-state.json channel mismatch");
  requireUpdate(
    !list.revokedKeys.some((entry) => entry.keyId === signature.keyId),
    "KEY_REVOKED",
    "Persisted revocation-state.json was signed by a revoked key",
  );
  return { list, payloadSha256 };
}

export function inspectInstalledManagedRoot(
  rootPath: string,
  trust?: ValidatedTrustConfig,
  host: HostFs = windowsHostFs,
): InstalledManagedState {
  host.assertPlatform();
  const root = host.physicalPath(rootPath, true);
  for (const forbidden of FORBIDDEN_ROOT_ENTRIES) {
    requireUpdate(!host.exists(join(root, forbidden)), "INVALID_INSTALLED_ROOT", `Managed root blocked or conflicting entry: ${forbidden}`);
  }

  const markerBytes = host.readSmallFile(join(root, portableMarkerName), 1024);
  requireUpdate(
    markerBytes.toString("utf8") === JSON.stringify(managedMarker),
    "PROTOCOL_MISMATCH",
    "Invalid or incompatible managed portable marker",
  );

  const currentText = host.readSmallFile(join(root, "current.json"), 1024).toString("utf8");
  const activeKey = /^\{"pair":"sets\/([0-9a-f]{32})"\}$/.exec(currentText)?.[1];
  requireUpdate(activeKey !== undefined, "INVALID_INSTALLED_ROOT", "Invalid managed current.json pointer");

  const journalText = host.readSmallFile(join(root, "journal.json"), 1024).toString("utf8");
  requireUpdate(
    journalText === expectedIdleJournal(activeKey),
    "INVALID_INSTALLED_ROOT",
    "Managed root has pending transaction recovery or invalid journal",
  );

  return inspectManagedPair(root, activeKey, trust, host);
}

// Pair-level checks shared by idle admission and import recovery. Callers must
// independently validate their exact root marker, pointer and journal state.
export function inspectManagedPair(root: string, activeKey: string, trust?: ValidatedTrustConfig,
  host: HostFs = windowsHostFs, slimBuild = slimPortableBuild): InstalledManagedState {
  requireUpdate(/^[a-f0-9]{32}$/.test(activeKey), "INVALID_INSTALLED_ROOT", "Invalid set key");
  for (const lockName of ["gate.lock", "session.lock", "access.lock"]) {
    host.plain(join(root, lockName), false);
  }
  for (const launcher of ["AliasModePortable.exe", "aliasmode-cli.exe", "aliasmode-mcp.exe"]) {
    host.plain(join(root, launcher), false);
  }

  const setsDir = join(root, "sets");
  const pair = join(setsDir, activeKey);
  const app = join(pair, "app");
  const data = join(pair, "data");
  host.plain(setsDir, true);
  host.plain(pair, true);
  requireUpdate(!host.exists(join(pair, portableMarkerName)), "INVALID_INSTALLED_ROOT", "Conflicting marker inside active set");
  host.plain(app, true);
  host.plain(data, true);

  // Protocol 2 signed updates still carry the full runtime. A Slim
  // bootstrap pair must never opt into that layout via a missing script.
  const signedOrigin = slimBuild && trust ? readOrigin(pair, host, trust) : undefined;
  if (signedOrigin) slimBuild = false;
  for (const subDir of ["playwright", ...(slimBuild ? [] : ["playwright/node"]), "playwright/agent"]) {
    host.plain(join(app, subDir), true);
  }
  if (!slimBuild) host.plain(join(app, "firefox"), true);
  for (const reqFile of [
    "aliasmode.exe",
    "aliasmode-mcp.exe",
    "aliasmode-sidecar.exe",
    slimBuild ? "playwright/agent/sidecar.js" : "playwright/node/node.exe",
    "playwright/agent/mcp-host.mjs",
    "playwright/agent/managed-host.mjs",
    "playwright/agent/managed-host.node",
  ]) {
    host.plain(join(app, reqFile), false);
  }
  if (!slimBuild) host.plain(join(app, "firefox/aliasmode.exe"), false);

  const desktopPe = inspectPeFileOnDisk(join(app, "aliasmode.exe"), {
    isDll: false,
    subsystem: 2,
    matchAppVersion: true,
  });
  const peVersion = desktopPe.productVersion!;

  let releaseIdentity: ForkReleaseIdentity | null = null;
  let forkBuild = 0;
  let gitRevision: string | null = null;
  let installedMinRevSeq = 1;

  const releaseIdentityPath = join(app, FORK_RELEASE_FILE);
  if (host.exists(releaseIdentityPath)) {
    const rawIdentity = host.readSmallFile(releaseIdentityPath, 4096);
    releaseIdentity = parseForkReleaseIdentity(rawIdentity);
    requireUpdate(
      releaseIdentity.appVersion === peVersion,
      "INVALID_INSTALLED_ROOT",
      "Installed fork-release.json version disagrees with aliasmode.exe ProductVersion",
    );
    if (trust) {
      requireUpdate(
        releaseIdentity.channel === trust.channel,
        "CHANNEL_MISMATCH",
        `Installed channel (${releaseIdentity.channel}) does not match verifier trust channel (${trust.channel})`,
      );
    }
    forkBuild = releaseIdentity.forkBuild;
    gitRevision = releaseIdentity.gitRevision;
    installedMinRevSeq = releaseIdentity.minRevocationSequence;
  } else {
    throw new UpdateRefusal("INVALID_INSTALLED_ROOT", "Managed app is missing required fork-release.json");
  }

  let minSequence = Math.max(trust?.minRevocationSequence ?? 1, installedMinRevSeq);
  let minIssuedAtMs = trust?.minRevocationIssuedAtMs ?? 0;
  let persistedSequence: number | null = null;
  let persistedSha256: string | null = null;
  const revokedKeyIds = new Set<string>();
  const revokedReleaseIds = new Set<string>();

  const persistedStatePath = join(root, REVOCATION_STATE_FILE);
  const origin = signedOrigin === undefined ? readOrigin(pair, host, trust) : signedOrigin;
  if (origin || host.exists(join(root, "undo.json"))) {
    requireUpdate(host.exists(persistedStatePath), "INVALID_INSTALLED_ROOT", "Missing revocation state");
  }
  if (host.exists(persistedStatePath)) {
    const rawPersisted = host.readSmallFile(persistedStatePath, MAX_STATE_BYTES);
    if (trust) {
      const verifiedState = verifyPersistedBaseline(rawPersisted, trust);
      persistedSequence = verifiedState.list.sequence;
      persistedSha256 = verifiedState.payloadSha256;
      minSequence = Math.max(minSequence, verifiedState.list.sequence);
      minIssuedAtMs = Math.max(minIssuedAtMs, parseUtcTimestamp(verifiedState.list.issuedAt));
      for (const k of verifiedState.list.revokedKeys) revokedKeyIds.add(k.keyId);
      for (const r of verifiedState.list.revokedReleases) revokedReleaseIds.add(releaseSelectorId(r));
    } else {
      parsePersistedRevocationState(rawPersisted);
    }
  }

  return {
    root,
    activeKey,
    pair,
    app,
    data,
    launcherProtocol: MANAGED_LAUNCHER_PROTOCOL,
    appVersion: peVersion,
    forkBuild,
    gitRevision,
    releaseIdentity,
    origin,
    revocationFloor: {
      minSequence,
      minIssuedAtMs,
      persistedSequence,
      persistedSha256,
      revokedKeyIds,
      revokedReleaseIds,
    },
  };
}

export function verifyRevocationBundle(
  input: { revocationPath: string; revocationSigPath: string },
  trust: ValidatedTrustConfig,
  floor: RevocationFloor,
  nowMs = Date.now(),
  host: HostFs = windowsHostFs,
): VerifiedRevocation {
  host.assertPlatform();
  requireUpdate(Number.isFinite(nowMs) && nowMs > 0, "INVALID_ARGUMENTS", "Invalid verification clock");
  const revBytes = host.readSmallFile(input.revocationPath, MAX_REVOCATION_BYTES);
  const sigBytes = host.readSmallFile(input.revocationSigPath, MAX_SIGNATURE_BYTES);

  const parsedSig = parseDetachedSignature(sigBytes, REVOCATION_DOMAIN);
  if (floor.revokedKeyIds.has(parsedSig.keyId)) {
    throw new UpdateRefusal("KEY_REVOKED", `Revocation signer key ${parsedSig.keyId} was previously revoked`);
  }
  const { signature, payloadSha256 } = verifyDetachedEd25519(
    revBytes,
    sigBytes,
    REVOCATION_DOMAIN,
    "revocation",
    trust,
  );
  const list = parseRevocationList(revBytes);
  requireUpdate(list.channel === trust.channel, "CHANNEL_MISMATCH", `Revocation list channel ${list.channel} does not match ${trust.channel}`);

  const revokedKeyIds = new Set(list.revokedKeys.map((k) => k.keyId));
  requireUpdate(!revokedKeyIds.has(signature.keyId), "KEY_REVOKED", "Revocation list cannot be signed by a key it revokes");

  const issuedMs = parseUtcTimestamp(list.issuedAt);
  const expiresMs = parseUtcTimestamp(list.expiresAt);

  requireUpdate(
    list.sequence >= floor.minSequence,
    "REVOCATION_ROLLBACK",
    `Revocation sequence ${list.sequence} is older than required floor ${floor.minSequence}`,
  );
  requireUpdate(
    issuedMs >= floor.minIssuedAtMs,
    "REVOCATION_ROLLBACK",
    "Revocation issuedAt timestamp regressed below known floor",
  );

  if (floor.persistedSequence !== null) {
    if (list.sequence === floor.persistedSequence) {
      requireUpdate(
        payloadSha256 === floor.persistedSha256,
        "REVOCATION_ROLLBACK",
        "Conflicting revocation document at identical sequence number",
      );
    } else {
      for (const priorKey of floor.revokedKeyIds) {
        requireUpdate(revokedKeyIds.has(priorKey), "REVOCATION_ROLLBACK", `Revocation list dropped previously revoked key ${priorKey}`);
      }
      const currentRelIds = new Set(list.revokedReleases.map(releaseSelectorId));
      for (const priorRel of floor.revokedReleaseIds) {
        requireUpdate(currentRelIds.has(priorRel), "REVOCATION_ROLLBACK", "Revocation list dropped previously revoked release");
      }
    }
  }

  requireUpdate(issuedMs <= nowMs + MAX_CLOCK_SKEW_MS, "REVOCATION_STALE", "Revocation issuedAt is in the future");
  requireUpdate(nowMs < expiresMs, "REVOCATION_STALE", `Revocation list expired at ${list.expiresAt}`);

  return {
    list,
    signerKeyId: signature.keyId,
    payloadSha256,
    revokedKeyIds,
    revocationBytes: Buffer.from(revBytes),
    signatureBytes: Buffer.from(sigBytes),
  };
}

function peekForForeignInstaller(filePath: string): void {
  const fd = openSync(filePath, "r");
  try {
    const prefix = Buffer.alloc(16);
    const n = readSync(fd, prefix, 0, 16, 0);
    if (n >= 2 && prefix[0] === 0x4d && prefix[1] === 0x5a) {
      throw new UpdateRefusal("INSTALLER_REJECTED", "Windows executable/NSIS installer rejected");
    }
    if (
      n >= 4 &&
      ((prefix[0] === 0x50 && prefix[1] === 0x4b && (prefix[2] === 0x03 || prefix[2] === 0x05)) ||
        (prefix[0] === 0xd0 && prefix[1] === 0xcf && prefix[2] === 0x11 && prefix[3] === 0xe0) ||
        (prefix[0] === 0x43 && prefix[1] === 0x72 && prefix[2] === 0x32 && prefix[3] === 0x34) ||
        (prefix[0] === 0x37 && prefix[1] === 0x7a && prefix[2] === 0xbc && prefix[3] === 0xaf))
    ) {
      throw new UpdateRefusal("INSTALLER_REJECTED", "Foreign archive or MSI installer rejected");
    }
    if (n >= 2 && prefix[0] === 0x1f && prefix[1] === 0x8b) {
      throw new UpdateRefusal("INSTALLER_REJECTED", "Gzip archive rejected");
    }
  } finally {
    closeSync(fd);
  }
}

function authenticateMetadata(
  options: VerifyUpdateOptions,
  installed: InstalledManagedState,
  revocation: VerifiedRevocation,
  host: HostFs,
  allowCurrent: boolean,
): VerifiedUpdateReport | null {
  const trust = options.trust ?? embeddedTrust();

  const manifestBytes = host.readSmallFile(options.manifestPath, MAX_METADATA_BYTES);
  const manifestSigBytes = host.readSmallFile(options.manifestSigPath, MAX_SIGNATURE_BYTES);
  const preParsedManifestSig = parseDetachedSignature(manifestSigBytes, MANIFEST_DOMAIN);
  if (trust.keys.has(preParsedManifestSig.keyId) && revocation.revokedKeyIds.has(preParsedManifestSig.keyId)) {
    throw new UpdateRefusal("KEY_REVOKED", `Release signing key ${preParsedManifestSig.keyId} has been revoked`);
  }
  const { signature: manifestSig, payloadSha256: manifestSha256 } = verifyDetachedEd25519(
    manifestBytes,
    manifestSigBytes,
    MANIFEST_DOMAIN,
    "release",
    trust,
  );
  requireUpdate(
    !revocation.revokedKeyIds.has(manifestSig.keyId),
    "KEY_REVOKED",
    `Release signing key ${manifestSig.keyId} has been revoked`,
  );

  const manifest = parseUpdateManifest(manifestBytes);
  requireUpdate(
    manifest.channel === trust.channel,
    "CHANNEL_MISMATCH",
    `Manifest channel ${manifest.channel} does not match verifier trust channel ${trust.channel}`,
  );
  requireUpdate(
    revocation.list.sequence >= manifest.minRevocationSequence,
    "REVOCATION_ROLLBACK",
    `Manifest requires revocation sequence >= ${manifest.minRevocationSequence}, got ${revocation.list.sequence}`,
  );

  for (const rule of revocation.list.revokedReleases) {
    if (
      matchesRevokedRelease(rule, {
        forkBuild: manifest.forkBuild,
        appVersion: manifest.appVersion,
        manifestSha256,
        packageSha256: manifest.package.sha256,
      })
    ) {
      throw new UpdateRefusal("RELEASE_REVOKED", `Release ${manifest.appVersion} build ${manifest.forkBuild} is revoked: ${rule.reason}`);
    }
  }

  if (allowCurrent && installed.appVersion === manifest.appVersion &&
      installed.forkBuild === manifest.forkBuild && installed.gitRevision === manifest.gitRevision &&
      (!installed.origin || installed.origin.manifestSha256 === manifestSha256)) return null;
  assertUpgradeAllowed(installed, manifest);

  return {
    channel: trust.channel,
    installed: {
      root: installed.root,
      activeKey: installed.activeKey,
      appVersion: installed.appVersion,
      forkBuild: installed.forkBuild,
      gitRevision: installed.gitRevision,
      launcherProtocol: installed.launcherProtocol,
    },
    manifest,
    manifestSha256,
    manifestSignature: manifestSigBytes.toString("utf8"),
    signatureDigest: sha256Hex(Buffer.concat([manifestSigBytes, revocation.signatureBytes])),
    manifestSignerKeyId: manifestSig.keyId,
    revocation: {
      sequence: revocation.list.sequence,
      issuedAt: revocation.list.issuedAt,
      expiresAt: revocation.list.expiresAt,
      signerKeyId: revocation.signerKeyId,
      payloadSha256: revocation.payloadSha256,
    },
  };
}

function verifyUpdatePackageAfterRevocation(
  options: VerifyUpdateOptions,
  installed: InstalledManagedState,
  revocation: VerifiedRevocation,
  host: HostFs,
): VerifiedUpdateReport {
  const report = authenticateMetadata(options, installed, revocation, host, false)!;
  const { manifest } = report;
  const physicalPkg = host.physicalPath(options.packagePath ?? join(dirname(options.manifestPath), manifest.package.fileName), false);
  const actualDiskName = basename(physicalPkg);
  validatePackageFileName(actualDiskName);
  requireUpdate(
    actualDiskName === manifest.package.fileName,
    "PACKAGE_CORRUPT",
    `Package filename ${actualDiskName} does not match signed manifest (${manifest.package.fileName})`,
  );

  const diskSize = host.plain(physicalPkg, false);
  peekForForeignInstaller(physicalPkg);
  requireUpdate(
    diskSize === manifest.package.size,
    "PACKAGE_CORRUPT",
    `Package size ${diskSize} does not match signed manifest (${manifest.package.size})`,
  );

  const expectedForkReleaseBytes = Buffer.from(
    JSON.stringify(
      buildForkReleaseIdentity({
        channel: manifest.channel,
        appVersion: manifest.appVersion,
        forkBuild: manifest.forkBuild,
        gitRevision: manifest.gitRevision,
        minRevocationSequence: manifest.minRevocationSequence,
        publishedAt: manifest.publishedAt,
      }),
    ),
    "utf8",
  );

  streamVerifyPackage({
    packagePath: physicalPkg,
    expectedPackageSize: manifest.package.size,
    expectedPackageSha256: manifest.package.sha256,
    expectedCompression: manifest.package.compression,
    expectedAppVersion: manifest.appVersion,
    expectedForkReleaseBytes,
    expectedFiles: manifest.files,
  });

  return report;
}

/** Pure check for callers that do not need to advance the durable revocation floor. */
export function verifyUpdatePackage(options: VerifyUpdateOptions): VerifiedUpdateReport {
  const host = options.host ?? windowsHostFs;
  host.assertPlatform();
  const trust = options.trust ?? embeddedTrust();
  const installed = inspectInstalledManagedRoot(options.rootPath, trust, host);
  const revocation = verifyRevocationBundle(
    { revocationPath: options.revocationPath, revocationSigPath: options.revocationSigPath },
    trust,
    installed.revocationFloor,
    options.nowMs ?? Date.now(),
    host,
  );
  return verifyUpdatePackageAfterRevocation(options, installed, revocation, host);
}

function persistVerifiedRevocation(installed: InstalledManagedState, verified: VerifiedRevocation, host: HostFs): void {
  const persisted: PersistedRevocationState = {
    schema: 1,
    revocationJson: verified.revocationBytes.toString("utf8"),
    signatureJson: verified.signatureBytes.toString("utf8"),
  };
  const bytes = Buffer.from(JSON.stringify(persisted));
  parsePersistedRevocationState(bytes);
  try {
    host.atomicWrite(join(installed.root, REVOCATION_STATE_FILE), bytes);
  } catch (error) {
    if (failureCode(error) === "INSUFFICIENT_SPACE") throw new UpdateRefusal("INSUFFICIENT_SPACE", "Cannot save revocations");
    throw error;
  }
}

/** Caller must already hold root/gate.lock exclusively. Persists a valid revocation floor before checking the package. */
function underGate(options: VerifyUpdateOptions, metadataOnly: boolean) {
  const host = options.host ?? windowsHostFs;
  host.assertPlatform();
  const trust = options.trust ?? embeddedTrust();
  const installed = inspectInstalledManagedRoot(options.rootPath, trust, host);
  const revocation = verifyRevocationBundle(
    { revocationPath: options.revocationPath, revocationSigPath: options.revocationSigPath },
    trust,
    installed.revocationFloor,
    options.nowMs ?? Date.now(),
    host,
  );
  persistVerifiedRevocation(installed, revocation, host);
  if (metadataOnly) return authenticateMetadata(options, installed, revocation, host, true);
  return verifyUpdatePackageAfterRevocation(options, installed, revocation, host);
}

export function verifyUpdatePackageUnderGate(options: VerifyUpdateOptions): VerifiedUpdateReport {
  return underGate(options, false)!;
}

/** No package access. A null result means the authenticated release is already installed. */
export function checkMetadata(options: VerifyUpdateOptions) {
  const host = options.host ?? windowsHostFs;
  return host.withGateLock(options.rootPath, () => underGate(options, true));
}

/** Serializes check and floor advancement with managed launch and transaction gate users. */
export function verifyUpdatePackageAndAdvanceRevocationFloor(options: VerifyUpdateOptions): VerifiedUpdateReport {
  const host = options.host ?? windowsHostFs;
  const root = host.physicalPath(options.rootPath, true);
  return host.withGateLock(root, () => verifyUpdatePackageUnderGate({ ...options, rootPath: root, host }));
}

function verifyMaterializedInventory(appDir: string, expectedPaths: readonly string[], host: HostFs): void {
  const actualPaths: string[] = [];
  function walk(dir: string, prefix: string, depth: number) {
    requireUpdate(depth <= 32, "UNSAFE_PATH", "Materialized staging depth exceeded");
    host.plain(dir, true);
    const items = readdirSync(dir, { withFileTypes: true });
    requireUpdate(prefix === "" || items.length > 0, "PACKAGE_CORRUPT", "Unexpected empty directory in materialized app");
    for (const item of items) {
      const rel = prefix ? `${prefix}/${item.name}` : item.name;
      const full = join(dir, item.name);
      if (item.isDirectory()) {
        walk(full, rel, depth + 1);
      } else {
        host.plain(full, false);
        actualPaths.push(rel);
      }
    }
  }
  walk(appDir, "", 0);
  actualPaths.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  requireUpdate(
    actualPaths.length === expectedPaths.length && actualPaths.every((p, idx) => p === expectedPaths[idx]),
    "PACKAGE_CORRUPT",
    "Materialized app inventory does not match signed manifest",
  );
}

export function hashFileOnDisk(filePath: string, chunk = Buffer.allocUnsafe(1024 * 1024)): string {
  const hash = createHash("sha256");
  const fd = openSync(filePath, "r");
  try {
    let count: number;
    while ((count = readSync(fd, chunk, 0, chunk.length, null)) > 0) hash.update(chunk.subarray(0, count));
  } finally {
    closeSync(fd);
  }
  return hash.digest("hex");
}

export function materializeVerifiedApp(options: MaterializeVerifiedAppOptions): MaterializedStagingApp {
  const host = options.host ?? windowsHostFs;
  host.assertPlatform();
  return extractCheckedPackage(options, verifyUpdatePackage(options), host);
}

/** Transaction already repeated full verification while holding the gate.
 * Re-stream only against that decision, never take new metadata from the bundle. */
export function extractCheckedPackage(options: MaterializeVerifiedAppOptions, report: VerifiedUpdateReport, host: HostFs): MaterializedStagingApp {
  const targetResolved = resolve(options.stagingPairDir);
  const baseName = parse(targetResolved).base;
  requireUpdate(
    /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(baseName),
    "UNSAFE_PATH",
    "Staging target directory must have a safe single-segment basename",
  );
  const stagingParent = host.physicalPath(dirname(targetResolved), true);
  const finalPairDir = join(stagingParent, baseName);
  requireUpdate(!host.exists(finalPairDir), "UNSAFE_PATH", "Target staging directory already exists");

  requireUpdate(
    !isSubpathOf(join(report.installed.root, "sets"), finalPairDir) &&
      !isSubpathOf(finalPairDir, report.installed.root),
    "UNSAFE_PATH",
    "Staging directory cannot overlap sets/ or contain the portable root",
  );

  const requiredSpace = report.manifest.package.totalUnpackedBytes + 128 * 1024 * 1024;
  requireUpdate(
    host.availableBytes(stagingParent) >= requiredSpace,
    "INSUFFICIENT_SPACE",
    "Insufficient free disk space to materialize verified app into staging",
  );

  const physicalPkg = host.physicalPath(options.packagePath ?? join(dirname(options.manifestPath), report.manifest.package.fileName), false);
  const expectedForkReleaseBytes = Buffer.from(
    JSON.stringify(
      buildForkReleaseIdentity({
        channel: report.manifest.channel,
        appVersion: report.manifest.appVersion,
        forkBuild: report.manifest.forkBuild,
        gitRevision: report.manifest.gitRevision,
        minRevocationSequence: report.manifest.minRevocationSequence,
        publishedAt: report.manifest.publishedAt,
      }),
    ),
    "utf8",
  );

  const tempPairDir = join(stagingParent, `.update-stage-${randomUUID().replaceAll("-", "")}`);
  const tempAppDir = join(tempPairDir, "app");
  mkdirSync(tempPairDir);
  let published = false;
  let openOutFd: number | null = null;
  let openOutPath = "";

  try {
    host.plain(tempPairDir, true);
    mkdirSync(tempAppDir);
    host.plain(tempAppDir, true);

    streamVerifyPackage({
      packagePath: physicalPkg,
      expectedPackageSize: report.manifest.package.size,
      expectedPackageSha256: report.manifest.package.sha256,
      expectedCompression: report.manifest.package.compression,
      expectedAppVersion: report.manifest.appVersion,
      expectedForkReleaseBytes,
      expectedFiles: report.manifest.files,
      onEntryStart(entry) {
        openOutPath = createVerifiedSubdirectories(tempAppDir, entry.path, host);
        openOutFd = openSync(openOutPath, "wx");
      },
      onEntryChunk(_entry, chunk) {
        requireUpdate(openOutFd !== null, "PACKAGE_CORRUPT", "Missing staging file descriptor");
        let off = 0;
        while (off < chunk.byteLength) {
          const written = writeSync(openOutFd, chunk, off, chunk.byteLength - off);
          requireUpdate(written > 0, "PACKAGE_CORRUPT", "Short write during staging materialization");
          off += written;
        }
      },
      onEntryEnd(entry) {
        requireUpdate(openOutFd !== null, "PACKAGE_CORRUPT", "Missing staging file descriptor on close");
        const fd = openOutFd;
        openOutFd = null;
        try {
          fsyncSync(fd);
        } finally {
          closeSync(fd);
        }
        const diskSize = host.plain(openOutPath, false);
        requireUpdate(diskSize === entry.size, "FILE_HASH_MISMATCH", `Materialized file size mismatch for ${entry.path}`);
      },
    });

    verifyMaterializedInventory(
      tempAppDir,
      report.manifest.files.map((f) => f.path),
      host,
    );
    const buffer = Buffer.allocUnsafe(1024 * 1024);
    for (const entry of report.manifest.files) {
      const diskPath = join(tempAppDir, ...entry.path.split("/"));
      host.plain(diskPath, false);
      requireUpdate(
        hashFileOnDisk(diskPath, buffer) === entry.sha256,
        "FILE_HASH_MISMATCH",
        `Materialized file SHA-256 mismatch for ${entry.path}`,
      );
    }
    for (const [relPath, req] of REQUIRED_NATIVE_BINARIES) {
      inspectPeFileOnDisk(join(tempAppDir, relPath), req, req.matchAppVersion ? report.manifest.appVersion : undefined);
    }
    const materializedIdentity = host.readSmallFile(join(tempAppDir, FORK_RELEASE_FILE), 4096);
    requireUpdate(
      Buffer.compare(materializedIdentity, expectedForkReleaseBytes) === 0 &&
        sha256Hex(materializedIdentity) === sha256Hex(expectedForkReleaseBytes),
      "FILE_HASH_MISMATCH",
      "Materialized fork-release.json mismatch",
    );

    host.publishDirectory(tempPairDir, finalPairDir);
    published = true;
    const verifiedPairDir = host.physicalPath(finalPairDir, true);
    const verifiedAppDir = host.physicalPath(join(verifiedPairDir, "app"), true);
    return {
      report,
      stagingPairDir: verifiedPairDir,
      stagingAppDir: verifiedAppDir,
    };
  } finally {
    if (openOutFd !== null) {
      try {
        closeSync(openOutFd);
      } catch {
        /* ignore */
      }
    }
    if (!published && host.exists(tempPairDir)) {
      host.removeStagingTree(tempPairDir);
    }
  }
}

export function advanceRevocationFloor(
  options: {
    rootPath: string;
    revocationPath: string;
    revocationSigPath: string;
    nowMs?: number;
    trust?: ValidatedTrustConfig;
    host?: HostFs;
  },
): VerifiedRevocation {
  const host = options.host ?? windowsHostFs;
  host.assertPlatform();
  const trust = options.trust ?? embeddedTrust();
  const root = host.physicalPath(options.rootPath, true);
  return host.withGateLock(root, () => {
    const installed = inspectInstalledManagedRoot(root, trust, host);
    const verified = verifyRevocationBundle(
      { revocationPath: options.revocationPath, revocationSigPath: options.revocationSigPath },
      trust,
      installed.revocationFloor,
      options.nowMs ?? Date.now(),
      host,
    );
    persistVerifiedRevocation(installed, verified, host);
    return verified;
  });
}
