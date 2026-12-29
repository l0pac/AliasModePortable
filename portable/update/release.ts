/**
 * Standalone release packaging and detached Ed25519 signing utility (OUTSIDE the client).
 * Never imported by AliasModeUpdate.exe, sidecar, or desktop bundles.
 *
 * 1. `pack`: Builds a deterministic .amupkg + canonical manifest.json from a clean,
 *    unused managed portable build directory without touching signing keys or running code.
 * 2. `create-revocations`: Builds a canonical revocations.json document.
 * 3. `sign`: Produces a detached Ed25519 .sig over pinned canonical bytes only after
 *    confirming the exact expected SHA-256 of the frozen artifact.
 */
import { createHash, createPrivateKey, createPublicKey, sign, type KeyObject } from "node:crypto";
import { closeSync, fsyncSync, mkdirSync, openSync, readdirSync, readSync, writeFileSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import { firefoxSha256, marker as portableMarkerName } from "../layout.ts";
import { journal as expectedIdleJournal } from "../managed-contract.ts";
import managedMarker from "../managed-marker.json";
import { writeDeterministicPackage, type PackSourceEntry } from "./archive.ts";
import {
  buildForkReleaseIdentity,
  buildRevocationList,
  buildUpdateManifest,
  ED25519_SPKI_PREFIX,
  FORK_RELEASE_FILE,
  inspectPeFileOnDisk,
  isSha256Hex,
  MANIFEST_DOMAIN,
  MAX_METADATA_BYTES,
  MAX_REVOCATION_BYTES,
  PACKAGE_FORMAT,
  parseRevocationList,
  parseUpdateManifest,
  releaseSelectorId,
  REQUIRED_NATIVE_BINARIES,
  requireUpdate,
  REVOCATION_DOMAIN,
  sha256Hex,
  signingMessage,
  UpdateRefusal,
  validateManifestFiles,
  validateRelativeAppPath,
  type DetachedSignature,
  type PackageCompression,
  type RevocationList,
  type RevokedKeyEntry,
  type RevokedReleaseEntry,
  type SignatureDomain,
  type UpdateManifest,
} from "./contract.ts";
import { originFile, readOrigin } from "./origin.ts";
import { windowsHostFs, type HostFs } from "./windows.ts";

export interface PackManagedReleaseOptions {
  sourceManagedRoot: string;
  outputDir: string;
  channel: string;
  appVersion: string;
  forkBuild: number;
  gitRevision: string;
  publishedAt: string;
  minRevocationSequence: number;
  compression?: PackageCompression;
  expectedFirefoxSha256?: string | null;
  host?: HostFs;
}

export interface PackedManagedRelease {
  manifest: UpdateManifest;
  manifestPath: string;
  manifestSha256: string;
  packagePath: string;
  packageSha256: string;
  packageSize: number;
}

const ALLOWED_CLEAN_ROOT_ENTRIES = new Set([
  portableMarkerName,
  "current.json",
  "journal.json",
  "gate.lock",
  "session.lock",
  "access.lock",
  "AliasModePortable.exe",
  "aliasmode-cli.exe",
  "aliasmode-mcp.exe",
  "AliasModeUpdate.exe",
  "LICENSE",
  "NOTICE",
  "firefox-data",
  "web",
  "sets",
]);

function writeCanonicalNewFile(filePath: string, bytes: Uint8Array): void {
  const fd = openSync(filePath, "wx");
  try {
    writeFileSync(fd, bytes);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}

function hashDiskFileChunked(filePath: string): string {
  const hash = createHash("sha256");
  const buf = Buffer.allocUnsafe(1024 * 1024);
  const fd = openSync(filePath, "r");
  try {
    let got: number;
    while ((got = readSync(fd, buf, 0, buf.length, null)) > 0) {
      hash.update(buf.subarray(0, got));
    }
  } finally {
    closeSync(fd);
  }
  return hash.digest("hex");
}

function verifyCleanUnusedManagedRoot(
  sourceRootPath: string,
  expectedAppVersion: string,
  pinnedFirefoxSha256: string | null,
  host: HostFs,
): { root: string; activeKey: string; appDir: string } {
  host.assertPlatform();
  const root = host.physicalPath(sourceRootPath, true);
  const rootItems = readdirSync(root, { withFileTypes: true });
  for (const item of rootItems) {
    requireUpdate(
      ALLOWED_CLEAN_ROOT_ENTRIES.has(item.name),
      "SOURCE_NOT_CLEAN",
      `Unexpected entry in source managed root: ${item.name}`,
    );
    host.plain(join(root, item.name), item.isDirectory());
  }

  for (const req of [
    portableMarkerName,
    "current.json",
    "journal.json",
    "gate.lock",
    "session.lock",
    "access.lock",
    "AliasModePortable.exe",
    "aliasmode-cli.exe",
    "aliasmode-mcp.exe",
    "LICENSE",
    "NOTICE",
  ]) {
    requireUpdate(host.exists(join(root, req)), "SOURCE_NOT_CLEAN", `Missing required clean root file: ${req}`);
    const sz = host.plain(join(root, req), false);
    if (req.endsWith(".lock")) {
      requireUpdate(sz === 0, "SOURCE_NOT_CLEAN", `Non-empty lock file ${req}`);
    }
  }

  const markerText = host.readSmallFile(join(root, portableMarkerName), 1024).toString("utf8");
  requireUpdate(markerText === JSON.stringify(managedMarker), "PROTOCOL_MISMATCH", "Source root is not managed schema 2");

  const currentText = host.readSmallFile(join(root, "current.json"), 1024).toString("utf8");
  const activeKey = /^\{"pair":"sets\/([0-9a-f]{32})"\}$/.exec(currentText)?.[1];
  requireUpdate(activeKey !== undefined, "SOURCE_NOT_CLEAN", "Invalid current.json in source managed root");

  const journalText = host.readSmallFile(join(root, "journal.json"), 1024).toString("utf8");
  requireUpdate(journalText === expectedIdleJournal(activeKey), "SOURCE_NOT_CLEAN", "Non-idle journal.json in source managed root");

  const setsDir = join(root, "sets");
  host.plain(setsDir, true);
  const setEntries = readdirSync(setsDir);
  requireUpdate(
    setEntries.length === 1 && setEntries[0] === activeKey,
    "SOURCE_NOT_CLEAN",
    "Clean managed build must contain exactly one active set",
  );

  const pairDir = join(setsDir, activeKey);
  host.plain(pairDir, true);
  const pairEntries = readdirSync(pairDir).sort();
  if (pairEntries.includes(originFile)) {
    requireUpdate(readOrigin(pairDir, host) === null, "SOURCE_NOT_CLEAN", "Expected a clean bootstrap");
    pairEntries.splice(pairEntries.indexOf(originFile), 1);
  }
  requireUpdate(
    pairEntries.length === 2 && pairEntries[0] === "app" && pairEntries[1] === "data",
    "SOURCE_NOT_CLEAN",
    "Active set must contain only app and data directories",
  );

  const dataDir = join(pairDir, "data");
  host.plain(dataDir, true);
  requireUpdate(
    readdirSync(dataDir).length === 0,
    "SOURCE_NOT_CLEAN",
    "Refusing to pack a used managed directory: data/ must be completely empty",
  );

  const appDir = join(pairDir, "app");
  host.plain(appDir, true);
  for (const [relPath, req] of REQUIRED_NATIVE_BINARIES) {
    const full = join(appDir, relPath);
    requireUpdate(host.exists(full), "MISSING_REQUIRED_APP_FILE", `Missing required native binary: ${relPath}`);
    host.plain(full, false);
    inspectPeFileOnDisk(full, req, req.matchAppVersion ? expectedAppVersion : undefined);
  }
  if (pinnedFirefoxSha256 !== null) {
    const actualFirefoxSha = hashDiskFileChunked(join(appDir, "firefox", "aliasmode.exe"));
    requireUpdate(
      actualFirefoxSha === pinnedFirefoxSha256,
      "FILE_HASH_MISMATCH",
      "Source firefox/aliasmode.exe does not match pinned Firefox SHA-256",
    );
  }
  return { root, activeKey, appDir };
}

function collectCleanAppEntries(
  appDir: string,
  forkReleaseBytes: Uint8Array,
  host: HostFs,
): PackSourceEntry[] {
  const entries: PackSourceEntry[] = [];
  function walk(currentDir: string, prefix: string, depth: number) {
    requireUpdate(depth <= 32, "UNSAFE_PATH", "App tree exceeds maximum nesting depth");
    host.plain(currentDir, true);
    const children = readdirSync(currentDir, { withFileTypes: true });
    requireUpdate(prefix === "" || children.length > 0, "SOURCE_NOT_CLEAN", `Empty directory not allowed in app package: ${prefix}`);
    for (const child of children) {
      const rel = prefix ? `${prefix}/${child.name}` : child.name;
      const full = join(currentDir, child.name);
      if (child.isDirectory()) {
        walk(full, rel, depth + 1);
      } else {
        host.plain(full, false);
        validateRelativeAppPath(rel);
        if (rel === FORK_RELEASE_FILE) {
          const existing = host.readSmallFile(full, 4096);
          requireUpdate(
            Buffer.compare(existing, Buffer.from(forkReleaseBytes)) === 0,
            "SOURCE_NOT_CLEAN",
            "Source app already contains a conflicting fork-release.json",
          );
        } else {
          entries.push({ path: rel, diskPath: full });
        }
      }
    }
  }
  walk(appDir, "", 0);
  entries.push({ path: FORK_RELEASE_FILE, inlineBytes: forkReleaseBytes });
  entries.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  return entries;
}

export function packManagedRelease(options: PackManagedReleaseOptions): PackedManagedRelease {
  const host = options.host ?? windowsHostFs;
  const compression = options.compression ?? "deflate-1m-v1";
  const pinnedFirefox = options.expectedFirefoxSha256 === undefined ? firefoxSha256 : options.expectedFirefoxSha256;

  const identity = buildForkReleaseIdentity({
    channel: options.channel,
    appVersion: options.appVersion,
    forkBuild: options.forkBuild,
    gitRevision: options.gitRevision,
    minRevocationSequence: options.minRevocationSequence,
    publishedAt: options.publishedAt,
  });
  const forkReleaseBytes = Buffer.from(JSON.stringify(identity), "utf8");

  const { appDir } = verifyCleanUnusedManagedRoot(
    options.sourceManagedRoot,
    options.appVersion,
    pinnedFirefox,
    host,
  );

  const outResolved = resolve(options.outputDir);
  const outParent = host.physicalPath(dirname(outResolved), true);
  const outCandidate = join(outParent, basename(outResolved));
  if (!host.exists(outCandidate)) mkdirSync(outCandidate);
  const outDir = host.physicalPath(outCandidate, true);
  requireUpdate(readdirSync(outDir).length === 0, "INVALID_ARGUMENTS", "Release output directory must be empty");

  const sourceEntries = collectCleanAppEntries(appDir, forkReleaseBytes, host);
  // Pre-validate relative names, case-insensitive uniqueness and required app files before writing archive
  validateManifestFiles(
    sourceEntries.map((e) => ({
      path: e.path,
      size: 0,
      sha256: "0".repeat(64),
    })),
  );

  const packageFileName = `AliasModePortable-${options.appVersion}-build.${options.forkBuild}-win-x64.amupkg`;
  const packagePath = join(outDir, packageFileName);
  const archive = writeDeterministicPackage(packagePath, sourceEntries, compression);
  host.plain(packagePath, false);

  const manifest = buildUpdateManifest({
    channel: options.channel,
    appVersion: options.appVersion,
    forkBuild: options.forkBuild,
    gitRevision: options.gitRevision,
    publishedAt: options.publishedAt,
    minRevocationSequence: options.minRevocationSequence,
    package: {
      fileName: packageFileName,
      format: PACKAGE_FORMAT,
      compression,
      size: archive.size,
      sha256: archive.sha256,
      totalUnpackedBytes: archive.totalUnpackedBytes,
      fileCount: archive.files.length,
    },
    files: archive.files,
  });

  const manifestBytes = Buffer.from(JSON.stringify(manifest), "utf8");
  const manifestPath = join(outDir, "manifest.json");
  writeCanonicalNewFile(manifestPath, manifestBytes);
  host.plain(manifestPath, false);

  return {
    manifest,
    manifestPath,
    manifestSha256: sha256Hex(manifestBytes),
    packagePath,
    packageSha256: archive.sha256,
    packageSize: archive.size,
  };
}

export function createCanonicalRevocationFile(
  options: {
    outputPath: string;
    channel: string;
    sequence: number;
    issuedAt: string;
    expiresAt: string;
    revokedKeys?: RevokedKeyEntry[];
    revokedReleases?: RevokedReleaseEntry[];
    host?: HostFs;
  },
): { revocation: RevocationList; revocationPath: string; revocationSha256: string } {
  const host = options.host ?? windowsHostFs;
  host.assertPlatform();
  const sortedKeys = [...(options.revokedKeys ?? [])].sort((a, b) => (a.keyId < b.keyId ? -1 : a.keyId > b.keyId ? 1 : 0));
  const sortedReleases = [...(options.revokedReleases ?? [])].sort((a, b) => {
    const ka = releaseSelectorId(a);
    const kb = releaseSelectorId(b);
    return ka < kb ? -1 : ka > kb ? 1 : 0;
  });

  const revocation = buildRevocationList({
    channel: options.channel,
    sequence: options.sequence,
    issuedAt: options.issuedAt,
    expiresAt: options.expiresAt,
    revokedKeys: sortedKeys,
    revokedReleases: sortedReleases,
  });

  const outResolved = resolve(options.outputPath);
  const outParent = host.physicalPath(dirname(outResolved), true);
  const physicalOut = join(outParent, basename(outResolved));
  requireUpdate(!host.exists(physicalOut), "INVALID_ARGUMENTS", "Revocation output file already exists");
  const bytes = Buffer.from(JSON.stringify(revocation), "utf8");
  writeCanonicalNewFile(physicalOut, bytes);
  return {
    revocation,
    revocationPath: physicalOut,
    revocationSha256: sha256Hex(bytes),
  };
}

export function deriveEd25519KeyIdentity(privateKeyInput: KeyObject | string | Buffer): {
  privateKey: KeyObject;
  keyId: string;
  spkiBase64: string;
} {
  const privateKey =
    typeof privateKeyInput === "string" || Buffer.isBuffer(privateKeyInput)
      ? createPrivateKey(privateKeyInput)
      : privateKeyInput;
  requireUpdate(privateKey.asymmetricKeyType === "ed25519", "SIGNATURE_INVALID", "Signing key must be Ed25519");
  const spkiDer = createPublicKey(privateKey).export({ type: "spki", format: "der" });
  requireUpdate(
    spkiDer.byteLength === 44 && spkiDer.subarray(0, ED25519_SPKI_PREFIX.length).equals(ED25519_SPKI_PREFIX),
    "SIGNATURE_INVALID",
    "Unexpected Ed25519 SPKI DER layout",
  );
  return {
    privateKey,
    keyId: sha256Hex(spkiDer),
    spkiBase64: spkiDer.toString("base64"),
  };
}

export function signPinnedArtifact(options: {
  kind: "manifest" | "revocation";
  artifactPath: string;
  expectedSha256: string;
  privateKey: KeyObject | string | Buffer;
  outputSigPath: string;
  host?: HostFs;
}): { signature: DetachedSignature; sigPath: string } {
  const host = options.host ?? windowsHostFs;
  host.assertPlatform();
  requireUpdate(isSha256Hex(options.expectedSha256), "INVALID_ARGUMENTS", "expectedSha256 must be a 64-char lowercase hex SHA-256");
  const outResolved = resolve(options.outputSigPath);
  const outParent = host.physicalPath(dirname(outResolved), true);
  const physicalOut = join(outParent, basename(outResolved));
  requireUpdate(!host.exists(physicalOut), "INVALID_ARGUMENTS", "Signature output file already exists");

  const maxBytes = options.kind === "manifest" ? MAX_METADATA_BYTES : MAX_REVOCATION_BYTES;
  const payloadBytes = host.readSmallFile(options.artifactPath, maxBytes);
  const actualSha256 = sha256Hex(payloadBytes);
  requireUpdate(
    actualSha256 === options.expectedSha256,
    "PINNED_HASH_MISMATCH",
    `Pinned SHA-256 mismatch: expected ${options.expectedSha256}, actual ${actualSha256}`,
  );

  let domain: SignatureDomain;
  if (options.kind === "manifest") {
    parseUpdateManifest(payloadBytes);
    domain = MANIFEST_DOMAIN;
  } else {
    parseRevocationList(payloadBytes);
    domain = REVOCATION_DOMAIN;
  }

  const { privateKey, keyId } = deriveEd25519KeyIdentity(options.privateKey);
  const rawSig = sign(null, signingMessage(domain, payloadBytes), privateKey);
  requireUpdate(rawSig.byteLength === 64, "SIGNATURE_INVALID", "Invalid Ed25519 signature length");

  const detached: DetachedSignature = {
    schema: 1,
    domain,
    algorithm: "ed25519",
    keyId,
    payloadSha256: actualSha256,
    signature: rawSig.toString("hex"),
  };
  writeCanonicalNewFile(physicalOut, Buffer.from(JSON.stringify(detached), "utf8"));
  return {
    signature: detached,
    sigPath: host.physicalPath(physicalOut, false),
  };
}

function parseMultiCliFlags(args: readonly string[]): { single: Map<string, string>; multi: Map<string, string[]> } {
  requireUpdate(args.length % 2 === 0, "INVALID_ARGUMENTS", "Arguments must be --flag <value> pairs");
  const single = new Map<string, string>();
  const multi = new Map<string, string[]>();
  for (let i = 0; i < args.length; i += 2) {
    const flag = args[i]!;
    const value = args[i + 1]!;
    requireUpdate(flag.startsWith("--") && !flag.includes("=") && value.length > 0, "INVALID_ARGUMENTS", `Invalid flag ${flag}`);
    if (flag === "--revoke-key" || flag === "--revoke-release") {
      const arr = multi.get(flag) ?? [];
      arr.push(value);
      multi.set(flag, arr);
    } else {
      requireUpdate(!single.has(flag), "INVALID_ARGUMENTS", `Duplicate flag ${flag}`);
      single.set(flag, value);
    }
  }
  return { single, multi };
}

export function runReleaseCli(argv = process.argv.slice(2)): void {
  const [command, ...rest] = argv;
  const { single, multi } = parseMultiCliFlags(rest);

  if (command === "pack") {
    const from = single.get("--from");
    const outDir = single.get("--out-dir");
    const channel = single.get("--channel");
    const appVersion = single.get("--app-version");
    const forkBuild = Number(single.get("--fork-build"));
    const gitRevision = single.get("--git-revision");
    const publishedAt = single.get("--published-at");
    const minRevSeq = Number(single.get("--min-revocation-sequence") ?? "1");
    const compression = (single.get("--compression") ?? "deflate-1m-v1") as PackageCompression;
    requireUpdate(
      from && outDir && channel && appVersion && Number.isSafeInteger(forkBuild) && gitRevision && publishedAt,
      "INVALID_ARGUMENTS",
      "Usage: bun portable/update/release.ts pack --from <clean-managed-dir> --out-dir <dir> --channel <channel> --app-version <ver> --fork-build <n> --git-revision <sha40> --published-at <isoZ> [--min-revocation-sequence <n>]",
    );
    const packed = packManagedRelease({
      sourceManagedRoot: resolve(from),
      outputDir: resolve(outDir),
      channel,
      appVersion,
      forkBuild,
      gitRevision,
      publishedAt,
      minRevocationSequence: minRevSeq,
      compression,
    });
    console.log(
      JSON.stringify({
        ok: true,
        manifestPath: packed.manifestPath,
        manifestSha256: packed.manifestSha256,
        packagePath: packed.packagePath,
        packageSha256: packed.packageSha256,
        packageSize: packed.packageSize,
        fileCount: packed.manifest.package.fileCount,
        totalUnpackedBytes: packed.manifest.package.totalUnpackedBytes,
      }),
    );
    return;
  }

  if (command === "create-revocations") {
    const out = single.get("--out");
    const channel = single.get("--channel");
    const sequence = Number(single.get("--sequence"));
    const issuedAt = single.get("--issued-at");
    const expiresAt = single.get("--expires-at");
    requireUpdate(
      out && channel && Number.isSafeInteger(sequence) && issuedAt && expiresAt,
      "INVALID_ARGUMENTS",
      "Usage: bun portable/update/release.ts create-revocations --out <file> --channel <channel> --sequence <n> --issued-at <isoZ> --expires-at <isoZ>",
    );
    const revokedKeys: RevokedKeyEntry[] = (multi.get("--revoke-key") ?? []).map((raw) => JSON.parse(raw) as RevokedKeyEntry);
    const revokedReleases: RevokedReleaseEntry[] = (multi.get("--revoke-release") ?? []).map((raw) => JSON.parse(raw) as RevokedReleaseEntry);
    const created = createCanonicalRevocationFile({
      outputPath: resolve(out),
      channel,
      sequence,
      issuedAt,
      expiresAt,
      revokedKeys,
      revokedReleases,
    });
    console.log(
      JSON.stringify({
        ok: true,
        revocationPath: created.revocationPath,
        revocationSha256: created.revocationSha256,
        sequence: created.revocation.sequence,
      }),
    );
    return;
  }

  if (command === "sign") {
    const kind = single.get("--kind");
    const file = single.get("--file");
    const expectedSha256 = single.get("--expected-sha256");
    const privateKeyFile = single.get("--private-key");
    const out = single.get("--out");
    requireUpdate(
      (kind === "manifest" || kind === "revocation") && file && expectedSha256 && privateKeyFile && out,
      "INVALID_ARGUMENTS",
      "Usage: bun portable/update/release.ts sign --kind <manifest|revocation> --file <path> --expected-sha256 <sha64> --private-key <pem-path> --out <sig-path>",
    );
    const pemBytes = windowsHostFs.readSmallFile(resolve(privateKeyFile), 16384);
    const signed = signPinnedArtifact({
      kind,
      artifactPath: resolve(file),
      expectedSha256,
      privateKey: pemBytes,
      outputSigPath: resolve(out),
    });
    console.log(
      JSON.stringify({
        ok: true,
        sigPath: signed.sigPath,
        keyId: signed.signature.keyId,
        payloadSha256: signed.signature.payloadSha256,
      }),
    );
    return;
  }

  throw new UpdateRefusal("INVALID_ARGUMENTS", "Supported release commands: pack, create-revocations, sign");
}

if (import.meta.main) {
  try {
    runReleaseCli();
    process.exit(0);
  } catch (error) {
    const code = error instanceof UpdateRefusal ? error.code : "INVALID_ARGUMENTS";
    const message = error instanceof Error ? error.message : "Release utility failed";
    console.error(JSON.stringify({ ok: false, code, message }));
    process.exit(1);
  }
}
