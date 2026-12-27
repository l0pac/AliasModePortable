import { afterEach, describe, expect, test } from "bun:test";
import { generateKeyPairSync } from "node:crypto";
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { marker as portableMarkerName } from "../layout.ts";
import { journal as idleJournal, pointer as managedPointer } from "../managed-contract.ts";
import managedMarker from "../managed-marker.json";
import {
  assertUpgradeAllowed,
  buildForkReleaseIdentity,
  compareSemVer,
  FORK_PRODUCT,
  FORK_PUBLISHER,
  FORK_RELEASE_FILE,
  FORK_REPOSITORY,
  MANAGED_LAUNCHER_PROTOCOL,
  parseUpdateManifest,
  sha256Hex,
  UpdateRefusal,
  validateManifestFiles,
  validateRelativeAppPath,
  type UpdateErrorCode,
  type UpdateFileEntry,
} from "./contract.ts";
import {
  createCanonicalRevocationFile,
  deriveEd25519KeyIdentity,
  packManagedRelease,
  signPinnedArtifact,
} from "./release.ts";
import { embeddedTrust, parseAndValidateTrustConfig, type TrustConfigInput, type ValidatedTrustConfig } from "./trust.ts";
import { managedBuildTrust } from "./compile.ts";
import { inspectInstalledManagedRoot, verifyUpdatePackageAndAdvanceRevocationFloor, advanceRevocationFloor, materializeVerifiedApp, verifyRevocationBundle, verifyUpdatePackage } from "./verify.ts";
import { createPortableTestHostFs, type HostFs } from "./windows.ts";

const tempDirs: string[] = [];
afterEach(() => {
  for (const dir of tempDirs.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

const TEST_CHANNEL = "test-isolated-unit";
const TEST_GIT_SHA = "556cf03a1b2c3d4e5f60718293a4b5c6d7e8f901";
const TEST_NOW_ISO = "2026-12-27T00:00:00Z";
const TEST_NOW_MS = Date.parse(TEST_NOW_ISO);
const TEST_ISSUED_ISO = "2026-12-26T23:00:00Z";
const TEST_EXPIRES_ISO = "2027-01-10T23:00:00Z";

function makeTempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

/** Synthesize a minimal, valid PE32+ Windows x64 image with optional .rsrc ProductVersion. */
function syntheticPeX64(options: {
  isDll?: boolean;
  subsystem?: 2 | 3;
  machine?: number;
  productVersion?: string;
  extraPayload?: Buffer;
}): Buffer {
  const machine = options.machine ?? 0x8664;
  const subsystem = options.subsystem ?? 3;
  const isDll = options.isDll ?? false;
  const peOffset = 0x80;
  const optSize = 240;
  const hasRsrc = options.productVersion !== undefined;
  const numSections = hasRsrc ? 2 : 1;
  const headersEnd = 0x400;
  const textRawOffset = 0x400;
  const textRawSize = 0x200;
  const rsrcRawOffset = 0x600;

  let rsrcPayload: Buffer = Buffer.alloc(0);
  if (hasRsrc) {
    const key = Buffer.from("ProductVersion\0", "utf16le");
    const pad = key.length % 4 === 0 ? 0 : 4 - (key.length % 4);
    const val = Buffer.from(options.productVersion + "\0", "utf16le");
    rsrcPayload = Buffer.concat([Buffer.alloc(32), key, Buffer.alloc(pad), val, Buffer.alloc(32)]);
  }
  const rsrcRawSize = hasRsrc ? Math.ceil(rsrcPayload.length / 0x200) * 0x200 : 0;
  const totalBase = hasRsrc ? rsrcRawOffset + rsrcRawSize : textRawOffset + textRawSize;
  const extra = options.extraPayload ?? Buffer.alloc(0);
  const buf = Buffer.alloc(totalBase + extra.length);

  buf.writeUInt16LE(0x5a4d, 0);
  buf.writeUInt32LE(peOffset, 60);
  buf.writeUInt32LE(0x00004550, peOffset);
  buf.writeUInt16LE(machine, peOffset + 4);
  buf.writeUInt16LE(numSections, peOffset + 6);
  buf.writeUInt16LE(optSize, peOffset + 20);
  buf.writeUInt16LE(0x0022 | (isDll ? 0x2000 : 0), peOffset + 22);

  const opt = peOffset + 24;
  buf.writeUInt16LE(0x020b, opt);
  buf.writeUInt32LE(headersEnd, opt + 60);
  buf.writeUInt16LE(subsystem, opt + 68);
  buf.writeUInt32LE(16, opt + 108);
  if (hasRsrc) {
    buf.writeUInt32LE(0x2000, opt + 112 + 16);
    buf.writeUInt32LE(rsrcPayload.length, opt + 112 + 20);
  }

  const sec0 = opt + optSize;
  buf.write(".text", sec0, "ascii");
  buf.writeUInt32LE(textRawSize, sec0 + 8);
  buf.writeUInt32LE(0x1000, sec0 + 12);
  buf.writeUInt32LE(textRawSize, sec0 + 16);
  buf.writeUInt32LE(textRawOffset, sec0 + 20);

  if (hasRsrc) {
    const sec1 = sec0 + 40;
    buf.write(".rsrc", sec1, "ascii");
    buf.writeUInt32LE(rsrcPayload.length, sec1 + 8);
    buf.writeUInt32LE(0x2000, sec1 + 12);
    buf.writeUInt32LE(rsrcRawSize, sec1 + 16);
    buf.writeUInt32LE(rsrcRawOffset, sec1 + 20);
    rsrcPayload.copy(buf, rsrcRawOffset);
  }
  if (extra.length > 0) extra.copy(buf, totalBase);
  return buf;
}

function createEphemeralTrust(channel = TEST_CHANNEL, minRevocationSequence = 1) {
  const releasePair = generateKeyPairSync("ed25519");
  const backupReleasePair = generateKeyPairSync("ed25519");
  const revocationPair = generateKeyPairSync("ed25519");

  const relId = deriveEd25519KeyIdentity(releasePair.privateKey);
  const backupRelId = deriveEd25519KeyIdentity(backupReleasePair.privateKey);
  const revId = deriveEd25519KeyIdentity(revocationPair.privateKey);

  const trustInput: TrustConfigInput = {
    schema: 1,
    repository: FORK_REPOSITORY,
    publisher: FORK_PUBLISHER,
    product: FORK_PRODUCT,
    channel,
    minRevocationSequence,
    keys: [
      { keyId: relId.keyId, spkiBase64: relId.spkiBase64, roles: ["release"] },
      { keyId: backupRelId.keyId, spkiBase64: backupRelId.spkiBase64, roles: ["release"] },
      { keyId: revId.keyId, spkiBase64: revId.spkiBase64, roles: ["revocation"] },
    ],
  };
  const trust: ValidatedTrustConfig = parseAndValidateTrustConfig(JSON.stringify(trustInput));
  return {
    trust,
    trustJson: JSON.stringify(trust.raw),
    releaseKey: { ...relId, pair: releasePair },
    backupReleaseKey: { ...backupRelId, pair: backupReleasePair },
    revocationKey: { ...revId, pair: revocationPair },
  };
}

function buildSyntheticCleanManagedRoot(baseDir: string, appVersion = "0.1.0-beta.81", multiChunkBytes = 0): {
  root: string;
  activeKey: string;
  appDir: string;
  dataDir: string;
  firefoxSha: string;
} {
  const root = join(baseDir, "managed-root");
  const activeKey = "a".repeat(32);
  const pairDir = join(root, "sets", activeKey);
  const appDir = join(pairDir, "app");
  const dataDir = join(pairDir, "data");

  mkdirSync(join(appDir, "firefox"), { recursive: true });
  mkdirSync(join(appDir, "playwright", "node"), { recursive: true });
  mkdirSync(join(appDir, "playwright", "agent"), { recursive: true });
  mkdirSync(dataDir, { recursive: true });

  writeFileSync(join(root, portableMarkerName), JSON.stringify(managedMarker));
  writeFileSync(join(root, "current.json"), managedPointer(activeKey));
  writeFileSync(join(root, "journal.json"), idleJournal(activeKey));
  for (const lock of ["gate.lock", "session.lock", "access.lock"]) writeFileSync(join(root, lock), "");
  for (const exe of ["AliasModePortable.exe", "aliasmode-cli.exe", "aliasmode-mcp.exe"]) {
    writeFileSync(join(root, exe), syntheticPeX64({ subsystem: exe === "AliasModePortable.exe" ? 2 : 3 }));
  }
  writeFileSync(join(root, "LICENSE"), "Apache-2.0");
  writeFileSync(join(root, "NOTICE"), "AliasMode Portable Notice");

  writeFileSync(join(appDir, "aliasmode.exe"), syntheticPeX64({ subsystem: 2, productVersion: appVersion }));
  writeFileSync(join(appDir, "aliasmode-mcp.exe"), syntheticPeX64({ subsystem: 3 }));
  const extra = multiChunkBytes > 0 ? Buffer.alloc(multiChunkBytes, 0x5a) : undefined;
  writeFileSync(join(appDir, "aliasmode-sidecar.exe"), syntheticPeX64({ subsystem: 3, extraPayload: extra }));
  writeFileSync(
    join(appDir, FORK_RELEASE_FILE),
    JSON.stringify(buildForkReleaseIdentity({
      channel: TEST_CHANNEL,
      appVersion,
      forkBuild: 2,
      gitRevision: TEST_GIT_SHA,
      minRevocationSequence: 1,
      publishedAt: TEST_NOW_ISO,
    })),
  );
  const firefoxBin = syntheticPeX64({ subsystem: 2 });
  writeFileSync(join(appDir, "firefox", "aliasmode.exe"), firefoxBin);
  writeFileSync(join(appDir, "playwright", "node", "node.exe"), syntheticPeX64({ subsystem: 3 }));
  writeFileSync(join(appDir, "playwright", "agent", "managed-host.node"), syntheticPeX64({ isDll: true, subsystem: 2 }));

  for (const script of [
    "playwright/worker.mjs",
    "playwright/playwright-worker.mjs",
    "playwright/firefox-worker.mjs",
    "playwright/agent/mcp-host.mjs",
    "playwright/agent/managed-host.mjs",
  ]) {
    writeFileSync(join(appDir, script), `// ${script}\n`);
  }

  return { root, activeKey, appDir, dataDir, firefoxSha: sha256Hex(firefoxBin) };
}

function expectCode(fn: () => unknown, expectedCode: UpdateErrorCode): void {
  try {
    fn();
    throw new Error(`Expected UpdateRefusal(${expectedCode}), but call succeeded`);
  } catch (err) {
    expect(err).toBeInstanceOf(UpdateRefusal);
    expect((err as UpdateRefusal).code).toBe(expectedCode);
  }
}

describe("client purity and compile-time trust boundaries", () => {
  test("client modules contain zero private-key, keygen, signing, or release-packaging code", () => {
    for (const file of ["contract.ts", "trust.ts", "windows.ts", "archive.ts", "verify.ts", "cli.ts", "compile.ts", "recover.ts", "transaction.ts", "operation.ts", "tree.ts"]) {
      const src = readFileSync(join(import.meta.dir, file), "utf8");
      expect(src).not.toContain("./release");
      expect(src).not.toContain("/recovery/");
      expect(src).not.toContain("createPrivateKey");
      expect(src).not.toContain("generateKeyPair");
      expect(src).not.toContain("signtool");
      expect(src).not.toContain("New-SelfSignedCertificate");
      expect(src).not.toMatch(/\bsign\s*\(/);
    }
  });

  test("one public trust snapshot controls metadata and compiler even after the input changes", () => {
    const file = join(makeTempDir("trust-"), "trust.json");
    const keys = createEphemeralTrust("stable", 3);
    writeFileSync(file, keys.trustJson);
    const config = managedBuildTrust(file, {});
    expect(() => managedBuildTrust(file, { ALIASMODE_FORK_CHANNEL: "test-local" })).toThrow();
    expect(() => managedBuildTrust(file, { ALIASMODE_MIN_REVOCATION_SEQUENCE: "1" })).toThrow();
    writeFileSync(file, "");
    expect(() => managedBuildTrust(file, {})).toThrow();
    expect(config).toEqual({ channel: "stable", minRevocationSequence: 3, trustJson: keys.trustJson });
  });

  test("default unconfigured build refuses update verification (UNTRUSTED_BUILD)", () => {
    expectCode(() => embeddedTrust(), "UNTRUSTED_BUILD");
    expectCode(() => parseAndValidateTrustConfig(""), "UNTRUSTED_BUILD");
    expectCode(() => parseAndValidateTrustConfig("   "), "UNTRUSTED_BUILD");
  });

  test("trust parser rejects private key fields, wrong repository/publisher, non-Ed25519 keys, and missing roles", () => {
    const { trust } = createEphemeralTrust();
    const raw = trust.raw;
    expectCode(() => parseAndValidateTrustConfig(JSON.stringify({ ...raw, privateKey: "secret" })), "UNTRUSTED_BUILD");
    expectCode(() => parseAndValidateTrustConfig(JSON.stringify({ ...raw, repository: "aliasmode/aliasmode" })), "REPOSITORY_MISMATCH");
    expectCode(() => parseAndValidateTrustConfig(JSON.stringify({ ...raw, publisher: "AliasMode" })), "PUBLISHER_MISMATCH");
    expectCode(() => parseAndValidateTrustConfig(JSON.stringify({ ...raw, product: "AliasMode" })), "PRODUCT_MISMATCH");
    expectCode(() => parseAndValidateTrustConfig(JSON.stringify({ ...raw, channel: "bad channel!" })), "CHANNEL_MISMATCH");

    const onlyRelease = { ...raw, keys: raw.keys.filter((k) => k.roles.includes("release")) };
    expectCode(() => parseAndValidateTrustConfig(JSON.stringify(onlyRelease)), "UNTRUSTED_BUILD");

    const wrongKeyId = { ...raw, keys: raw.keys.map((k, idx) => (idx === 0 ? { ...k, keyId: "0".repeat(64) } : k)) };
    expectCode(() => parseAndValidateTrustConfig(JSON.stringify(wrongKeyId)), "UNTRUSTED_BUILD");
  });
});

describe("SemVer and monotonic forkBuild comparisons", () => {
  test("compares prerelease and stable versions strictly and enforces monotonic forkBuild", () => {
    expect(compareSemVer("0.1.0-beta.80", "0.1.0-beta.81")).toBe(-1);
    expect(compareSemVer("0.1.0-beta.81", "0.1.0-beta.100")).toBe(-1);
    expect(compareSemVer("0.1.0-beta.81", "0.1.0")).toBe(-1);
    expect(compareSemVer("0.1.0-beta.81", "0.1.0-beta.81")).toBe(0);

    // Same upstream version with newer forkBuild is explicitly allowed
    expect(() =>
      assertUpgradeAllowed({ appVersion: "0.1.0-beta.81", forkBuild: 1 }, { appVersion: "0.1.0-beta.81", forkBuild: 2 }),
    ).not.toThrow();

    // Newer upstream version with higher forkBuild is allowed
    expect(() =>
      assertUpgradeAllowed({ appVersion: "0.1.0-beta.81", forkBuild: 2 }, { appVersion: "0.1.0-beta.82", forkBuild: 3 }),
    ).not.toThrow();

    // Same version, equal or lower forkBuild -> downgrade
    expectCode(
      () => assertUpgradeAllowed({ appVersion: "0.1.0-beta.81", forkBuild: 2 }, { appVersion: "0.1.0-beta.81", forkBuild: 2 }),
      "VERSION_DOWNGRADE",
    );
    expectCode(
      () => assertUpgradeAllowed({ appVersion: "0.1.0-beta.81", forkBuild: 2 }, { appVersion: "0.1.0-beta.81", forkBuild: 1 }),
      "VERSION_DOWNGRADE",
    );

    // Lower upstream version even with huge forkBuild -> downgrade
    expectCode(
      () => assertUpgradeAllowed({ appVersion: "0.1.0-beta.81", forkBuild: 2 }, { appVersion: "0.1.0-beta.80", forkBuild: 99 }),
      "VERSION_DOWNGRADE",
    );

    // Higher upstream version with non-monotonic forkBuild -> BUILD_NOT_MONOTONIC
    expectCode(
      () => assertUpgradeAllowed({ appVersion: "0.1.0-beta.81", forkBuild: 3 }, { appVersion: "0.1.0-beta.82", forkBuild: 3 }),
      "BUILD_NOT_MONOTONIC",
    );
  });
});

describe("path hygiene, Windows case collisions, reserved names, ADS, and installer rejection", () => {
  test("rejects traversal, backslashes, extra paths, reserved Windows names, ADS syntax, and installers", () => {
    expectCode(() => validateRelativeAppPath("../aliasmode.exe"), "UNSAFE_PATH");
    expectCode(() => validateRelativeAppPath("firefox/../../AliasModePortable.exe"), "UNSAFE_PATH");
    expectCode(() => validateRelativeAppPath("./aliasmode.exe"), "UNSAFE_PATH");
    expectCode(() => validateRelativeAppPath("/firefox/a.dll"), "UNSAFE_PATH");
    expectCode(() => validateRelativeAppPath("firefox\\aliasmode.exe"), "UNSAFE_PATH");

    // ADS syntax
    expectCode(() => validateRelativeAppPath("aliasmode.exe:Zone.Identifier"), "ADS_DETECTED");
    expectCode(() => validateRelativeAppPath("firefox/a.dll:$DATA"), "ADS_DETECTED");
    expectCode(() => validateRelativeAppPath("C:/firefox/aliasmode.exe"), "ADS_DETECTED");

    // Reserved Windows device names & trailing dot/space
    for (const bad of [
      "firefox/CON",
      "firefox/nul.dll",
      "playwright/COM1.js",
      "playwright/lpt9.txt",
      "playwright/com\u00b9.txt",
      "playwright/CONIN$",
      "firefox/trailing.",
      "firefox/trailing ",
    ]) {
      expectCode(() => validateRelativeAppPath(bad), "RESERVED_WINDOWS_NAME");
    }

    // Upstream installers and root/state files inside app/
    for (const inst of [
      "uninstall.exe",
      "firefox/unins000.exe",
      "firefox/setup.msi",
      "playwright/$PLUGINSDIR/helper.dll",
      "firefox/bundle.nsis",
    ]) {
      expectCode(() => validateRelativeAppPath(inst), "INSTALLER_REJECTED");
    }

    for (const extra of [
      "extra.txt",
      "data/profiles.sqlite",
      "sets/other/aliasmode.exe",
      "AliasModePortable.exe",
      "AliasModeUpdate.exe",
      "aliasmode-cli.exe",
      "current.json",
      "journal.json",
      "aliasmode-portable.json",
      "playwright/local-api-key.json",
      "playwright/profiles.sqlite",
    ]) {
      expectCode(() => validateRelativeAppPath(extra), "FORBIDDEN_APP_PATH");
    }
  });

  test("rejects Windows case-insensitive file and file/directory collisions", () => {
    const baseFiles: UpdateFileEntry[] = [
      "aliasmode-mcp.exe",
      "aliasmode-sidecar.exe",
      "aliasmode.exe",
      "firefox/aliasmode.exe",
      FORK_RELEASE_FILE,
      "playwright/agent/managed-host.mjs",
      "playwright/agent/managed-host.node",
      "playwright/agent/mcp-host.mjs",
      "playwright/firefox-worker.mjs",
      "playwright/node/node.exe",
      "playwright/playwright-worker.mjs",
      "playwright/worker.mjs",
    ]
      .sort()
      .map((path) => ({ path, size: 1, sha256: "a".repeat(64) }));

    const withDupCase = [...baseFiles, { path: "playwright/Worker.mjs", size: 1, sha256: "b".repeat(64) }].sort((a, b) =>
      a.path < b.path ? -1 : 1,
    );
    expectCode(() => validateManifestFiles(withDupCase), "DUPLICATE_WINDOWS_PATH");

    const withDirCollision = [...baseFiles, { path: "playwright/AGENT", size: 1, sha256: "c".repeat(64) }].sort((a, b) =>
      a.path < b.path ? -1 : 1,
    );
    expectCode(() => validateManifestFiles(withDirCollision), "DUPLICATE_WINDOWS_PATH");
  });
});

describe("reproducible packing, pinned signing, verification, revocation, and staging materialization", () => {
  test("packs reproducibly from clean unused build, refuses used data/ or unpinned sha, verifies, and materializes", () => {
    const host = createPortableTestHostFs();
    const base = makeTempDir("update-suite-");
    const keys = createEphemeralTrust();

    // Multi-chunk (> 2.3 MiB) file exercises 1 MiB streaming frames
    const src1 = buildSyntheticCleanManagedRoot(join(base, "src1"), "0.1.0-beta.81", 2_400_000);
    const src2 = buildSyntheticCleanManagedRoot(join(base, "src2"), "0.1.0-beta.81", 2_400_000);

    const out1 = join(base, "rel1");
    const out2 = join(base, "rel2");
    const pack1 = packManagedRelease({
      sourceManagedRoot: src1.root,
      outputDir: out1,
      channel: TEST_CHANNEL,
      appVersion: "0.1.0-beta.81",
      forkBuild: 2,
      gitRevision: TEST_GIT_SHA,
      publishedAt: TEST_NOW_ISO,
      minRevocationSequence: 1,
      expectedFirefoxSha256: src1.firefoxSha,
      host,
    });
    const pack2 = packManagedRelease({
      sourceManagedRoot: src2.root,
      outputDir: out2,
      channel: TEST_CHANNEL,
      appVersion: "0.1.0-beta.81",
      forkBuild: 2,
      gitRevision: TEST_GIT_SHA,
      publishedAt: TEST_NOW_ISO,
      minRevocationSequence: 1,
      expectedFirefoxSha256: src2.firefoxSha,
      host,
    });

    // Bit-for-bit reproducible package and manifest across independent directories
    expect(pack1.packageSha256).toBe(pack2.packageSha256);
    expect(pack1.manifestSha256).toBe(pack2.manifestSha256);
    expect(readFileSync(pack1.packagePath).equals(readFileSync(pack2.packagePath))).toBe(true);

    // Used data/ directory is refused by release packer
    writeFileSync(join(src2.dataDir, "profiles.sqlite"), "used");
    expectCode(
      () =>
        packManagedRelease({
          sourceManagedRoot: src2.root,
          outputDir: join(base, "rel-used"),
          channel: TEST_CHANNEL,
          appVersion: "0.1.0-beta.81",
          forkBuild: 2,
          gitRevision: TEST_GIT_SHA,
          publishedAt: TEST_NOW_ISO,
          minRevocationSequence: 1,
          expectedFirefoxSha256: src2.firefoxSha,
          host,
        }),
      "SOURCE_NOT_CLEAN",
    );

    // Pinned SHA-256 mismatch is refused before signing
    expectCode(
      () =>
        signPinnedArtifact({
          kind: "manifest",
          artifactPath: pack1.manifestPath,
          expectedSha256: "f".repeat(64),
          privateKey: keys.releaseKey.pair.privateKey,
          outputSigPath: join(out1, "bad.sig"),
          host,
        }),
      "PINNED_HASH_MISMATCH",
    );

    const manifestSig = signPinnedArtifact({
      kind: "manifest",
      artifactPath: pack1.manifestPath,
      expectedSha256: pack1.manifestSha256,
      privateKey: keys.releaseKey.pair.privateKey,
      outputSigPath: join(out1, "manifest.json.sig"),
      host,
    });

    const rev1 = createCanonicalRevocationFile({
      outputPath: join(out1, "revocations.json"),
      channel: TEST_CHANNEL,
      sequence: 1,
      issuedAt: TEST_ISSUED_ISO,
      expiresAt: TEST_EXPIRES_ISO,
      host,
    });
    const rev1Sig = signPinnedArtifact({
      kind: "revocation",
      artifactPath: rev1.revocationPath,
      expectedSha256: rev1.revocationSha256,
      privateKey: keys.revocationKey.pair.privateKey,
      outputSigPath: join(out1, "revocations.json.sig"),
      host,
    });

    // Release commands reject redirected output parents before creating any file.
    const outputTarget = join(base, "redirected-output-target");
    const outputJunction = join(base, "redirected-output");
    mkdirSync(outputTarget);
    symlinkSync(outputTarget, outputJunction, "junction");
    expectCode(
      () => createCanonicalRevocationFile({
        outputPath: join(outputJunction, "revocations.json"),
        channel: TEST_CHANNEL,
        sequence: 1,
        issuedAt: TEST_ISSUED_ISO,
        expiresAt: TEST_EXPIRES_ISO,
        host,
      }),
      "UNSAFE_PATH",
    );
    expectCode(
      () => signPinnedArtifact({
        kind: "manifest",
        artifactPath: pack1.manifestPath,
        expectedSha256: pack1.manifestSha256,
        privateKey: keys.releaseKey.pair.privateKey,
        outputSigPath: join(outputJunction, "manifest.sig"),
        host,
      }),
      "UNSAFE_PATH",
    );
    expectCode(
      () => packManagedRelease({
        sourceManagedRoot: src1.root,
        outputDir: join(outputJunction, "bundle"),
        channel: TEST_CHANNEL,
        appVersion: "0.1.0-beta.81",
        forkBuild: 2,
        gitRevision: TEST_GIT_SHA,
        publishedAt: TEST_NOW_ISO,
        minRevocationSequence: 1,
        expectedFirefoxSha256: src1.firefoxSha,
        host,
      }),
      "UNSAFE_PATH",
    );
    expect(readdirSync(outputTarget)).toEqual([]);

    const clientCopy = join(base, "client");
    cpSync(src1.root, clientCopy, { recursive: true });
    const installedIdentityPath = join(clientCopy, "sets", src1.activeKey, "app", FORK_RELEASE_FILE);
    writeFileSync(installedIdentityPath, JSON.stringify(buildForkReleaseIdentity({
      channel: TEST_CHANNEL, appVersion: "0.1.0-beta.81", forkBuild: 1, gitRevision: TEST_GIT_SHA,
      minRevocationSequence: 1, publishedAt: TEST_NOW_ISO,
    })));
    const installedIdentityBytes = readFileSync(installedIdentityPath);
    rmSync(installedIdentityPath);
    expectCode(
      () => verifyUpdatePackage({
        rootPath: clientCopy,
        manifestPath: pack1.manifestPath,
        manifestSigPath: manifestSig.sigPath,
        packagePath: pack1.packagePath,
        revocationPath: rev1.revocationPath,
        revocationSigPath: rev1Sig.sigPath,
        nowMs: TEST_NOW_MS,
        trust: keys.trust,
        host,
      }),
      "INVALID_INSTALLED_ROOT",
    );
    writeFileSync(installedIdentityPath, installedIdentityBytes);

    const report = verifyUpdatePackage({
      rootPath: clientCopy,
      manifestPath: pack1.manifestPath,
      manifestSigPath: manifestSig.sigPath,
      packagePath: pack1.packagePath,
      revocationPath: rev1.revocationPath,
      revocationSigPath: rev1Sig.sigPath,
      nowMs: TEST_NOW_MS,
      trust: keys.trust,
      host,
    });
    expect(report.installed.forkBuild).toBe(1);
    expect(report.manifest.forkBuild).toBe(2);
    expect(report.manifest.launcherProtocol).toBe(MANAGED_LAUNCHER_PROTOCOL);

    // Safe materialization into new staging directory
    const stagingRoot = join(clientCopy, "staging");
    mkdirSync(stagingRoot);
    const targetStage = join(stagingRoot, "0123456789abcdef0123456789abcdef");
    const materialized = materializeVerifiedApp({
      rootPath: clientCopy,
      manifestPath: pack1.manifestPath,
      manifestSigPath: manifestSig.sigPath,
      packagePath: pack1.packagePath,
      revocationPath: rev1.revocationPath,
      revocationSigPath: rev1Sig.sigPath,
      stagingPairDir: targetStage,
      nowMs: TEST_NOW_MS,
      trust: keys.trust,
      host,
    });
    expect(existsSync(join(materialized.stagingAppDir, FORK_RELEASE_FILE))).toBe(true);
    expect(readFileSync(join(materialized.stagingAppDir, "aliasmode-sidecar.exe"))).toEqual(
      readFileSync(join(src1.appDir, "aliasmode-sidecar.exe")),
    );

    // Same-size replacement after the package stream closes must be caught from staging disk bytes.
    let replacedWorker = false;
    const stagingRaceHost: HostFs = {
      ...host,
      plain(path, directory) {
        if (!replacedWorker && !directory && path.includes(".update-stage-") && path.endsWith(join("playwright", "worker.mjs"))) {
          const bytes = readFileSync(path);
          bytes[0] = bytes[0]! ^ 1;
          writeFileSync(path, bytes);
          replacedWorker = true;
        }
        return host.plain(path, directory);
      },
    };
    const raceStage = join(stagingRoot, "11111111111111111111111111111111");
    expectCode(
      () => materializeVerifiedApp({
        rootPath: clientCopy,
        manifestPath: pack1.manifestPath,
        manifestSigPath: manifestSig.sigPath,
        packagePath: pack1.packagePath,
        revocationPath: rev1.revocationPath,
        revocationSigPath: rev1Sig.sigPath,
        stagingPairDir: raceStage,
        nowMs: TEST_NOW_MS,
        trust: keys.trust,
        host: stagingRaceHost,
      }),
      "FILE_HASH_MISMATCH",
    );
    expect(replacedWorker).toBe(true);
    expect(existsSync(raceStage)).toBe(false);

    // Tampered package byte fails verification AND leaves zero staging directories/temp files
    const tamperedPkg = join(base, pack1.manifest.package.fileName);
    const tamperedBytes = Buffer.from(readFileSync(pack1.packagePath));
    tamperedBytes[tamperedBytes.length - 17] = tamperedBytes[tamperedBytes.length - 17]! ^ 0xff;
    writeFileSync(tamperedPkg, tamperedBytes);

    const failedStage = join(stagingRoot, "fedcba9876543210fedcba9876543210");
    expect(() =>
      materializeVerifiedApp({
        rootPath: clientCopy,
        manifestPath: pack1.manifestPath,
        manifestSigPath: manifestSig.sigPath,
        packagePath: tamperedPkg,
        revocationPath: rev1.revocationPath,
        revocationSigPath: rev1Sig.sigPath,
        stagingPairDir: failedStage,
        nowMs: TEST_NOW_MS,
        trust: keys.trust,
        host,
      }),
    ).toThrow(UpdateRefusal);
    expect(existsSync(failedStage)).toBe(false);
    expect(readdirSync(stagingRoot)).toEqual(["0123456789abcdef0123456789abcdef"]);
  });

  test("enforces revocation freshness, anti-rollback, non-equivocation, release revocation, key revocation, and installer/symlink rejection", () => {
    const host = createPortableTestHostFs();
    const base = makeTempDir("update-neg-");
    const keys = createEphemeralTrust();
    const src = buildSyntheticCleanManagedRoot(join(base, "src"), "0.1.0-beta.81");
    const client = join(base, "client");
    cpSync(src.root, client, { recursive: true });
    writeFileSync(join(client, "sets", src.activeKey, "app", FORK_RELEASE_FILE), JSON.stringify(buildForkReleaseIdentity({
      channel: TEST_CHANNEL, appVersion: "0.1.0-beta.81", forkBuild: 1, gitRevision: TEST_GIT_SHA,
      minRevocationSequence: 1, publishedAt: TEST_NOW_ISO,
    })));
    writeFileSync(join(src.appDir, FORK_RELEASE_FILE), JSON.stringify(buildForkReleaseIdentity({
      channel: TEST_CHANNEL, appVersion: "0.1.0-beta.81", forkBuild: 2, gitRevision: TEST_GIT_SHA,
      minRevocationSequence: 2, publishedAt: TEST_NOW_ISO,
    })));

    const bundleDir = join(base, "bundle");
    const packed = packManagedRelease({
      sourceManagedRoot: src.root,
      outputDir: bundleDir,
      channel: TEST_CHANNEL,
      appVersion: "0.1.0-beta.81",
      forkBuild: 2,
      gitRevision: TEST_GIT_SHA,
      publishedAt: TEST_NOW_ISO,
      minRevocationSequence: 2,
      expectedFirefoxSha256: src.firefoxSha,
      host,
    });
    const manifestSig = signPinnedArtifact({
      kind: "manifest",
      artifactPath: packed.manifestPath,
      expectedSha256: packed.manifestSha256,
      privateKey: keys.releaseKey.pair.privateKey,
      outputSigPath: join(bundleDir, "manifest.json.sig"),
      host,
    });

    // 1. Sequence 1 fails manifest.minRevocationSequence = 2 -> REVOCATION_ROLLBACK
    const revSeq1 = createCanonicalRevocationFile({
      outputPath: join(base, "rev-seq1.json"),
      channel: TEST_CHANNEL,
      sequence: 1,
      issuedAt: TEST_ISSUED_ISO,
      expiresAt: TEST_EXPIRES_ISO,
      host,
    });
    const revSeq1Sig = signPinnedArtifact({
      kind: "revocation",
      artifactPath: revSeq1.revocationPath,
      expectedSha256: revSeq1.revocationSha256,
      privateKey: keys.revocationKey.pair.privateKey,
      outputSigPath: join(base, "rev-seq1.json.sig"),
      host,
    });
    expectCode(
      () =>
        verifyUpdatePackage({
          rootPath: client,
          manifestPath: packed.manifestPath,
          manifestSigPath: manifestSig.sigPath,
          packagePath: packed.packagePath,
          revocationPath: revSeq1.revocationPath,
          revocationSigPath: revSeq1Sig.sigPath,
          nowMs: TEST_NOW_MS,
          trust: keys.trust,
          host,
        }),
      "REVOCATION_ROLLBACK",
    );

    // A broken bundle manifest must not suppress a valid floor, even when
    // escaping the two signed documents exceeds the old outer read limit.
    const large = createCanonicalRevocationFile({
      outputPath: join(bundleDir, "revocations.json"), channel: TEST_CHANNEL, sequence: 2,
      issuedAt: TEST_ISSUED_ISO, expiresAt: TEST_EXPIRES_ISO, host,
      revokedReleases: Array.from({ length: 3700 }, (_, i) =>
        ({ forkBuild: i + 10, revokedAt: TEST_ISSUED_ISO, reason: "x" })),
    });
    const largeSig = signPinnedArtifact({
      kind: "revocation", artifactPath: large.revocationPath, expectedSha256: large.revocationSha256,
      privateKey: keys.revocationKey.pair.privateKey, outputSigPath: large.revocationPath + ".sig", host,
    });
    const isolated = join(base, "floor-client");
    cpSync(client, isolated, { recursive: true });
    const options = {
      rootPath: isolated, manifestPath: packed.manifestPath, manifestSigPath: manifestSig.sigPath,
      revocationPath: large.revocationPath, revocationSigPath: largeSig.sigPath,
      nowMs: TEST_NOW_MS, trust: keys.trust, host,
    };
    const original = readFileSync(packed.manifestPath);
    writeFileSync(packed.manifestPath, "{");
    expectCode(() => verifyUpdatePackageAndAdvanceRevocationFloor(options), "SIGNATURE_INVALID");
    expect(readFileSync(join(isolated, "revocation-state.json")).length).toBeGreaterThan(263424);
    expect(inspectInstalledManagedRoot(isolated, keys.trust, host).revocationFloor.minSequence).toBe(2);
    expectCode(() => verifyUpdatePackageAndAdvanceRevocationFloor({
      ...options, revocationPath: revSeq1.revocationPath, revocationSigPath: revSeq1Sig.sigPath,
    }), "REVOCATION_ROLLBACK");
    writeFileSync(packed.manifestPath, original);
    expect(verifyUpdatePackageAndAdvanceRevocationFloor(options).manifest.forkBuild).toBe(2);

    // 2. Valid sequence 2 passes, and expired wall-clock time fails with REVOCATION_STALE
    const revSeq2 = createCanonicalRevocationFile({
      outputPath: join(base, "rev-seq2.json"),
      channel: TEST_CHANNEL,
      sequence: 2,
      issuedAt: TEST_ISSUED_ISO,
      expiresAt: TEST_EXPIRES_ISO,
      host,
    });
    const revSeq2Sig = signPinnedArtifact({
      kind: "revocation",
      artifactPath: revSeq2.revocationPath,
      expectedSha256: revSeq2.revocationSha256,
      privateKey: keys.revocationKey.pair.privateKey,
      outputSigPath: join(base, "rev-seq2.json.sig"),
      host,
    });
    expectCode(
      () =>
        verifyUpdatePackage({
          rootPath: client,
          manifestPath: packed.manifestPath,
          manifestSigPath: manifestSig.sigPath,
          packagePath: packed.packagePath,
          revocationPath: revSeq2.revocationPath,
          revocationSigPath: revSeq2Sig.sigPath,
          nowMs: Date.parse("2027-02-01T00:00:00Z"),
          trust: keys.trust,
          host,
        }),
      "REVOCATION_STALE",
    );

    // 3. Domain swap (using revocation sig as manifest sig) & wrong role key fail
    expectCode(
      () =>
        verifyUpdatePackage({
          rootPath: client,
          manifestPath: packed.manifestPath,
          manifestSigPath: revSeq2Sig.sigPath,
          packagePath: packed.packagePath,
          revocationPath: revSeq2.revocationPath,
          revocationSigPath: revSeq2Sig.sigPath,
          nowMs: TEST_NOW_MS,
          trust: keys.trust,
          host,
        }),
      "SIGNATURE_INVALID",
    );

    const wrongRoleSig = signPinnedArtifact({
      kind: "revocation",
      artifactPath: revSeq2.revocationPath,
      expectedSha256: revSeq2.revocationSha256,
      privateKey: keys.releaseKey.pair.privateKey,
      outputSigPath: join(base, "wrong-role.sig"),
      host,
    });
    expectCode(
      () =>
        verifyUpdatePackage({
          rootPath: client,
          manifestPath: packed.manifestPath,
          manifestSigPath: manifestSig.sigPath,
          packagePath: packed.packagePath,
          revocationPath: revSeq2.revocationPath,
          revocationSigPath: wrongRoleSig.sigPath,
          nowMs: TEST_NOW_MS,
          trust: keys.trust,
          host,
        }),
      "KEY_UNTRUSTED",
    );

    // 4. Foreign channel trust refuses package from TEST_CHANNEL
    const otherChannelKeys = createEphemeralTrust("test-foreign-channel");
    expectCode(
      () =>
        verifyUpdatePackage({
          rootPath: client,
          manifestPath: packed.manifestPath,
          manifestSigPath: manifestSig.sigPath,
          packagePath: packed.packagePath,
          revocationPath: revSeq2.revocationPath,
          revocationSigPath: revSeq2Sig.sigPath,
          nowMs: TEST_NOW_MS,
          trust: otherChannelKeys.trust,
          host,
        }),
      "CHANNEL_MISMATCH",
    );

    // 5. Release revocation (sequence 3 revokes forkBuild 2) -> RELEASE_REVOKED
    const revRel = createCanonicalRevocationFile({
      outputPath: join(base, "rev-rel3.json"),
      channel: TEST_CHANNEL,
      sequence: 3,
      issuedAt: TEST_NOW_ISO,
      expiresAt: TEST_EXPIRES_ISO,
      revokedReleases: [{ forkBuild: 2, revokedAt: TEST_NOW_ISO, reason: "defective build 2" }],
      host,
    });
    const revRelSig = signPinnedArtifact({
      kind: "revocation",
      artifactPath: revRel.revocationPath,
      expectedSha256: revRel.revocationSha256,
      privateKey: keys.revocationKey.pair.privateKey,
      outputSigPath: join(base, "rev-rel3.json.sig"),
      host,
    });
    expectCode(
      () =>
        verifyUpdatePackage({
          rootPath: client,
          manifestPath: packed.manifestPath,
          manifestSigPath: manifestSig.sigPath,
          packagePath: packed.packagePath,
          revocationPath: revRel.revocationPath,
          revocationSigPath: revRelSig.sigPath,
          nowMs: TEST_NOW_MS,
          trust: keys.trust,
          host,
        }),
      "RELEASE_REVOKED",
    );

    // 6. Persist sequence 3 floor, then attempt rollback to sequence 2 & equivocation at sequence 3 & dropped entry at sequence 4
    const expectedVerifiedRevocationBytes = readFileSync(revRel.revocationPath);
    let changedRevocationSource = false;
    const changingSourceHost: HostFs = {
      ...host,
      readSmallFile(path, maxBytes) {
        const bytes = host.readSmallFile(path, maxBytes);
        if (!changedRevocationSource && path === revRel.revocationPath) {
          changedRevocationSource = true;
          writeFileSync(path, Buffer.from("changed after verified read"));
        }
        return bytes;
      },
    };
    advanceRevocationFloor({
      rootPath: client,
      revocationPath: revRel.revocationPath,
      revocationSigPath: revRelSig.sigPath,
      nowMs: TEST_NOW_MS,
      trust: keys.trust,
      host: changingSourceHost,
    });
    expect(changedRevocationSource).toBe(true);
    const persistedFloor = JSON.parse(readFileSync(join(client, "revocation-state.json"), "utf8")) as {
      revocationJson: string;
    };
    expect(Buffer.from(persistedFloor.revocationJson, "utf8")).toEqual(expectedVerifiedRevocationBytes);
    expectCode(
      () =>
        verifyUpdatePackage({
          rootPath: client,
          manifestPath: packed.manifestPath,
          manifestSigPath: manifestSig.sigPath,
          packagePath: packed.packagePath,
          revocationPath: revSeq2.revocationPath,
          revocationSigPath: revSeq2Sig.sigPath,
          nowMs: TEST_NOW_MS,
          trust: keys.trust,
          host,
        }),
      "REVOCATION_ROLLBACK",
    );

    const revEquiv3 = createCanonicalRevocationFile({
      outputPath: join(base, "rev-equiv3.json"),
      channel: TEST_CHANNEL,
      sequence: 3,
      issuedAt: TEST_NOW_ISO,
      expiresAt: TEST_EXPIRES_ISO,
      host,
    });
    const revEquiv3Sig = signPinnedArtifact({
      kind: "revocation",
      artifactPath: revEquiv3.revocationPath,
      expectedSha256: revEquiv3.revocationSha256,
      privateKey: keys.revocationKey.pair.privateKey,
      outputSigPath: join(base, "rev-equiv3.json.sig"),
      host,
    });
    const installedFloor = {
      minSequence: 3,
      minIssuedAtMs: TEST_NOW_MS,
      persistedSequence: 3,
      persistedSha256: revRel.revocationSha256,
      revokedKeyIds: new Set<string>(),
      revokedReleaseIds: new Set(["2|*|*|*"]),
    };
    expectCode(
      () =>
        verifyRevocationBundle(
          { revocationPath: revEquiv3.revocationPath, revocationSigPath: revEquiv3Sig.sigPath },
          keys.trust,
          installedFloor,
          TEST_NOW_MS,
          host,
        ),
      "REVOCATION_ROLLBACK",
    );

    // 7. Signing key revocation -> KEY_REVOKED (while backupReleaseKey remains valid for build 3!)
    const revKey4 = createCanonicalRevocationFile({
      outputPath: join(base, "rev-key4.json"),
      channel: TEST_CHANNEL,
      sequence: 4,
      issuedAt: TEST_NOW_ISO,
      expiresAt: TEST_EXPIRES_ISO,
      revokedKeys: [{ keyId: keys.releaseKey.keyId, revokedAt: TEST_NOW_ISO, reason: "compromised release key" }],
      revokedReleases: [{ forkBuild: 2, revokedAt: TEST_NOW_ISO, reason: "defective build 2" }],
      host,
    });
    const revKey4Sig = signPinnedArtifact({
      kind: "revocation",
      artifactPath: revKey4.revocationPath,
      expectedSha256: revKey4.revocationSha256,
      privateKey: keys.revocationKey.pair.privateKey,
      outputSigPath: join(base, "rev-key4.json.sig"),
      host,
    });
    expectCode(
      () =>
        verifyUpdatePackage({
          rootPath: client,
          manifestPath: packed.manifestPath,
          manifestSigPath: manifestSig.sigPath,
          packagePath: packed.packagePath,
          revocationPath: revKey4.revocationPath,
          revocationSigPath: revKey4Sig.sigPath,
          nowMs: TEST_NOW_MS,
          trust: keys.trust,
          host,
        }),
      "KEY_REVOKED",
    );

    const bundle3 = join(base, "bundle3");
    writeFileSync(join(src.appDir, FORK_RELEASE_FILE), JSON.stringify(buildForkReleaseIdentity({
      channel: TEST_CHANNEL, appVersion: "0.1.0-beta.81", forkBuild: 3, gitRevision: TEST_GIT_SHA,
      minRevocationSequence: 4, publishedAt: TEST_NOW_ISO,
    })));
    const packed3 = packManagedRelease({
      sourceManagedRoot: src.root,
      outputDir: bundle3,
      channel: TEST_CHANNEL,
      appVersion: "0.1.0-beta.81",
      forkBuild: 3,
      gitRevision: TEST_GIT_SHA,
      publishedAt: TEST_NOW_ISO,
      minRevocationSequence: 4,
      expectedFirefoxSha256: src.firefoxSha,
      host,
    });
    const sig3Backup = signPinnedArtifact({
      kind: "manifest",
      artifactPath: packed3.manifestPath,
      expectedSha256: packed3.manifestSha256,
      privateKey: keys.backupReleaseKey.pair.privateKey,
      outputSigPath: join(bundle3, "manifest.json.sig"),
      host,
    });
    expect(
      verifyUpdatePackage({
        rootPath: client,
        manifestPath: packed3.manifestPath,
        manifestSigPath: sig3Backup.sigPath,
        packagePath: packed3.packagePath,
        revocationPath: revKey4.revocationPath,
        revocationSigPath: revKey4Sig.sigPath,
        nowMs: TEST_NOW_MS,
        trust: keys.trust,
        host,
      }).manifest.forkBuild,
    ).toBe(3);

    // 8. Upstream NSIS/PE installer disguised under .amupkg filename is rejected with INSTALLER_REJECTED
    const fakeInstallerPkg = join(base, "installer", packed3.manifest.package.fileName);
    mkdirSync(join(base, "installer"));
    writeFileSync(fakeInstallerPkg, syntheticPeX64({ subsystem: 2, extraPayload: Buffer.from("NullsoftInst") }));
    expectCode(
      () =>
        verifyUpdatePackage({
          rootPath: client,
          manifestPath: packed3.manifestPath,
          manifestSigPath: sig3Backup.sigPath,
          packagePath: fakeInstallerPkg,
          revocationPath: revKey4.revocationPath,
          revocationSigPath: revKey4Sig.sigPath,
          nowMs: TEST_NOW_MS,
          trust: keys.trust,
          host,
        }),
      "INSTALLER_REJECTED",
    );

    // 9. Symlink / junction package path is rejected with UNSAFE_PATH
    const linkDir = join(base, "link-dir");
    symlinkSync(bundle3, linkDir, process.platform === "win32" ? "junction" : "dir");
    expectCode(
      () =>
        verifyUpdatePackage({
          rootPath: client,
          manifestPath: packed3.manifestPath,
          manifestSigPath: sig3Backup.sigPath,
          packagePath: join(linkDir, packed3.manifest.package.fileName),
          revocationPath: revKey4.revocationPath,
          revocationSigPath: revKey4Sig.sigPath,
          nowMs: TEST_NOW_MS,
          trust: keys.trust,
          host,
        }),
      "UNSAFE_PATH",
    );

    // 10. Non-canonical manifest JSON (trailing newline) rejected
    const nonCanonicalManifest = join(base, "non-canonical-manifest.json");
    writeFileSync(nonCanonicalManifest, readFileSync(packed3.manifestPath, "utf8") + "\n");
    expectCode(() => parseUpdateManifest(readFileSync(nonCanonicalManifest)), "CANONICAL_JSON");
  });
});
