/** Synthetic files and ephemeral signing identities for offline tests only. */
import { generateKeyPairSync } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { marker as portableMarkerName } from "../layout.ts";
import { journal as idleJournal, pointer as managedPointer } from "../managed-contract.ts";
import managedMarker from "../managed-marker.json";
import { buildForkReleaseIdentity, compareSemVer, FORK_PRODUCT, FORK_PUBLISHER, FORK_RELEASE_FILE, FORK_REPOSITORY, sha256Hex } from "./contract.ts";
import { bootstrapOrigin, originFile } from "./origin.ts";
import { deriveEd25519KeyIdentity } from "./release.ts";
import { parseAndValidateTrustConfig, type TrustConfigInput, type ValidatedTrustConfig } from "./trust.ts";

export function markBootstrap(release: string) {
  writeFileSync(join(dirname(release), "..", originFile), bootstrapOrigin(readFileSync(release)));
}

export const TEST_CHANNEL = "test-isolated-unit";
export const TEST_GIT_SHA = "556cf03a1b2c3d4e5f60718293a4b5c6d7e8f901";
export const TEST_NOW_ISO = "2026-12-27T00:00:00Z";
export const TEST_NOW_MS = Date.parse(TEST_NOW_ISO);
export const TEST_ISSUED_ISO = "2026-12-26T23:00:00Z";
export const TEST_EXPIRES_ISO = "2027-01-10T23:00:00Z";

/** Synthesize a minimal, valid PE32+ Windows x64 image with optional .rsrc ProductVersion. */
export function syntheticPeX64(options: {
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

export function createEphemeralTrust(channel = TEST_CHANNEL, minRevocationSequence = 1) {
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

export function buildSyntheticCleanManagedRoot(baseDir: string, appVersion = "0.1.0-beta.81", multiChunkBytes = 0): {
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
    ...(compareSemVer(appVersion, "0.1.0-beta.82") >= 0 ? ["playwright/synchronizer-worker.mjs"] : []),
    "playwright/agent/mcp-host.mjs",
    "playwright/agent/managed-host.mjs",
  ]) {
    writeFileSync(join(appDir, script), `// ${script}\n`);
  }

  return { root, activeKey, appDir, dataDir, firefoxSha: sha256Hex(firefoxBin) };
}
