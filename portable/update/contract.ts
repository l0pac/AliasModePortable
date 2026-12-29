/**
 * Canonical schemas, path rules, SemVer + monotonic fork build checks, and
 * non-executing PE x64 / anti-installer inspection for signed portable updates.
 * Client-safe: contains zero private-key or signing APIs.
 */
import { createHash } from "node:crypto";
import { closeSync, openSync, readSync } from "node:fs";

export const FORK_REPOSITORY = "l0pac/AliasModePortable" as const;
export const FORK_PUBLISHER = "l0pac" as const;
export const FORK_PRODUCT = "AliasModePortable" as const;
export const FORK_PLATFORM = "win32" as const;
export const FORK_ARCH = "x64" as const;
export const MANAGED_LAUNCHER_PROTOCOL = 2 as const;
export const FORK_RELEASE_FILE = "fork-release.json" as const;
export const REVOCATION_STATE_FILE = "revocation-state.json" as const;

export const MANIFEST_KIND = "aliasmode-portable-update-manifest" as const;
export const REVOCATION_KIND = "aliasmode-portable-revocation-list" as const;
export const MANIFEST_DOMAIN = "aliasmode-portable-manifest-v1" as const;
export const REVOCATION_DOMAIN = "aliasmode-portable-revocation-v1" as const;
export type SignatureDomain = typeof MANIFEST_DOMAIN | typeof REVOCATION_DOMAIN;

export const PACKAGE_MAGIC = "AMUPKG01" as const;
export const PACKAGE_FORMAT = "amupkg-v1" as const;
export const PACKAGE_CHUNK_SIZE = 1024 * 1024;
export const MAX_REVOCATION_WINDOW_MS = 30 * 24 * 60 * 60 * 1000;
export const MAX_CLOCK_SKEW_MS = 5 * 60 * 1000;
export const MAX_METADATA_BYTES = 8 * 1024 * 1024;
export const MAX_REVOCATION_BYTES = 256 * 1024;
export const MAX_SIGNATURE_BYTES = 1024;
// Canonical inner documents have no literal control characters. Quotes and
// backslashes can each double in the envelope, including in signatureJson.
export const MAX_STATE_BYTES = 2 * (MAX_REVOCATION_BYTES + MAX_SIGNATURE_BYTES) + 128;

export const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

export type PackageCompression = "raw" | "deflate-1m-v1";

export const updateErrorCodes = [
  "UNTRUSTED_BUILD",
  "FEED_UNAVAILABLE",
  "FEED_RESPONSE",
  "SHUTDOWN_FAILED",
  "WINDOWS_X64_REQUIRED",
  "LOCAL_OR_REMOVABLE_NTFS_REQUIRED",
  "UNSAFE_PATH",
  "ADS_DETECTED",
  "INVALID_INSTALLED_ROOT",
  "PROTOCOL_MISMATCH",
  "CANONICAL_JSON",
  "SIGNATURE_INVALID",
  "KEY_UNTRUSTED",
  "KEY_REVOKED",
  "REVOCATION_STALE",
  "REVOCATION_ROLLBACK",
  "CHANNEL_MISMATCH",
  "REPOSITORY_MISMATCH",
  "PUBLISHER_MISMATCH",
  "PRODUCT_MISMATCH",
  "PLATFORM_MISMATCH",
  "VERSION_INVALID",
  "VERSION_DOWNGRADE",
  "BUILD_NOT_MONOTONIC",
  "RELEASE_REVOKED",
  "INSTALLER_REJECTED",
  "FORBIDDEN_APP_PATH",
  "MISSING_REQUIRED_APP_FILE",
  "DUPLICATE_WINDOWS_PATH",
  "RESERVED_WINDOWS_NAME",
  "PACKAGE_CORRUPT",
  "PACKAGE_HASH_MISMATCH",
  "FILE_HASH_MISMATCH",
  "PE_INVALID",
  "INSUFFICIENT_SPACE",
  "SOURCE_NOT_CLEAN",
  "PINNED_HASH_MISMATCH",
  "FILE_BUSY",
  "INVALID_TRANSACTION",
  "CANDIDATE_FAILED",
  "CANDIDATE_TIMEOUT",
  "NO_UNDO",
  "INVALID_ARGUMENTS",
] as const;
export type UpdateErrorCode = typeof updateErrorCodes[number];

export class UpdateRefusal extends Error {
  readonly code: UpdateErrorCode;
  constructor(code: UpdateErrorCode, message: string) {
    super(message);
    this.name = "UpdateRefusal";
    this.code = code;
  }
}

export function failureCode(error: unknown): UpdateErrorCode | "IO_FAILURE" {
  if (error instanceof UpdateRefusal && updateErrorCodes.includes(error.code)) return error.code;
  const code = (error as NodeJS.ErrnoException | null)?.code;
  if (code === "ENOSPC" || code === "EDQUOT") return "INSUFFICIENT_SPACE";
  if (code === "EBUSY") return "FILE_BUSY";
  return "IO_FAILURE";
}

export function requireUpdate(condition: unknown, code: UpdateErrorCode, message: string): asserts condition {
  if (!condition) throw new UpdateRefusal(code, message);
}

export function sha256Hex(bytes: Uint8Array | string): string {
  return createHash("sha256").update(bytes).digest("hex");
}

export const isSha256Hex = (value: unknown): value is string =>
  typeof value === "string" && /^[0-9a-f]{64}$/.test(value);

export const isGitCommitSha = (value: unknown): value is string =>
  typeof value === "string" && /^[0-9a-f]{40}$/.test(value);

export const isSignatureHex = (value: unknown): value is string =>
  typeof value === "string" && /^[0-9a-f]{128}$/.test(value);

export const isChannelName = (value: unknown): value is string =>
  typeof value === "string" && /^(?:stable|beta|test-[a-z0-9][a-z0-9-]{1,47})$/.test(value);

export function parseUtcTimestamp(value: unknown, code: UpdateErrorCode = "CANONICAL_JSON"): number {
  requireUpdate(
    typeof value === "string" && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(value),
    code,
    "Expected canonical UTC RFC3339 timestamp",
  );
  const ms = Date.parse(value);
  requireUpdate(Number.isFinite(ms) && new Date(ms).toISOString().replace(".000Z", "Z") === value, code, "Invalid UTC timestamp");
  return ms;
}

export interface ParsedSemVer {
  major: number;
  minor: number;
  patch: number;
  prerelease: Array<number | string>;
}

const SEMVER_PATTERN =
  /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?$/;

export function parseSemVer(version: unknown): ParsedSemVer {
  requireUpdate(typeof version === "string" && version.length <= 64, "VERSION_INVALID", "Invalid application version");
  const match = SEMVER_PATTERN.exec(version);
  requireUpdate(match, "VERSION_INVALID", `Invalid semantic version: ${version}`);
  const major = Number(match[1]);
  const minor = Number(match[2]);
  const patch = Number(match[3]);
  requireUpdate(
    Number.isSafeInteger(major) && Number.isSafeInteger(minor) && Number.isSafeInteger(patch),
    "VERSION_INVALID",
    "Version component out of range",
  );
  const prerelease = match[4]
    ? match[4].split(".").map((part) => {
        if (/^(?:0|[1-9]\d*)$/.test(part)) {
          const num = Number(part);
          requireUpdate(Number.isSafeInteger(num), "VERSION_INVALID", "Prerelease number out of range");
          return num;
        }
        return part;
      })
    : [];
  return { major, minor, patch, prerelease };
}

export function compareSemVer(left: string, right: string): -1 | 0 | 1 {
  const a = parseSemVer(left);
  const b = parseSemVer(right);
  if (a.major !== b.major) return a.major < b.major ? -1 : 1;
  if (a.minor !== b.minor) return a.minor < b.minor ? -1 : 1;
  if (a.patch !== b.patch) return a.patch < b.patch ? -1 : 1;
  if (a.prerelease.length === 0 && b.prerelease.length === 0) return 0;
  if (a.prerelease.length === 0) return 1;
  if (b.prerelease.length === 0) return -1;
  const count = Math.min(a.prerelease.length, b.prerelease.length);
  for (let i = 0; i < count; i++) {
    const ai = a.prerelease[i]!;
    const bi = b.prerelease[i]!;
    if (ai === bi) continue;
    if (typeof ai === "number" && typeof bi === "number") return ai < bi ? -1 : 1;
    if (typeof ai === "number") return -1;
    if (typeof bi === "number") return 1;
    return ai < bi ? -1 : 1;
  }
  if (a.prerelease.length === b.prerelease.length) return 0;
  return a.prerelease.length < b.prerelease.length ? -1 : 1;
}

export function assertUpgradeAllowed(
  installed: { appVersion: string; forkBuild: number },
  candidate: { appVersion: string; forkBuild: number },
): void {
  const versionOrder = compareSemVer(candidate.appVersion, installed.appVersion);
  requireUpdate(
    versionOrder >= 0,
    "VERSION_DOWNGRADE",
    `Refusing application downgrade from ${installed.appVersion} to ${candidate.appVersion}`,
  );
  requireUpdate(
    Number.isSafeInteger(candidate.forkBuild) && candidate.forkBuild >= 1,
    "BUILD_NOT_MONOTONIC",
    "Candidate forkBuild must be a positive integer",
  );
  requireUpdate(
    candidate.forkBuild > installed.forkBuild,
    versionOrder === 0 ? "VERSION_DOWNGRADE" : "BUILD_NOT_MONOTONIC",
    `Refusing non-monotonic fork build ${candidate.forkBuild} (installed: ${installed.forkBuild})`,
  );
}

export interface DetachedSignature {
  schema: 1;
  domain: SignatureDomain;
  algorithm: "ed25519";
  keyId: string;
  payloadSha256: string;
  signature: string;
}

export interface ForkReleaseIdentity {
  schema: 1;
  repository: typeof FORK_REPOSITORY;
  publisher: typeof FORK_PUBLISHER;
  product: typeof FORK_PRODUCT;
  channel: string;
  platform: typeof FORK_PLATFORM;
  arch: typeof FORK_ARCH;
  launcherProtocol: typeof MANAGED_LAUNCHER_PROTOCOL;
  appVersion: string;
  forkBuild: number;
  gitRevision: string;
  minRevocationSequence: number;
  publishedAt: string;
}

export interface UpdateFileEntry {
  path: string;
  size: number;
  sha256: string;
}

export interface UpdatePackageDescriptor {
  fileName: string;
  format: typeof PACKAGE_FORMAT;
  compression: PackageCompression;
  size: number;
  sha256: string;
  totalUnpackedBytes: number;
  fileCount: number;
}

export interface UpdateManifest {
  schema: 1;
  kind: typeof MANIFEST_KIND;
  repository: typeof FORK_REPOSITORY;
  publisher: typeof FORK_PUBLISHER;
  product: typeof FORK_PRODUCT;
  channel: string;
  platform: typeof FORK_PLATFORM;
  arch: typeof FORK_ARCH;
  launcherProtocol: typeof MANAGED_LAUNCHER_PROTOCOL;
  appVersion: string;
  forkBuild: number;
  gitRevision: string;
  publishedAt: string;
  minRevocationSequence: number;
  package: UpdatePackageDescriptor;
  files: UpdateFileEntry[];
}

export interface RevokedKeyEntry {
  keyId: string;
  revokedAt: string;
  reason: string;
}

export interface RevokedReleaseEntry {
  forkBuild?: number;
  appVersion?: string;
  manifestSha256?: string;
  packageSha256?: string;
  revokedAt: string;
  reason: string;
}

export interface RevocationList {
  schema: 1;
  kind: typeof REVOCATION_KIND;
  repository: typeof FORK_REPOSITORY;
  publisher: typeof FORK_PUBLISHER;
  product: typeof FORK_PRODUCT;
  channel: string;
  sequence: number;
  issuedAt: string;
  expiresAt: string;
  revokedKeys: RevokedKeyEntry[];
  revokedReleases: RevokedReleaseEntry[];
}

export interface PersistedRevocationState {
  schema: 1;
  revocationJson: string;
  signatureJson: string;
}

export function signingMessage(domain: SignatureDomain, payloadBytes: Uint8Array): Buffer {
  return Buffer.concat([Buffer.from(domain + "\0", "utf8"), Buffer.from(payloadBytes)]);
}

function decodeCanonicalJson(rawBytes: Uint8Array, maxBytes: number): unknown {
  requireUpdate(rawBytes.byteLength > 0 && rawBytes.byteLength <= maxBytes, "CANONICAL_JSON", "Metadata size out of bounds");
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(rawBytes);
  } catch {
    throw new UpdateRefusal("CANONICAL_JSON", "Invalid UTF-8 in metadata");
  }
  requireUpdate(!text.startsWith("\uFEFF"), "CANONICAL_JSON", "UTF-8 BOM is forbidden");
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new UpdateRefusal("CANONICAL_JSON", "Invalid JSON");
  }
  return parsed;
}

function assertExactCanonicalBytes<T>(rawBytes: Uint8Array, canonical: T): T {
  const expected = Buffer.from(JSON.stringify(canonical), "utf8");
  requireUpdate(
    rawBytes.byteLength === expected.byteLength && Buffer.compare(Buffer.from(rawBytes), expected) === 0,
    "CANONICAL_JSON",
    "Non-canonical JSON representation or unexpected fields",
  );
  return canonical;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

const SAFE_REASON_PATTERN = /^[A-Za-z0-9][A-Za-z0-9 .,:;_/()-]{0,119}$/;

export const ALLOWED_TOP_APP_FILES = new Set<string>([
  "aliasmode.exe",
  "aliasmode-mcp.exe",
  "aliasmode-sidecar.exe",
  FORK_RELEASE_FILE,
]);

export const ALLOWED_TOP_APP_DIRS = new Set<string>(["firefox", "playwright"]);

export const REQUIRED_APP_FILES = [
  "aliasmode.exe",
  "aliasmode-mcp.exe",
  "aliasmode-sidecar.exe",
  FORK_RELEASE_FILE,
  "firefox/aliasmode.exe",
  "playwright/node/node.exe",
  "playwright/worker.mjs",
  "playwright/playwright-worker.mjs",
  "playwright/firefox-worker.mjs",
  "playwright/agent/mcp-host.mjs",
  "playwright/agent/managed-host.mjs",
  "playwright/agent/managed-host.node",
] as const;

export interface NativePeRequirement {
  isDll: boolean;
  subsystem?: 2 | 3;
  matchAppVersion?: boolean;
}

export const REQUIRED_NATIVE_BINARIES = new Map<string, NativePeRequirement>([
  ["aliasmode.exe", { isDll: false, subsystem: 2, matchAppVersion: true }],
  ["aliasmode-mcp.exe", { isDll: false, subsystem: 3 }],
  ["aliasmode-sidecar.exe", { isDll: false, subsystem: 3 }],
  ["firefox/aliasmode.exe", { isDll: false, subsystem: 2 }],
  ["playwright/node/node.exe", { isDll: false, subsystem: 3 }],
  ["playwright/agent/managed-host.node", { isDll: true }],
]);

export const RESERVED_DEVICE_PATTERN =
  /^(?:con|prn|aux|nul|conin\$|conout\$|clock\$|com[0-9\u00b9\u00b2\u00b3]|lpt[0-9\u00b9\u00b2\u00b3]) *(?:\.|$)/i;

const FORBIDDEN_INSTALLER_SEGMENT_PATTERN =
  /^(?:unins\d*\.exe|uninstall\.exe|setup\.exe|install\.exe|\$pluginsdir)$/i;

const FORBIDDEN_INSTALLER_EXTENSION_PATTERN = /\.(?:msi|msp|msix|appx|nsis|cab|iss)$/i;

const FORBIDDEN_PORTABLE_META_NAMES = new Set([
  "aliasmode-portable.json",
  "aliasmodeportable.exe",
  "aliasmodeupdate.exe",
  "aliasmode-cli.exe",
  "current.json",
  "current.json.tmp",
  "journal.json",
  "journal.json.tmp",
  "revocation-state.json",
  "update.block",
  "gate.lock",
  "session.lock",
  "access.lock",
  "portable",
  "portable.txt",
  "profiles.sqlite",
  "profiles.sqlite-wal",
  "profiles.sqlite-shm",
  "pending-sync.sqlite",
  "pending-sync.key",
  "local-api-key.json",
  "storage-location.json",
  "agent-runtime.json",
]);

export function validateRelativeAppPath(rawPath: unknown): string {
  requireUpdate(typeof rawPath === "string" && rawPath.length > 0 && rawPath.length <= 240, "UNSAFE_PATH", "Invalid relative path length");
  for (let i = 0; i < rawPath.length; i++) {
    const code = rawPath.charCodeAt(i);
    requireUpdate(code >= 0x20 && code !== 0x7f, "UNSAFE_PATH", "Control characters forbidden in path");
  }
  requireUpdate(!rawPath.includes(":"), "ADS_DETECTED", `Alternate Data Stream or drive prefix forbidden: ${rawPath}`);
  requireUpdate(
    !rawPath.startsWith("/") && !rawPath.endsWith("/") && !rawPath.includes("//") && !rawPath.includes("\\"),
    "UNSAFE_PATH",
    `Non-canonical path separator in ${rawPath}`,
  );
  const segments = rawPath.split("/");
  requireUpdate(segments.length >= 1 && segments.length <= 32, "UNSAFE_PATH", "Path nesting out of bounds");
  for (const segment of segments) {
    requireUpdate(segment.length >= 1 && segment.length <= 128, "UNSAFE_PATH", "Empty or oversized path segment");
    requireUpdate(segment !== "." && segment !== "..", "UNSAFE_PATH", `Path traversal forbidden: ${rawPath}`);
    requireUpdate(!segment.endsWith(".") && !segment.endsWith(" "), "RESERVED_WINDOWS_NAME", `Trailing dot or space forbidden on Windows: ${rawPath}`);
    requireUpdate(!RESERVED_DEVICE_PATTERN.test(segment), "RESERVED_WINDOWS_NAME", `Reserved Windows device name forbidden: ${rawPath}`);
    requireUpdate(!/[*?"<>|]/.test(segment), "UNSAFE_PATH", `Forbidden Windows wildcard character: ${rawPath}`);
    if (FORBIDDEN_INSTALLER_SEGMENT_PATTERN.test(segment) || FORBIDDEN_INSTALLER_EXTENSION_PATTERN.test(segment)) {
      throw new UpdateRefusal("INSTALLER_REJECTED", `Installer component rejected in package: ${rawPath}`);
    }
    if (
      segments.length === 1
        ? FORBIDDEN_PORTABLE_META_NAMES.has(segment.toLowerCase())
        : FORBIDDEN_PORTABLE_META_NAMES.has(segment.toLowerCase()) && segment.toLowerCase() !== "aliasmode-mcp.exe"
    ) {
      throw new UpdateRefusal("FORBIDDEN_APP_PATH", `Portable root or state metadata file forbidden inside app: ${rawPath}`);
    }
    requireUpdate(/^[A-Za-z0-9._@+-]+$/.test(segment), "UNSAFE_PATH", `Unsupported character in path segment: ${rawPath}`);
  }
  const top = segments[0]!;
  if (segments.length === 1) {
    requireUpdate(ALLOWED_TOP_APP_FILES.has(top), "FORBIDDEN_APP_PATH", `Unexpected top-level file in app: ${rawPath}`);
  } else {
    requireUpdate(ALLOWED_TOP_APP_DIRS.has(top), "FORBIDDEN_APP_PATH", `Unexpected top-level directory in app: ${rawPath}`);
  }
  return rawPath;
}

export function validatePackageFileName(fileName: unknown): string {
  requireUpdate(typeof fileName === "string" && fileName.length >= 8 && fileName.length <= 160, "INVALID_ARGUMENTS", "Invalid package fileName");
  requireUpdate(!fileName.includes(":"), "ADS_DETECTED", "ADS syntax forbidden in package fileName");
  requireUpdate(!fileName.includes("/") && !fileName.includes("\\") && !fileName.includes(".."), "UNSAFE_PATH", "Package fileName must be a plain basename");
  requireUpdate(!RESERVED_DEVICE_PATTERN.test(fileName), "RESERVED_WINDOWS_NAME", "Reserved Windows name in package fileName");
  if (FORBIDDEN_INSTALLER_EXTENSION_PATTERN.test(fileName) || /\.(?:exe|zip|7z|gz|crx)$/i.test(fileName)) {
    throw new UpdateRefusal("INSTALLER_REJECTED", `Upstream installer or archive extension rejected: ${fileName}`);
  }
  requireUpdate(/^[A-Za-z0-9][A-Za-z0-9._+-]*\.amupkg$/.test(fileName), "PACKAGE_CORRUPT", "Package fileName must end with .amupkg");
  return fileName;
}

export function validateManifestFiles(files: readonly UpdateFileEntry[]): { totalUnpackedBytes: number } {
  requireUpdate(Array.isArray(files) && files.length >= REQUIRED_APP_FILES.length && files.length <= 32768, "PACKAGE_CORRUPT", "Invalid file list length");
  const seenExact = new Set<string>();
  const seenFilesFolded = new Set<string>();
  const seenDirsFolded = new Set<string>();
  let previousPath: string | null = null;
  let totalUnpackedBytes = 0;

  for (const entry of files) {
    requireUpdate(isRecord(entry), "CANONICAL_JSON", "Invalid file entry");
    const path = validateRelativeAppPath(entry.path);
    requireUpdate(previousPath === null || previousPath < path, "CANONICAL_JSON", "Manifest files must be strictly sorted by UTF-8 codepoint order");
    previousPath = path;
    const size = entry.size;
    requireUpdate(typeof size === "number" && Number.isSafeInteger(size) && size >= 0 && size <= 2 * 1024 * 1024 * 1024, "CANONICAL_JSON", `Invalid file size for ${path}`);
    requireUpdate(isSha256Hex(entry.sha256), "CANONICAL_JSON", `Invalid SHA-256 for ${path}`);

    const folded = path.toLowerCase();
    requireUpdate(!seenFilesFolded.has(folded) && !seenDirsFolded.has(folded), "DUPLICATE_WINDOWS_PATH", `Case-insensitive Windows path collision: ${path}`);
    const parts = folded.split("/");
    let prefix = "";
    for (let i = 0; i < parts.length - 1; i++) {
      prefix = prefix ? `${prefix}/${parts[i]!}` : parts[i]!;
      requireUpdate(!seenFilesFolded.has(prefix), "DUPLICATE_WINDOWS_PATH", `File/directory Windows path collision: ${path}`);
      seenDirsFolded.add(prefix);
    }
    seenFilesFolded.add(folded);
    seenExact.add(path);
    totalUnpackedBytes += size;
    requireUpdate(Number.isSafeInteger(totalUnpackedBytes), "PACKAGE_CORRUPT", "Total unpacked size overflow");
  }

  for (const required of REQUIRED_APP_FILES) {
    requireUpdate(seenExact.has(required), "MISSING_REQUIRED_APP_FILE", `Missing required managed app file: ${required}`);
  }
  return { totalUnpackedBytes };
}

export function buildForkReleaseIdentity(input: {
  channel: string;
  appVersion: string;
  forkBuild: number;
  gitRevision: string;
  minRevocationSequence: number;
  publishedAt: string;
}): ForkReleaseIdentity {
  requireUpdate(isChannelName(input.channel), "CHANNEL_MISMATCH", "Invalid channel name");
  parseSemVer(input.appVersion);
  requireUpdate(Number.isSafeInteger(input.forkBuild) && input.forkBuild >= 1, "BUILD_NOT_MONOTONIC", "forkBuild must be >= 1");
  requireUpdate(isGitCommitSha(input.gitRevision), "CANONICAL_JSON", "gitRevision must be a 40-character lowercase SHA-1");
  requireUpdate(Number.isSafeInteger(input.minRevocationSequence) && input.minRevocationSequence >= 1, "CANONICAL_JSON", "minRevocationSequence must be >= 1");
  parseUtcTimestamp(input.publishedAt);
  return {
    schema: 1,
    repository: FORK_REPOSITORY,
    publisher: FORK_PUBLISHER,
    product: FORK_PRODUCT,
    channel: input.channel,
    platform: FORK_PLATFORM,
    arch: FORK_ARCH,
    launcherProtocol: MANAGED_LAUNCHER_PROTOCOL,
    appVersion: input.appVersion,
    forkBuild: input.forkBuild,
    gitRevision: input.gitRevision,
    minRevocationSequence: input.minRevocationSequence,
    publishedAt: input.publishedAt,
  };
}

export function parseForkReleaseIdentity(rawBytes: Uint8Array): ForkReleaseIdentity {
  const raw = decodeCanonicalJson(rawBytes, 4096);
  requireUpdate(isRecord(raw), "CANONICAL_JSON", "Invalid fork-release.json object");
  requireUpdate(raw.schema === 1, "CANONICAL_JSON", "Unsupported fork-release.json schema");
  requireUpdate(raw.repository === FORK_REPOSITORY, "REPOSITORY_MISMATCH", "Unexpected fork repository");
  requireUpdate(raw.publisher === FORK_PUBLISHER, "PUBLISHER_MISMATCH", "Unexpected fork publisher");
  requireUpdate(raw.product === FORK_PRODUCT, "PRODUCT_MISMATCH", "Unexpected fork product");
  requireUpdate(raw.platform === FORK_PLATFORM && raw.arch === FORK_ARCH, "PLATFORM_MISMATCH", "Windows x64 required");
  requireUpdate(raw.launcherProtocol === MANAGED_LAUNCHER_PROTOCOL, "PROTOCOL_MISMATCH", "Incompatible launcher protocol");
  const canonical = buildForkReleaseIdentity({
    channel: String(raw.channel ?? ""),
    appVersion: String(raw.appVersion ?? ""),
    forkBuild: Number(raw.forkBuild),
    gitRevision: String(raw.gitRevision ?? ""),
    minRevocationSequence: Number(raw.minRevocationSequence),
    publishedAt: String(raw.publishedAt ?? ""),
  });
  return assertExactCanonicalBytes(rawBytes, canonical);
}

export function parseDetachedSignature(rawBytes: Uint8Array, expectedDomain: SignatureDomain): DetachedSignature {
  const raw = decodeCanonicalJson(rawBytes, MAX_SIGNATURE_BYTES);
  requireUpdate(isRecord(raw), "SIGNATURE_INVALID", "Invalid signature JSON");
  requireUpdate(raw.schema === 1, "SIGNATURE_INVALID", "Unsupported signature schema");
  requireUpdate(raw.domain === expectedDomain, "SIGNATURE_INVALID", "Signature domain mismatch");
  requireUpdate(raw.algorithm === "ed25519", "SIGNATURE_INVALID", "Ed25519 algorithm required");
  requireUpdate(isSha256Hex(raw.keyId), "SIGNATURE_INVALID", "Invalid signer keyId");
  requireUpdate(isSha256Hex(raw.payloadSha256), "SIGNATURE_INVALID", "Invalid payloadSha256");
  requireUpdate(isSignatureHex(raw.signature), "SIGNATURE_INVALID", "Invalid Ed25519 signature bytes");
  const canonical: DetachedSignature = {
    schema: 1,
    domain: expectedDomain,
    algorithm: "ed25519",
    keyId: raw.keyId,
    payloadSha256: raw.payloadSha256,
    signature: raw.signature,
  };
  return assertExactCanonicalBytes(rawBytes, canonical);
}

export function buildUpdateManifest(input: Omit<UpdateManifest, "schema" | "kind" | "repository" | "publisher" | "product" | "platform" | "arch" | "launcherProtocol"> & {
  repository?: string;
  publisher?: string;
  product?: string;
  platform?: string;
  arch?: string;
  launcherProtocol?: number;
}): UpdateManifest {
  requireUpdate((input.repository ?? FORK_REPOSITORY) === FORK_REPOSITORY, "REPOSITORY_MISMATCH", "Fork repository l0pac/AliasModePortable required");
  requireUpdate((input.publisher ?? FORK_PUBLISHER) === FORK_PUBLISHER, "PUBLISHER_MISMATCH", "Fork publisher l0pac required");
  requireUpdate((input.product ?? FORK_PRODUCT) === FORK_PRODUCT, "PRODUCT_MISMATCH", "Fork product AliasModePortable required");
  requireUpdate(isChannelName(input.channel), "CHANNEL_MISMATCH", "Invalid update channel");
  requireUpdate((input.platform ?? FORK_PLATFORM) === FORK_PLATFORM && (input.arch ?? FORK_ARCH) === FORK_ARCH, "PLATFORM_MISMATCH", "Windows x64 target required");
  requireUpdate((input.launcherProtocol ?? MANAGED_LAUNCHER_PROTOCOL) === MANAGED_LAUNCHER_PROTOCOL, "PROTOCOL_MISMATCH", "Launcher protocol mismatch");
  parseSemVer(input.appVersion);
  requireUpdate(Number.isSafeInteger(input.forkBuild) && input.forkBuild >= 1, "BUILD_NOT_MONOTONIC", "Invalid forkBuild");
  requireUpdate(isGitCommitSha(input.gitRevision), "CANONICAL_JSON", "Invalid gitRevision SHA");
  parseUtcTimestamp(input.publishedAt);
  requireUpdate(Number.isSafeInteger(input.minRevocationSequence) && input.minRevocationSequence >= 1, "CANONICAL_JSON", "Invalid minRevocationSequence");

  requireUpdate(isRecord(input.package), "CANONICAL_JSON", "Missing package descriptor");
  const fileName = validatePackageFileName(input.package.fileName);
  requireUpdate(input.package.format === PACKAGE_FORMAT, "INSTALLER_REJECTED", "Unsupported package container format");
  requireUpdate(
    input.package.compression === "raw" || input.package.compression === "deflate-1m-v1",
    "PACKAGE_CORRUPT",
    "Unsupported package compression",
  );
  requireUpdate(Number.isSafeInteger(input.package.size) && input.package.size > 32, "PACKAGE_CORRUPT", "Invalid package size");
  requireUpdate(isSha256Hex(input.package.sha256), "CANONICAL_JSON", "Invalid package SHA-256");

  const normalizedFiles = input.files.map((entry) => ({
    path: entry.path,
    size: entry.size,
    sha256: entry.sha256,
  }));
  const { totalUnpackedBytes } = validateManifestFiles(normalizedFiles);
  // Keep old signed manifests readable for rollback.
  if (compareSemVer(input.appVersion, "0.1.0-beta.82") >= 0) {
    requireUpdate(normalizedFiles.some(file => file.path === "playwright/synchronizer-worker.mjs" && file.size > 0),
      "MISSING_REQUIRED_APP_FILE", "Missing synchronizer worker");
  }
  requireUpdate(input.package.totalUnpackedBytes === totalUnpackedBytes, "PACKAGE_CORRUPT", "Package totalUnpackedBytes mismatch");
  requireUpdate(input.package.fileCount === normalizedFiles.length, "PACKAGE_CORRUPT", "Package fileCount mismatch");

  const expectedIdentity = Buffer.from(
    JSON.stringify(
      buildForkReleaseIdentity({
        channel: input.channel,
        appVersion: input.appVersion,
        forkBuild: input.forkBuild,
        gitRevision: input.gitRevision,
        minRevocationSequence: input.minRevocationSequence,
        publishedAt: input.publishedAt,
      }),
    ),
    "utf8",
  );
  const releaseEntry = normalizedFiles.find((f) => f.path === FORK_RELEASE_FILE);
  requireUpdate(
    releaseEntry && releaseEntry.size === expectedIdentity.byteLength && releaseEntry.sha256 === sha256Hex(expectedIdentity),
    "PACKAGE_CORRUPT",
    "fork-release.json entry does not match manifest release identity",
  );

  return {
    schema: 1,
    kind: MANIFEST_KIND,
    repository: FORK_REPOSITORY,
    publisher: FORK_PUBLISHER,
    product: FORK_PRODUCT,
    channel: input.channel,
    platform: FORK_PLATFORM,
    arch: FORK_ARCH,
    launcherProtocol: MANAGED_LAUNCHER_PROTOCOL,
    appVersion: input.appVersion,
    forkBuild: input.forkBuild,
    gitRevision: input.gitRevision,
    publishedAt: input.publishedAt,
    minRevocationSequence: input.minRevocationSequence,
    package: {
      fileName,
      format: PACKAGE_FORMAT,
      compression: input.package.compression,
      size: input.package.size,
      sha256: input.package.sha256,
      totalUnpackedBytes,
      fileCount: normalizedFiles.length,
    },
    files: normalizedFiles,
  };
}

export function parseUpdateManifest(rawBytes: Uint8Array): UpdateManifest {
  const raw = decodeCanonicalJson(rawBytes, MAX_METADATA_BYTES);
  requireUpdate(isRecord(raw), "CANONICAL_JSON", "Invalid manifest JSON");
  requireUpdate(raw.schema === 1 && raw.kind === MANIFEST_KIND, "CANONICAL_JSON", "Invalid manifest kind or schema");
  const pkg = raw.package;
  requireUpdate(isRecord(pkg), "CANONICAL_JSON", "Invalid manifest package field");
  requireUpdate(Array.isArray(raw.files), "CANONICAL_JSON", "Invalid manifest files field");
  const canonical = buildUpdateManifest({
    repository: String(raw.repository ?? ""),
    publisher: String(raw.publisher ?? ""),
    product: String(raw.product ?? ""),
    channel: String(raw.channel ?? ""),
    platform: String(raw.platform ?? ""),
    arch: String(raw.arch ?? ""),
    launcherProtocol: Number(raw.launcherProtocol),
    appVersion: String(raw.appVersion ?? ""),
    forkBuild: Number(raw.forkBuild),
    gitRevision: String(raw.gitRevision ?? ""),
    publishedAt: String(raw.publishedAt ?? ""),
    minRevocationSequence: Number(raw.minRevocationSequence),
    package: {
      fileName: String(pkg.fileName ?? ""),
      format: pkg.format as typeof PACKAGE_FORMAT,
      compression: pkg.compression as PackageCompression,
      size: Number(pkg.size),
      sha256: String(pkg.sha256 ?? ""),
      totalUnpackedBytes: Number(pkg.totalUnpackedBytes),
      fileCount: Number(pkg.fileCount),
    },
    files: raw.files as UpdateFileEntry[],
  });
  return assertExactCanonicalBytes(rawBytes, canonical);
}

function canonicalizeRevokedRelease(entry: RevokedReleaseEntry): RevokedReleaseEntry {
  requireUpdate(isRecord(entry), "CANONICAL_JSON", "Invalid revokedRelease entry");
  const out: RevokedReleaseEntry = {} as RevokedReleaseEntry;
  let selectors = 0;
  if (entry.forkBuild !== undefined) {
    requireUpdate(Number.isSafeInteger(entry.forkBuild) && entry.forkBuild >= 1, "CANONICAL_JSON", "Invalid revoked forkBuild");
    out.forkBuild = entry.forkBuild;
    selectors++;
  }
  if (entry.appVersion !== undefined) {
    parseSemVer(entry.appVersion);
    out.appVersion = entry.appVersion;
    selectors++;
  }
  if (entry.manifestSha256 !== undefined) {
    requireUpdate(isSha256Hex(entry.manifestSha256), "CANONICAL_JSON", "Invalid revoked manifestSha256");
    out.manifestSha256 = entry.manifestSha256;
    selectors++;
  }
  if (entry.packageSha256 !== undefined) {
    requireUpdate(isSha256Hex(entry.packageSha256), "CANONICAL_JSON", "Invalid revoked packageSha256");
    out.packageSha256 = entry.packageSha256;
    selectors++;
  }
  requireUpdate(selectors >= 1, "CANONICAL_JSON", "Revoked release entry must specify at least one selector");
  parseUtcTimestamp(entry.revokedAt);
  requireUpdate(typeof entry.reason === "string" && SAFE_REASON_PATTERN.test(entry.reason), "CANONICAL_JSON", "Invalid revocation reason");
  out.revokedAt = entry.revokedAt;
  out.reason = entry.reason;
  return out;
}

export function releaseSelectorId(entry: RevokedReleaseEntry): string {
  return `${entry.forkBuild ?? "*"}|${entry.appVersion ?? "*"}|${entry.manifestSha256 ?? "*"}|${entry.packageSha256 ?? "*"}`;
}

export function buildRevocationList(input: {
  repository?: string;
  publisher?: string;
  product?: string;
  channel: string;
  sequence: number;
  issuedAt: string;
  expiresAt: string;
  revokedKeys: RevokedKeyEntry[];
  revokedReleases: RevokedReleaseEntry[];
}): RevocationList {
  requireUpdate((input.repository ?? FORK_REPOSITORY) === FORK_REPOSITORY, "REPOSITORY_MISMATCH", "Fork repository l0pac/AliasModePortable required");
  requireUpdate((input.publisher ?? FORK_PUBLISHER) === FORK_PUBLISHER, "PUBLISHER_MISMATCH", "Fork publisher l0pac required");
  requireUpdate((input.product ?? FORK_PRODUCT) === FORK_PRODUCT, "PRODUCT_MISMATCH", "Fork product AliasModePortable required");
  requireUpdate(isChannelName(input.channel), "CHANNEL_MISMATCH", "Invalid revocation channel");
  requireUpdate(Number.isSafeInteger(input.sequence) && input.sequence >= 1, "CANONICAL_JSON", "Revocation sequence must be >= 1");
  const issuedMs = parseUtcTimestamp(input.issuedAt);
  const expiresMs = parseUtcTimestamp(input.expiresAt);
  requireUpdate(
    expiresMs > issuedMs && expiresMs - issuedMs <= MAX_REVOCATION_WINDOW_MS,
    "REVOCATION_STALE",
    "Revocation validity window must be positive and at most 30 days",
  );
  requireUpdate(Array.isArray(input.revokedKeys) && input.revokedKeys.length <= 1024, "CANONICAL_JSON", "Invalid revokedKeys");
  requireUpdate(Array.isArray(input.revokedReleases) && input.revokedReleases.length <= 4096, "CANONICAL_JSON", "Invalid revokedReleases");

  let prevKeyId: string | null = null;
  const revokedKeys: RevokedKeyEntry[] = input.revokedKeys.map((item) => {
    requireUpdate(isRecord(item) && isSha256Hex(item.keyId), "CANONICAL_JSON", "Invalid revoked keyId");
    requireUpdate(prevKeyId === null || prevKeyId < item.keyId, "CANONICAL_JSON", "revokedKeys must be strictly sorted and unique");
    prevKeyId = item.keyId;
    parseUtcTimestamp(item.revokedAt);
    requireUpdate(typeof item.reason === "string" && SAFE_REASON_PATTERN.test(item.reason), "CANONICAL_JSON", "Invalid key revocation reason");
    return { keyId: item.keyId, revokedAt: item.revokedAt, reason: item.reason };
  });

  let prevSel: string | null = null;
  const revokedReleases: RevokedReleaseEntry[] = input.revokedReleases.map((item) => {
    const normalized = canonicalizeRevokedRelease(item);
    const id = releaseSelectorId(normalized);
    requireUpdate(prevSel === null || prevSel < id, "CANONICAL_JSON", "revokedReleases must be strictly sorted and unique");
    prevSel = id;
    return normalized;
  });

  return {
    schema: 1,
    kind: REVOCATION_KIND,
    repository: FORK_REPOSITORY,
    publisher: FORK_PUBLISHER,
    product: FORK_PRODUCT,
    channel: input.channel,
    sequence: input.sequence,
    issuedAt: input.issuedAt,
    expiresAt: input.expiresAt,
    revokedKeys,
    revokedReleases,
  };
}

export function parseRevocationList(rawBytes: Uint8Array): RevocationList {
  const raw = decodeCanonicalJson(rawBytes, MAX_REVOCATION_BYTES);
  requireUpdate(isRecord(raw), "CANONICAL_JSON", "Invalid revocation JSON");
  requireUpdate(raw.schema === 1 && raw.kind === REVOCATION_KIND, "CANONICAL_JSON", "Invalid revocation kind or schema");
  const canonical = buildRevocationList({
    repository: String(raw.repository ?? ""),
    publisher: String(raw.publisher ?? ""),
    product: String(raw.product ?? ""),
    channel: String(raw.channel ?? ""),
    sequence: Number(raw.sequence),
    issuedAt: String(raw.issuedAt ?? ""),
    expiresAt: String(raw.expiresAt ?? ""),
    revokedKeys: raw.revokedKeys as RevokedKeyEntry[],
    revokedReleases: raw.revokedReleases as RevokedReleaseEntry[],
  });
  return assertExactCanonicalBytes(rawBytes, canonical);
}

export function parsePersistedRevocationState(rawBytes: Uint8Array): PersistedRevocationState {
  const raw = decodeCanonicalJson(rawBytes, MAX_STATE_BYTES);
  requireUpdate(
    isRecord(raw) && raw.schema === 1 && typeof raw.revocationJson === "string" && typeof raw.signatureJson === "string",
    "CANONICAL_JSON",
    "Invalid persisted revocation-state.json",
  );
  parseRevocationList(Buffer.from(raw.revocationJson));
  parseDetachedSignature(Buffer.from(raw.signatureJson), REVOCATION_DOMAIN);
  const canonical: PersistedRevocationState = {
    schema: 1,
    revocationJson: raw.revocationJson,
    signatureJson: raw.signatureJson,
  };
  return assertExactCanonicalBytes(rawBytes, canonical);
}

export function matchesRevokedRelease(
  rule: RevokedReleaseEntry,
  target: { forkBuild: number; appVersion: string; manifestSha256: string; packageSha256: string },
): boolean {
  if (rule.forkBuild !== undefined && rule.forkBuild !== target.forkBuild) return false;
  if (rule.appVersion !== undefined && rule.appVersion !== target.appVersion) return false;
  if (rule.manifestSha256 !== undefined && rule.manifestSha256 !== target.manifestSha256) return false;
  if (rule.packageSha256 !== undefined && rule.packageSha256 !== target.packageSha256) return false;
  return true;
}

const NSIS_MARKERS = [
  Buffer.from("NullsoftInst", "ascii"),
  Buffer.from("Nullsoft.NSIS.exehead", "ascii"),
  Buffer.from("Inno Setup Setup Data", "ascii"),
];

export function assertNoInstallerMarkers(chunk: Uint8Array, label: string): void {
  const buf = Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength);
  for (const marker of NSIS_MARKERS) {
    if (buf.indexOf(marker) >= 0) {
      throw new UpdateRefusal("INSTALLER_REJECTED", `Upstream installer signature detected in ${label}`);
    }
  }
}

export interface ParsedPeHeader {
  machine: number;
  isDll: boolean;
  subsystem: number;
  rsrcRawOffset: number;
  rsrcRawLength: number;
}

export function parsePeX64Header(headerBytes: Uint8Array, label: string): ParsedPeHeader {
  const buf = Buffer.from(headerBytes.buffer, headerBytes.byteOffset, headerBytes.byteLength);
  assertNoInstallerMarkers(buf, label);
  requireUpdate(buf.length >= 256 && buf.readUInt16LE(0) === 0x5a4d, "PE_INVALID", `Missing MZ header in ${label}`);
  const pe = buf.readUInt32LE(60);
  requireUpdate(pe >= 64 && pe + 264 <= buf.length && buf.readUInt32LE(pe) === 0x00004550, "PE_INVALID", `Invalid PE signature in ${label}`);
  const machine = buf.readUInt16LE(pe + 4);
  requireUpdate(machine === 0x8664, "PLATFORM_MISMATCH", `Windows x64 PE machine (0x8664) required in ${label}`);
  const numSections = buf.readUInt16LE(pe + 6);
  const optSize = buf.readUInt16LE(pe + 20);
  const characteristics = buf.readUInt16LE(pe + 22);
  const opt = pe + 24;
  requireUpdate(
    optSize >= 144 && opt + optSize + numSections * 40 <= buf.length && buf.readUInt16LE(opt) === 0x020b,
    "PLATFORM_MISMATCH",
    `PE32+ x64 optional header required in ${label}`,
  );
  const subsystem = buf.readUInt16LE(opt + 68);
  const numRva = buf.readUInt32LE(opt + 108);
  const rsrcRva = numRva >= 3 ? buf.readUInt32LE(opt + 112 + 16) : 0;
  const rsrcSize = numRva >= 3 ? buf.readUInt32LE(opt + 112 + 20) : 0;

  let rsrcRawOffset = 0;
  let rsrcRawLength = 0;
  if (rsrcRva > 0 && rsrcSize > 0) {
    const secBase = opt + optSize;
    for (let i = 0; i < numSections; i++) {
      const s = secBase + i * 40;
      const va = buf.readUInt32LE(s + 12);
      const rawSize = buf.readUInt32LE(s + 16);
      const rawPtr = buf.readUInt32LE(s + 20);
      if (rsrcRva >= va && rsrcRva < va + rawSize) {
        rsrcRawOffset = rawPtr + (rsrcRva - va);
        rsrcRawLength = Math.min(rsrcSize, rawSize - (rsrcRva - va));
        break;
      }
    }
  }
  return {
    machine,
    isDll: (characteristics & 0x2000) !== 0,
    subsystem,
    rsrcRawOffset,
    rsrcRawLength,
  };
}

export function extractProductVersionFromRsrc(rsrcBytes: Uint8Array): string | null {
  const rsrc = Buffer.from(rsrcBytes.buffer, rsrcBytes.byteOffset, rsrcBytes.byteLength);
  const key = Buffer.from("ProductVersion\0", "utf16le");
  const idx = rsrc.indexOf(key);
  if (idx < 0) return null;
  let p = idx + key.length;
  while (p + 1 < rsrc.length && rsrc.readUInt16LE(p) === 0) p += 2;
  for (let q = p; q + 1 < rsrc.length; q += 2) {
    if (rsrc.readUInt16LE(q) === 0) {
      const value = rsrc.subarray(p, q).toString("utf16le").trim();
      return value || null;
    }
  }
  return null;
}

export function inspectPeFileOnDisk(
  filePath: string,
  requirement: NativePeRequirement,
  expectedAppVersion?: string,
): { productVersion: string | null } {
  const fd = openSync(filePath, "r");
  try {
    const headerBuf = Buffer.alloc(4096);
    const readLen = readSync(fd, headerBuf, 0, headerBuf.length, 0);
    const parsed = parsePeX64Header(headerBuf.subarray(0, readLen), filePath);
    requireUpdate(parsed.isDll === requirement.isDll, "PE_INVALID", `Unexpected PE DLL/EXE type for ${filePath}`);
    if (requirement.subsystem !== undefined) {
      requireUpdate(parsed.subsystem === requirement.subsystem, "PE_INVALID", `Unexpected PE subsystem for ${filePath}`);
    }
    let productVersion: string | null = null;
    if (parsed.rsrcRawOffset > 0 && parsed.rsrcRawLength > 0 && parsed.rsrcRawLength <= 2 * 1024 * 1024) {
      const rsrcBuf = Buffer.alloc(parsed.rsrcRawLength);
      const got = readSync(fd, rsrcBuf, 0, rsrcBuf.length, parsed.rsrcRawOffset);
      if (got === rsrcBuf.length) {
        productVersion = extractProductVersionFromRsrc(rsrcBuf);
      }
    }
    if (requirement.matchAppVersion) {
      requireUpdate(productVersion !== null, "PE_INVALID", `Missing PE ProductVersion in ${filePath}`);
      parseSemVer(productVersion);
      if (expectedAppVersion !== undefined) {
        requireUpdate(
          productVersion === expectedAppVersion,
          "VERSION_INVALID",
          `PE ProductVersion ${productVersion} does not match manifest appVersion ${expectedAppVersion}`,
        );
      }
    }
    return { productVersion };
  } finally {
    closeSync(fd);
  }
}
