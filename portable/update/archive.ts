/**
 * Reproducible, bounded-memory streaming container (.amupkg v1) for verified
 * portable application trees. Never loads 700 MB archives or large binaries
 * into memory: reads, hashes, compresses, decompresses, inspects PE headers,
 * and extracts in 1 MiB chunks with explicit maxOutputLength bomb protection.
 */
import { createHash } from "node:crypto";
import { closeSync, fsyncSync, openSync, readSync, statSync, unlinkSync, writeSync } from "node:fs";
import { inflateRawSync } from "node:zlib";
import {
  assertNoInstallerMarkers,
  extractProductVersionFromRsrc,
  FORK_RELEASE_FILE,
  isSha256Hex,
  PACKAGE_CHUNK_SIZE,
  PACKAGE_MAGIC,
  parsePeX64Header,
  REQUIRED_NATIVE_BINARIES,
  requireUpdate,
  UpdateRefusal,
  validateRelativeAppPath,
  type NativePeRequirement,
  type PackageCompression,
  type UpdateFileEntry,
} from "./contract.ts";

const HEADER_SIZE = 32;
const MAX_INDEX_BYTES = 16 * 1024 * 1024;
const MAX_COMPRESSED_CHUNK_SLACK = 65536;

export interface ArchiveIndexEntry {
  path: string;
  size: number;
  sha256: string;
  offset: number;
  storedSize: number;
}

export interface PackSourceEntry {
  path: string;
  diskPath?: string;
  inlineBytes?: Uint8Array;
}

export interface WrittenArchiveResult {
  size: number;
  sha256: string;
  totalUnpackedBytes: number;
  files: UpdateFileEntry[];
}

function rejectForeignBinarySignature(prefix: Buffer): void {
  if (prefix.length >= 2 && prefix[0] === 0x4d && prefix[1] === 0x5a) {
    throw new UpdateRefusal("INSTALLER_REJECTED", "Windows executable/NSIS installer rejected as update package");
  }
  if (
    prefix.length >= 4 &&
    ((prefix[0] === 0x50 && prefix[1] === 0x4b && (prefix[2] === 0x03 || prefix[2] === 0x05)) ||
      (prefix[0] === 0xd0 && prefix[1] === 0xcf && prefix[2] === 0x11 && prefix[3] === 0xe0) ||
      (prefix[0] === 0x43 && prefix[1] === 0x72 && prefix[2] === 0x32 && prefix[3] === 0x34) ||
      (prefix[0] === 0x37 && prefix[1] === 0x7a && prefix[2] === 0xbc && prefix[3] === 0xaf))
  ) {
    throw new UpdateRefusal("INSTALLER_REJECTED", "MSI, ZIP, CRX, or 7z installer archive rejected as update package");
  }
  if (prefix.length >= 2 && prefix[0] === 0x1f && prefix[1] === 0x8b) {
    throw new UpdateRefusal("INSTALLER_REJECTED", "Gzip archive rejected as update package");
  }
}

function readExact(fd: number, target: Buffer, offset: number, length: number, position: number, outerHash: ReturnType<typeof createHash>): void {
  let done = 0;
  while (done < length) {
    const got = readSync(fd, target, offset + done, length - done, position + done);
    requireUpdate(got > 0, "PACKAGE_CORRUPT", "Unexpected EOF while reading update package");
    done += got;
  }
  outerHash.update(target.subarray(offset, offset + length));
}

function writeExact(fd: number, bytes: Uint8Array): void {
  let offset = 0;
  while (offset < bytes.byteLength) {
    const written = writeSync(fd, bytes, offset, bytes.byteLength - offset);
    requireUpdate(written > 0, "PACKAGE_CORRUPT", "Short write while creating archive");
    offset += written;
  }
}

class StreamingBinaryInspector {
  private readonly path: string;
  private readonly checkExecutableMarkers: boolean;
  private readonly nativeReq: NativePeRequirement | undefined;
  private readonly expectedAppVersion: string;
  private readonly collectExactBytes: boolean;
  private readonly headerSample = Buffer.alloc(4096);
  private headerCollected = 0;
  private tailOverlap: Buffer = Buffer.alloc(0);
  private rsrcStart = 0;
  private rsrcEnd = 0;
  private rsrcBuffer: Buffer | null = null;
  private exactChunks: Buffer[] = [];
  private streamOffset = 0;

  constructor(path: string, expectedSize: number, expectedAppVersion: string) {
    this.path = path;
    this.expectedAppVersion = expectedAppVersion;
    this.nativeReq = REQUIRED_NATIVE_BINARIES.get(path);
    const lower = path.toLowerCase();
    this.checkExecutableMarkers =
      this.nativeReq !== undefined || lower.endsWith(".exe") || lower.endsWith(".dll") || lower.endsWith(".node");
    this.collectExactBytes = path === FORK_RELEASE_FILE && expectedSize <= 8192;
  }

  feed(chunk: Uint8Array): void {
    const buf = Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength);
    if (this.collectExactBytes) {
      this.exactChunks.push(Buffer.from(buf));
    }
    if (this.checkExecutableMarkers) {
      if (this.tailOverlap.length > 0) {
        const combined = Buffer.concat([this.tailOverlap, buf.subarray(0, Math.min(64, buf.length))]);
        assertNoInstallerMarkers(combined, this.path);
      }
      assertNoInstallerMarkers(buf, this.path);
      this.tailOverlap = Buffer.from(buf.subarray(Math.max(0, buf.length - 32)));
    }
    if (this.nativeReq && this.headerCollected < this.headerSample.length) {
      const take = Math.min(this.headerSample.length - this.headerCollected, buf.length);
      buf.copy(this.headerSample, this.headerCollected, 0, take);
      this.headerCollected += take;
      if (this.rsrcBuffer === null && (this.headerCollected === this.headerSample.length || this.streamOffset + buf.length >= 512)) {
        // Parse as soon as we have the full 4 KiB header (or full small file)
        if (this.headerCollected >= 512) {
          const parsed = parsePeX64Header(this.headerSample.subarray(0, this.headerCollected), this.path);
          requireUpdate(parsed.isDll === this.nativeReq.isDll, "PE_INVALID", `Unexpected PE image kind in ${this.path}`);
          if (this.nativeReq.subsystem !== undefined) {
            requireUpdate(parsed.subsystem === this.nativeReq.subsystem, "PE_INVALID", `Unexpected PE subsystem in ${this.path}`);
          }
          if (this.nativeReq.matchAppVersion) {
            requireUpdate(
              parsed.rsrcRawOffset > 0 && parsed.rsrcRawLength > 0 && parsed.rsrcRawLength <= 2 * 1024 * 1024,
              "PE_INVALID",
              `Missing or invalid PE version resource in ${this.path}`,
            );
            this.rsrcStart = parsed.rsrcRawOffset;
            this.rsrcEnd = parsed.rsrcRawOffset + parsed.rsrcRawLength;
            this.rsrcBuffer = Buffer.alloc(parsed.rsrcRawLength);
          }
        }
      }
    }
    if (this.rsrcBuffer !== null) {
      const chunkStart = this.streamOffset;
      const chunkEnd = chunkStart + buf.length;
      const overlapStart = Math.max(chunkStart, this.rsrcStart);
      const overlapEnd = Math.min(chunkEnd, this.rsrcEnd);
      if (overlapStart < overlapEnd) {
        buf.copy(this.rsrcBuffer, overlapStart - this.rsrcStart, overlapStart - chunkStart, overlapEnd - chunkStart);
      }
    }
    this.streamOffset += buf.length;
  }

  finish(): Buffer | null {
    if (this.nativeReq) {
      requireUpdate(this.headerCollected >= 512, "PE_INVALID", `Truncated PE binary ${this.path}`);
      const parsed = parsePeX64Header(this.headerSample.subarray(0, this.headerCollected), this.path);
      requireUpdate(parsed.isDll === this.nativeReq.isDll, "PE_INVALID", `Unexpected PE image kind in ${this.path}`);
      if (this.nativeReq.subsystem !== undefined) {
        requireUpdate(parsed.subsystem === this.nativeReq.subsystem, "PE_INVALID", `Unexpected PE subsystem in ${this.path}`);
      }
      if (this.nativeReq.matchAppVersion) {
        requireUpdate(this.rsrcBuffer !== null && this.streamOffset >= this.rsrcEnd, "PE_INVALID", `Incomplete .rsrc in ${this.path}`);
        const version = extractProductVersionFromRsrc(this.rsrcBuffer);
        requireUpdate(
          version === this.expectedAppVersion,
          "VERSION_INVALID",
          `Packaged aliasmode.exe ProductVersion (${version ?? "none"}) does not match manifest (${this.expectedAppVersion})`,
        );
      }
    }
    return this.collectExactBytes ? Buffer.concat(this.exactChunks) : null;
  }
}

export function writeDeterministicPackage(
  outputPath: string,
  entries: readonly PackSourceEntry[],
  compression: PackageCompression = "deflate-1m-v1",
): WrittenArchiveResult {
  requireUpdate(entries.length >= 1 && entries.length <= 32768, "PACKAGE_CORRUPT", "Invalid archive entry count");
  const sorted = [...entries].sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  const payloadTempPath = outputPath + ".payload.tmp";
  const readBuf = Buffer.allocUnsafe(PACKAGE_CHUNK_SIZE);
  const frameLenBuf = Buffer.allocUnsafe(4);

  const indexEntries: ArchiveIndexEntry[] = [];
  const manifestFiles: UpdateFileEntry[] = [];
  let payloadOffset = 0;
  let totalUnpackedBytes = 0;

  const payloadFd = openSync(payloadTempPath, "wx");
  try {
    for (let idx = 0; idx < sorted.length; idx++) {
      const item = sorted[idx]!;
      validateRelativeAppPath(item.path);
      if (idx > 0) {
        requireUpdate(sorted[idx - 1]!.path < item.path, "DUPLICATE_WINDOWS_PATH", `Duplicate archive path ${item.path}`);
      }
      const entryHash = createHash("sha256");
      let rawSize = 0;
      let storedSize = 0;

      const emitChunk = (slice: Uint8Array) => {
        entryHash.update(slice);
        rawSize += slice.byteLength;
        if (compression === "raw") {
          writeExact(payloadFd, slice);
          storedSize += slice.byteLength;
        } else {
          const compressed = Bun.deflateSync(
            new Uint8Array(slice.buffer, slice.byteOffset, slice.byteLength) as Uint8Array<ArrayBuffer>,
            { level: 1 },
          );
          requireUpdate(
            compressed.byteLength >= 1 && compressed.byteLength <= slice.byteLength + MAX_COMPRESSED_CHUNK_SLACK,
            "PACKAGE_CORRUPT",
            "Compressed chunk out of bounds",
          );
          frameLenBuf.writeUInt32LE(compressed.byteLength, 0);
          writeExact(payloadFd, frameLenBuf);
          writeExact(payloadFd, compressed);
          storedSize += 4 + compressed.byteLength;
        }
      };

      if (item.inlineBytes !== undefined) {
        for (let off = 0; off < item.inlineBytes.byteLength; off += PACKAGE_CHUNK_SIZE) {
          emitChunk(item.inlineBytes.subarray(off, Math.min(item.inlineBytes.byteLength, off + PACKAGE_CHUNK_SIZE)));
        }
      } else {
        requireUpdate(typeof item.diskPath === "string", "INVALID_ARGUMENTS", `Missing source path for ${item.path}`);
        const before = statSync(item.diskPath);
        requireUpdate(before.isFile(), "UNSAFE_PATH", `Not a regular file: ${item.path}`);
        const inFd = openSync(item.diskPath, "r");
        try {
          let got: number;
          while ((got = readSync(inFd, readBuf, 0, PACKAGE_CHUNK_SIZE, null)) > 0) {
            emitChunk(readBuf.subarray(0, got));
          }
        } finally {
          closeSync(inFd);
        }
        const after = statSync(item.diskPath);
        requireUpdate(
          after.size === before.size && after.mtimeMs === before.mtimeMs && rawSize === before.size,
          "SOURCE_NOT_CLEAN",
          `Source file changed while packing: ${item.path}`,
        );
      }

      const sha256 = entryHash.digest("hex");
      indexEntries.push({
        path: item.path,
        size: rawSize,
        sha256,
        offset: payloadOffset,
        storedSize,
      });
      manifestFiles.push({ path: item.path, size: rawSize, sha256 });
      payloadOffset += storedSize;
      totalUnpackedBytes += rawSize;
    }
    fsyncSync(payloadFd);
  } finally {
    closeSync(payloadFd);
  }

  const indexBytes = Buffer.from(JSON.stringify(indexEntries), "utf8");
  requireUpdate(indexBytes.byteLength <= MAX_INDEX_BYTES, "PACKAGE_CORRUPT", "Archive index exceeds limit");
  const header = Buffer.alloc(HEADER_SIZE);
  header.write(PACKAGE_MAGIC, 0, "ascii");
  header.writeUInt32LE(1, 8);
  header.writeUInt32LE(compression === "raw" ? 0 : 1, 12);
  header.writeUInt32LE(indexEntries.length, 16);
  header.writeUInt32LE(indexBytes.byteLength, 20);
  header.writeBigUInt64LE(BigInt(payloadOffset), 24);

  const packageHash = createHash("sha256");
  const outFd = openSync(outputPath, "wx");
  const payloadReadFd = openSync(payloadTempPath, "r");
  try {
    writeExact(outFd, header);
    packageHash.update(header);
    writeExact(outFd, indexBytes);
    packageHash.update(indexBytes);

    let copied = 0;
    let got: number;
    while ((got = readSync(payloadReadFd, readBuf, 0, readBuf.length, null)) > 0) {
      const slice = readBuf.subarray(0, got);
      writeExact(outFd, slice);
      packageHash.update(slice);
      copied += got;
    }
    requireUpdate(copied === payloadOffset, "PACKAGE_CORRUPT", "Payload length mismatch while assembling package");
    fsyncSync(outFd);
  } finally {
    closeSync(payloadReadFd);
    closeSync(outFd);
    try {
      unlinkSync(payloadTempPath);
    } catch {
      /* ignore if already unlinked */
    }
  }

  const totalSize = HEADER_SIZE + indexBytes.byteLength + payloadOffset;
  return {
    size: totalSize,
    sha256: packageHash.digest("hex"),
    totalUnpackedBytes,
    files: manifestFiles,
  };
}

export interface StreamVerifyPackageOptions {
  packagePath: string;
  expectedPackageSize: number;
  expectedPackageSha256: string;
  expectedCompression: PackageCompression;
  expectedAppVersion: string;
  expectedForkReleaseBytes: Uint8Array;
  expectedFiles: readonly UpdateFileEntry[];
  onEntryStart?: (entry: UpdateFileEntry) => void;
  onEntryChunk?: (entry: UpdateFileEntry, chunk: Uint8Array) => void;
  onEntryEnd?: (entry: UpdateFileEntry) => void;
}

export function streamVerifyPackage(options: StreamVerifyPackageOptions): void {
  const fd = openSync(options.packagePath, "r");
  const outerHash = createHash("sha256");
  try {
    const header = Buffer.alloc(HEADER_SIZE);
    const probeLen = readSync(fd, header, 0, Math.min(HEADER_SIZE, options.expectedPackageSize), 0);
    rejectForeignBinarySignature(header.subarray(0, probeLen));
    requireUpdate(
      options.expectedPackageSize > HEADER_SIZE && probeLen === HEADER_SIZE,
      "PACKAGE_CORRUPT",
      "Truncated .amupkg header",
    );
    outerHash.update(header);

    requireUpdate(header.subarray(0, 8).toString("ascii") === PACKAGE_MAGIC, "PACKAGE_CORRUPT", "Invalid .amupkg magic header");
    const formatVersion = header.readUInt32LE(8);
    requireUpdate(formatVersion === 1, "PACKAGE_CORRUPT", "Unsupported .amupkg format version");
    const compressionCode = header.readUInt32LE(12);
    requireUpdate(
      (options.expectedCompression === "raw" && compressionCode === 0) ||
        (options.expectedCompression === "deflate-1m-v1" && compressionCode === 1),
      "PACKAGE_CORRUPT",
      "Package compression mode does not match signed manifest",
    );
    const entryCount = header.readUInt32LE(16);
    const indexLength = header.readUInt32LE(20);
    const payloadLengthBig = header.readBigUInt64LE(24);
    requireUpdate(
      entryCount === options.expectedFiles.length &&
        indexLength >= 2 &&
        indexLength <= MAX_INDEX_BYTES &&
        payloadLengthBig <= BigInt(Number.MAX_SAFE_INTEGER),
      "PACKAGE_CORRUPT",
      "Invalid .amupkg header counts",
    );
    const payloadLength = Number(payloadLengthBig);
    requireUpdate(
      HEADER_SIZE + indexLength + payloadLength === options.expectedPackageSize,
      "PACKAGE_CORRUPT",
      "Package frame lengths do not match declared package size",
    );

    const indexBuf = Buffer.alloc(indexLength);
    readExact(fd, indexBuf, 0, indexLength, HEADER_SIZE, outerHash);
    let parsedIndex: unknown;
    try {
      parsedIndex = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(indexBuf));
    } catch {
      throw new UpdateRefusal("PACKAGE_CORRUPT", "Malformed .amupkg JSON index");
    }
    requireUpdate(Array.isArray(parsedIndex) && parsedIndex.length === options.expectedFiles.length, "PACKAGE_CORRUPT", "Index count mismatch");

    const normalizedIndex: ArchiveIndexEntry[] = [];
    let runningOffset = 0;
    for (let i = 0; i < parsedIndex.length; i++) {
      const raw = parsedIndex[i] as Record<string, unknown>;
      const expected = options.expectedFiles[i]!;
      requireUpdate(
        typeof raw === "object" &&
          raw !== null &&
          raw.path === expected.path &&
          raw.size === expected.size &&
          isSha256Hex(raw.sha256) &&
          raw.sha256 === expected.sha256 &&
          raw.offset === runningOffset &&
          typeof raw.storedSize === "number" &&
          Number.isSafeInteger(raw.storedSize) &&
          raw.storedSize >= 0,
        "PACKAGE_CORRUPT",
        `Package index entry mismatch at #${i}`,
      );
      if (expected.size === 0) {
        requireUpdate(raw.storedSize === 0, "PACKAGE_CORRUPT", `Non-empty payload for empty file ${expected.path}`);
      } else if (compressionCode === 0) {
        requireUpdate(raw.storedSize === expected.size, "PACKAGE_CORRUPT", `Raw storedSize mismatch for ${expected.path}`);
      }
      normalizedIndex.push({
        path: expected.path,
        size: expected.size,
        sha256: expected.sha256,
        offset: runningOffset,
        storedSize: raw.storedSize,
      });
      runningOffset += raw.storedSize;
    }
    requireUpdate(runningOffset === payloadLength, "PACKAGE_CORRUPT", "Index payload sum mismatch");
    requireUpdate(
      Buffer.compare(indexBuf, Buffer.from(JSON.stringify(normalizedIndex), "utf8")) === 0,
      "PACKAGE_CORRUPT",
      "Non-canonical .amupkg index bytes",
    );

    const ioBuf = Buffer.allocUnsafe(PACKAGE_CHUNK_SIZE + MAX_COMPRESSED_CHUNK_SLACK + 4);
    const payloadStart = HEADER_SIZE + indexLength;
    let cursor = payloadStart;
    let sawForkRelease = false;

    for (let i = 0; i < normalizedIndex.length; i++) {
      const idxEntry = normalizedIndex[i]!;
      const fileEntry = options.expectedFiles[i]!;
      requireUpdate(cursor === payloadStart + idxEntry.offset, "PACKAGE_CORRUPT", "Discontiguous payload cursor");

      const fileHash = createHash("sha256");
      const inspector = new StreamingBinaryInspector(fileEntry.path, fileEntry.size, options.expectedAppVersion);
      let remainingRaw = fileEntry.size;
      let consumedStored = 0;

      options.onEntryStart?.(fileEntry);
      while (remainingRaw > 0) {
        const expectedRawChunk = Math.min(PACKAGE_CHUNK_SIZE, remainingRaw);
        if (compressionCode === 0) {
          requireUpdate(consumedStored + expectedRawChunk <= idxEntry.storedSize, "PACKAGE_CORRUPT", "Raw entry overrun");
          readExact(fd, ioBuf, 0, expectedRawChunk, cursor, outerHash);
          cursor += expectedRawChunk;
          consumedStored += expectedRawChunk;
          const slice = ioBuf.subarray(0, expectedRawChunk);
          fileHash.update(slice);
          inspector.feed(slice);
          options.onEntryChunk?.(fileEntry, slice);
        } else {
          requireUpdate(consumedStored + 4 <= idxEntry.storedSize, "PACKAGE_CORRUPT", "Truncated chunk header");
          readExact(fd, ioBuf, 0, 4, cursor, outerHash);
          cursor += 4;
          consumedStored += 4;
          const compLen = ioBuf.readUInt32LE(0);
          requireUpdate(
            compLen >= 1 &&
              compLen <= expectedRawChunk + MAX_COMPRESSED_CHUNK_SLACK &&
              consumedStored + compLen <= idxEntry.storedSize,
            "PACKAGE_CORRUPT",
            `Invalid compressed chunk size for ${fileEntry.path}`,
          );
          readExact(fd, ioBuf, 0, compLen, cursor, outerHash);
          cursor += compLen;
          consumedStored += compLen;
          let inflated: Buffer;
          try {
            inflated = inflateRawSync(ioBuf.subarray(0, compLen), { maxOutputLength: expectedRawChunk });
          } catch {
            throw new UpdateRefusal("PACKAGE_CORRUPT", `Decompression failed or exceeded chunk bound in ${fileEntry.path}`);
          }
          requireUpdate(inflated.byteLength === expectedRawChunk, "PACKAGE_CORRUPT", `Chunk inflated length mismatch in ${fileEntry.path}`);
          fileHash.update(inflated);
          inspector.feed(inflated);
          options.onEntryChunk?.(fileEntry, inflated);
        }
        remainingRaw -= expectedRawChunk;
      }

      requireUpdate(consumedStored === idxEntry.storedSize, "PACKAGE_CORRUPT", `Trailing bytes in entry ${fileEntry.path}`);
      const actualFileSha = fileHash.digest("hex");
      requireUpdate(actualFileSha === fileEntry.sha256, "FILE_HASH_MISMATCH", `File SHA-256 mismatch for ${fileEntry.path}`);
      const collected = inspector.finish();
      if (fileEntry.path === FORK_RELEASE_FILE) {
        requireUpdate(
          collected !== null && Buffer.compare(collected, Buffer.from(options.expectedForkReleaseBytes)) === 0,
          "PACKAGE_CORRUPT",
          "Packaged fork-release.json content mismatch",
        );
        sawForkRelease = true;
      }
      options.onEntryEnd?.(fileEntry);
    }

    requireUpdate(sawForkRelease, "MISSING_REQUIRED_APP_FILE", "Missing fork-release.json in package payload");
    requireUpdate(cursor === options.expectedPackageSize, "PACKAGE_CORRUPT", "Unread trailing bytes in package");
    const extraProbe = Buffer.alloc(1);
    requireUpdate(readSync(fd, extraProbe, 0, 1, cursor) === 0, "PACKAGE_CORRUPT", "Package grew during verification");
    const actualPackageSha = outerHash.digest("hex");
    requireUpdate(actualPackageSha === options.expectedPackageSha256, "PACKAGE_HASH_MISMATCH", "Package SHA-256 mismatch");
  } finally {
    closeSync(fd);
  }
}
