import { createHash, randomUUID } from "node:crypto";
import { closeSync, fsyncSync, mkdirSync, openSync, writeSync } from "node:fs";
import { join } from "node:path";
import {
  MAX_METADATA_BYTES, MAX_REVOCATION_BYTES, MAX_SIGNATURE_BYTES, requireUpdate, UpdateRefusal,
} from "./contract.ts";
import { decisionDigest } from "./transaction.ts";
import type { ValidatedTrustConfig } from "./trust.ts";
import { advanceRevocationFloor, checkMetadata, inspectInstalledManagedRoot, type VerifyUpdateOptions } from "./verify.ts";
import type { HostFs } from "./windows.ts";

// Only the release authority can select a channel. No URLs from the manifest, environment or IPC.
const BASE = "https://l0pac.github.io/AliasModePortable/updates/v1/";
const MAX_PACKAGE = 2 * 1024 ** 3;
type Transport = (url: string, init: BunFetchRequestInit) => Promise<Response>;
type Progress = (downloaded: number, total: number) => void;

async function receive(get: Transport, url: string, file: string, limit: number,
  expected?: string, progress?: Progress) {
  const fd = openSync(file, "wx");
  const controller = new AbortController();
  const abort = () => controller.abort();
  const deadline = setTimeout(abort, expected ? 30 * 60_000 : 25_000);
  let idle = setTimeout(abort, 20_000);
  try {
    const response = await get(url, {
      method: "GET", redirect: "manual", decompress: false, signal: controller.signal,
      headers: { "Accept-Encoding": "identity", "Cache-Control": "no-cache" },
    });
    const length = response.headers.get("content-length");
    const encoding = response.headers.get("content-encoding");
    requireUpdate(response.status === 200 && !response.redirected && response.url === url &&
      response.body && (!encoding || encoding === "identity") && !response.headers.has("content-range") &&
      (length === null || (/^[1-9][0-9]*$/.test(length) && Number(length) <= limit &&
        (!expected || Number(length) === limit))), "FEED_RESPONSE", "Invalid feed response");
    const hash = createHash("sha256");
    let bytes = 0;
    let last = -1;
    const reader = response.body.getReader();
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value.byteLength) continue;
      clearTimeout(idle);
      idle = setTimeout(abort, 20_000);
      bytes += value.byteLength;
      requireUpdate(bytes <= limit, "FEED_RESPONSE", "Feed size exceeded");
      hash.update(value);
      for (let offset = 0; offset < value.length;) {
        const n = writeSync(fd, value, offset, Math.min(1024 * 1024, value.length - offset));
        if (!n) throw new Error("Short write");
        offset += n;
      }
      const percent = Math.floor(bytes * 100 / limit);
      if (expected && percent > last) progress?.(bytes, limit);
      last = percent;
    }
    requireUpdate(!controller.signal.aborted && bytes > 0 && (!expected || bytes === limit) &&
      (length === null || bytes === Number(length)), "FEED_RESPONSE", "Incomplete feed response");
    requireUpdate(!expected || hash.digest("hex") === expected, "PACKAGE_HASH_MISMATCH", "Bad package digest");
    fsyncSync(fd);
  } catch (error) {
    if (error instanceof UpdateRefusal) throw error;
    if ((error as NodeJS.ErrnoException)?.code === "ENOSPC")
      throw new UpdateRefusal("INSUFFICIENT_SPACE", "Download needs space");
    throw new UpdateRefusal("FEED_UNAVAILABLE", "Cannot receive feed");
  } finally {
    clearTimeout(deadline);
    clearTimeout(idle);
    controller.abort();
    closeSync(fd);
  }
}

export type FeedBundle = VerifyUpdateOptions & { trust: ValidatedTrustConfig; expectedDigest: string };
export type FeedRequest = {
  rootPath: string;
  trust: ValidatedTrustConfig;
  host: HostFs;
  nowMs?: number;
  get: Transport;
  install?: { digest: string; progress: Progress; apply: (bundle: FeedBundle) => void };
};

/** Caller owns the download lease. All files are disposable, including on refusal. */
export async function receiveFeed(request: FeedRequest) {
  const { trust, host, get, install, nowMs } = request;
  const rootPath = host.physicalPath(request.rootPath, true);
  host.withGateLock(rootPath, () => inspectInstalledManagedRoot(rootPath, trust, host));
  const base = BASE + trust.channel + "/";
  const dir = join(rootPath, "feed-" + randomUUID());
  mkdirSync(dir);
  try {
    host.physicalPath(dir, true);
    async function metadata(name: string, limit: number) {
      const file = join(dir, name);
      await receive(get, base + name, file, limit);
      return file;
    }
    const rev = {
      host, trust, rootPath, nowMs,
      revocationPath: await metadata("revocations.json", MAX_REVOCATION_BYTES),
      revocationSigPath: await metadata("revocations.json.sig", MAX_SIGNATURE_BYTES),
    };
    advanceRevocationFloor(rev);
    const options = {
      ...rev,
      manifestPath: await metadata("manifest.json", MAX_METADATA_BYTES),
      manifestSigPath: await metadata("manifest.json.sig", MAX_SIGNATURE_BYTES),
    };
    const report = checkMetadata(options);
    if (!report) {
      requireUpdate(!install, "PINNED_HASH_MISMATCH", "Offer changed");
      return { state: "current" };
    }
    const { appVersion, forkBuild, package: pkg } = report.manifest;
    requireUpdate(pkg.size <= MAX_PACKAGE, "FEED_RESPONSE", "Package exceeds download limit");
    const digest = decisionDigest(report);
    if (!install) return { state: "offer", version: appVersion, build: forkBuild,
      size: pkg.size, sha256: pkg.sha256, digest };
    requireUpdate(install.digest === digest, "PINNED_HASH_MISMATCH", "Offer changed");
    requireUpdate(host.availableBytes(rootPath) >= pkg.size + 256 * 1024 ** 2,
      "INSUFFICIENT_SPACE", "Download needs space");
    await receive(get, base + pkg.fileName, join(dir, pkg.fileName), pkg.size, pkg.sha256, install.progress);
    // apply reopens and verifies all bytes, including archive contents and executable identities.
    install.apply({ ...options, expectedDigest: digest });
    return { state: "installed" };
  } finally {
    host.removeStagingTree(dir);
  }
}
