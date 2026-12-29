import { afterEach, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildForkReleaseIdentity, FORK_RELEASE_FILE } from "./contract.ts";
import { receiveFeed, type FeedBundle, type FeedRequest } from "./feed.ts";
import { createCanonicalRevocationFile, packManagedRelease, signPinnedArtifact } from "./release.ts";
import {
  buildSyntheticCleanManagedRoot, createEphemeralTrust, markBootstrap,
  TEST_CHANNEL, TEST_EXPIRES_ISO, TEST_GIT_SHA, TEST_ISSUED_ISO, TEST_NOW_ISO, TEST_NOW_MS,
} from "./test-fixtures.ts";
import { inspectInstalledManagedRoot, verifyUpdatePackage } from "./verify.ts";
import { createPortableTestHostFs } from "./windows.ts";
import { decisionDigest } from "./transaction.ts";

const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function fixture() {
  const dir = mkdtempSync(join(tmpdir(), "feed-test-"));
  dirs.push(dir);
  const host = createPortableTestHostFs();
  const keys = createEphemeralTrust();
  const src = buildSyntheticCleanManagedRoot(join(dir, "src"));
  const client = buildSyntheticCleanManagedRoot(join(dir, "client"));
  const identity = { channel: TEST_CHANNEL, appVersion: "0.1.0-beta.81", forkBuild: 2,
    gitRevision: TEST_GIT_SHA, publishedAt: TEST_NOW_ISO, minRevocationSequence: 1 };
  const setBuild = (forkBuild: number) => {
    const file = join(client.appDir, FORK_RELEASE_FILE);
    writeFileSync(file, JSON.stringify(buildForkReleaseIdentity({ ...identity, forkBuild })));
    markBootstrap(file);
  };
  setBuild(1);
  const outputDir = join(dir, "bundle");
  const packed = packManagedRelease({ ...identity, sourceManagedRoot: src.root, outputDir, host,
    expectedFirefoxSha256: src.firefoxSha });
  signPinnedArtifact({ kind: "manifest", artifactPath: packed.manifestPath, host,
    expectedSha256: packed.manifestSha256, privateKey: keys.releaseKey.pair.privateKey,
    outputSigPath: join(outputDir, "manifest.json.sig") });
  const rev = createCanonicalRevocationFile({ outputPath: join(outputDir, "revocations.json"), host,
    channel: TEST_CHANNEL, sequence: 3, issuedAt: TEST_ISSUED_ISO, expiresAt: TEST_EXPIRES_ISO });
  signPinnedArtifact({ kind: "revocation", artifactPath: rev.revocationPath, host,
    expectedSha256: rev.revocationSha256, privateKey: keys.revocationKey.pair.privateKey,
    outputSigPath: rev.revocationPath + ".sig" });
  const files = new Map(readdirSync(outputDir).map(name => [name, readFileSync(join(outputDir, name))]));
  const calls: string[] = [];
  const input: FeedRequest = {
    host, trust: keys.trust, rootPath: client.root, nowMs: TEST_NOW_MS,
    async get(url, init) {
      expect(init.redirect).toBe("manual");
      expect(init.signal).toBeInstanceOf(AbortSignal);
      const name = url.split("/").pop()!;
      expect(url).toBe("https://l0pac.github.io/AliasModePortable/updates/v1/" + TEST_CHANNEL + "/" + name);
      calls.push(name);
      return Object.defineProperty(new Response(files.get(name)!), "url", { value: url });
    },
  };
  return { input, calls, files, setBuild, pkg: packed.manifest.package };
}

test("only metadata before approval, recheck pinned offer and verify exact saved bytes", async () => {
  const { input, calls, pkg, setBuild } = fixture();
  const offer = await receiveFeed(input);
  const metadata = ["revocations.json", "revocations.json.sig", "manifest.json", "manifest.json.sig"];
  expect(calls).toEqual(metadata);
  expect(offer.sha256).toBe(pkg.sha256);
  let applied = false;
  const install = { digest: offer.digest!, progress: () => {}, apply(bundle: FeedBundle) {
    expect(decisionDigest(verifyUpdatePackage(bundle))).toBe(offer.digest!);
    applied = true;
  } };
  await receiveFeed({ ...input, install });
  expect(applied).toBe(true);
  expect(calls).toEqual([...metadata, ...metadata, pkg.fileName]);
  expect(readdirSync(input.rootPath).some(name => name.startsWith("feed-"))).toBe(false);
  setBuild(2);
  expect(await receiveFeed(input)).toEqual({ state: "current" });
  setBuild(3);
  await expect(receiveFeed(input)).rejects.toMatchObject({ code: "VERSION_DOWNGRADE" });
});

test("manifest outage persists the signed floor; bad revocation prevents manifest request", async () => {
  const { input, calls, files } = fixture();
  await expect(receiveFeed({ ...input, get: (url, init) => {
    if (url.endsWith("/manifest.json")) throw new Error("offline");
    return input.get(url, init);
  } })).rejects.toMatchObject({ code: "FEED_UNAVAILABLE" });
  expect(inspectInstalledManagedRoot(input.rootPath, input.trust, input.host).revocationFloor.minSequence).toBe(3);
  files.set("revocations.json.sig", Buffer.from("invalid"));
  await expect(receiveFeed(input)).rejects.toThrow();
  expect(calls).toEqual(["revocations.json", "revocations.json.sig", "revocations.json", "revocations.json.sig"]);
});

test("reject redirects, oversized and truncated responses, changed decisions and corrupt packages", async () => {
  const { input, calls, files, pkg } = fixture();
  for (const response of [
    new Response(null, { status: 302, headers: { Location: "https://example.invalid/" } }),
    new Response("short", { headers: { "Content-Length": "50" } }),
    new Response(new Uint8Array(256 * 1024 + 1)),
  ]) await expect(receiveFeed({ ...input, get: async url => Object.defineProperty(response, "url", { value: url }) })).rejects.toMatchObject({ code: "FEED_RESPONSE" });
  await expect(receiveFeed({ ...input, get: async () =>
    Object.defineProperty(new Response("data"), "url", { value: "https://example.invalid/" })
  })).rejects.toMatchObject({ code: "FEED_RESPONSE" });
  const offer = await receiveFeed(input);
  let applied = false;
  const install = { digest: "0".repeat(64), progress: () => {}, apply: () => { applied = true; } };
  await expect(receiveFeed({ ...input, install })).rejects.toMatchObject({ code: "PINNED_HASH_MISMATCH" });
  expect(calls).not.toContain(pkg.fileName);
  install.digest = offer.digest!;
  files.set(pkg.fileName, Buffer.alloc(pkg.size));
  await expect(receiveFeed({ ...input, install })).rejects.toMatchObject({ code: "PACKAGE_HASH_MISMATCH" });
  files.set(pkg.fileName, Buffer.alloc(pkg.size + 1));
  await expect(receiveFeed({ ...input, install })).rejects.toMatchObject({ code: "FEED_RESPONSE" });
  expect(applied).toBe(false);
  expect(readdirSync(input.rootPath).some(name => name.startsWith("feed-"))).toBe(false);
});

test("a stalled in-memory transport is aborted and leaves neither a download nor a floor", async () => {
  const { input } = fixture();
  let aborted = false;
  const get: FeedRequest["get"] = (_url, init) => new Promise((_resolve, reject) => {
    init.signal!.addEventListener("abort", () => {
      aborted = true;
      reject(new Error("timeout"));
    }, { once: true });
  });
  await expect(receiveFeed({ ...input, get })).rejects.toMatchObject({ code: "FEED_UNAVAILABLE" });
  expect(aborted).toBe(true);
  expect(readdirSync(input.rootPath).some(file => file.startsWith("feed-") || file === "revocation-state.json")).toBe(false);
}, 30_000);
