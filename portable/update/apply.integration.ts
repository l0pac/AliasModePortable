/** Windows only. Build from offline inputs with fresh in-memory Ed25519 keys.
 * Touch only the new dist and a disposable copy under ignored target. */
import { expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { generateKeyPairSync, randomUUID } from "node:crypto";
import { closeSync, cpSync, existsSync, openSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { receiveFeed, type FeedRequest } from "./feed.ts";
import { apply as applyFeed } from "./transaction.ts";
import { withFeedLease } from "./windows.ts";
import { parseAndValidateTrustConfig } from "./trust.ts";
import { originFile } from "./origin.ts";
import { ProfileStore } from "../../store.ts";
import { buildForkReleaseIdentity, FORK_PRODUCT, FORK_PUBLISHER, FORK_REPOSITORY, parseForkReleaseIdentity } from "./contract.ts";
import { createCanonicalRevocationFile, deriveEd25519KeyIdentity, packManagedRelease, signPinnedArtifact } from "./release.ts";
import { markBootstrap } from "./test-fixtures.ts";
import { discard, treeHash } from "./tree.ts";
import { block, floorHash, record } from "./recover.ts";
import { attributes, setAttributes, windowsHostFs as fs } from "./windows.ts";

test("offline stable managed EXE: floor, migration, launch recovery and confirmed archive", async () => {
  const repo = resolve(import.meta.dir, "../..");
  const target = join(repo, "target");
  mkdirSync(target, { recursive: true });
  const dir = mkdtempSync(join(target, "apply-"));
  const root = join(dir, "Копия");
  const env = { ...process.env, APPDATA: join(dir, "process-roaming"), LOCALAPPDATA: join(dir, "process-local"),
    TEMP: join(dir, "process-temp"), TMP: join(dir, "process-tmp"), TMPDIR: join(dir, "process-tmpdir") };
  const buildEnv: NodeJS.ProcessEnv = { ...process.env, APPDATA: join(dir, "build-roaming"),
    LOCALAPPDATA: join(dir, "build-local"), TEMP: join(dir, "build-temp"),
    TMP: join(dir, "build-tmp"), TMPDIR: join(dir, "build-tmpdir") };
  for (const path of [env.APPDATA, env.LOCALAPPDATA, env.TEMP, env.TMP, env.TMPDIR,
    buildEnv.APPDATA, buildEnv.LOCALAPPDATA, buildEnv.TEMP, buildEnv.TMP, buildEnv.TMPDIR]) mkdirSync(path!);
  function expectProcessDirsEmpty(phase: string) {
    for (const [name, path] of [["APPDATA", env.APPDATA], ["LOCALAPPDATA", env.LOCALAPPDATA]] as const) {
      const entries = readdirSync(path);
      console.log("Process environment phase", phase, name, JSON.stringify(entries));
      expect(entries).toEqual([]);
    }
  }
  expectProcessDirsEmpty("before-build");
  const channel = "stable";
  const { privateKey } = generateKeyPairSync("ed25519");
  const { keyId, spkiBase64 } = deriveEd25519KeyIdentity(privateKey);
  const trust = join(dir, "trust.json");
  writeFileSync(trust, JSON.stringify({
    schema: 1, repository: FORK_REPOSITORY, publisher: FORK_PUBLISHER, product: FORK_PRODUCT,
    channel, minRevocationSequence: 1, keys: [{ keyId, spkiBase64, roles: ["release", "revocation"] }],
  }));
  const name = "tx-" + randomUUID().slice(0, 8);
  console.log("Building", name, dir);
  delete buildEnv.ALIASMODE_FORK_CHANNEL;
  delete buildEnv.ALIASMODE_MIN_REVOCATION_SEQUENCE;
  delete buildEnv.ALIASMODE_FORK_BUILD;
  const built = Bun.spawnSync([process.execPath, "scripts/build-portable.ts", "--managed", "--debug", "--offline",
    "--output-name", name, "--update-trust-file", trust], { cwd: repo, env: buildEnv, stdout: "inherit", stderr: "inherit" });
  expectProcessDirsEmpty("after-build");
  expect(built.exitCode).toBe(0);
  cpSync(join(repo, "dist", name), root, { recursive: true, errorOnExist: true });
  function run(exe: string, args: string[], expected = 0) {
    const phase = `${exe} ${args[0] ?? ""}`;
    expectProcessDirsEmpty(`before-${phase}`);
    const proc = Bun.spawnSync([join(root, exe), ...args], { cwd: root, env, stdin: "ignore", stdout: "pipe", stderr: "pipe" });
    console.log(exe, args[0], proc.pid, proc.exitCode, proc.stderr.toString().slice(0, 140));
    expectProcessDirsEmpty(`after-${phase}`);
    expect(proc.exitCode).toBe(expected);
    return (expected ? proc.stderr : proc.stdout).toString();
  }
  const update = (args: string[], expected = 0) => JSON.parse(run("AliasModeUpdate.exe", args, expected));
  const active = () => JSON.parse(readFileSync(join(root, "current.json"), "utf8")).pair.slice(5) as string;
  const identity = join(root, "sets", active(), "app", "fork-release.json");
  const original = readFileSync(identity);
  const first = parseForkReleaseIdentity(original);
  expect(update(["status"])).toMatchObject({ channel, installed: { forkBuild: 1 }, trustedKeyIds: [keyId] });
  for (const name of ["update.block.tmp", "undo.json.tmp", "revocation-state.json.tmp", "update-result.json.tmp"]) {
    writeFileSync(join(root, name), "{");
    expect(update(["status"]).recoveryRequired).toBe(true);
    expect(update(["recover"]).result).toBe("idle");
    expect(existsSync(join(root, name))).toBe(false);
  }
  fs.withGateLock(root, () => {
    for (const cmd of ["status", "recover"]) expect(update([cmd], 1).code).toBe("FILE_BUSY");
  });
  const bundle = join(dir, "bundle");
  const next = { ...first, forkBuild: 2 };
  writeFileSync(identity, JSON.stringify(buildForkReleaseIdentity(next)));
  markBootstrap(identity);
  const packed = packManagedRelease({ ...next, sourceManagedRoot: root, outputDir: bundle, compression: "raw" });
  const third = { ...first, forkBuild: 3 };
  writeFileSync(identity, JSON.stringify(buildForkReleaseIdentity(third)));
  markBootstrap(identity);
  const bundle3 = join(dir, "bundle3");
  const packed3 = packManagedRelease({ ...third, sourceManagedRoot: root, outputDir: bundle3, compression: "raw" });
  signPinnedArtifact({ kind: "manifest", artifactPath: packed3.manifestPath, expectedSha256: packed3.manifestSha256,
    privateKey, outputSigPath: packed3.manifestPath + ".sig" });
  writeFileSync(identity, original);
  markBootstrap(identity);
  signPinnedArtifact({ kind: "manifest", artifactPath: packed.manifestPath, expectedSha256: packed.manifestSha256,
    privateKey, outputSigPath: packed.manifestPath + ".sig" });
  const rev = join(bundle, "revocations.json");
  const now = Date.now();
  const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
  function list(sequence: number) {
    const path = join(dir, sequence + ".json");
    const list = createCanonicalRevocationFile({ outputPath: path, sequence, channel,
      issuedAt: iso(now - 60000), expiresAt: iso(now + 86400000),
      revokedReleases: sequence > 1 ? Array.from({ length: 3700 }, (_, i) =>
        ({ forkBuild: i + 10, reason: "x", revokedAt: iso(now - 60000) })) : [] });
    signPinnedArtifact({ kind: "revocation", artifactPath: path, expectedSha256: list.revocationSha256,
      privateKey, outputSigPath: path + ".sig" });
    return () => { cpSync(path, rev); cpSync(path + ".sig", rev + ".sig"); };
  }
  const one = list(1), two = list(2), three = list(3);
  const manifest = readFileSync(packed.manifestPath);
  const check = ["check", "--bundle-dir", bundle];
  const firstApply = ["apply", "--bundle-dir", bundle];
  writeFileSync(packed.manifestPath, "{");
  two();
  expect(update(check, 1).code).toBe("SIGNATURE_INVALID");
  expect(update(["status"]).minRevocationSequence).toBe(2);
  one();
  expect(update(firstApply, 1).code).toBe("REVOCATION_ROLLBACK");
  three();
  expect(update(firstApply, 1).code).toBe("SIGNATURE_INVALID");
  writeFileSync(packed.manifestPath, manifest);
  two();
  expect(update(check, 1).code).toBe("REVOCATION_ROLLBACK");
  three();
  const decision = update(check);
  expect(decision.candidate.forkBuild).toBe(2);
  expect(update([...firstApply, "--expected-digest", "0".repeat(64)], 1).code).toBe("PINNED_HASH_MISMATCH");
  update([...firstApply, "--expected-digest", decision.digest]);
  const empty = active();
  const beforeImport = join(root, "sets", empty);
  expect(readdirSync(join(beforeImport, "data"))).toEqual([]);
  const proof = readFileSync(join(beforeImport, originFile));
  expect(JSON.parse(proof.toString())).toMatchObject({
    signerKeyId: keyId, manifestSha256: packed.manifestSha256, packageSha256: packed.packageSha256,
  });
  const source = join(dir, "synthetic-source");
  mkdirSync(join(source, "profiles", "synthetic"), { recursive: true });
  writeFileSync(join(source, "config.json"), JSON.stringify({ version: 1, mode: "local" }));
  const db = join(source, "profiles.sqlite");
  new ProfileStore(db).close();
  const seed = new Database(db);
  seed.exec("INSERT INTO profiles(id, fingerprint_seed) VALUES('synthetic',1)");
  seed.close();
  const command = ["portable-import", "--from", source, "--version", first.appVersion];
  expect(JSON.parse(run("aliasmode-cli.exe", command)).imported).toBe(1);
  const old = active();
  expect(old).not.toBe(empty);
  const pair = join(root, "sets", old);
  const app = join(pair, "app"), data = join(pair, "data");
  expect(readFileSync(join(pair, originFile))).toEqual(proof);
  expect(update(["rollback", "--confirm"], 1).code).toBe("NO_UNDO");
  expect(active()).toBe(old);
  const imported = new Database(join(data, "profiles.sqlite"));
  imported.exec("ALTER TABLE profiles DROP COLUMN pending_cookies_json");
  imported.close();
  for (const suffix of ["", ".sig"]) cpSync(rev + suffix, join(bundle3, "revocations.json" + suffix));
  const apply = ["apply", "--bundle-dir", bundle3];
  const relative = join("profiles", "synthetic", "тест".repeat(28), "файл".repeat(25));
  const deep = join(data, relative);
  mkdirSync(join(deep, ".."), { recursive: true });
  writeFileSync(deep, "readonly");
  setAttributes(deep, attributes(deep) | 1);
  expect(deep.length).toBeGreaterThan(260);
  writeFileSync(join(data, "profiles", "synthetic", "тест.txt"), "synthetic");
  writeFileSync(join(data, "local-api-key.json"), "synthetic-never-print");
  const digest = treeHash(pair);
  const held = openSync(join(root, "session.lock"), "r");
  try {
    expect(update(apply, 1).code).toBe("FILE_BUSY");
    expect(active()).toBe(old);
    expect(existsSync(join(root, block))).toBe(false);
  } finally { closeSync(held); }
  // Run the same signed metadata-only and explicit download paths on the real
  // binaries. Only the transport and GUI shutdown acknowledgement are simulated.
  const input: FeedRequest = {
    rootPath: root, host: fs, trust: parseAndValidateTrustConfig(readFileSync(trust, "utf8")),
    get: async (url, init) => {
      const file = url.split("/").pop()!;
      expect(url).toBe("https://l0pac.github.io/AliasModePortable/updates/v1/stable/" + file);
      expect(init.redirect).toBe("manual");
      if (file.endsWith(".amupkg")) expect(input.install).toBeDefined();
      return Object.defineProperty(new Response(readFileSync(join(bundle3, file))), "url", { value: url });
    },
  };
  const offer = await withFeedLease(root, () => receiveFeed(input));
  expect(offer.sha256).toBe(packed3.packageSha256);
  let progress = 0;
  input.install = {
    digest: offer.digest!,
    progress: bytes => { progress = bytes; },
    apply: options => {
      applyFeed(options, path => {
        expect(path).toBe(app);
        expect(existsSync(join(root, block))).toBe(true);
        run("AliasModePortable.exe", ["--background", "--portable-update-probe"], 1);
      });
    },
  };
  await withFeedLease(root, () => receiveFeed(input));
  expect(progress).toBe(offer.size!);
  expect(JSON.parse(readFileSync(join(root, "update-result.json"), "utf8")).result).toBe("committed");
  const applied = { active: active() };
  expect(active()).not.toBe(old);
  const live = join(root, "sets", active(), "data");
  expect(readFileSync(join(live, "profiles", "synthetic", "тест.txt"), "utf8")).toBe("synthetic");
  expect(readFileSync(join(live, "local-api-key.json"), "utf8")).toBe("synthetic-never-print");
  expect(attributes(join(live, relative)) & 1).toBe(1);
  const migrated = new Database(join(live, "profiles.sqlite"), { readonly: true });
  expect(migrated.query("SELECT pending_cookies_json FROM profiles WHERE id='synthetic'").values()).toEqual([["[]"]]);
  migrated.close();
  expect(update(["status"])).toMatchObject({ undoPresent: true, installed: { forkBuild: 3 } });
  expect(treeHash(join(root, "undo-" + old))).toBe(digest);
  expect(update(["rollback"], 1).code).toBe("INVALID_ARGUMENTS");
  writeFileSync(join(live, "after.txt"), "new work");
  const archiveDigest = treeHash(join(root, "sets", active()));
  const fourth = createCanonicalRevocationFile({ outputPath: join(dir, "4.json"), channel, sequence: 4,
    issuedAt: iso(now - 60000), expiresAt: iso(now + 86400000),
    revokedReleases: [...JSON.parse(readFileSync(rev, "utf8")).revokedReleases,
      { packageSha256: packed3.packageSha256, reason: "x", revokedAt: iso(now - 60000) }] });
  const signature = signPinnedArtifact({ kind: "revocation", artifactPath: fourth.revocationPath,
    expectedSha256: fourth.revocationSha256, privateKey, outputSigPath: fourth.revocationPath + ".sig" });
  update(["check-revocations", "--revocations", fourth.revocationPath, "--revocations-sig", signature.sigPath]);
  const rolled = update(["rollback", "--confirm"]);
  expect(readFileSync(join(root, rolled.archive, "data", "after.txt"), "utf8")).toBe("new work");
  expect(treeHash(join(root, "sets", active()))).toBe(digest);
  expect(readFileSync(join(root, "sets", active(), originFile))).toEqual(proof);
  expect(update(["status"])).toMatchObject({ undoPresent: false, installed: { forkBuild: 2 } });
  // Recreate a crash after all committed rollback cleanup except the final unblock.
  record(root, { schema: 1, kind: "rollback", phase: "committed", old: applied.active,
    next: rolled.active, previous: { active: applied.active, key: old, digest },
    floor: floorHash(root), source: archiveDigest, destination: digest });
  expect(update(["status"]).phase).toBe("committed");
  const scratch = join(root, "update-work");
  const readonlyDir = join(scratch, "readonly-directory");
  mkdirSync(readonlyDir, { recursive: true });
  writeFileSync(join(readonlyDir, "synthetic.txt"), "dispose");
  setAttributes(readonlyDir, attributes(readonlyDir) | 1);
  setAttributes(scratch, attributes(scratch) | 1);
  run("aliasmode-mcp.exe", ["version"]);
  expect(existsSync(scratch)).toBe(false);
  expect(update(["recover"]).result).toBe("idle");
  expect(readFileSync(join(root, rolled.archive, "data", "after.txt"), "utf8")).toBe("new work");
  expect(update(["rollback", "--confirm"], 1).code).toBe("NO_UNDO");
  for (const [exe, args, code] of [
    ["aliasmode-cli.exe", ["list"], 0], ["aliasmode-mcp.exe", ["version"], 0],
    ["AliasModePortable.exe", ["--background", "--portable-update-probe"], 42],
  ] as const) {
    const pending = { schema: 1, kind: "apply", phase: "drain", old: active(), next: "b".repeat(32),
      previous: null, floor: floorHash(root), source: null, destination: null } as const;
    fs.withGateLock(root, () => {
      record(root, pending);
      const denied = run(exe, [...args], 1);
      if (exe !== "AliasModePortable.exe") expect(denied).toContain("FILE_BUSY");
    });
    expect(existsSync(join(root, block))).toBe(true);
    run(exe, [...args], code);
    expect(existsSync(join(root, block))).toBe(false);
  }
  record(root, { schema: 1, kind: "apply", phase: "copy", old: active(), next: "b".repeat(32),
    previous: null, floor: floorHash(root), source: treeHash(join(root, "sets", active())), destination: null });
  mkdirSync(join(root, "undo-" + active()));
  expect(run("aliasmode-cli.exe", ["list"])).toContain("synthetic");
  expect(existsSync(join(root, block))).toBe(false);
  expect(existsSync(join(root, "undo-" + active()))).toBe(false);
  expectProcessDirsEmpty("after-all-launches");
  discard(dir);
  discard(join(repo, "dist", name));
}, 1800_000);
