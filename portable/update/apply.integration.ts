/** Windows only. Build from offline inputs with fresh in-memory Ed25519 keys.
 * Touch only the new dist and a disposable copy under ignored target. */
import { expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { generateKeyPairSync, randomUUID } from "node:crypto";
import { closeSync, cpSync, existsSync, openSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { ProfileStore } from "../../store.ts";
import { buildForkReleaseIdentity, FORK_PRODUCT, FORK_PUBLISHER, FORK_REPOSITORY, parseForkReleaseIdentity } from "./contract.ts";
import { createCanonicalRevocationFile, deriveEd25519KeyIdentity, packManagedRelease, signPinnedArtifact } from "./release.ts";
import { markBootstrap } from "./test-fixtures.ts";
import { discard, treeHash } from "./tree.ts";
import { block, floorHash, record } from "./recover.ts";
import { windowsHostFs as fs } from "./windows.ts";

test("offline stable managed EXE: floor, migration, launch recovery and confirmed archive", () => {
  const repo = resolve(import.meta.dir, "../..");
  const target = join(repo, "target");
  mkdirSync(target, { recursive: true });
  const dir = mkdtempSync(join(target, "apply-"));
  const root = join(dir, "Копия");
  const env = { ...process.env, APPDATA: join(dir, "roaming"), LOCALAPPDATA: join(dir, "local"),
    TEMP: join(dir, "temp"), TMP: join(dir, "temp"), TMPDIR: join(dir, "temp") };
  for (const path of [env.APPDATA, env.LOCALAPPDATA, env.TEMP]) mkdirSync(path);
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
  const buildEnv: NodeJS.ProcessEnv = { ...env };
  delete buildEnv.ALIASMODE_FORK_CHANNEL;
  delete buildEnv.ALIASMODE_MIN_REVOCATION_SEQUENCE;
  delete buildEnv.ALIASMODE_FORK_BUILD;
  const built = Bun.spawnSync([process.execPath, "scripts/build-portable.ts", "--managed", "--debug", "--offline",
    "--output-name", name, "--update-trust-file", trust], { cwd: repo, env: buildEnv, stdout: "inherit", stderr: "inherit" });
  expect(built.exitCode).toBe(0);
  cpSync(join(repo, "dist", name), root, { recursive: true, errorOnExist: true });
  function run(exe: string, args: string[], expected = 0) {
    const proc = Bun.spawnSync([join(root, exe), ...args], { cwd: root, env, stdin: "ignore", stdout: "pipe", stderr: "pipe" });
    console.log(exe, args[0], proc.pid, proc.exitCode, proc.stderr.toString().slice(0, 140));
    expect(proc.exitCode).toBe(expected);
    return (expected ? proc.stderr : proc.stdout).toString();
  }
  const update = (args: string[], expected = 0) => JSON.parse(run("AliasModeUpdate.exe", args, expected));
  const active = () => JSON.parse(readFileSync(join(root, "current.json"), "utf8")).pair.slice(5) as string;
  const old = active();
  const pair = join(root, "sets", old);
  const identity = join(pair, "app", "fork-release.json");
  const original = readFileSync(identity);
  const first = parseForkReleaseIdentity(original);
  expect(update(["status"])).toMatchObject({ channel, installed: { forkBuild: 1 }, trustedKeyIds: [keyId] });
  const bundle = join(dir, "bundle");
  const next = { ...first, forkBuild: 2 };
  writeFileSync(identity, JSON.stringify(buildForkReleaseIdentity(next)));
  markBootstrap(identity);
  const packed = packManagedRelease({ ...next, sourceManagedRoot: root, outputDir: bundle, compression: "raw" });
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
  const apply = ["apply", "--bundle-dir", bundle];
  writeFileSync(packed.manifestPath, "{");
  two();
  expect(update(check, 1).code).toBe("SIGNATURE_INVALID");
  expect(update(["status"]).minRevocationSequence).toBe(2);
  one();
  expect(update(apply, 1).code).toBe("REVOCATION_ROLLBACK");
  three();
  expect(update(apply, 1).code).toBe("SIGNATURE_INVALID");
  writeFileSync(packed.manifestPath, manifest);
  two();
  expect(update(check, 1).code).toBe("REVOCATION_ROLLBACK");
  three();
  expect(update(check).candidate.forkBuild).toBe(2);
  const data = join(pair, "data");
  const db = join(data, "profiles.sqlite");
  new ProfileStore(db).close();
  const seed = new Database(db);
  seed.exec("INSERT INTO profiles(id, fingerprint_seed) VALUES('synthetic',1); ALTER TABLE profiles DROP COLUMN pending_cookies_json");
  seed.close();
  mkdirSync(join(data, "profiles", "synthetic"), { recursive: true });
  writeFileSync(join(data, "profiles", "synthetic", "тест.txt"), "synthetic");
  writeFileSync(join(data, "local-api-key.json"), "synthetic-never-print");
  const digest = treeHash(pair);
  const held = openSync(join(root, "session.lock"), "r");
  try {
    expect(update(apply, 1).code).toBe("FILE_BUSY");
    expect(active()).toBe(old);
    expect(existsSync(join(root, block))).toBe(false);
  } finally { closeSync(held); }
  const applied = update(apply);
  expect(applied.active).toBe(active());
  expect(active()).not.toBe(old);
  const live = join(root, "sets", active(), "data");
  expect(readFileSync(join(live, "profiles", "synthetic", "тест.txt"), "utf8")).toBe("synthetic");
  expect(readFileSync(join(live, "local-api-key.json"), "utf8")).toBe("synthetic-never-print");
  const migrated = new Database(join(live, "profiles.sqlite"), { readonly: true });
  expect(migrated.query("SELECT pending_cookies_json FROM profiles WHERE id='synthetic'").values()).toEqual([["[]"]]);
  migrated.close();
  expect(update(["status"])).toMatchObject({ undoPresent: true, installed: { forkBuild: 2 } });
  expect(treeHash(join(root, "undo-" + old))).toBe(digest);
  expect(update(["rollback"], 1).code).toBe("INVALID_ARGUMENTS");
  writeFileSync(join(live, "after.txt"), "new work");
  const archiveDigest = treeHash(join(root, "sets", active()));
  const rolled = update(["rollback", "--confirm"]);
  expect(readFileSync(join(root, rolled.archive, "data", "after.txt"), "utf8")).toBe("new work");
  expect(treeHash(join(root, "sets", active()))).toBe(digest);
  // Recreate a crash after all committed rollback cleanup except the final unblock.
  record(root, { schema: 1, kind: "rollback", phase: "committed", old: applied.active,
    next: rolled.active, previous: { active: applied.active, key: old, digest },
    floor: floorHash(root), source: archiveDigest, destination: digest });
  expect(update(["status"]).phase).toBe("committed");
  run("aliasmode-mcp.exe", ["version"]);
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
      run(exe, [...args], 1);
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
  expect(readdirSync(env.APPDATA)).toEqual([]);
  expect(readdirSync(env.LOCALAPPDATA)).toEqual([]);
  discard(dir);
}, 900_000);
