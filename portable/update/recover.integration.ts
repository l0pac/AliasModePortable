/** Windows fault matrix. Construct the exact bytes left by process death;
 * no crash switches or alternative trust inputs in the shipping EXE. */
import { afterEach, expect, test } from "bun:test";
import {
  closeSync, copyFileSync, linkSync, mkdirSync, mkdtempSync, openSync, readFileSync, rmdirSync, symlinkSync, unlinkSync, writeFileSync,
} from "node:fs";
import { join, resolve } from "node:path";
import { checkCandidate } from "../candidate.ts";
import { ALIASMODE_VERSION } from "../../version.ts";
import { journal, pointer, pendingWrites, launchContext } from "../managed-contract.ts";
import { importSchemaDescriptor, importSchemaFile } from "../import-schema.ts";
import { managedImport, recoverImport } from "./import-transaction.ts";
import { ProfileStore } from "../../store.ts";
import { marker } from "../layout.ts";
import managedMarker from "../managed-marker.json";
import { decode, encode, type Operation, type Phase } from "./operation.ts";
import { block, cancelDrain, floorHash, launchers, paths, readUndo, reconcile, record, recover } from "./recover.ts";
import { copyTree, discard, inventory, treeHash } from "./tree.ts";
import { assertNoNtfsAlternateStreams, attributes, probeUnused, setAttributes, windowsHostFs as fs, withStoppedRoot, withFeedLease, runProbe } from "./windows.ts";
import { buildForkReleaseIdentity, FORK_RELEASE_FILE, UpdateRefusal } from "./contract.ts";
import { originFile, packageOrigin, readOrigin } from "./origin.ts";
import { apply, checkUndo, decisionDigest, rollback } from "./transaction.ts";
import {
  TEST_CHANNEL, TEST_EXPIRES_ISO, TEST_GIT_SHA, TEST_ISSUED_ISO, TEST_NOW_ISO, TEST_NOW_MS,
  buildSyntheticCleanManagedRoot, createEphemeralTrust, markBootstrap,
} from "./test-fixtures.ts";
import { createCanonicalRevocationFile, packManagedRelease, signPinnedArtifact } from "./release.ts";
import { advanceRevocationFloor, inspectInstalledManagedRoot, verifyUpdatePackageAndAdvanceRevocationFloor } from "./verify.ts";

const roots: string[] = [];
afterEach(() => { for (const dir of roots.splice(0)) discard(dir); });
const old = "a".repeat(32), next = "b".repeat(32);
function fixture(phase: Phase) {
  const parent = resolve(import.meta.dir, "../../target");
  mkdirSync(parent, { recursive: true });
  const root = mkdtempSync(join(parent, "fault-"));
  roots.push(root);
  const write = (name: string, value: string) => writeFileSync(join(root, name), value);
  const read = (name: string) => readFileSync(join(root, name), "utf8");
  write(marker, JSON.stringify(managedMarker));
  for (const name of ["gate.lock", "access.lock", "session.lock", ...launchers]) write(name, "");
  write("revocation-state.json", "pinned");
  write("journal.json", journal(old));
  write("current.json", pointer(phase === "switch" || phase === "committed" ? next : old));
  const tx: Operation = { schema: 1, kind: "apply", phase, old, next, previous: null, floor: floorHash(root),
    source: null, destination: null };
  const p = paths(root, tx);
  function pair(path: string, version: string) {
    mkdirSync(join(path, "app"), { recursive: true });
    mkdirSync(join(path, "data"));
    writeFileSync(join(path, "app", "version"), version);
    writeFileSync(join(path, "data", "db"), version);
  }
  pair(p.active, "old");
  if (phase !== "drain") {
    tx.source = treeHash(p.active);
    mkdirSync(p.scratch);
    if (phase === "copy" || phase === "abort") mkdirSync(p.backup);
    else copyTree(p.active, p.backup);
    if (phase === "switch" || phase === "committed") {
      pair(p.candidate, "new");
      tx.destination = treeHash(p.candidate);
    }
  }
  record(root, tx);
  const run = () => fs.withGateLock(root, () => withStoppedRoot(root, () => reconcile(root)));
  return { root, p, tx, write, read, run };
}

for (const phase of ["drain", "copy", "prepare", "switch", "abort", "committed"] as const) {
  test("interruption at " + phase, () => {
    const { root, tx, p, write, read, run } = fixture(phase);
    write("update.block.tmp", "{");
    if (phase === "drain") fs.withGateLock(root, () => cancelDrain(root));
    else {
      write("current.json.tmp", "{");
      write("journal.json.tmp", "{");
      if (phase === "committed") unlinkSync(join(p.active, "data", "db"));
      expect(run()).toBe(phase === "committed" ? "committed" : "restored");
    }
    const key = phase === "committed" ? next : old;
    expect(read("current.json")).toBe(pointer(key));
    expect(read("journal.json")).toBe(journal(key));
    expect(fs.exists(join(root, block))).toBe(false);
    expect(fs.exists(p.scratch)).toBe(false);
    if (key === old) expect(fs.exists(p.backup)).toBe(false);
    else expect(readUndo(root)?.digest).toBe(tx.source!);
  });
}

test("busy inactive tree, metadata or access refuses before pointer change, then retries", () => {
  const { root, p, read, run } = fixture("switch");
  for (const path of [join(p.backup, "data", "db"), join(root, "current.json"), join(root, "access.lock")]) {
    const fd = openSync(path, "r+");
    try {
      expect(run).toThrow();
      expect(read("current.json")).toBe(pointer(next));
      expect(fs.exists(p.candidate)).toBe(true);
    } finally { closeSync(fd); }
  }
  expect(run()).toBe("restored");
});

test("gate refuses immediately without touching the pending operation", () => {
  const { root, read, run } = fixture("switch");
  const original = read(block);
  fs.withGateLock(root, () => {
    expect(run).toThrow(expect.objectContaining({ code: "FILE_BUSY" }));
    expect(read(block)).toBe(original);
  });
  expect(run()).toBe("restored");
});

test("Win32 inspection reports vanished children and parents as ENOENT, never accepts ADS", () => {
  const { root } = fixture("drain");
  const child = join(root, "transient");
  writeFileSync(child, "temp");
  expect(attributes(child)).toBeGreaterThan(0);
  unlinkSync(child);
  for (const path of [child, join(child, "missing")]) {
    const missing = expect.objectContaining({ code: "ENOENT" });
    expect(() => attributes(path)).toThrow(missing);
    for (const dir of [true, false]) {
      expect(() => assertNoNtfsAlternateStreams(path, dir)).toThrow(missing);
      expect(() => probeUnused(path, dir)).toThrow(missing);
    }
  }
  mkdirSync(child);
  writeFileSync(child + ":hidden", "ADS");
  try {
    expect(() => fs.plain(child, true)).toThrow(expect.objectContaining({ code: "ADS_DETECTED" }));
  } finally { unlinkSync(child + ":hidden"); }
});

test("read-only NTFS copies, deep Cyrillic names and busy disposable files", () => {
  const { root, p, run } = fixture("copy");
  const deep = join(p.scratch, "длинный".repeat(18), "путь".repeat(36));
  mkdirSync(deep, { recursive: true });
  const file = join(deep, "файл.txt");
  expect(file.length).toBeGreaterThan(260);
  writeFileSync(file, "synthetic");
  setAttributes(file, attributes(file) | 1 | 2);
  const flags = attributes(file);
  const copy = join(p.backup, "data");
  copyTree(p.scratch, copy);
  expect(attributes(join(copy, deep.slice(p.scratch.length), "файл.txt"))).toBe(flags);
  expect(attributes(file)).toBe(flags);
  const held = openSync(file, "r");
  try {
    expect(run).toThrow(expect.objectContaining({ code: "FILE_BUSY" }));
    expect(attributes(file)).toBe(flags);
  } finally { closeSync(held); }
  expect(run()).toBe("restored");
  expect(fs.exists(join(root, block))).toBe(false);
});

test("CopyFileW attribute normalization preserves normal, hidden and source attributes", () => {
  const { p } = fixture("copy");
  const source = p.scratch;
  const target = join(p.backup, "attribute-copy");
  const cases = [
    ["normal.bin", 0x80],
    ["hidden-no-archive.bin", 0x02],
    ["system-hidden-no-archive.bin", 0x06],
    ["readonly-hidden-no-archive.bin", 0x03],
  ] as const;
  for (const [name, flags] of cases) {
    const from = join(source, name);
    writeFileSync(from, "synthetic attributes");
    setAttributes(from, flags);
  }
  copyTree(source, target);
  for (const [name, flags] of cases) {
    const from = join(source, name);
    const to = join(target, name);
    expect(attributes(from)).toBe(flags);
    expect(attributes(to)).toBe(flags);
    unlinkSync(to);
  }
});

test("junction, hardlink and ADS in partial scratch never authorize cleanup", () => {
  const { root, p, read, run } = fixture("switch");
  const file = join(p.scratch, "unsafe");
  symlinkSync(p.active, file, "junction");
  try { expect(run).toThrow(); } finally { rmdirSync(file); }
  linkSync(join(p.active, "data", "db"), file);
  try { expect(run).toThrow(); } finally { unlinkSync(file); }
  writeFileSync(file, "");
  writeFileSync(file + ":stream", "synthetic");
  try { expect(run).toThrow(); } finally { unlinkSync(file); }
  expect(read("current.json")).toBe(pointer(next));
  expect(run()).toBe("restored");
  expect(fs.exists(join(root, block))).toBe(false);
});

test("corrupt, missing or ambiguous authorities cannot be repaired by guessing", () => {
  const { root, p, write, read, run } = fixture("committed");
  for (const name of [block, marker, "current.json", "journal.json", "revocation-state.json"]) {
    const bytes = read(name);
    unlinkSync(join(root, name));
    expect(run).toThrow();
    write(name, bytes + " ");
    expect(run).toThrow();
    write(name, bytes);
  }
  writeFileSync(join(p.candidate, "data", "db"), "corrupt");
  expect(run).toThrow();
  expect(read("current.json")).toBe(pointer(next));
  expect(fs.exists(p.backup)).toBe(true);
  expect(fs.exists(p.active)).toBe(true);
});

test("strict operation schema even under a recomputed checksum", () => {
  const { tx } = fixture("switch");
  for (const change of [{ kind: "rollback" }, { old: next }, { next: "../escape" }, { phase: "unknown" },
    { extra: true }, { destination: null }, { previous: { active: old, key: next, digest: tx.source } }]) {
    expect(() => decode(Buffer.from(encode({ ...tx, ...change } as Operation)))).toThrow();
  }
});

test("committed rollback keeps a separate verified archive through repeated cleanup", () => {
  const { root, p, tx, write, read, run } = fixture("committed");
  const key = "c".repeat(32);
  const undo = { active: old, key, digest: treeHash(p.candidate) };
  copyTree(p.candidate, join(root, "undo-" + key));
  fs.publishDirectory(p.backup, join(root, "archive-" + old));
  write("undo.json", encode(undo));
  record(root, { ...tx, previous: undo, kind: "rollback" });
  write("journal.json", journal(next));
  unlinkSync(join(root, "undo.json"));
  unlinkSync(join(root, "undo-" + key, "data", "db"));
  expect(run()).toBe("committed");
  expect(read("current.json")).toBe(pointer(next));
  expect(treeHash(join(root, "archive-" + old))).toBe(tx.source!);
  expect(readUndo(root)).toBeNull();
});

test("incomplete undo or a changed previous set cannot authorize deletion", () => {
  const { root, tx, p, write, run } = fixture("switch");
  const key = "c".repeat(32);
  const previous = { active: old, key, digest: treeHash(p.active) };
  record(root, { ...tx, previous });
  expect(run).toThrow();
  write("undo.json", encode(previous));
  expect(run).toThrow();
  copyTree(p.candidate, join(root, "undo-" + key));
  expect(run).toThrow();
  expect(fs.exists(p.candidate)).toBe(true);
});

test("probe job stops its entire tree before returning, including a child holding files", () => {
  const { root } = fixture("drain");
  copyFileSync(process.execPath, join(root, "sleep.exe"));
  writeFileSync(join(root, "child.js"), `
    const fd = require("node:fs").openSync("held", "w");
    require("node:fs").writeFileSync("ready", String(process.pid));
    Bun.sleepSync(30000);
  `);
  writeFileSync(join(root, "sleep.js"), `
    const child = Bun.spawn([process.execPath, "child.js"], {stdout:"ignore",stderr:"ignore"});
    while (!require("node:fs").existsSync("ready")) Bun.sleepSync(10);
    Bun.sleepSync(30000);
  `);
  expect(() => runProbe(root, "sleep.exe", ["sleep.js"], 0, 2000)).toThrow("timed out");
  expect(fs.exists(join(root, "ready"))).toBe(true);
  inventory(root, true);
  expect(() => runProbe(root, "sleep.exe", ["child.js"], 0, 50)).toThrow("timed out");
  inventory(root, true);
}, 15000);

// Faults are injected from the test process at the real filesystem boundary.
// No mock switches in the compiled updater. Synthetic PE files never execute.
function signedFixture(appVersion = ALIASMODE_VERSION, schema?: string) {
  const parent = resolve(import.meta.dir, "../../target");
  mkdirSync(parent, { recursive: true });
  const dir = mkdtempSync(join(parent, "fault-"));
  roots.push(dir);
  const keys = createEphemeralTrust();
  const client = buildSyntheticCleanManagedRoot(dir, appVersion);
  if (schema) writeFileSync(join(client.appDir, importSchemaFile), schema);
  const root = client.root;
  const descriptor = { channel: TEST_CHANNEL, appVersion, forkBuild: 2,
    gitRevision: TEST_GIT_SHA, publishedAt: TEST_NOW_ISO, minRevocationSequence: 1 };
  const outputDir = join(dir, "bundle");
  const packed = packManagedRelease({ sourceManagedRoot: root, outputDir, ...descriptor,
    expectedFirefoxSha256: client.firefoxSha });
  const sig = signPinnedArtifact({ kind: "manifest", artifactPath: packed.manifestPath,
    expectedSha256: packed.manifestSha256, privateKey: keys.releaseKey.pair.privateKey,
    outputSigPath: packed.manifestPath + ".sig" });
  writeFileSync(join(client.appDir, FORK_RELEASE_FILE),
    JSON.stringify(buildForkReleaseIdentity({ ...descriptor, forkBuild: 1 })));
  markBootstrap(join(client.appDir, FORK_RELEASE_FILE));
  const revocations = (sequence: number, extra: Partial<Parameters<typeof createCanonicalRevocationFile>[0]> = {}) => {
    const rev = createCanonicalRevocationFile({ outputPath: join(dir, sequence + ".json"),
      channel: TEST_CHANNEL, sequence, issuedAt: TEST_ISSUED_ISO, expiresAt: TEST_EXPIRES_ISO, ...extra });
    const detached = signPinnedArtifact({ kind: "revocation", artifactPath: rev.revocationPath,
      expectedSha256: rev.revocationSha256, privateKey: keys.revocationKey.pair.privateKey,
      outputSigPath: rev.revocationPath + ".sig" });
    return { revocationPath: rev.revocationPath, revocationSigPath: detached.sigPath };
  };
  const opts = { rootPath: root, manifestPath: packed.manifestPath, manifestSigPath: sig.sigPath,
    ...revocations(1), trust: keys.trust, nowMs: TEST_NOW_MS };
  return { root, opts, revocations, client, descriptor, keys };
}

test.each(["same", "unknown", "missing"])("signed synthetic successor import schema %s", kind => {
  const version = "1.0.0-test.123";
  const { root, client, opts, descriptor } = signedFixture(version,
    kind === "same" ? importSchemaDescriptor() : kind === "unknown" ? '{"schema":2}' : undefined);
  const report = verifyUpdatePackageAndAdvanceRevocationFloor(opts);
  writeFileSync(join(client.appDir, FORK_RELEASE_FILE), JSON.stringify(buildForkReleaseIdentity(descriptor)));
  writeFileSync(join(client.appDir, "..", originFile), packageOrigin(report));
  writeFileSync(join(root, "AliasModeUpdate.exe"), "helper");
  const from = join(root, "../source");
  mkdirSync(join(from, "profiles"), { recursive: true });
  new ProfileStore(join(from, "profiles.sqlite")).close();
  writeFileSync(join(from, "config.json"), '{"version":1,"mode":"local"}');
  const saved = new Map(["ALIASMODE_PORTABLE_RUN", "ALIASMODE_PORTABLE_APP", "ALIASMODE_PORTABLE_DATA"]
    .map(name => [name, process.env[name]]));
  try {
    for (const name of saved.keys()) delete process.env[name];
    launchContext(inspectInstalledManagedRoot(root, opts.trust), true);
    const run = () => managedImport(root, ["--from", from, "--version", ALIASMODE_VERSION],
      () => ({ records: [], incomplete: false }), opts.trust);
    const before = treeHash(root);
    expect(recoverImport(root, opts.trust)).toBe("idle");
    if (kind === "same") {
      expect(run()).toMatchObject({ imported: 0 });
      const { data } = inspectInstalledManagedRoot(root, opts.trust);
      expect(JSON.parse(readFileSync(join(data, "import-manifest.json"), "utf8")).to).toBe(version);
    } else {
      expect(run).toThrow("Unsupported destination");
      expect(treeHash(root)).toBe(before);
    }
  } finally {
    for (const [name, value] of saved) {
      if (value === undefined) delete process.env[name]; else process.env[name] = value;
    }
  }
});

function savedPackage() {
  const { root, opts, revocations, client, descriptor, keys } = signedFixture();
  const report = verifyUpdatePackageAndAdvanceRevocationFloor(opts);
  const key = "d".repeat(32);
  const dir = join(root, "undo-" + key);
  copyTree(join(root, "sets", client.activeKey), dir);
  writeFileSync(join(dir, "app", FORK_RELEASE_FILE), JSON.stringify(buildForkReleaseIdentity(descriptor)));
  writeFileSync(join(dir, originFile), packageOrigin(report));
  const undo = { active: client.activeKey, key, digest: treeHash(dir) };
  writeFileSync(join(root, "undo.json"), encode(undo));
  const inspect = () => inspectInstalledManagedRoot(root, opts.trust);
  const check = (now = TEST_NOW_MS) => checkUndo(inspect(), undo, opts.trust, now);
  return { root, opts, revocations, client, report, dir, undo, check, inspect, keys };
}

const reason = { reason: "test", revokedAt: TEST_ISSUED_ISO };
for (const selector of ["manifestSha256", "packageSha256", "forkBuild", "keyId"] as const) {
  test("rollback compares verified origin against " + selector + " and ignores unrelated revocations", () => {
    const { check, report, revocations, opts } = savedPackage();
    const other = { ...reason, manifestSha256: "f".repeat(64) };
    const otherPackage = { ...reason, packageSha256: "e".repeat(64) };
    const otherKey = { ...reason, keyId: "c".repeat(64) };
    const unrelated = [other, otherPackage, { ...reason, forkBuild: 9 }];
    advanceRevocationFloor({ ...opts, ...revocations(2, { revokedKeys: [otherKey], revokedReleases: unrelated }) });
    expect(check().forkBuild).toBe(2);
    const target = { forkBuild: 2, manifestSha256: report.manifestSha256,
      packageSha256: report.manifest.package.sha256, keyId: report.manifestSignerKeyId };
    advanceRevocationFloor({ ...opts, ...revocations(3, selector === "keyId" ?
      { revokedKeys: [otherKey, { ...reason, keyId: target.keyId }], revokedReleases: unrelated } :
      { revokedKeys: [otherKey], revokedReleases: [...unrelated, { ...reason, [selector]: target[selector] }] }) });
    expect(check).toThrow(expect.objectContaining({ code: selector === "keyId" ? "KEY_REVOKED" : "RELEASE_REVOKED" }));
  });
}

test("missing, substituted or corrupt origins cannot downgrade to bootstrap, stale floors deny rollback", () => {
  const { root, opts, client, dir, check, undo, inspect, revocations } = savedPackage();
  expect(() => check(Date.parse(TEST_EXPIRES_ISO))).toThrow(expect.objectContaining({ code: "REVOCATION_STALE" }));
  expect(() => check(Date.parse(TEST_ISSUED_ISO) - 600000)).toThrow(expect.objectContaining({ code: "REVOCATION_STALE" }));
  const state = inspect();
  state.revocationFloor.minSequence = 2;
  expect(() => checkUndo(state, undo, opts.trust, TEST_NOW_MS)).toThrow(expect.objectContaining({ code: "REVOCATION_ROLLBACK" }));
  const proof = join(dir, originFile);
  const raw = readFileSync(proof);
  const active = join(root, "sets", client.activeKey, originFile);
  const bootstrap = readFileSync(active);
  unlinkSync(proof);
  expect(check).toThrow();
  expect(() => readOrigin(dir, fs, opts.trust)).toThrow();
  writeFileSync(proof, bootstrap);
  expect(() => readOrigin(dir, fs, opts.trust)).toThrow();
  const broken = JSON.parse(raw.toString());
  broken.signerKeyId = "f".repeat(64);
  writeFileSync(proof, JSON.stringify(broken));
  expect(() => readOrigin(dir, fs, opts.trust)).toThrow();
  unlinkSync(active);
  expect(inspect).toThrow();
  writeFileSync(active, bootstrap);
  markBootstrap(join(dir, "app", FORK_RELEASE_FILE));
  undo.digest = treeHash(dir);
  advanceRevocationFloor({ ...opts, ...revocations(2, { revokedReleases: [{ ...reason, packageSha256: "e".repeat(64) }] }) });
  expect(check).toThrow(expect.objectContaining({ code: "RELEASE_REVOKED" }));
  advanceRevocationFloor({ ...opts, ...revocations(3, {
    revokedReleases: [{ ...reason, packageSha256: "e".repeat(64) }],
    revokedKeys: [{ ...reason, keyId: "c".repeat(64) }],
  }) });
  expect(check).toThrow(expect.objectContaining({ code: "KEY_REVOKED" }));
});

test("ENOSPC saving revocations preserves floor and torn idle writes never authorize changes", () => {
  const { root, opts, revocations } = signedFixture();
  advanceRevocationFloor(opts);
  const original = floorHash(root);
  const write = fs.atomicWrite;
  const two = revocations(2);
  try {
    fs.atomicWrite = file => {
      writeFileSync(file + ".tmp", "{");
      throw Object.assign(Error("disk"), { code: "ENOSPC" });
    };
    expect(() => advanceRevocationFloor({ ...opts, ...two })).toThrow(expect.objectContaining({ code: "INSUFFICIENT_SPACE" }));
  } finally { fs.atomicWrite = write; }
  for (const name of pendingWrites) writeFileSync(join(root, name), "{");
  expect(() => inspectInstalledManagedRoot(root, opts.trust)).toThrow();
  const fd = openSync(join(root, "undo.json.tmp"), "r");
  try {
    expect(() => recover(root, opts.trust)).toThrow(expect.objectContaining({ code: "FILE_BUSY" }));
    expect(fs.exists(join(root, "update.block.tmp"))).toBe(true);
  } finally { closeSync(fd); }
  expect(recover(root, opts.trust)).toBe("idle");
  expect(floorHash(root)).toBe(original);
  for (const name of pendingWrites) expect(fs.exists(join(root, name))).toBe(false);
  advanceRevocationFloor({ ...opts, ...two });
  expect(inspectInstalledManagedRoot(root, opts.trust).revocationFloor.minSequence).toBe(2);
});

test("apply can be pinned to the check decision including the revocation document", () => {
  const { root, opts, revocations } = signedFixture();
  const expectedDigest = decisionDigest(verifyUpdatePackageAndAdvanceRevocationFloor(opts));
  expect(() => apply({ ...opts, ...revocations(2), expectedDigest })).toThrow(expect.objectContaining({ code: "PINNED_HASH_MISMATCH" }));
  expect(fs.exists(join(root, block))).toBe(false);
  expect(inspectInstalledManagedRoot(root, opts.trust).revocationFloor.minSequence).toBe(2);
});

test("low disk stops before block and a second valid signed list cannot replace the first decision", () => {
  const { root, opts, revocations } = signedFixture();
  const space = fs.availableBytes;
  try {
    fs.availableBytes = () => 0;
    expect(() => apply(opts)).toThrow("Insufficient space");
  } finally { fs.availableBytes = space; }
  expect(fs.exists(join(root, block))).toBe(false);
  const two = revocations(2);
  try {
    fs.availableBytes = () => {
      Object.assign(opts, two);
      return 2 ** 40;
    };
    expect(() => apply(opts)).toThrow("Bundle or active set changed");
  } finally { fs.availableBytes = space; }
  expect(inspectInstalledManagedRoot(root, opts.trust).revocationFloor.minSequence).toBe(2);
  expect(fs.exists(join(root, block))).toBe(false);
});

test("probe refusal survives interruption during recovery and rejects arbitrary reasons", () => {
  const { root, read, run, tx } = fixture("switch");
  expect(() => decode(Buffer.from(encode({ ...tx, reason: "secret" as never })))).toThrow();
  record(root, { ...tx, reason: "CANDIDATE_TIMEOUT" });
  const write = fs.atomicWrite;
  try {
    fs.atomicWrite = (file, bytes) => {
      write(file, bytes);
      if (file === join(root, block)) throw Error("interrupted");
    };
    expect(run).toThrow("interrupted");
  } finally { fs.atomicWrite = write; }
  expect(run()).toBe("restored");
  expect(JSON.parse(read("update-result.json")).reason).toBe("CANDIDATE_TIMEOUT");
});

test("injected failure after copying cleans data and only records a sanitized code", () => {
  const { root, opts, client } = signedFixture();
  const write = fs.atomicWrite;
  writeFileSync(join(client.dataDir, "local-api-key.json"), "synthetic");
  try {
    fs.atomicWrite = (file, bytes) => {
      write(file, bytes);
      if (file === join(root, block) && decode(Buffer.from(bytes)).phase === "prepare" && !decode(Buffer.from(bytes)).reason) throw Error("synthetic-secret");
    };
    expect(() => apply(opts)).toThrow("synthetic-secret");
  } finally { fs.atomicWrite = write; }
  expect(JSON.parse(readFileSync(join(root, "update-result.json"), "utf8"))).toMatchObject({
    schema: 1, id: expect.stringMatching(/^[0-9a-f]{32}$/), kind: "apply", result: "restored", reason: "IO_FAILURE",
  });
  expect(fs.exists(join(root, "undo-" + client.activeKey))).toBe(false);
  expect(recover(root, opts.trust)).toBe("idle");
});

test("rollback cannot commit after a failed private probe and preserves the refusal across failed cleanup", () => {
  const { root, opts, client, revocations } = signedFixture();
  const now = Date.now();
  const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
  advanceRevocationFloor({ ...opts, nowMs: now, ...revocations(2, {
    issuedAt: iso(now - 60000), expiresAt: iso(now + 86400000),
  }) });
  const pair = join(root, "sets", client.activeKey);
  const key = "d".repeat(32);
  const backup = join(root, "undo-" + key);
  const undo = { active: client.activeKey, key, digest: copyTree(pair, backup) };
  writeFileSync(join(root, "undo.json"), encode(undo));
  writeFileSync(join(client.dataDir, "work"), "post-update");
  const source = treeHash(pair);
  // A real, disposable failing launcher. Never execute the synthetic PE files.
  const entry = join(root, "refuse.ts");
  writeFileSync(entry, "process.exit(1);");
  const exe = join(root, "aliasmode-cli.exe");
  unlinkSync(exe);
  const compiled = Bun.spawnSync([process.execPath, "build", "--compile", "--target=bun-windows-x64-baseline",
    entry, "--outfile", exe], { cwd: root, stdin: "ignore" });
  expect(compiled.exitCode).toBe(0);
  const write = fs.atomicWrite;
  try {
    fs.atomicWrite = (file, bytes) => {
      if (file === join(root, "update-result.json")) throw Error("interrupted during cleanup");
      write(file, bytes);
    };
    expect(() => rollback(root, opts.trust)).toThrow("interrupted during cleanup");
  } finally { fs.atomicWrite = write; }
  expect(decode(readFileSync(join(root, block)))).toMatchObject({ phase: "abort", reason: "CANDIDATE_FAILED" });
  expect(recover(root, opts.trust)).toBe("restored");
  expect(JSON.parse(readFileSync(join(root, "update-result.json"), "utf8")).reason).toBe("CANDIDATE_FAILED");
  expect(treeHash(pair)).toBe(source);
  expect(treeHash(backup)).toBe(undo.digest);
  expect(readUndo(root)).toEqual(undo);
}, 20000);

for (const committed of [false, true]) {
  test("interrupted rollback around durable commit, committed=" + committed, () => {
    const { root, opts, client, revocations } = signedFixture();
    const now = Date.now();
    const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
    advanceRevocationFloor({ ...opts, nowMs: now, ...revocations(2, {
      issuedAt: iso(now - 60000), expiresAt: iso(now + 86400000),
    }) });
    const key = "d".repeat(32);
    const pair = join(root, "sets", client.activeKey);
    const backup = join(root, "undo-" + key);
    const undo = { active: client.activeKey, key, digest: copyTree(pair, backup) };
    writeFileSync(join(root, "undo.json"), encode(undo));
    writeFileSync(join(client.dataDir, "work"), "post-update");
    const archive = join(root, "archive-" + client.activeKey);
    const write = fs.atomicWrite;
    if (committed) {
      // Model death at the success boundary without executing synthetic PE files.
      const source = copyTree(pair, archive);
      const destination = copyTree(backup, join(root, "sets", next));
      write(join(root, "current.json"), pointer(next));
      record(root, { schema: 1, kind: "rollback", phase: "committed", old: client.activeKey, next,
        previous: undo, floor: floorHash(root), source, destination });
    } else {
      let failed = false;
      try {
        fs.atomicWrite = (file, bytes) => {
          write(file, bytes);
          if (file === join(root, "current.json") && !failed) {
            failed = true;
            throw Error("interrupted");
          }
        };
        expect(() => rollback(root, opts.trust)).toThrow("interrupted");
      } finally { fs.atomicWrite = write; }
      expect(failed).toBe(true);
    }
    expect(recover(root, opts.trust)).toBe(committed ? "committed" : "idle");
    expect(recover(root, opts.trust)).toBe("idle");
    expect(fs.exists(archive)).toBe(committed);
    expect(fs.exists(backup)).toBe(!committed);
    expect(readFileSync(join(committed ? archive : pair, "data", "work"), "utf8")).toBe("post-update");
  });
}

test("candidate refuses orphan profiles, truncated files, stale WAL and an invalid pending database", () => {
  const { p } = fixture("prepare");
  const pair = join(p.scratch, "sets", next);
  const data = join(pair, "data");
  const candidate = { root: p.scratch, pair, data, app: join(pair, "app") };
  mkdirSync(data, { recursive: true });
  const saved = new Map(["ALIASMODE_DATA_DIR", "ALIASMODE_STATE_ROOT"].map(k => [k, process.env[k]]));
  try {
    for (const key of saved.keys()) process.env[key] = data;
    const run = () => checkCandidate(candidate, ALIASMODE_VERSION, true);
    for (const name of ["profiles.sqlite", "profiles.sqlite-wal", "pending-sync.sqlite-shm"]) {
      writeFileSync(join(data, name), "");
      expect(run).toThrow();
      unlinkSync(join(data, name));
    }
    const folder = join(data, "profiles", "orphan");
    mkdirSync(folder, { recursive: true });
    expect(run).toThrow();
    expect(fs.exists(join(data, "profiles.sqlite"))).toBe(false);
    rmdirSync(folder);
    run();
    checkCandidate(candidate, ALIASMODE_VERSION, false);
    writeFileSync(join(data, "pending-sync.sqlite"), Buffer.alloc(512, 1));
    expect(run).toThrow();
  } finally {
    for (const [k, v] of saved) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }
});

test("feed lease serializes downloads without blocking launches, drain refuses missing confirmation", async () => {
  const { root, opts, client } = signedFixture();
  const old = treeHash(join(root, "sets", client.activeKey));
  await withFeedLease(root, async () => {
    fs.withGateLock(root, () => expect(fs.exists(join(root, block))).toBe(false));
    await expect(withFeedLease(root, async () => {})).rejects.toMatchObject({ code: "FILE_BUSY" });
    expect(() => apply(opts, app => {
      expect(app).toBe(client.appDir);
      expect(fs.exists(join(root, block))).toBe(true);
      expect(() => fs.withGateLock(root, () => {})).toThrow("busy");
      throw new UpdateRefusal("SHUTDOWN_FAILED", "synthetic");
    })).toThrow("synthetic");
  });
  expect(fs.exists(join(root, block))).toBe(false);
  expect(readFileSync(join(root, "current.json"), "utf8")).toBe(pointer(client.activeKey));
  expect(treeHash(join(root, "sets", client.activeKey))).toBe(old);
  expect(JSON.parse(readFileSync(join(root, "update-result.json"), "utf8"))).toMatchObject({
    schema: 1, id: expect.any(String), kind: "apply", result: "restored", reason: "SHUTDOWN_FAILED",
  });
  await withFeedLease(root, async () => {});
});

test.each(["vanished", "access denied"])("retry both WebView inventories on %s and recheck freshness before copying", kind => {
  const { root, opts, client } = signedFixture();
  const temp = join(client.dataDir, "cache.tmp");
  const plain = fs.plain;
  let failures = 0;
  let inject = true;
  fs.plain = (path, dir) => {
    if (path === temp && inject) {
      failures++;
      inject = false;
      if (kind === "access denied") throw Object.assign(new Error("denied"), { code: "EACCES" });
      unlinkSync(temp); // after readdir, immediately before GetFileAttributesW
    }
    return plain(path, dir);
  };
  try {
    writeFileSync(temp, "");
    expect(() => apply(opts, () => {
      expect(failures).toBe(1);
      inject = true;
      writeFileSync(temp, "");
      opts.nowMs = Date.parse(TEST_EXPIRES_ISO);
    })).toThrow(expect.objectContaining({ code: "REVOCATION_STALE" }));
    expect(failures).toBe(2);
  } finally { fs.plain = plain; }
  expect(fs.exists(join(root, block))).toBe(false);
  expect(fs.exists(join(root, "update-work"))).toBe(false);
});
