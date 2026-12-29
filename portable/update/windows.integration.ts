/**
 * Real Windows x64 NTFS integration test against the clean build `dist/managed-pife2`
 * (read-only) and real compiled `AliasModeUpdate.exe` executables:
 * 1. Packs the real ~694 MiB managed build using `portable/update/release.ts` CLI
 *    and signs pinned bytes with disposable one-time Ed25519 test keys in an isolated
 *    local test channel (no network, no production keys).
 * 2. Copies `dist/managed-pife2` into an isolated scratch folder with Cyrillic path and
 *    isolated APPDATA/LOCALAPPDATA/TEMP.
 * 3. Compiles a keyless normal `AliasModeUpdate.exe` and proves it refuses updates
 *    (`UNTRUSTED_BUILD`) even with decoy env/CLI trust overrides.
 * 4. Compiles a test-trusted `AliasModeUpdate.exe`, proves `status`, `check-revocations`,
 *    and `check` succeed on the real package without mutating the copy, proves refusals
 *    on 1-byte package tamper, 1-byte manifest tamper, release revocation, key revocation,
 *    junction launch path, real NTFS Alternate Data Stream (`:hidden`), and downgraded build.
 * 5. Exercises shared `materializeVerifiedApp` on the real ~694 MiB package into a new
 *    `staging/<id>` folder (and verifies clean cleanup with zero leftover staging on tamper).
 * 6. Confirms `dist/managed-pife2` was not touched.
 */
import { expect, test } from "bun:test";
import { generateKeyPairSync, randomUUID } from "node:crypto";
import {
  cpSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmdirSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { join, resolve } from "node:path";
import { firefoxSha256 } from "../layout.ts";
import { markBootstrap } from "./test-fixtures.ts";
import { compileUpdater } from "./compile.ts";
import { buildForkReleaseIdentity, FORK_PRODUCT, FORK_PUBLISHER, FORK_RELEASE_FILE, FORK_REPOSITORY, sha256Hex, UpdateRefusal } from "./contract.ts";
import { deriveEd25519KeyIdentity } from "./release.ts";
import { parseAndValidateTrustConfig, type TrustConfigInput } from "./trust.ts";
import { materializeVerifiedApp } from "./verify.ts";
import { windowsHostFs } from "./windows.ts";

const REPO_ROOT = resolve(import.meta.dir, "..", "..");
const SOURCE_MANAGED_BUILD = join(REPO_ROOT, "dist", "managed-pife2");
const TARGET_ROOT = join(REPO_ROOT, "src-tauri", "target");

function snapshotCleanDist(root: string) {
  const entries = readdirSync(root).sort();
  const current = readFileSync(join(root, "current.json"), "utf8");
  const journal = readFileSync(join(root, "journal.json"), "utf8");
  const marker = readFileSync(join(root, "aliasmode-portable.json"), "utf8");
  const revocationState = existsSync(join(root, "revocation-state.json"))
    ? readFileSync(join(root, "revocation-state.json"), "utf8")
    : null;
  const pairRel = (JSON.parse(current) as { pair: string }).pair.replace("/", "\\");
  const dataEntries = readdirSync(join(root, pairRel, "data"));
  const launcherMtime = statSync(join(root, "AliasModePortable.exe")).mtimeMs;
  return { entries, current, journal, marker, revocationState, dataEntries, launcherMtime };
}

function isolatedEnv(sandboxDir: string, extras: Record<string, string> = {}): Record<string, string | undefined> {
  return {
    SystemRoot: process.env.SystemRoot,
    WINDIR: process.env.WINDIR,
    PATHEXT: process.env.PATHEXT,
    PATH: process.env.PATH,
    USERPROFILE: sandboxDir,
    HOME: sandboxDir,
    APPDATA: join(sandboxDir, "Roaming"),
    LOCALAPPDATA: join(sandboxDir, "Local"),
    TEMP: join(sandboxDir, "Temp"),
    TMP: join(sandboxDir, "Temp"),
    TMPDIR: join(sandboxDir, "Temp"),
    ...extras,
  };
}

function runExe(exe: string, args: string[], cwd: string, env: Record<string, string | undefined>) {
  const proc = Bun.spawnSync([exe, ...args], {
    cwd,
    env,
    stdin: "ignore",
    stdout: "pipe",
    stderr: "pipe",
  });
  return {
    exitCode: proc.exitCode,
    stdout: proc.stdout.toString("utf8").trim(),
    stderr: proc.stderr.toString("utf8").trim(),
  };
}

test(
  "compiled AliasModeUpdate.exe verifies real managed-pife2 package, refuses keyless/tamper/revocation/ADS/junction, and materializes staging",
  async () => {
    expect(existsSync(SOURCE_MANAGED_BUILD)).toBe(true);
    const beforeSourceSnapshot = snapshotCleanDist(SOURCE_MANAGED_BUILD);
    expect(beforeSourceSnapshot.dataEntries).toEqual([]);

    mkdirSync(TARGET_ROOT, { recursive: true });
    const runId = randomUUID().replaceAll("-", "");
    const scratch = join(TARGET_ROOT, `update-int-${runId}`);
    const sandbox = join(scratch, "sandbox");
    for (const sub of ["Roaming", "Local", "Temp"]) mkdirSync(join(sandbox, sub), { recursive: true });

    try {
      const channel = `test-local-${runId.slice(0, 12)}`;
      const gitRevision = "556cf03000000000000000000000000000000000";
      const nowDate = new Date();
      const issuedAt = new Date(nowDate.getTime() - 60_000).toISOString().replace(/\.\d{3}Z$/, "Z");
      const publishedAt = new Date(nowDate.getTime() - 30_000).toISOString().replace(/\.\d{3}Z$/, "Z");
      const expiresAt = new Date(nowDate.getTime() + 7 * 24 * 3600_000).toISOString().replace(/\.\d{3}Z$/, "Z");

      // Disposable one-time Ed25519 keys inside isolated scratch only
      const keyDir = join(scratch, "ephemeral-keys");
      mkdirSync(keyDir);
      const releaseKeyPair = generateKeyPairSync("ed25519");
      const compromisedKeyPair = generateKeyPairSync("ed25519");
      const revocationKeyPair = generateKeyPairSync("ed25519");

      const releaseKeyPath = join(keyDir, "release.pem");
      const compromisedKeyPath = join(keyDir, "compromised.pem");
      const revocationKeyPath = join(keyDir, "revocation.pem");
      writeFileSync(releaseKeyPath, releaseKeyPair.privateKey.export({ type: "pkcs8", format: "pem" }));
      writeFileSync(compromisedKeyPath, compromisedKeyPair.privateKey.export({ type: "pkcs8", format: "pem" }));
      writeFileSync(revocationKeyPath, revocationKeyPair.privateKey.export({ type: "pkcs8", format: "pem" }));

      const relIdentity = deriveEd25519KeyIdentity(releaseKeyPair.privateKey);
      const compIdentity = deriveEd25519KeyIdentity(compromisedKeyPair.privateKey);
      const revIdentity = deriveEd25519KeyIdentity(revocationKeyPair.privateKey);

      const trustInput: TrustConfigInput = {
        schema: 1,
        repository: FORK_REPOSITORY,
        publisher: FORK_PUBLISHER,
        product: FORK_PRODUCT,
        channel,
        minRevocationSequence: 1,
        keys: [
          { keyId: relIdentity.keyId, spkiBase64: relIdentity.spkiBase64, roles: ["release"] },
          { keyId: compIdentity.keyId, spkiBase64: compIdentity.spkiBase64, roles: ["release"] },
          { keyId: revIdentity.keyId, spkiBase64: revIdentity.spkiBase64, roles: ["revocation"] },
        ],
      };
      const validatedTrust = parseAndValidateTrustConfig(JSON.stringify(trustInput));
      const trustFile = join(scratch, "public-trust.json");
      writeFileSync(trustFile, JSON.stringify(validatedTrust.raw));

      // 1. Pack real managed-pife2 via standalone release.ts CLI (outside client)
      const bundleDir = join(scratch, "bundle-v1");
      const env = isolatedEnv(sandbox);
      const localCopy = join(scratch, "Копия комплекта");
      cpSync(SOURCE_MANAGED_BUILD, localCopy, { recursive: true, errorOnExist: true });
      const initialPairRel = (JSON.parse(readFileSync(join(localCopy, "current.json"), "utf8")) as { pair: string }).pair;
      const copiedReleasePath = join(localCopy, initialPairRel, "app", FORK_RELEASE_FILE);
      writeFileSync(copiedReleasePath, JSON.stringify(buildForkReleaseIdentity({
        channel, appVersion: "0.1.0-beta.81", forkBuild: 2, gitRevision, minRevocationSequence: 1, publishedAt,
      })));
      const packRun = runExe(
        process.execPath,
        [
          "portable/update/release.ts",
          "pack",
          "--from",
          localCopy,
          "--out-dir",
          bundleDir,
          "--channel",
          channel,
          "--app-version",
          "0.1.0-beta.81",
          "--fork-build",
          "2",
          "--git-revision",
          gitRevision,
          "--published-at",
          publishedAt,
          "--min-revocation-sequence",
          "1",
        ],
        REPO_ROOT,
        env,
      );
      expect(packRun.exitCode).toBe(0);
      const packedInfo = JSON.parse(packRun.stdout) as {
        ok: boolean;
        manifestPath: string;
        manifestSha256: string;
        packagePath: string;
        packageSha256: string;
        packageSize: number;
        fileCount: number;
      };
      expect(packedInfo.ok).toBe(true);
      expect(packedInfo.fileCount).toBe(5553);

      // Sign pinned manifest bytes via release.ts CLI
      const signManifestRun = runExe(
        process.execPath,
        [
          "portable/update/release.ts",
          "sign",
          "--kind",
          "manifest",
          "--file",
          packedInfo.manifestPath,
          "--expected-sha256",
          packedInfo.manifestSha256,
          "--private-key",
          releaseKeyPath,
          "--out",
          join(bundleDir, "manifest.json.sig"),
        ],
        REPO_ROOT,
        env,
      );
      expect(signManifestRun.exitCode).toBe(0);

      // Create & sign fresh revocation list (sequence 1) via release.ts CLI
      const rev1Path = join(bundleDir, "revocations.json");
      const rev1SigPath = join(bundleDir, "revocations.json.sig");
      const createRevRun = runExe(
        process.execPath,
        [
          "portable/update/release.ts",
          "create-revocations",
          "--out",
          rev1Path,
          "--channel",
          channel,
          "--sequence",
          "1",
          "--issued-at",
          issuedAt,
          "--expires-at",
          expiresAt,
        ],
        REPO_ROOT,
        env,
      );
      expect(createRevRun.exitCode).toBe(0);
      const rev1Info = JSON.parse(createRevRun.stdout) as { revocationSha256: string };
      const signRevRun = runExe(
        process.execPath,
        [
          "portable/update/release.ts",
          "sign",
          "--kind",
          "revocation",
          "--file",
          rev1Path,
          "--expected-sha256",
          rev1Info.revocationSha256,
          "--private-key",
          revocationKeyPath,
          "--out",
          rev1SigPath,
        ],
        REPO_ROOT,
        env,
      );
      expect(signRevRun.exitCode).toBe(0);

      // 2. Create isolated local copy of managed-pife2 (with Cyrillic directory name)
      writeFileSync(
        copiedReleasePath,
        JSON.stringify(buildForkReleaseIdentity({
          channel,
          appVersion: "0.1.0-beta.81",
          forkBuild: 1,
          gitRevision,
          minRevocationSequence: 1,
          publishedAt,
        })),
      );
      markBootstrap(copiedReleasePath);
      const updaterExe = join(localCopy, "AliasModeUpdate.exe");

      // 3. Normal keyless compiled AliasModeUpdate.exe MUST refuse all update operations
      await compileUpdater(REPO_ROOT, updaterExe);
      const decoyEnv = isolatedEnv(sandbox, {
        ALIASMODE_UPDATE_TRUST_JSON: JSON.stringify(validatedTrust.raw),
        ALIASMODE_UPDATE_PUBLIC_KEY: relIdentity.spkiBase64,
        ALIASMODE_UPDATE_CHANNEL: channel,
      });
      const local = runExe(updaterExe, ["status"], sandbox, decoyEnv);
      expect(local.exitCode).toBe(0);
      expect(JSON.parse(local.stdout)).toMatchObject({ trustedKeyIds: [], channel: null, importPending: false });
      for (const args of [
        ["apply", "--bundle-dir", bundleDir],
        ["check-revocations", "--revocations", rev1Path, "--revocations-sig", rev1SigPath],
        ["check", "--bundle-dir", bundleDir],
      ]) {
        const res = runExe(updaterExe, args, sandbox, decoyEnv);
        expect(res.exitCode).toBe(1);
        expect(JSON.parse(res.stderr).code).toBe("UNTRUSTED_BUILD");
      }

      // 4. Recompile AliasModeUpdate.exe with build-time test trust & isolated test channel
      rmSync(updaterExe);
      await compileUpdater(REPO_ROOT, updaterExe, { trustFilePath: trustFile });

      const statusOk = runExe(updaterExe, ["status"], sandbox, env);
      expect(statusOk.exitCode).toBe(0);
      expect(JSON.parse(statusOk.stdout)).toMatchObject({
        ok: true,
        mode: "status",
        channel,
        installed: { appVersion: "0.1.0-beta.81", forkBuild: 1, launcherProtocol: 2 },
      });

      const competingRevocationCheck = windowsHostFs.withGateLock(localCopy, () => runExe(
        updaterExe,
        ["check-revocations", "--revocations", rev1Path, "--revocations-sig", rev1SigPath],
        sandbox,
        env,
      ));
      expect(competingRevocationCheck.exitCode).toBe(1);
      expect(JSON.parse(competingRevocationCheck.stderr).code).toBe("FILE_BUSY");
      expect(existsSync(join(localCopy, "revocation-state.json"))).toBe(false);

      const revOk = runExe(
        updaterExe,
        ["check-revocations", "--revocations", rev1Path, "--revocations-sig", rev1SigPath],
        sandbox,
        env,
      );
      expect(revOk.exitCode).toBe(0);
      expect(JSON.parse(revOk.stdout)).toMatchObject({ ok: true, sequence: 1 });

      const copyBeforeCheck = snapshotCleanDist(localCopy);
      const checkOk = runExe(updaterExe, ["check", "--bundle-dir", bundleDir], sandbox, env);
      expect(checkOk.exitCode).toBe(0);
      expect(JSON.parse(checkOk.stdout)).toMatchObject({
        ok: true,
        mode: "check-only",
        channel,
        candidate: {
          appVersion: "0.1.0-beta.81",
          forkBuild: 2,
          gitRevision,
          packageSha256: packedInfo.packageSha256,
          fileCount: 5553,
        },
      });
      // Package check did not change the already persisted floor, current pair, journal, or data.
      expect(snapshotCleanDist(localCopy)).toEqual(copyBeforeCheck);

      // Runtime CLI trust/install override attempts fail closed
      for (const badArgs of [
        ["install", "--bundle-dir", bundleDir],
        ["check", "--bundle-dir", bundleDir, "--public-key", relIdentity.spkiBase64],
        ["check", "--bundle-dir", bundleDir, "--channel", "stable"],
      ]) {
        const badRes = runExe(updaterExe, badArgs, sandbox, env);
        expect(badRes.exitCode).toBe(1);
        expect(JSON.parse(badRes.stderr).code).toBe("INVALID_ARGUMENTS");
      }

      // Launching AliasModeUpdate.exe through an NTFS junction fails closed via GetModuleFileNameW
      const junctionPath = join(scratch, "junction-root");
      symlinkSync(localCopy, junctionPath, "junction");
      try {
        const juncRes = runExe(join(junctionPath, "AliasModeUpdate.exe"), ["check", "--bundle-dir", bundleDir], sandbox, env);
        expect(juncRes.exitCode).toBe(1);
        expect(JSON.parse(juncRes.stderr).code).toBe("UNSAFE_PATH");
      } finally {
        rmdirSync(junctionPath);
      }

      // 5. Real 1-byte tamper in .amupkg fails closed in compiled AliasModeUpdate.exe
      const tamperedPkgDir = join(scratch, "tampered-pkg");
      mkdirSync(tamperedPkgDir);
      const tamperedPkgPath = join(tamperedPkgDir, packedInfo.packagePath.split("\\").pop()!);
      cpSync(packedInfo.packagePath, tamperedPkgPath);
      const pkgBytes = readFileSync(tamperedPkgPath);
      pkgBytes[Math.floor(pkgBytes.length / 2)] = pkgBytes[Math.floor(pkgBytes.length / 2)]! ^ 0x01;
      writeFileSync(tamperedPkgPath, pkgBytes);

      const tamperPkgRes = runExe(
        updaterExe,
        [
          "check",
          "--manifest",
          packedInfo.manifestPath,
          "--manifest-sig",
          join(bundleDir, "manifest.json.sig"),
          "--package",
          tamperedPkgPath,
          "--revocations",
          rev1Path,
          "--revocations-sig",
          rev1SigPath,
        ],
        sandbox,
        env,
      );
      expect(tamperPkgRes.exitCode).toBe(1);
      expect(["PACKAGE_CORRUPT", "FILE_HASH_MISMATCH", "PACKAGE_HASH_MISMATCH"]).toContain(
        JSON.parse(tamperPkgRes.stderr).code,
      );

      // Real 1-byte tamper in manifest.json fails closed with SIGNATURE_INVALID
      const tamperedManifestPath = join(tamperedPkgDir, "manifest.json");
      const rawManifestText = readFileSync(packedInfo.manifestPath, "utf8");
      writeFileSync(tamperedManifestPath, rawManifestText.replace('"forkBuild":2', '"forkBuild":3'));
      const tamperManifestRes = runExe(
        updaterExe,
        [
          "check",
          "--manifest",
          tamperedManifestPath,
          "--manifest-sig",
          join(bundleDir, "manifest.json.sig"),
          "--package",
          packedInfo.packagePath,
          "--revocations",
          rev1Path,
          "--revocations-sig",
          rev1SigPath,
        ],
        sandbox,
        env,
      );
      expect(tamperManifestRes.exitCode).toBe(1);
      expect(JSON.parse(tamperManifestRes.stderr).code).toBe("SIGNATURE_INVALID");

      // Real NTFS Alternate Data Stream attached to manifest file fails closed with ADS_DETECTED
      const adsManifestPath = join(tamperedPkgDir, "ads-manifest.json");
      cpSync(packedInfo.manifestPath, adsManifestPath);
      writeFileSync(`${adsManifestPath}:Zone.Identifier`, "[ZoneTransfer]\r\nZoneId=3\r\n");
      const adsRes = runExe(
        updaterExe,
        [
          "check",
          "--manifest",
          adsManifestPath,
          "--manifest-sig",
          join(bundleDir, "manifest.json.sig"),
          "--package",
          packedInfo.packagePath,
          "--revocations",
          rev1Path,
          "--revocations-sig",
          rev1SigPath,
        ],
        sandbox,
        env,
      );
      expect(adsRes.exitCode).toBe(1);
      expect(JSON.parse(adsRes.stderr).code).toBe("ADS_DETECTED");

      // 6. A rejected package still persists sequence 2 and blocks the older sequence 1.
      const rev2Path = join(scratch, "revocations-seq2.json");
      const rev2SigPath = join(scratch, "revocations-seq2.json.sig");
      const createRev2 = runExe(
        process.execPath,
        [
          "portable/update/release.ts",
          "create-revocations",
          "--out",
          rev2Path,
          "--channel",
          channel,
          "--sequence",
          "2",
          "--issued-at",
          publishedAt,
          "--expires-at",
          expiresAt,
        ],
        REPO_ROOT,
        env,
      );
      expect(createRev2.exitCode).toBe(0);
      const rev2Sha = (JSON.parse(createRev2.stdout) as { revocationSha256: string }).revocationSha256;
      expect(
        runExe(
          process.execPath,
          [
            "portable/update/release.ts",
            "sign",
            "--kind",
            "revocation",
            "--file",
            rev2Path,
            "--expected-sha256",
            rev2Sha,
            "--private-key",
            revocationKeyPath,
            "--out",
            rev2SigPath,
          ],
          REPO_ROOT,
          env,
        ).exitCode,
      ).toBe(0);

      const revokedRelRes = runExe(
        updaterExe,
        [
          "check",
          "--manifest",
          packedInfo.manifestPath,
          "--manifest-sig",
          join(bundleDir, "manifest.json.sig"),
          "--package",
          tamperedPkgPath,
          "--revocations",
          rev2Path,
          "--revocations-sig",
          rev2SigPath,
        ],
        sandbox,
        env,
      );
      expect(revokedRelRes.exitCode).toBe(1);
      expect(["PACKAGE_CORRUPT", "FILE_HASH_MISMATCH", "PACKAGE_HASH_MISMATCH"]).toContain(
        JSON.parse(revokedRelRes.stderr).code,
      );
      const floorAfterRejectedPackage = JSON.parse(readFileSync(join(localCopy, "revocation-state.json"), "utf8")) as {
        revocationJson: string;
      };
      expect(JSON.parse(floorAfterRejectedPackage.revocationJson).sequence).toBe(2);
      const oldAfterRejectedPackage = runExe(
        updaterExe,
        [
          "check", "--manifest", packedInfo.manifestPath, "--manifest-sig", join(bundleDir, "manifest.json.sig"),
          "--package", packedInfo.packagePath, "--revocations", rev1Path, "--revocations-sig", rev1SigPath,
        ],
        sandbox,
        env,
      );
      expect(oldAfterRejectedPackage.exitCode).toBe(1);
      expect(JSON.parse(oldAfterRejectedPackage.stderr).code).toBe("REVOCATION_ROLLBACK");

      // 7. Revoked signing key fails closed in compiled AliasModeUpdate.exe (KEY_REVOKED)
      const compSigPath = join(scratch, "compromised-manifest.sig");
      expect(
        runExe(
          process.execPath,
          [
            "portable/update/release.ts",
            "sign",
            "--kind",
            "manifest",
            "--file",
            packedInfo.manifestPath,
            "--expected-sha256",
            packedInfo.manifestSha256,
            "--private-key",
            compromisedKeyPath,
            "--out",
            compSigPath,
          ],
          REPO_ROOT,
          env,
        ).exitCode,
      ).toBe(0);

      const rev3Path = join(scratch, "revocations-seq3.json");
      const rev3SigPath = join(scratch, "revocations-seq3.json.sig");
      const createRev3 = runExe(
        process.execPath,
        [
          "portable/update/release.ts",
          "create-revocations",
          "--out",
          rev3Path,
          "--channel",
          channel,
          "--sequence",
          "3",
          "--issued-at",
          publishedAt,
          "--expires-at",
          expiresAt,
          "--revoke-key",
          JSON.stringify({ keyId: compIdentity.keyId, revokedAt: publishedAt, reason: "compromised key" }),
        ],
        REPO_ROOT,
        env,
      );
      expect(createRev3.exitCode).toBe(0);
      const rev3Sha = (JSON.parse(createRev3.stdout) as { revocationSha256: string }).revocationSha256;
      expect(
        runExe(
          process.execPath,
          [
            "portable/update/release.ts",
            "sign",
            "--kind",
            "revocation",
            "--file",
            rev3Path,
            "--expected-sha256",
            rev3Sha,
            "--private-key",
            revocationKeyPath,
            "--out",
            rev3SigPath,
          ],
          REPO_ROOT,
          env,
        ).exitCode,
      ).toBe(0);

      const revokedKeyRes = runExe(
        updaterExe,
        [
          "check",
          "--manifest",
          packedInfo.manifestPath,
          "--manifest-sig",
          compSigPath,
          "--package",
          packedInfo.packagePath,
          "--revocations",
          rev3Path,
          "--revocations-sig",
          rev3SigPath,
        ],
        sandbox,
        env,
      );
      expect(revokedKeyRes.exitCode).toBe(1);
      expect(JSON.parse(revokedKeyRes.stderr).code).toBe("KEY_REVOKED");

      // 8. Shared materializeVerifiedApp on the real ~694 MiB package:
      //    first prove tampered package creates zero staging leftovers, then materialize valid package
      const stagingBase = join(localCopy, "staging");
      mkdirSync(stagingBase);
      const badStage = join(stagingBase, "bad00000000000000000000000000000");
      expect(() =>
        materializeVerifiedApp({
          rootPath: localCopy,
          manifestPath: packedInfo.manifestPath,
          manifestSigPath: join(bundleDir, "manifest.json.sig"),
          packagePath: tamperedPkgPath,
          revocationPath: rev3Path,
          revocationSigPath: rev3SigPath,
          stagingPairDir: badStage,
          trust: validatedTrust,
          host: windowsHostFs,
        }),
      ).toThrow(UpdateRefusal);
      expect(readdirSync(stagingBase)).toEqual([]);

      const goodStage = join(stagingBase, "0123456789abcdef0123456789abcdef");
      const materialized = materializeVerifiedApp({
        rootPath: localCopy,
        manifestPath: packedInfo.manifestPath,
        manifestSigPath: join(bundleDir, "manifest.json.sig"),
        packagePath: packedInfo.packagePath,
        revocationPath: rev3Path,
        revocationSigPath: rev3SigPath,
        stagingPairDir: goodStage,
        trust: validatedTrust,
        host: windowsHostFs,
      });
      expect(existsSync(join(materialized.stagingAppDir, FORK_RELEASE_FILE))).toBe(true);
      expect(
        sha256Hex(readFileSync(join(materialized.stagingAppDir, "firefox", "aliasmode.exe"))),
      ).toBe(firefoxSha256);

      // Simulate a later installed build to isolate the downgrade refusal from revocation.
      const activePairRel = (JSON.parse(readFileSync(join(localCopy, "current.json"), "utf8")) as { pair: string }).pair;
      writeFileSync(join(localCopy, activePairRel, "app", FORK_RELEASE_FILE), JSON.stringify(buildForkReleaseIdentity({
        channel, appVersion: "0.1.0-beta.81", forkBuild: 3, gitRevision, minRevocationSequence: 1, publishedAt,
      })));
      markBootstrap(copiedReleasePath);
      cpSync(rev3Path, rev1Path, { force: true });
      cpSync(rev3SigPath, rev1SigPath, { force: true });
      const sameBuildRes = runExe(updaterExe, ["check", "--bundle-dir", bundleDir], sandbox, env);
      expect(sameBuildRes.exitCode).toBe(1);
      expect(JSON.parse(sameBuildRes.stderr).code).toBe("VERSION_DOWNGRADE");

      // Isolated sandbox AppData has zero AliasMode state
      expect(readdirSync(join(sandbox, "Roaming"))).toEqual([]);
      expect(readdirSync(join(sandbox, "Local"))).toEqual([]);
    } finally {
      rmSync(scratch, { recursive: true, force: true });
    }

    // Confirm dist/managed-pife2 remained 100% untouched
    expect(snapshotCleanDist(SOURCE_MANAGED_BUILD)).toEqual(beforeSourceSnapshot);
  },
  240_000,
);
