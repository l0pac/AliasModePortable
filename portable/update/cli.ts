/**
 * Entry point of AliasModeUpdate.exe (placed in the root of managed builds,
 * outside sets/). Stage 3 scope: read-only verification of local signed update
 * packages and signed revocation lists against compile-time Ed25519 trust only.
 * Never installs, never runs package code, and rejects all runtime trust overrides.
 */
import { basename, dirname, join, resolve } from "node:path";
import { MAX_METADATA_BYTES, parseUpdateManifest, requireUpdate, UpdateRefusal } from "./contract.ts";
import { embeddedTrust } from "./trust.ts";
import { inspectInstalledManagedRoot, verifyRevocationBundle, verifyUpdatePackage } from "./verify.ts";
import { windowsHostFs } from "./windows.ts";

const UPDATER_EXE_NAME = "AliasModeUpdate.exe";

function resolveOwnManagedRoot(): string {
  const exe = windowsHostFs.executablePath();
  requireUpdate(
    basename(exe).toLowerCase() === UPDATER_EXE_NAME.toLowerCase(),
    "INVALID_INSTALLED_ROOT",
    `Expected ${UPDATER_EXE_NAME} in the managed portable root`,
  );
  return dirname(exe);
}

function parseFlags(args: readonly string[], allowedFlags: ReadonlySet<string>): Map<string, string> {
  requireUpdate(args.length % 2 === 0, "INVALID_ARGUMENTS", "Arguments must be --flag <value> pairs");
  const out = new Map<string, string>();
  for (let i = 0; i < args.length; i += 2) {
    const flag = args[i]!;
    const value = args[i + 1]!;
    requireUpdate(
      flag.startsWith("--") && !flag.includes("=") && allowedFlags.has(flag) && value.length > 0,
      "INVALID_ARGUMENTS",
      `Unsupported or malformed option: ${flag}`,
    );
    requireUpdate(!out.has(flag), "INVALID_ARGUMENTS", `Duplicate option: ${flag}`);
    out.set(flag, value);
  }
  return out;
}

function runCheck(args: readonly string[]): void {
  const rootPath = resolveOwnManagedRoot();
  const trust = embeddedTrust();

  const flags = parseFlags(
    args,
    new Set(["--bundle-dir", "--manifest", "--manifest-sig", "--package", "--revocations", "--revocations-sig"]),
  );

  let manifestPath: string;
  let manifestSigPath: string;
  let packagePath: string;
  let revocationPath: string;
  let revocationSigPath: string;

  const bundleDirArg = flags.get("--bundle-dir");
  if (bundleDirArg !== undefined) {
    requireUpdate(flags.size === 1, "INVALID_ARGUMENTS", "--bundle-dir cannot be combined with individual file flags");
    const bundleDir = windowsHostFs.physicalPath(resolve(bundleDirArg), true);
    manifestPath = join(bundleDir, "manifest.json");
    manifestSigPath = join(bundleDir, "manifest.json.sig");
    revocationPath = join(bundleDir, "revocations.json");
    revocationSigPath = join(bundleDir, "revocations.json.sig");
    const rawManifest = parseUpdateManifest(windowsHostFs.readSmallFile(manifestPath, MAX_METADATA_BYTES));
    packagePath = join(bundleDir, rawManifest.package.fileName);
  } else {
    const m = flags.get("--manifest");
    const ms = flags.get("--manifest-sig");
    const p = flags.get("--package");
    const r = flags.get("--revocations");
    const rs = flags.get("--revocations-sig");
    requireUpdate(
      m && ms && p && r && rs,
      "INVALID_ARGUMENTS",
      "Usage: AliasModeUpdate.exe check (--bundle-dir <dir> | --manifest <file> --manifest-sig <file> --package <file> --revocations <file> --revocations-sig <file>)",
    );
    manifestPath = resolve(m);
    manifestSigPath = resolve(ms);
    packagePath = resolve(p);
    revocationPath = resolve(r);
    revocationSigPath = resolve(rs);
  }

  const report = verifyUpdatePackage({
    rootPath,
    manifestPath,
    manifestSigPath,
    packagePath,
    revocationPath,
    revocationSigPath,
    trust,
    host: windowsHostFs,
  });

  console.log(
    JSON.stringify({
      ok: true,
      mode: "check-only",
      channel: report.channel,
      installed: {
        appVersion: report.installed.appVersion,
        forkBuild: report.installed.forkBuild,
        gitRevision: report.installed.gitRevision,
        launcherProtocol: report.installed.launcherProtocol,
      },
      candidate: {
        appVersion: report.manifest.appVersion,
        forkBuild: report.manifest.forkBuild,
        gitRevision: report.manifest.gitRevision,
        publishedAt: report.manifest.publishedAt,
        packageFileName: report.manifest.package.fileName,
        packageSize: report.manifest.package.size,
        packageSha256: report.manifest.package.sha256,
        fileCount: report.manifest.package.fileCount,
        totalUnpackedBytes: report.manifest.package.totalUnpackedBytes,
        manifestSha256: report.manifestSha256,
        signerKeyId: report.manifestSignerKeyId,
      },
      revocation: report.revocation,
    }),
  );
}

function runCheckRevocations(args: readonly string[]): void {
  const rootPath = resolveOwnManagedRoot();
  const trust = embeddedTrust();
  const flags = parseFlags(args, new Set(["--revocations", "--revocations-sig"]));
  const rev = flags.get("--revocations");
  const sig = flags.get("--revocations-sig");
  requireUpdate(
    rev && sig,
    "INVALID_ARGUMENTS",
    "Usage: AliasModeUpdate.exe check-revocations --revocations <file> --revocations-sig <file>",
  );
  const installed = inspectInstalledManagedRoot(rootPath, trust, windowsHostFs);
  const verified = verifyRevocationBundle(
    { revocationPath: resolve(rev), revocationSigPath: resolve(sig) },
    trust,
    installed.revocationFloor,
    Date.now(),
    windowsHostFs,
  );
  console.log(
    JSON.stringify({
      ok: true,
      mode: "check-revocations",
      channel: trust.channel,
      sequence: verified.list.sequence,
      issuedAt: verified.list.issuedAt,
      expiresAt: verified.list.expiresAt,
      signerKeyId: verified.signerKeyId,
      revokedKeyCount: verified.list.revokedKeys.length,
      revokedReleaseCount: verified.list.revokedReleases.length,
    }),
  );
}

function runStatus(args: readonly string[]): void {
  requireUpdate(args.length === 0, "INVALID_ARGUMENTS", "Usage: AliasModeUpdate.exe status");
  const rootPath = resolveOwnManagedRoot();
  const trust = embeddedTrust();
  const installed = inspectInstalledManagedRoot(rootPath, trust, windowsHostFs);
  console.log(
    JSON.stringify({
      ok: true,
      mode: "status",
      channel: trust.channel,
      installed: {
        appVersion: installed.appVersion,
        forkBuild: installed.forkBuild,
        gitRevision: installed.gitRevision,
        launcherProtocol: installed.launcherProtocol,
      },
      minRevocationSequence: installed.revocationFloor.minSequence,
      trustedKeyIds: [...trust.keys.keys()],
    }),
  );
}

export function runUpdaterCli(argv = process.argv.slice(2)): void {
  const [command, ...rest] = argv;
  if (command === "check") {
    runCheck(rest);
  } else if (command === "check-revocations") {
    runCheckRevocations(rest);
  } else if (command === "status") {
    runStatus(rest);
  } else {
    throw new UpdateRefusal(
      "INVALID_ARGUMENTS",
      "Supported commands (check-only stage): check, check-revocations, status",
    );
  }
}

if (import.meta.main) {
  try {
    runUpdaterCli();
    process.exit(0);
  } catch (error) {
    const code = error instanceof UpdateRefusal ? error.code : "PACKAGE_CORRUPT";
    const message = error instanceof UpdateRefusal ? error.message : "Update verification failed";
    console.error(JSON.stringify({ ok: false, code, message }));
    process.exit(1);
  }
}
