/** Root-only update helper. Trust is fixed at build time. */
import { writeSync } from "node:fs";
import { receiveFeed } from "./feed.ts";
import { restartDesktop, waitForDesktop, withFeedLease } from "./windows.ts";
import { basename, dirname, join, resolve } from "node:path";
import { isSha256Hex, failureCode, requireUpdate, UpdateRefusal } from "./contract.ts";
import { block, idleUndo, pendingStatus, recover, tornWrite } from "./recover.ts";
import { apply, decisionDigest, rollback } from "./transaction.ts";
import { embeddedTrust, importTrust } from "./trust.ts";
import { importPendingAt, inspectIdleTemps, managedImport, pendingImportStatus, recoverImport } from "./import-transaction.ts";
import { refusal } from "../import-source.ts";
import { advanceRevocationFloor, inspectInstalledManagedRoot, verifyUpdatePackageAndAdvanceRevocationFloor } from "./verify.ts";
import { windowsHostFs } from "./windows.ts";
import { launchContext } from "../managed-contract.ts";
import { treeHash } from "./tree.ts";
import { slimPortableBuild } from "../../paths.ts";

const UPDATER_EXE_NAME = "AliasModeUpdate.exe";

function resolveOwnManagedRoot(): string {
  const exe = windowsHostFs.executablePath();
  if (slimPortableBuild) {
    const root = dirname(dirname(exe));
    const helper = join(root, UPDATER_EXE_NAME);
    requireUpdate(exe === join(root, "runtime/bun.exe") &&
      windowsHostFs.physicalPath(process.argv[1]!, false) === join(root, "slim/AliasModeUpdate.js") &&
      windowsHostFs.physicalPath(helper, false) === helper,
      "INVALID_INSTALLED_ROOT", "Wrong Slim updater");
    return root;
  }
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

function runCheck(args: readonly string[], installing: boolean): void {
  const rootPath = resolveOwnManagedRoot();
  const trust = embeddedTrust();

  const flags = parseFlags(
    args,
    new Set([...(installing ? ["--expected-digest"] : []), "--bundle-dir", "--manifest", "--manifest-sig", "--package", "--revocations", "--revocations-sig"]),
  );

  let manifestPath: string;
  let manifestSigPath: string;
  let packagePath: string | undefined;
  let revocationPath: string;
  let revocationSigPath: string;

  const expectedDigest = flags.get("--expected-digest");
  requireUpdate(expectedDigest === undefined || isSha256Hex(expectedDigest), "INVALID_ARGUMENTS", "Invalid digest");
  flags.delete("--expected-digest");
  const bundleDirArg = flags.get("--bundle-dir");
  requireUpdate(!installing || bundleDirArg, "INVALID_ARGUMENTS", "Expected --bundle-dir");
  if (bundleDirArg !== undefined) {
    requireUpdate(flags.size === 1, "INVALID_ARGUMENTS", "--bundle-dir cannot be combined with individual file flags");
    const bundleDir = windowsHostFs.physicalPath(resolve(bundleDirArg), true);
    manifestPath = join(bundleDir, "manifest.json");
    manifestSigPath = join(bundleDir, "manifest.json.sig");
    revocationPath = join(bundleDir, "revocations.json");
    revocationSigPath = join(bundleDir, "revocations.json.sig");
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

  const options = {
    rootPath,
    manifestPath,
    manifestSigPath,
    packagePath,
    revocationPath,
    revocationSigPath,
    trust,
    host: windowsHostFs,
  };
  if (installing) {
    console.log(JSON.stringify({ ok: true, mode: "apply", ...apply({ ...options, expectedDigest }) }));
    return;
  }
  const report = verifyUpdatePackageAndAdvanceRevocationFloor(options);

  console.log(
    JSON.stringify({
      ok: true,
      mode: "check-only",
      digest: decisionDigest(report),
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
  const verified = advanceRevocationFloor({
    rootPath,
    revocationPath: resolve(rev),
    revocationSigPath: resolve(sig),
    trust,
    host: windowsHostFs,
  });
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
  const trust = importTrust();
  windowsHostFs.withGateLock(rootPath, () => printStatus(rootPath, trust));
}

function printStatus(rootPath: string, trust: ReturnType<typeof importTrust>) {
  if (windowsHostFs.exists(join(rootPath, block))) {
    requireUpdate(trust, "UNTRUSTED_BUILD", "Update recovery requires trusted keys");
    const { kind, phase } = pendingStatus(rootPath, trust);
    console.log(JSON.stringify({ ok: true, mode: "status", recoveryRequired: true, importPending: false, kind, phase }));
    return;
  }
  if (importPendingAt(rootPath)) {
    const phase = pendingImportStatus(rootPath, trust);
    console.log(JSON.stringify({ ok: true, mode: "status", recoveryRequired: true, importPending: true, kind: "import", phase }));
    return;
  }
  const bootstrap = !trust ? inspectIdleTemps(rootPath, trust).installed : undefined;
  if (tornWrite(rootPath)) {
    console.log(JSON.stringify({ ok: true, mode: "status", recoveryRequired: true, importPending: false, phase: "temporary" }));
    return;
  }
  const installed = bootstrap ?? inspectInstalledManagedRoot(rootPath, trust, windowsHostFs);
  const undo = idleUndo(installed.root, installed.activeKey);
  console.log(
    JSON.stringify({
      ok: true,
      mode: "status", recoveryRequired: false, importPending: false, undoPresent: !!undo,
      channel: trust?.channel ?? null,
      installed: {
        appVersion: installed.appVersion,
        forkBuild: installed.forkBuild,
        gitRevision: installed.gitRevision,
        launcherProtocol: installed.launcherProtocol,
      },
      minRevocationSequence: installed.revocationFloor.minSequence,
      trustedKeyIds: trust ? [...trust.keys.keys()] : [],
    }),
  );
}

export function runUpdaterCli(argv = process.argv.slice(2)): void {
  const [command, ...rest] = argv;
  if (slimPortableBuild && command === "__verify-full-set" && !rest.length) {
    // The stable native launcher already holds gate and session. Only a
    // previously authenticated full update may use the protocol 2 sidecar.
    const installed = inspectInstalledManagedRoot(resolveOwnManagedRoot(), embeddedTrust());
    launchContext(installed, false);
    requireUpdate(installed.origin, "INVALID_INSTALLED_ROOT", "Signed full set required");
    treeHash(installed.app, installed.origin.manifest);
    return;
  }
  if (command === "apply" || command === "check") {
    runCheck(rest, command === "apply");
  } else if (command === "recover") {
    requireUpdate(rest.length === 0, "INVALID_ARGUMENTS", "Expected recover");
    const root = resolveOwnManagedRoot();
    const trust = importTrust();
    const result = importPendingAt(root) || !trust
      ? recoverImport(root, trust) : recover(root, trust);
    console.log(JSON.stringify({ ok: true, mode: command, result }));
  } else if (command === "rollback") {
    requireUpdate(rest.length === 1 && rest[0] === "--confirm", "INVALID_ARGUMENTS", "Confirmation required");
    console.log(JSON.stringify({ ok: true, mode: command, ...rollback(resolveOwnManagedRoot(), embeddedTrust()) }));
  } else if (command === "check-revocations") {
    runCheckRevocations(rest);
  } else if (command === "status") {
    runStatus(rest);
  } else {
    throw new UpdateRefusal(
      "INVALID_ARGUMENTS",
      "Invalid command",
    );
  }
}

// A single private pipe to the native parent. Never relay paths or exception text.
function send(value: object) {
  const line = Buffer.from(JSON.stringify(value) + "\n");
  requireUpdate(writeSync(1, line) === line.length, "SHUTDOWN_FAILED", "Desktop pipe closed");
}

async function runFeed(args: string[]) {
  const rootPath = resolveOwnManagedRoot();
  const trust = embeddedTrust(); // always before acquiring the lease or touching the network
  const [command, digest, pid, mode] = args;
  const installing = command === "feed-install";
  requireUpdate(installing ? args.length === 4 && isSha256Hex(digest) &&
    /^[1-9][0-9]{0,9}$/.test(pid!) && Number(pid) <= 0xffffffff &&
    (mode === "background" || mode === "normal") : args.length === 1,
    "INVALID_ARGUMENTS", "Invalid feed operation");
  let exited = false;
  try {
    const status = await withFeedLease(rootPath, () => receiveFeed({
      rootPath, trust, host: windowsHostFs,
      get: (url, init) => fetch(url, { ...init, tls: { rejectUnauthorized: true } }),
      install: installing ? {
        digest: digest!,
        progress: (downloaded, total) => send({ state: "download", downloaded, total }),
        apply(bundle) {
          send({ state: "verify" });
          apply(bundle, app => {
            waitForDesktop(join(app, "aliasmode.exe"), Number(pid), () => send({ state: "drain" }));
            exited = true;
          });
        },
      } : undefined,
    }));
    if (!installing) send(status);
  } finally {
    // All locks released. The stable launcher also reconciles a pending journal.
    if (exited) restartDesktop(rootPath, mode === "background");
  }
}

if (import.meta.main) {
  const args = process.argv.slice(2);
  if (args[0] === "portable-import") {
    try {
      const { readWindowsProcessSnapshotNative } = await import("../../launcher.ts");
      const result = managedImport(resolveOwnManagedRoot(), args.slice(1), readWindowsProcessSnapshotNative, importTrust());
      console.log(JSON.stringify(result));
      process.exit(0);
    } catch (error) {
      console.error("Import refused:", refusal(error));
      process.exit(1);
    }
  }
  if (args[0] === "feed-check" || args[0] === "feed-install") {
    try {
      await runFeed(args);
    } catch (error) {
      try { send({ state: "refused", code: failureCode(error) }); } catch { /* parent exited */ }
      process.exit(1);
    }
    process.exit(0);
  }
  try {
    runUpdaterCli();
    process.exit(0);
  } catch (error) {
    const code = failureCode(error);
    const message = "Portable update refused";
    console.error(JSON.stringify({ ok: false, code, message }));
    process.exit(1);
  }
}
