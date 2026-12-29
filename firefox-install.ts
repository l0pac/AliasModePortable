import { accessSync, constants, createWriteStream, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import { pipeline } from "node:stream/promises";
import { browserEnvText, sha256File, windowsSystemTool } from "./browser-install.ts";
import { systemProxyFetch } from "./system-proxy.ts";
import { physicalPath } from "./portable/layout.ts";

export interface FirefoxRuntimeBuild {
  platform: NodeJS.Platform;
  arch: string;
  executablePath: string;
  archiveSha256: string;
  executableSha256: string;
}

export const FIREFOX_RUNTIME_VERSION = "159.0-beta.43";
const FIREFOX_RUNTIME_RELEASE = `aliasmode-runtime-${FIREFOX_RUNTIME_VERSION}-r3`;
const FIREFOX_RELEASE_BASE = `https://github.com/aliasmode/aliasmode-firefox/releases/download/${FIREFOX_RUNTIME_RELEASE}`;

export const FIREFOX_RUNTIME_BUILDS: readonly FirefoxRuntimeBuild[] = [
  {
    platform: "linux", arch: "x64", executablePath: "aliasmode",
    archiveSha256: "7be85179b9a897f4634f8bee42d7f5a7027ccd25b8a7926eca0476638a75086b",
    executableSha256: "08c6ca7a57a0dbcbe09345a92bbc26b9ced383e685d17b8e18fe067b260edfd2",
  },
  {
    platform: "darwin", arch: "arm64", executablePath: "AliasMode.app/Contents/MacOS/aliasmode",
    archiveSha256: "38fb40963eedb631dec187c737a8b999750918e0564ba4b95b4e4cfa2cd7d0f4",
    executableSha256: "be88c998630d28351f0fd0a8450a64a534bf4a96eb321c9966bb5891e332998b",
  },
  {
    platform: "darwin", arch: "x64", executablePath: "AliasMode.app/Contents/MacOS/aliasmode",
    archiveSha256: "eeb48f6c72b974802571f9ff73f53cbcb3ccd2efa0e3184bec52bd6a636f72e0",
    executableSha256: "7622cd6f3619f83a1dbb4e558d7312d919023bd6c659b31bf5d3ce12697d1fc5",
  },
  {
    platform: "win32", arch: "x64", executablePath: "aliasmode.exe",
    archiveSha256: "3f90bb44d15c8e27a8fb360e973e66204927d991368cbaf102e5765b72004961",
    executableSha256: "a3da874e625ea1a0927ce2403d21abe7170263f16544bd60973672f312a17c85",
  },
];

export function firefoxBuildForHost(
  platform: NodeJS.Platform = process.platform,
  arch: string = process.arch,
  builds = FIREFOX_RUNTIME_BUILDS,
): FirefoxRuntimeBuild {
  const build = builds.find((candidate) => candidate.platform === platform && candidate.arch === arch);
  if (!build) {
    const host = platform === "darwin" ? "macOS" : platform === "linux" ? "Linux" : platform;
    throw new Error(`No approved AliasMode Firefox archive is available for ${host} ${arch}`);
  }
  return build;
}

export function firefoxReleaseArchiveUrl(build: FirefoxRuntimeBuild): string {
  const name = build.platform === "linux" && build.arch === "x64"
    ? `aliasmode-${FIREFOX_RUNTIME_VERSION}-lin.x86_64.zip`
    : build.platform === "darwin" && build.arch === "arm64"
      ? `aliasmode-${FIREFOX_RUNTIME_VERSION}-mac.arm64.zip`
      : build.platform === "darwin" && build.arch === "x64"
        ? `aliasmode-${FIREFOX_RUNTIME_VERSION}-mac.x86_64.zip`
        : build.platform === "win32" && build.arch === "x64"
          ? `aliasmode-${FIREFOX_RUNTIME_VERSION}-win.x86_64.zip`
          : "";
  if (!name) throw new Error(`No approved AliasMode Firefox release archive is available for ${build.platform} ${build.arch}`);
  return `${FIREFOX_RELEASE_BASE}/${name}`;
}

function temporaryDirectoryIdentity(path: string): string {
  const stat = lstatSync(path);
  return `${stat.dev}:${stat.ino}`;
}

function removeOwnedTemporaryDirectory(path: string, parent: string, prefix: string, portable: boolean, identity: string): void {
  if (portable) {
    try {
      const target = resolve(path);
      const owner = resolve(parent);
      if (dirname(target) !== owner || !basename(target).startsWith(prefix)) return;
      physicalPath(owner, true);
      physicalPath(target, true);
      if (temporaryDirectoryIdentity(target) !== identity) return;
    } catch (error) {
      // The path may now resolve outside portable data. Leaving a temp folder
      // is safer than recursively deleting through a changed reparse point.
      return;
    }
  }
  try { rmSync(path, { recursive: true, force: true }); }
  catch (error) { if (!portable) throw error; }
}

async function downloadFirefoxArchive(
  build: FirefoxRuntimeBuild,
  cwd: string,
  fetcher: (input: string) => Promise<Response>,
  portable = false,
): Promise<{ archive: string; cleanup: () => void }> {
  const prefix = ".aliasmode-firefox-download-";
  const directory = mkdtempSync(join(cwd, prefix));
  const identity = temporaryDirectoryIdentity(directory);
  const archive = join(directory, firefoxReleaseArchiveUrl(build).split("/").at(-1)!);
  try {
    const response = await fetcher(firefoxReleaseArchiveUrl(build));
    if (!response.ok) throw new Error("approved AliasMode Firefox release download failed");
    // Bun 1.2.21 can leave Bun.write(Response) pending for streamed redirects.
    await pipeline(response.body as unknown as import("node:stream/web").ReadableStream, createWriteStream(archive));
    return { archive, cleanup: () => removeOwnedTemporaryDirectory(directory, cwd, prefix, portable, identity) };
  } catch (error) {
    removeOwnedTemporaryDirectory(directory, cwd, prefix, portable, identity);
    throw error;
  }
}

async function extractFirefoxArchive(archive: string, destination: string, platform: NodeJS.Platform): Promise<void> {
  const command = platform === "darwin" ? ["ditto", "-x", "-k", archive, destination]
    : platform === "win32" ? [windowsSystemTool("tar.exe"), "-xf", archive, "-C", destination]
      : ["unzip", "-q", archive, "-d", destination];
  if (!(platform === "win32" ? existsSync(command[0]!) : Bun.which(command[0]!))) throw new Error(`Firefox setup requires ${command[0]}`);
  const child = Bun.spawn(command, { stdout: "ignore", stderr: "inherit" });
  if (await child.exited !== 0) throw new Error("AliasMode Firefox archive extraction failed");
}

export async function installFirefox(
  options: { archive?: string; cwd?: string; platform?: NodeJS.Platform; arch?: string; writeEnv?: boolean; reuseInstalled?: boolean; portableRoot?: string },
  dependencies: {
    builds?: readonly FirefoxRuntimeBuild[];
    extract?: (archive: string, destination: string, platform: NodeJS.Platform) => Promise<void>;
    fetch?: (input: string) => Promise<Response>;
  } = {},
): Promise<{ path: string; sha256: string }> {
  const platform = options.platform ?? process.platform;
  const build = firefoxBuildForHost(platform, options.arch ?? process.arch, dependencies.builds);
  const cwd = resolve(options.cwd ?? process.cwd());
  const portable = options.portableRoot !== undefined;
  if (!portable) mkdirSync(cwd, { recursive: true });
  const checkDirectory = (path: string) => {
    if (portable) physicalPath(path, true);
  };
  const checkFile = (path: string) => {
    if (portable) physicalPath(path, false);
  };
  if (portable) {
    if (resolve(options.portableRoot!) !== cwd) throw new Error("Portable Firefox root does not match its runtime directory");
    physicalPath(cwd, true);
  }
  const cache = join(cwd, "browser");
  const installedRoot = join(cache, `firefox-${platform}-${build.arch}-${build.archiveSha256.slice(0, 16)}`);
  const installedExecutable = join(installedRoot, build.executablePath);
  const entryExists = (path: string) => {
    try { lstatSync(path); return true; }
    catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return false;
      throw error;
    }
  };
  if (portable) {
    checkDirectory(cwd);
    if (entryExists(cache)) checkDirectory(cache);
    if (entryExists(installedRoot)) checkDirectory(installedRoot);
  }
  if (options.reuseInstalled && entryExists(installedRoot)) {
    if (!entryExists(installedExecutable)) throw new Error("Pinned Firefox cache directory already exists but is incomplete");
    checkFile(installedExecutable);
    const sha256 = await sha256File(installedExecutable);
    checkFile(installedExecutable);
    if (sha256 !== build.executableSha256) throw new Error("Cached AliasMode Firefox executable does not match its approved SHA-256");
    return { path: installedExecutable, sha256 };
  }
  const downloaded = options.archive
    ? undefined
    : await downloadFirefoxArchive(build, cwd, dependencies.fetch ?? systemProxyFetch, portable);
  const archive = options.archive ? resolve(options.archive) : downloaded!.archive;
  try {
    if (await sha256File(archive) !== build.archiveSha256) {
      throw new Error("AliasMode Firefox archive does not match the approved host build SHA-256");
    }
    if (!entryExists(cache)) mkdirSync(cache);
    checkDirectory(cache);
    // A new directory leaves any previously installed, running browser untouched.
    const runtimePrefix = `firefox-${platform}-${build.arch}-`;
    const root = mkdtempSync(join(cache, runtimePrefix));
    const rootIdentity = temporaryDirectoryIdentity(root);
    try {
      checkDirectory(root);
      await (dependencies.extract ?? extractFirefoxArchive)(archive, root, platform);
      const path = join(root, build.executablePath);
      checkFile(path);
      const sha256 = await sha256File(path);
      checkFile(path);
      if (sha256 !== build.executableSha256) throw new Error("AliasMode Firefox executable does not match its approved SHA-256");
      if (platform !== "win32") accessSync(path, constants.X_OK);
      if (options.reuseInstalled) {
        if (entryExists(installedRoot)) throw new Error("Pinned Firefox cache directory already exists but is incomplete");
        const { renameSync } = await import("node:fs");
        checkDirectory(cache);
        checkDirectory(root);
        renameSync(root, installedRoot);
        checkDirectory(installedRoot);
        const installedPath = join(installedRoot, build.executablePath);
        checkFile(installedPath);
        if (await sha256File(installedPath) !== build.executableSha256) throw new Error("Installed AliasMode Firefox executable changed during placement");
        checkFile(installedPath);
        if (options.writeEnv !== false) {
          const envPath = join(cwd, ".env");
          const current = existsSync(envPath) ? readFileSync(envPath, "utf8") : "";
          const newline = current.includes("\r\n") || platform === "win32" ? "\r\n" : "\n";
          writeFileSync(envPath, browserEnvText(current, installedPath, sha256, newline, "ALIASMODE_FIREFOX"), "utf8");
        }
        return { path: installedPath, sha256 };
      }
      if (options.writeEnv !== false) {
        const envPath = join(cwd, ".env");
        const current = existsSync(envPath) ? readFileSync(envPath, "utf8") : "";
        const newline = current.includes("\r\n") || platform === "win32" ? "\r\n" : "\n";
        writeFileSync(envPath, browserEnvText(current, path, sha256, newline, "ALIASMODE_FIREFOX"), "utf8");
      }
      return { path, sha256 };
    } catch (error) {
      removeOwnedTemporaryDirectory(root, cache, runtimePrefix, portable, rootIdentity);
      throw error;
    }
  } finally {
    downloaded?.cleanup();
  }
}

/** Firefox installation path used by slim managed builds. */
export function installPortableFirefox(
  root: string,
  dependencies: Parameters<typeof installFirefox>[1] = {},
): Promise<{ path: string; sha256: string }> {
  const target = resolve(root);
  const missing: string[] = [];
  let current = target;
  while (true) {
    try {
      lstatSync(current);
      physicalPath(current, true);
      break;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      const parent = dirname(current);
      if (parent === current) throw new Error("Portable Firefox root has no physical parent");
      missing.push(current);
      current = parent;
    }
  }
  for (const directory of missing.reverse()) {
    physicalPath(dirname(directory), true);
    mkdirSync(directory);
    physicalPath(directory, true);
  }
  return installFirefox({ cwd: target, portableRoot: target, writeEnv: false, reuseInstalled: true }, dependencies);
}
