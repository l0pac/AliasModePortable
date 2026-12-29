// The same manifest is embedded by Rust and Bun. Neither trusts a path from the file.
import { lstatSync, mkdirSync, readFileSync, readdirSync, realpathSync } from "node:fs";
import { basename, dirname, isAbsolute, join, parse, resolve, sep } from "node:path";
import manifest from "./aliasmode-portable.json";
import { slimPortableBuild } from "../paths.ts";

export const marker = "aliasmode-portable.json";
// Portable builds verify this same pinned executable before packaging.
export const firefoxSha256 = "b6fd16ae4f34bc8941a4237fd728b973d0b304a405bf7db0305fbbb433a4a5db";

// Check the original spelling, drive first. realpath alone would silently
// admit an alias through a junction. Never case-fold distinct NTFS entries.
function verifiedPath(path: string, directory: boolean, inspect: ((path: string) => void) | undefined,
  parentError: string, targetError: string) {
  const resolved = resolve(path);
  const parsed = parse(resolved);
  const parts = resolved.slice(parsed.root.length).split(sep).filter(Boolean);
  const prefixes = parts.map((_, index) => join(parsed.root, ...parts.slice(0, index + 1)));
  const stats = prefixes.map((prefix, index) => {
    const last = index === prefixes.length - 1;
    inspect?.(prefix);
    const stat = lstatSync(prefix, { bigint: true });
    const ok = last ? (directory ? stat.isDirectory() : stat.isFile() && stat.nlink === 1n) : stat.isDirectory();
    if (stat.isSymbolicLink() || !ok) throw new Error(last ? targetError : parentError);
    return stat;
  });
  if (!prefixes.length) {
    inspect?.(resolved);
    const stat = lstatSync(resolved, { bigint: true });
    if (stat.isSymbolicLink() || !(directory ? stat.isDirectory() : stat.isFile() && stat.nlink === 1n)) {
      throw new Error(targetError);
    }
    return realpathSync.native(resolved);
  }
  const physical = realpathSync.native(resolved);
  const canonical = parse(physical);
  const canonicalParts = physical.slice(canonical.root.length).split(sep).filter(Boolean);
  if (parsed.root.toUpperCase() !== canonical.root.toUpperCase() || parts.length !== canonicalParts.length) {
    throw new Error(prefixes.length > 1 ? parentError : targetError);
  }
  let canonicalPrefix = canonical.root;
  for (let index = 0; index < prefixes.length; index++) {
    canonicalPrefix = join(canonicalPrefix, canonicalParts[index]!);
    const target = lstatSync(canonicalPrefix, { bigint: true });
    const source = stats[index]!;
    if (source.dev !== target.dev || source.ino !== target.ino ||
        source.isDirectory() !== target.isDirectory() || source.isFile() !== target.isFile()) {
      throw new Error(index < prefixes.length - 1 ? parentError : targetError);
    }
  }
  return physical;
}

export function physicalPath(path: string, directory: boolean, inspect?: (path: string) => void) {
  return verifiedPath(path, directory, inspect, "Redirected portable parent", "Unsafe portable path");
}

export function plain(path: string, directory: boolean) {
  const error = "Portable storage must not redirect to another location";
  if (!isAbsolute(path)) throw new Error(error);
  verifiedPath(path, directory, undefined, error, error);
}

export function packageRoot(executable: string) {
  const app = dirname(resolve(executable));
  if (basename(app) !== "app") throw new Error("Expected the portable app folder");
  plain(app, true);
  const root = dirname(app);
  const file = join(root, marker);
  plain(file, false);
  if (lstatSync(file).size > 1024 || readFileSync(file, "utf8").trim() !== JSON.stringify(manifest)) {
    throw new Error("Invalid portable manifest");
  }
  return root;
}

export function portableLayout(executable: string, args: readonly string[], pair?: string) {
  const root = pair ?? packageRoot(executable);
  const app = join(root, "app");
  const data = join(root, "data");
  const flags = new Map([
    ["--state-root", data], ["--desktop-root", data], ["--default-state-root", data],
    ["--db", join(data, "profiles.sqlite")], ["--data-root", join(data, "profiles")],
  ]);
  for (const [i, arg] of args.entries()) {
    const expected = flags.get(arg.split("=")[0]!);
    if (!expected) continue;
    const value = args[i + 1];
    if (arg.includes("=") || !value || resolve(value) !== expected) {
      throw new Error("Portable data paths cannot be overridden");
    }
  }
  if (!pair) mkdirSync(data, { recursive: true });
  plain(data, true);
  const tmp = join(data, "tmp");
  // A Slim runtime/version check may precede the very first import.
  const versionOnly = slimPortableBuild && args.length === 2 && args[0] === "__mcp" && args[1] === "version";
  if (!versionOnly) mkdirSync(tmp, { recursive: true });
  if (!versionOnly || lstatSync(tmp, { throwIfNoEntry: false })) plain(tmp, true);
  for (const entry of readdirSync(data, { withFileTypes: true })) {
    plain(join(data, entry.name), entry.isDirectory());
  }
  return {
    ALIASMODE_STATE_ROOT: data,
    ALIASMODE_DEFAULT_DATA_DIR: data,
    ALIASMODE_DATA_DIR: data,
    ALIASMODE_RUNTIMES_DIR: join(data, "runtimes"),
    ALIASMODE_STORAGE_WARNING: "",
    ALIASMODE_RUNTIME_DESCRIPTOR: join(data, "agent-runtime.json"),
    ALIASMODE_DESKTOP_EXE: join(app, "aliasmode.exe"),
    ALIASMODE_FIREFOX_BINARY_PATH: slimPortableBuild
      ? join(data, "runtimes", "browser", "firefox-pending", "aliasmode.exe")
      : join(app, "firefox", "aliasmode.exe"),
    ALIASMODE_FIREFOX_BINARY_SHA256: firefoxSha256,
    ALIASMODE_PLAYWRIGHT_RUNTIME: join(app, "playwright"),
    TEMP: join(data, "tmp"), TMP: join(data, "tmp"), TMPDIR: join(data, "tmp"),
  };
}
