// The same manifest is embedded by Rust and Bun. Neither trusts a path from the file.
import { lstatSync, mkdirSync, readFileSync, readdirSync, realpathSync } from "node:fs";
import { basename, dirname, join, relative, resolve } from "node:path";
import manifest from "./aliasmode-portable.json";
import { slimPortableBuild } from "../paths.ts";

export const marker = "aliasmode-portable.json";
// Portable builds verify this same pinned executable before packaging.
export const firefoxSha256 = "b6fd16ae4f34bc8941a4237fd728b973d0b304a405bf7db0305fbbb433a4a5db";

// Check the original spelling, drive first. realpath alone would silently
// admit an alias through a junction. Never case-fold distinct NTFS entries.
export function physicalPath(path: string, directory: boolean, inspect?: (path: string) => void) {
  const parents: string[] = [];
  for (let dir = dirname(path); dir !== dirname(dir); dir = dirname(dir)) parents.push(dir);
  for (const dir of parents.reverse()) {
    inspect?.(dir);
    const parent = lstatSync(dir);
    if (parent.isSymbolicLink() || !parent.isDirectory() || relative(resolve(dir), realpathSync.native(dir)) !== "") {
      throw new Error("Redirected portable parent");
    }
  }
  inspect?.(path);
  const entry = lstatSync(path);
  if (entry.isSymbolicLink() || !(directory ? entry.isDirectory() : entry.isFile() && entry.nlink === 1)
      || relative(resolve(path), realpathSync.native(path)) !== "") {
    throw new Error("Unsafe portable path");
  }
  return realpathSync.native(path);
}

export function plain(path: string, directory: boolean) {
  const stat = lstatSync(path);
  if (stat.isSymbolicLink() || !(directory ? stat.isDirectory() : stat.isFile() && stat.nlink === 1)
      || relative(path, realpathSync.native(path)) !== "") {
    throw new Error("Portable storage must not redirect to another location");
  }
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
  mkdirSync(tmp, { recursive: true });
  plain(tmp, true);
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
