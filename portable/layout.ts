// The same manifest is embedded by Rust and Bun. Neither trusts a path from the file.
import { lstatSync, mkdirSync, readFileSync, readdirSync, realpathSync } from "node:fs";
import { basename, dirname, join, relative, resolve } from "node:path";
import manifest from "./aliasmode-portable.json";

export const marker = "aliasmode-portable.json";

export function plain(path: string, directory: boolean) {
  const stat = lstatSync(path);
  if (stat.isSymbolicLink() || !(directory ? stat.isDirectory() : stat.isFile())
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

export function portableLayout(executable: string, args: readonly string[]) {
  const root = packageRoot(executable);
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
  for (const dir of [data, join(data, "tmp")]) {
    mkdirSync(dir, { recursive: true });
    plain(dir, true);
  }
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
    ALIASMODE_PLAYWRIGHT_RUNTIME: join(app, "playwright"),
    TEMP: join(data, "tmp"), TMP: join(data, "tmp"), TMPDIR: join(data, "tmp"),
  };
}
