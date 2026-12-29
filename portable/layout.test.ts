import { afterEach, expect, test } from "bun:test";
import { cpSync, existsSync, mkdirSync, mkdtempSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { FIREFOX_RUNTIME_BUILDS, FIREFOX_RUNTIME_VERSION } from "../firefox-install.ts";
import slim from "./slim-browser.json";
import { firefoxSha256, marker, portableLayout } from "./layout.ts";

test("Slim and full Windows pins match the official Firefox runtime", () => {
  const build = FIREFOX_RUNTIME_BUILDS.find(b => b.platform === "win32" && b.arch === "x64")!;
  expect(slim.firefox).toEqual({ executable: build.executablePath, version: FIREFOX_RUNTIME_VERSION,
    sha256: build.executableSha256, archiveSha256: build.archiveSha256 });
  expect(firefoxSha256).toBe(build.executableSha256);
});

const roots: string[] = [];
afterEach(() => {
  for (const root of roots.splice(0)) rmSync(root, { force: true, recursive: true });
});

function fixture() {
  const tmp = mkdtempSync(join(tmpdir(), "fork-layout-"));
  roots.push(tmp);
  const root = join(tmp, "Копия 1");
  const app = join(root, "app");
  mkdirSync(app, { recursive: true });
  return { tmp, root, app, exe: join(app, "aliasmode-sidecar.exe"), data: join(root, "data") };
}

test("legacy marker, corrupt schema or missing manifest cannot create a profile", () => {
  const { root, app, exe, data } = fixture();
  writeFileSync(join(app, "portable.txt"), "");
  expect(() => portableLayout(exe, [])).toThrow();
  for (const value of ["", "{}", '{"schema":2}', '{"schema":1,"path":".."}']) {
    writeFileSync(join(root, marker), value);
    expect(() => portableLayout(exe, [])).toThrow();
  }
  expect(existsSync(data)).toBe(false);
});

test("desktop, CLI and MCP follow the executable after a move, regardless of cwd", () => {
  const { tmp, root, exe, data } = fixture();
  cpSync(join(import.meta.dir, marker), join(root, marker));
  const args = ["start", "--state-root", data, "--desktop-root", data, "--default-state-root", data, "--db",
    join(data, "profiles.sqlite"), "--data-root", join(data, "profiles")];
  expect(portableLayout(exe, args).ALIASMODE_STATE_ROOT).toBe(data);
  for (const flag of ["--state-root", "--desktop-root", "--default-state-root", "--db", "--data-root"]) {
    expect(() => portableLayout(exe, [...args, flag, tmp])).toThrow();
    expect(() => portableLayout(exe, [flag + "=" + tmp])).toThrow();
  }
  const moved = join(tmp, "Копия 2");
  renameSync(root, moved);
  const relocated = join(moved, "app", "aliasmode-sidecar.exe");
  expect(() => portableLayout(relocated, args)).toThrow();
  const env = portableLayout(relocated, ["__mcp", "version"]);
  expect(env.ALIASMODE_RUNTIME_DESCRIPTOR).toBe(join(moved, "data", "agent-runtime.json"));
  expect(env.ALIASMODE_DESKTOP_EXE).toBe(join(moved, "app", "aliasmode.exe"));
  const standalone = Object.assign({ ALIASMODE_FIREFOX_BINARY_SHA256: "untrusted" }, env);
  expect(standalone.ALIASMODE_FIREFOX_BINARY_PATH).toBe(join(moved, "app", "firefox", "aliasmode.exe"));
  expect(standalone.ALIASMODE_FIREFOX_BINARY_SHA256).toBe("a3da874e625ea1a0927ce2403d21abe7170263f16544bd60973672f312a17c85");
  expect(env.ALIASMODE_STATE_ROOT).toBe(join(moved, "data"));
  expect(env.ALIASMODE_DEFAULT_DATA_DIR).toBe(join(moved, "data"));
  expect(env.ALIASMODE_DATA_DIR).toBe(join(moved, "data"));
  expect(env.ALIASMODE_RUNTIMES_DIR).toBe(join(moved, "data", "runtimes"));
  expect(env.ALIASMODE_STORAGE_WARNING).toBe("");
  expect(existsSync(root)).toBe(false);
});

test("a data junction is rejected before writing through it", () => {
  const { tmp, root, exe, data } = fixture();
  cpSync(join(import.meta.dir, marker), join(root, marker));
  const external = join(tmp, "external");
  mkdirSync(external);
  symlinkSync(external, data, process.platform === "win32" ? "junction" : "dir");
  expect(() => portableLayout(exe, [])).toThrow();
  expect(existsSync(join(external, "tmp"))).toBe(false);
});
