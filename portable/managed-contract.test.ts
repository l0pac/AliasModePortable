import { afterEach, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { marker, plain } from "./layout.ts";
import { journal, pointer, select } from "./managed-contract.ts";
import manifest from "./managed-marker.json";

const roots: string[] = [];
afterEach(() => {
  for (const root of roots.splice(0)) rmSync(root, { force: true, recursive: true });
});

function fixture() {
  const root = mkdtempSync(join(tmpdir(), "managed-test-"));
  roots.push(root);
  const key = "a".repeat(32);
  const pair = join(root, "sets", key);
  const app = join(pair, "app");
  const write = (name: string, value: string) => writeFileSync(join(root, name), value);
  write(marker, JSON.stringify(manifest));
  write("current.json", pointer(key));
  write("journal.json", journal(key));
  for (const file of ["AliasModePortable.exe", "aliasmode-cli.exe", "aliasmode-mcp.exe"]) write(file, "");
  for (const dir of ["firefox", "playwright/node", "playwright/agent"]) mkdirSync(join(app, dir), { recursive: true });
  for (const file of ["aliasmode.exe", "aliasmode-mcp.exe", "aliasmode-sidecar.exe", "firefox/aliasmode.exe",
    "playwright/node/node.exe", "playwright/agent/mcp-host.mjs", "playwright/agent/managed-host.mjs",
    "playwright/agent/managed-host.node"]) {
    writeFileSync(join(app, file), "");
  }
  const check = () => select(root, app, (path, dir = false) => plain(path, dir));
  return { root, pair, app, key, write, check };
}

test("Slim admits the bundled script without a browser or Node in the set; full still requires both", () => {
  const { root, app, check } = fixture();
  for (const dir of ["firefox", "playwright/node"]) rmSync(join(app, dir), { recursive: true });
  const slim = () => select(root, app, (file, dir = false) => plain(file, dir), true);
  expect(slim).toThrow();
  writeFileSync(join(app, "playwright/agent/sidecar.js"), "script");
  expect(slim().app).toBe(app);
  expect(check).toThrow();
  rmSync(join(app, "playwright/agent/managed-host.node"));
  expect(slim).toThrow();
});

test("only the exact relative pointer and idle journal are admissible", () => {
  const { root, pair, app, key, write, check } = fixture();
  expect(check()).toEqual({ root, pair, app, data: join(pair, "data") });
  for (const value of ["", "{}", pointer(key.toUpperCase()), pointer(key + "/../app"),
    JSON.stringify({ pair }), pointer(key) + "\n", '{"pair":"..",' + pointer(key).slice(1)]) {
    write("current.json", value);
    expect(check).toThrow();
  }
  write("current.json", pointer(key));
  for (const value of ["{}", journal("b".repeat(32)), journal(key) + " "]) {
    write("journal.json", value);
    expect(check).toThrow();
  }
});

test("incomplete writes and ambiguous markers block admission", () => {
  for (const file of ["import.block", "import.block.tmp", "import-result.json.tmp",
    "journal.json.tmp", "current.json.tmp", "portable.txt", "portable", "update.block", "update.block.tmp", "update-work"]) {
    const { write, check } = fixture();
    write(file, "");
    expect(check).toThrow();
  }
  const { pair, check } = fixture();
  writeFileSync(join(pair, marker), JSON.stringify(manifest));
  expect(check).toThrow();
});

test("a redirected sets directory cannot select an external application", () => {
  const { root, check } = fixture();
  rmSync(join(root, "sets"), { recursive: true });
  const external = fixture();
  symlinkSync(join(external.root, "sets"), join(root, "sets"), process.platform === "win32" ? "junction" : "dir");
  expect(check).toThrow();
});
