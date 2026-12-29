/** Run against a fresh managed Slim build and a separately bootstrapped runtime. */
import { expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, renameSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ProfileStore } from "../store.ts";
import { ALIASMODE_VERSION as current } from "../version.ts";
import { baseline, legacy } from "./import-schema.ts";
import { checkDatabase } from "./import-source.ts";
import { discard, treeHash } from "./update/tree.ts";
import { windowsHostFs as fs } from "./update/windows.ts";

test.each([legacy, baseline, current])("offline Slim root CLI import and relocation from %s", version => {
  const name = process.env.ALIASMODE_IMPORT_BUILD;
  const cache = process.env.ALIASMODE_TEST_CACHE;
  if (!name || !/^[a-z0-9_-]+$/i.test(name) || !cache) throw new Error("Specify a clean build name and a verified runtime directory");
  const build = fs.physicalPath(join(import.meta.dir, "../dist", name), true);
  const dir = mkdtempSync(join(tmpdir(), "slim-import-"));
  const from = join(dir, "source"), source = join(from, "profiles.sqlite");
  let root = join(dir, "Копия");
  const data = () => join(root, JSON.parse(readFileSync(join(root, "current.json"), "utf8")).pair, "data");
  const env = { ...process.env, ALIASMODE_RUNTIME_OFFLINE: "1", APPDATA: join(dir, "roaming"),
    LOCALAPPDATA: join(dir, "local"), TEMP: join(dir, "tmp"), TMP: join(dir, "tmp"), TMPDIR: join(dir, "tmp") };
  for (const path of [env.APPDATA, env.LOCALAPPDATA, env.TEMP]) mkdirSync(path);
  const cli = (args: string[], code = 0) => {
    const child = Bun.spawnSync([join(root, "aliasmode-cli.exe"), ...args], { cwd: root, env,
      windowsHide: true, stdin: "ignore", stdout: "pipe", stderr: "pipe" });
    console.log(version, args[0], child.pid, child.exitCode);
    expect(child.exitCode, child.stderr.toString().slice(0, 250)).toBe(code);
    return child.stdout.toString();
  };
  cpSync(build, root, { recursive: true, errorOnExist: true });
  expect(readdirSync(data())).toEqual([]);
  expect(existsSync(join(root, "runtime"))).toBe(false);
  cpSync(fs.physicalPath(cache, true), join(root, "runtime"), { recursive: true, errorOnExist: true });
  mkdirSync(join(from, "profiles", "example"), { recursive: true });
  writeFileSync(join(from, "profiles", "example", "fixture"), "offline");
  writeFileSync(join(from, "config.json"), '{"version":1,"mode":"local","localAnalytics":false}');
  new ProfileStore(source).close();
  const db = new Database(source);
  try {
    db.exec(`
      INSERT INTO profiles(id,fingerprint_seed,notes,cloud_version) VALUES('example',1,'saved',7);
      INSERT INTO proxy_checks(proxy_id,status,country,ip,checked_at) VALUES('test','ok','us','192.0.2.1',1);
    `);
    if (version === current) db.exec(`
      INSERT INTO proxy_exits(proxy_id,country,ip) VALUES('test','CA','192.0.2.2');
      INSERT INTO proxy_links(proxy_id,url) VALUES('test','https://fixture.invalid/');
      UPDATE profiles SET ip_check_proxy='test';
    `);
    else db.exec("DROP TABLE proxy_links; DROP TABLE proxy_exits; ALTER TABLE profiles DROP COLUMN ip_check_proxy");
    if (version === legacy) db.exec("ALTER TABLE profiles DROP COLUMN notes; ALTER TABLE profiles DROP COLUMN cloud_version");
  } finally { db.close(); }
  const before = treeHash(from), original = data();
  const args = ["--from", from, "--version", version];
  expect(JSON.parse(cli(["portable-import", "--preview", ...args]))[0].reason).toBeNull();
  expect(data()).toBe(original);
  cli(["portable-import", ...args]);
  expect(data()).not.toBe(original);
  expect(checkDatabase(data(), current)).toEqual(["example"]);
  const copy = join(data(), "profiles.sqlite");
  if (version === current) expect(readFileSync(copy)).toEqual(readFileSync(source));
  const result = new Database(copy, { readonly: true });
  try {
    const profiles: unknown[][] = result.query("SELECT notes,cloud_version,ip_check_proxy FROM profiles").values();
    expect(profiles).toEqual([
      version === legacy ? [null, null, null] : ["saved", 7, version === current ? "test" : null],
    ]);
    expect(result.query("SELECT country,ip FROM proxy_exits").values()).toEqual([
      version === current ? ["CA", "192.0.2.2"] : ["US", "192.0.2.1"],
    ]);
    expect(result.query("SELECT url FROM proxy_links").values()).toEqual(version === current ? [["https://fixture.invalid/"]] : []);
  } finally { result.close(); }
  const moved = join(dir, "Перенос");
  renameSync(root, moved);
  root = moved;
  expect(cli(["list"])).toContain("example");
  expect(readFileSync(join(data(), "profiles/example/fixture"), "utf8")).toBe("offline");
  cli(["portable-import", ...args], 1);
  expect(treeHash(from)).toBe(before);
  for (const path of [env.APPDATA, env.LOCALAPPDATA]) expect(readdirSync(path)).toEqual([]);
  discard(dir);
}, 900_000);
