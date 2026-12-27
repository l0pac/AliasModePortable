import { Database } from "bun:sqlite";
import { lstatSync, mkdirSync, readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { parseAppConfig } from "../app-config.ts";
import type { HostProcessSnapshot } from "../launcher.ts";
import { isSafeProfileId } from "../profile-id.ts";
import { ProfileStore } from "../store.ts";
import { ALIASMODE_VERSION } from "../version.ts";
import { assertClosed, ImportError } from "./import.ts";
import { RESERVED_DEVICE_PATTERN, sha256Hex, UpdateRefusal } from "./update/contract.ts";
import { copyFile, inventory } from "./update/tree.ts";
import { hashFileOnDisk } from "./update/verify.ts";
import { isSubpathOf, openSource, windowsHostFs as fs } from "./update/windows.ts";

export const legacy = "0.1.0-beta.80";
const current = ALIASMODE_VERSION;
const key = "local-api-key.json";
const database = "profiles.sqlite";
const files = ["config.json", database, "tray.json"];
const dirs = ["profiles", "extensions"];
const buffer = Buffer.allocUnsafe(1024 * 1024);
export type Scan = () => HostProcessSnapshot | null;
export type Candidate = { from: string; version: string };
export type Preview = Candidate & {
  destination: string; modified: string | null; bytes: number | null;
  localApiKey: boolean | null; reason: string | null;
};

function check(ok: unknown, reason: string): asserts ok {
  if (!ok) throw new ImportError(reason);
}

export function parseImport(args: string[]) {
  const preview = args[0] === "--preview";
  const skipKey = args.at(-1) === "--skip-local-api-key";
  const pairs = args.slice(+preview, skipKey ? -1 : undefined);
  const candidates: Candidate[] = [];
  const usage = "Use portable-import [--preview] --from <absolute data folder> --version <version> [--skip-local-api-key]";
  check(pairs.length && pairs.length % 4 === 0 && (preview || pairs.length === 4), usage);
  for (let i = 0; i < pairs.length; i += 4) {
    const [flag, from, label, version] = pairs.slice(i, i + 4);
    check(flag === "--from" && from && label === "--version" && version && !version.startsWith("--"), usage);
    candidates.push({ from, version });
  }
  return { preview, skipKey, candidates };
}

function sourcePath(root: string, from: string) {
  const path = from.replaceAll("/", "\\").replace(/\\$/, "");
  check(/^[A-Za-z]:\\./.test(path) && path.slice(3).split("\\").every(part =>
    part.length && !RESERVED_DEVICE_PATTERN.test(part) && !/[\u0000-\u001f<>:"|?*\uFFFD]|[. ]$/u.test(part)),
  "Specify an absolute local NTFS data folder without aliases or traversal.");
  const source = fs.physicalPath(path, true);
  check(!isSubpathOf(root, source) && !isSubpathOf(source, root), "Overlapping source and destination.");
  return source;
}

// No SQLite open on the original, even for preview. Opening a WAL-mode file
// read-only can still create -shm. Only change the in-memory journal flags.
export function checkDatabase(data: string, version: string) {
  const old = version === legacy && current === "0.1.0-beta.81";
  check(old || version === current, "Unsupported source version. Expected beta.80 or beta.81.");
  const config = parseAppConfig(JSON.parse(fs.readSmallFile(join(data, "config.json"), 1024 * 1024).toString()));
  check(config.mode === "local", "Only Local profiles are supported.");
  const file = join(data, database);
  const bytes = fs.plain(file, false);
  check(bytes >= 100 && bytes <= 512 * 1024 * 1024, "Invalid or oversized profile database.");
  const image = readFileSync(file);
  check(image[18] === image[19] && (image[18] === 1 || image[18] === 2), "Invalid SQLite format.");
  image[18] = image[19] = 1;
  const db = Database.deserialize(image, true);
  try {
    db.exec("PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY");
    check(ProfileStore.matchesImportSchema(db, old), "Database schema does not match the declared version.");
    check(JSON.stringify(db.query("PRAGMA integrity_check").values()) === '[["ok"]]', "Database integrity check failed.");
    check(!db.query("SELECT 1 FROM launches LIMIT 1").get(), "Active browser records found.");
    check(!db.query("SELECT 1 FROM agent_temporary_profiles LIMIT 1").get(), "Temporary browser profiles found.");
    check(!db.query("SELECT 1 FROM extensions LIMIT 1").get(), "Registered extension paths are not portable.");
    const ids = db.query<{ id: string }, []>("SELECT id FROM profiles ORDER BY id").all().map(row => row.id);
    const known = new Set(ids);
    check(ids.every(isSafeProfileId) && new Set(ids.map(id => id.toUpperCase())).size === ids.length &&
      readdirSync(join(data, "profiles"), { withFileTypes: true }).every(d => d.isDirectory() && known.has(d.name)),
    "Profile folders and database do not match.");
    return ids;
  } finally { db.close(); }
}

type Entry = { path: string; size: number; hash: string | null; modified: number; ino: string };
function entries(data: string, probe: boolean) {
  const result: Entry[] = [];
  function add(path: string, dir: boolean, size: number) {
    const file = join(data, path);
    if (!dir && probe && path !== database) openSource(file)();
    const st = lstatSync(file, { bigint: true });
    const hash = dir ? null : hashFileOnDisk(file, buffer);
    result.push({ path, size, hash, modified: Number(st.mtimeMs), ino: String(st.ino) });
  }
  for (const name of files) {
    const file = join(data, name);
    if (name === "tray.json" && !fs.exists(file)) continue;
    add(name, false, fs.plain(file, false));
  }
  for (const name of dirs) {
    const dir = join(data, name);
    if (name === "extensions" && !fs.exists(dir)) continue;
    for (const item of inventory(dir, false, 70, n => n.toLowerCase() === key ||
      /(?:\.sqlite|\.db)-(?:shm|wal|journal)$/i.test(n))) {
      add(item.path ? name + "/" + item.path : name, item.dir, item.size);
    }
  }
  return result;
}

function contents(items: Entry[]) {
  return items.map(({ path, size, hash }) => [path, size, hash]);
}

function snapshot(source: string, skipKey: boolean, info?: Preview) {
  const names = readdirSync(source).sort();
  const keys = names.filter(n => n.toLowerCase() === key);
  if (info) info.localApiKey = !!keys.length;
  check(keys.length <= 1, "Ambiguous key filename.");
  // Never open, hash or copy the key, even when skipping it.
  for (const n of names) {
    check(!/^(?:profiles\.sqlite-(?:wal|shm|journal)|pending-sync\.sqlite(?:-.*)?)$/i.test(n),
      "Source has live database or pending changes.");
    check(![...files, ...dirs].some(f => f === n.toLowerCase() && f !== n), "Ambiguous source file name.");
  }
  check(["config.json", database, "profiles"].every(n => names.includes(n)), "Incomplete Local source.");
  const items = entries(source, true);
  const bytes = items.reduce((sum, e) => sum + e.size, 0);
  if (info) {
    info.bytes = bytes;
    info.modified = new Date(items.reduce((time, e) => Math.max(time, e.modified), 0)).toISOString();
  }
  check(skipKey || !keys.length, "Local API key present. Explicitly specify --skip-local-api-key.");
  return { names, items, bytes, keyPresent: !!keys.length };
}

export function withSource<T>(root: string, candidate: Candidate, skipKey: boolean, scan: Scan,
  run: (source: Source) => T, info?: Preview) {
  const source = sourcePath(root, candidate.from);
  if (info) info.localApiKey = readdirSync(source).some(n => n.toLowerCase() === key);
  const closed = () => assertClosed(source, scan(), root);
  closed();
  const file = join(source, database);
  check(fs.exists(file), "Missing Local profile database.");
  openSource(file)();
  const release = openSource(file, true);
  try {
    const before = snapshot(source, skipKey, info);
    const ids = checkDatabase(source, candidate.version);
    const verify = () => {
      closed();
      check(sourcePath(root, candidate.from) === source &&
        JSON.stringify(snapshot(source, skipKey)) === JSON.stringify(before), "Source changed during import.");
      closed();
    };
    return run({
      version: candidate.version, bytes: before.bytes, count: before.items.length, profiles: ids.length,
      keySkipped: before.keyPresent, digest: sha256Hex(JSON.stringify(contents(before.items))), verify,
      copy(data) {
        // Never rediscover files while copying. In particular a newly
        // introduced key must not be opened even if verification later fails.
        for (const { path, hash } of before.items) {
          const from = join(source, path), to = join(data, path);
          fs.physicalPath(from, hash === null);
          if (hash === null) mkdirSync(to);
          else copyFile(from, to);
        }
        check(JSON.stringify(contents(entries(data, false))) === JSON.stringify(contents(before.items)),
          "Import copy verification failed.");
        checkDatabase(data, candidate.version);
      },
      verifyCopy(data) {
        const keep = (items: Entry[]) => contents(items.filter(e => candidate.version === current || e.path !== database));
        check(JSON.stringify(keep(entries(data, false))) === JSON.stringify(keep(before.items)) &&
          JSON.stringify(checkDatabase(data, current)) === JSON.stringify(ids), "Imported data changed during migration.");
      },
    });
  } finally { release(); }
}

export interface Source {
  version: string; bytes: number; count: number; profiles: number; keySkipped: boolean; digest: string;
  copy(data: string): void; verifyCopy(data: string): void; verify(): void;
}

export function refusal(error: unknown) {
  if (error instanceof ImportError) return error.message;
  if (error instanceof UpdateRefusal) return error.code;
  return "Invalid or inaccessible Local source, database or destination.";
}
