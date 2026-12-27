/** Explicit, offline Local import into a never-started portable package. */
import { Database } from "bun:sqlite";
import { createHash } from "node:crypto";
import {
  constants, copyFileSync, createReadStream, lstatSync, mkdirSync, mkdtempSync, readdirSync,
  readFileSync, renameSync, rmdirSync, rmSync, statfsSync,
} from "node:fs";
import { isAbsolute, join, relative, resolve, sep } from "node:path";
import { parseAppConfig } from "../app-config.ts";
import { isSafeProfileId } from "../profile-id.ts";
import { ProfileStore } from "../store.ts";
import { ALIASMODE_VERSION } from "../version.ts";
import type { HostProcessSnapshot } from "../launcher.ts";
import { packageRoot, physicalPath, plain } from "./layout.ts";
import type { Managed } from "./managed-contract.ts";

type Scan = () => Promise<HostProcessSnapshot | null>;
type Entry = { name: string; directory: boolean; bytes: number };
export class ImportError extends Error {}

function exists(path: string) {
  return !!lstatSync(path, { throwIfNoEntry: false });
}

function contains(parent: string, child: string) {
  const rel = relative(parent, child);
  return !isAbsolute(rel) && rel !== ".." && !rel.startsWith(".." + sep);
}

export function assertClosed(source: string, snapshot: HostProcessSnapshot | null, root?: string) {
  if (!snapshot || snapshot.incomplete) throw new ImportError("Cannot confirm that the source is closed.");
  // The forwarding CLI waits for this child with --from in its own command
  // line. Exclude only our OS parent at this exact, admitted launcher path.
  const forwarder = root && physicalPath(join(root, "aliasmode-cli.exe"), false);
  const prefix = source.toLowerCase().replaceAll("/", "\\");
  if (exists(join(source, "agent-runtime.json")) || snapshot.records.some((p) => {
    if (p.pid === process.pid) return false;
    if (forwarder && p.pid === process.ppid && p.executablePath && isAbsolute(p.executablePath) && p.executablePathExact !== false) {
      try {
        if (physicalPath(p.executablePath, false) === forwarder) return false;
      } catch { /* An unverifiable image never qualifies for the parent exception. */ }
    }
    const command = [p.executablePath, p.commandLine, ...(p.argv ?? [])].join(" ").toLowerCase().replaceAll("/", "\\");
    return command.includes(prefix + "\\") || command.includes(prefix + '"') || command.trimEnd().endsWith(prefix)
      || command.includes(prefix + " ");
  })) throw new ImportError("Close the source desktop, helpers and browsers first.");
}

function inventory(source: string): Entry[] {
  const entries: Entry[] = [];
  function visit(name: string) {
    const file = join(source, name);
    const stat = lstatSync(file);
    plain(file, stat.isDirectory());
    if (stat.isFile() && stat.nlink !== 1) throw new ImportError("Linked files cannot be imported.");
    entries.push({ name, directory: stat.isDirectory(), bytes: stat.isDirectory() ? 0 : stat.size });
    if (stat.isDirectory()) {
      for (const child of readdirSync(file).sort()) visit(join(name, child));
    }
  }
  // Never pick up runtime descriptors, keys, cached executables, logs or pending inbox jobs.
  for (const file of ["config.json", "profiles.sqlite", "profiles"]) visit(file);
  for (const file of ["tray.json", "extensions"]) if (exists(join(source, file))) visit(file);
  for (const name of ["profiles.sqlite-wal", "profiles.sqlite-journal", "pending-sync.sqlite"]) {
    const stat = lstatSync(join(source, name), { throwIfNoEntry: false });
    if (stat && (stat.size !== 0 || !stat.isFile())) throw new ImportError("Source has uncheckpointed or pending changes.");
  }
  if (exists(join(source, "local-api-key.json"))) throw new ImportError("A local API key is present. Use a separate export without this key.");
  return entries;
}

async function digest(path: string) {
  const hash = createHash("sha256");
  for await (const chunk of createReadStream(path)) hash.update(chunk);
  return hash.digest("hex");
}

function checkCopy(stage: string) {
  const config = parseAppConfig(JSON.parse(readFileSync(join(stage, "config.json"), "utf8")));
  if (config.mode !== "local") throw new ImportError("Only Local profiles are supported.");
  const db = new Database(join(stage, "profiles.sqlite"), { readonly: true });
  try {
    db.exec("PRAGMA trusted_schema = OFF");
    if (!ProfileStore.matchesCurrentSchema(db)) {
      throw new ImportError(`Database schema does not match AliasMode ${ALIASMODE_VERSION}.`);
    }
    const result = db.query("PRAGMA integrity_check").values();
    if (result.length !== 1 || result[0]?.[0] !== "ok") throw new ImportError("Database integrity check failed.");
    if (db.query("SELECT 1 FROM launches LIMIT 1").get()) throw new ImportError("Active browser records found.");
    const rows = db.query<{ id: string }, []>("SELECT id FROM profiles").all();
    const ids = new Set(rows.map((r) => r.id));
    if (rows.some(({ id }) => !isSafeProfileId(id)) ||
        readdirSync(join(stage, "profiles"), { withFileTypes: true })
          .some((entry) => !entry.isDirectory() || !ids.has(entry.name))) {
      throw new ImportError("Profile folders and database do not match.");
    }
    return rows.length;
  } finally {
    db.close();
  }
}

export async function importLocal(executable: string, from: string, version: string, scan: Scan, managed?: Managed) {
  const root = managed?.pair ?? packageRoot(executable);
  const target = join(root, "data");
  if (version !== ALIASMODE_VERSION) throw new ImportError("Source and portable application versions must match.");
  if (!isAbsolute(from)) throw new ImportError("Specify an absolute source folder.");
  const source = physicalPath(resolve(from), true);
  const packageDir = managed?.root ?? root;
  if (contains(source, packageDir) || contains(packageDir, source)) throw new ImportError("Overlapping source and destination.");
  if (managed ? readdirSync(target).length !== 0 : exists(target)) {
    throw new ImportError("Use an unused package. Import never merges profiles.");
  }
  plain(source, true);
  assertClosed(source, await scan(), managed?.root);
  const entries = inventory(source);
  const disk = statfsSync(root);
  const bytes = entries.reduce((sum, entry) => sum + Math.ceil(entry.bytes / disk.bsize) * disk.bsize, 0);
  if (bytes + 64 * 1024 * 1024 > disk.bavail * disk.bsize) throw new ImportError("Insufficient disk space.");
  const stage = mkdtempSync(join(root, ".import-"));
  let committed = false;
  try {
    const hashes = new Map<string, string>();
    for (const { name, directory } of entries) {
      const origin = join(source, name);
      const copy = join(stage, name);
      if (directory) mkdirSync(copy);
      else {
        const hash = await digest(origin);
        copyFileSync(origin, copy, constants.COPYFILE_EXCL);
        if (await digest(copy) !== hash) throw new ImportError("Copy verification failed.");
        hashes.set(name, hash);
      }
    }
    const count = checkCopy(stage);
    assertClosed(source, await scan(), managed?.root);
    if (JSON.stringify(inventory(source)) !== JSON.stringify(entries)) throw new ImportError("Source changed during import.");
    for (const [name, hash] of hashes) {
      if (await digest(join(source, name)) !== hash) throw new ImportError("Source changed during import.");
    }
    assertClosed(source, await scan(), managed?.root);
    // Managed admission holds access.lock exclusively. Never remove populated
    // data. A crash in this gap leaves missing data and blocks future startup.
    if (managed) rmdirSync(target);
    else if (exists(target)) throw new ImportError("Another process initialized the destination.");
    renameSync(stage, target);
    committed = true;
    return count;
  } finally {
    if (!committed) rmSync(stage, { recursive: true, force: true });
  }
}

export async function importCommand(args: string[], managed?: Managed) {
  try {
    if (args.length !== 4 || args[0] !== "--from" || args[2] !== "--version") {
      throw new ImportError("Use portable-import --from <offline data folder> --version <source version>");
    }
    const { readHostProcessSnapshot } = await import("../launcher.ts");
    const count = await importLocal(process.execPath, args[1]!, args[3]!, readHostProcessSnapshot, managed);
    console.log("Imported Local profiles:", count);
  } catch (error) {
    console.error(error instanceof ImportError ? error.message : "Import failed. Check source files, database integrity and permissions.");
    process.exit(1);
  }
}
