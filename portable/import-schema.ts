/** Shared with the migration sidecar. Keep updater and installer detection
 * code out of the signed app payload. */
import { Database } from "bun:sqlite";
import { createHash } from "node:crypto";
import { readdirSync } from "node:fs";
import { join } from "node:path";
import { ProfileStore } from "../store.ts";
import { isSafeProfileId } from "../profile-id.ts";
import { ALIASMODE_VERSION as current } from "../version.ts";
import { ImportError } from "./import.ts";

export const legacy = "0.1.0-beta.80";
export const baseline = "0.1.0-beta.81";
export function needsMigration(version: string) {
  return version === legacy || version === baseline;
}

export const importSchemaFile = "playwright/agent/import-schema.json";

// Generated from the application's actual store at build time. The signed
// file list covers this descriptor without changing launcher protocol 2.
export function importSchemaDescriptor() {
  const profiles = createHash("sha256").update(ProfileStore.referenceSchema()).digest("hex");
  return JSON.stringify({ schema: 1, profiles });
}

function check(ok: unknown, reason: string): asserts ok {
  if (!ok) throw new ImportError(reason);
}

// No SQLite open on the original, even for preview. Opening a WAL-mode file
// read-only can still create -shm. Only change the in-memory journal flags.
export function inspectDatabaseImage(data: string, version: string | null, image: Buffer, compatible = current) {
  // The private migration probe has no source label. It accepts only the
  // two old layouts, after the updater has matched the declared version.
  check(version === null || needsMigration(version) || version === current || version === compatible, "Unsupported source version.");
  check(image.length >= 100 && image.length <= 512 * 1024 * 1024, "Invalid or oversized profile database.");
  check(image[18] === image[19] && (image[18] === 1 || image[18] === 2), "Invalid SQLite format.");
  image[18] = image[19] = 1;
  const db = Database.deserialize(image, true);
  try {
    db.exec("PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY");
    const matches = version === null
      ? ProfileStore.matchesImportSchema(db, "beta80") || ProfileStore.matchesImportSchema(db, "beta81")
      : ProfileStore.matchesImportSchema(db, version === legacy ? "beta80" : version === baseline ? "beta81" : "current");
    check(matches, "Database schema does not match the declared version.");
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
