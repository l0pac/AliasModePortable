/** Runs in the signed candidate sidecar. No CLI, profile launch or network startup. */
import { Database } from "bun:sqlite";
import { existsSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { ProfileStore } from "../store.ts";
import { ALIASMODE_VERSION } from "../version.ts";
import type { Managed } from "./managed-contract.ts";
import { plain } from "./layout.ts";

export function checkCandidate(candidate: Managed, version: string, migrate: boolean) {
  const { root, data } = candidate;
  if (basename(root) !== "update-work" || version !== ALIASMODE_VERSION ||
      process.env.ALIASMODE_DATA_DIR !== data || process.env.ALIASMODE_STATE_ROOT !== data) throw new Error();
  plain(join(dirname(root), "update.block"), false);
  const profiles = join(data, "profiles.sqlite");
  if (migrate) {
    if (!existsSync(profiles) && ["-wal", "-shm", "-journal"].some(s => existsSync(profiles + s))) throw new Error();
    new ProfileStore(profiles).close();
  }
  for (const file of [profiles, join(data, "pending-sync.sqlite")]) {
    if (file !== profiles && !existsSync(file)) continue;
    plain(file, false);
    const db = new Database(file, { readonly: true });
    try {
      db.exec("PRAGMA trusted_schema = OFF");
      const rows = db.query("PRAGMA integrity_check").values();
      if (rows.length !== 1 || rows[0]?.[0] !== "ok") throw new Error();
      if (file === profiles && (!ProfileStore.matchesCurrentSchema(db) ||
          db.query("SELECT 1 FROM launches LIMIT 1").get())) throw new Error();
    } finally {
      db.close();
    }
  }
}
