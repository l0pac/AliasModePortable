// Bundled as text. The launcher prefixes a pinned VERSION and runs only those bytes.
export default String.raw`
import { Database } from "bun:sqlite";
import { createHash } from "node:crypto";
import { join, resolve } from "node:path";
import { readFileSync } from "node:fs";

const p = JSON.parse(process.env.LAB_REQUEST);
function check(ok) { if (!ok) throw Error("fixture"); }
const hash = (bytes) => createHash("sha256").update(bytes).digest("hex");
const dir = join(p.root, p.relative);
check(/^(sets|staging)\/[a-f0-9]{32}$/.test(p.relative));
check(resolve(dir, "../..") === p.root && join(dir, "app") === p.app && join(dir, "data") === p.data);
check(readFileSync(join(p.root, "lab.json"), "utf8") === p.marker);
check(hash(readFileSync(join(p.app, "fixture.js"))) === p.hash);
check(readFileSync(join(p.app, "resource.txt"), "utf8") === "synthetic-v" + VERSION);
if (p.mode === "check") {
  check(readFileSync(join(p.root, "current.json"), "utf8") === JSON.stringify({ pair: p.relative }));
  if (p.fault === "timeout") await Bun.sleep(30000);
  if (p.fault === "crash") process.exit(37);
}
const bytes = readFileSync(join(p.data, "demo.sqlite"));
check(hash(bytes) === p.database);
const db = Database.deserialize(bytes);
function validate(version) {
  check(db.query("PRAGMA integrity_check").values().flat().join() === "ok");
  check(db.query("PRAGMA user_version").values()[0][0] === version);
  check(JSON.stringify(db.query("SELECT * FROM demo").values()) === JSON.stringify([["synthetic", version]]));
}
try {
  db.exec("PRAGMA trusted_schema = OFF");
  if (p.mode === "migrate") {
    validate(VERSION - 1);
    db.exec("BEGIN; UPDATE demo SET generation = generation + 1; PRAGMA user_version = " + VERSION + "; COMMIT");
    if (p.fault === "migration-crash") process.exit(38);
  }
  validate(VERSION);
  console.log(JSON.stringify({
    run: p.run, version: VERSION, hash: p.hash, mode: p.mode,
    migrated: p.mode === "migrate" ? db.serialize().toString("base64") : null,
  }));
} finally { db.close(); }
`;
