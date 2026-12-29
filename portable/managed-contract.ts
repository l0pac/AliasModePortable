/** Shared by the Bun executable and the packaged Node MCP host. */
import { createHash, randomUUID } from "node:crypto";
import { lstatSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { marker } from "./layout.ts";
import manifest from "./managed-marker.json";
import { slimPortableBuild } from "../paths.ts";

type Check = (path: string, dir?: boolean) => void;

const valid = (value: string) => /^[0-9a-f]{32}$/.test(value);
export const pointer = (key: string) => JSON.stringify({ pair: "sets/" + key });
export function journal(key: string) {
  const payload = JSON.stringify({ schema: 1, active: { key }, tx: null });
  return JSON.stringify({ payload, checksum: createHash("sha256").update(payload).digest("hex") });
}

function read(root: string, name: string, checked: Check) {
  const path = join(root, name);
  checked(path);
  if (lstatSync(path).size > 1024) throw new Error("Oversized portable metadata");
  return readFileSync(path).toString("utf8");
}

function absent(root: string, name: string) {
  if (lstatSync(join(root, name), { throwIfNoEntry: false })) {
    throw new Error("Portable launch blocked or conflicting layout");
  }
}

export const pendingWrites = [
  "update.block.tmp", "journal.json.tmp", "current.json.tmp", "undo.json.tmp",
  "update-result.json.tmp", "revocation-state.json.tmp",
] as const;

export const importPending = ["import.block", "import.block.tmp", "import-result.json.tmp"] as const;
export function select(root: string, expectedApp: string, checked: Check, slimBuild = slimPortableBuild) {
  for (const name of ["update.block", "update-work", ...pendingWrites, ...importPending, "portable", "portable.txt"]) absent(root, name);
  if (read(root, marker, checked) !== JSON.stringify(manifest)) throw new Error("Invalid managed portable marker");
  const current = read(root, "current.json", checked);
  const key = /^\{"pair":"sets\/([a-f0-9]{32})"\}$/.exec(current)?.[1];
  if (!key || read(root, "journal.json", checked) !== journal(key)) {
    throw new Error("Invalid portable pointer or pending recovery");
  }
  const sets = join(root, "sets");
  const pair = join(sets, key);
  const app = join(pair, "app");
  if (expectedApp !== app) throw new Error("Inactive or misplaced portable executable");
  checked(sets, true);
  checked(pair, true);
  absent(pair, marker);
  checked(app, true);
  for (const name of ["AliasModePortable.exe", "aliasmode-cli.exe", "aliasmode-mcp.exe"]) checked(join(root, name));
  for (const name of ["aliasmode.exe", "aliasmode-mcp.exe", "aliasmode-sidecar.exe"]) checked(join(app, name));
  if (!slimBuild) {
    checked(join(app, "firefox"), true);
    checked(join(app, "firefox/aliasmode.exe"));
  }
  for (const dir of ["playwright", ...(slimBuild ? [] : ["playwright/node"]), "playwright/agent"]) checked(join(app, dir), true);
  for (const file of [slimBuild ? "playwright/agent/sidecar.js" : "playwright/node/node.exe",
    "playwright/agent/mcp-host.mjs", "playwright/agent/managed-host.mjs", "playwright/agent/managed-host.node"]) {
    checked(join(app, file));
  }
  return { root, pair, app, data: join(pair, "data") };
}

export type Managed = ReturnType<typeof select>;

export function launchContext(result: Managed, allowDirect: boolean) {
  // Keep Cyrillic paths intact through Bun's Windows environment handling.
  const appHex = Buffer.from(result.app).toString("hex");
  const dataHex = Buffer.from(result.data).toString("hex");
  const { ALIASMODE_PORTABLE_RUN: run, ALIASMODE_PORTABLE_APP: app, ALIASMODE_PORTABLE_DATA: data } = process.env;
  if (allowDirect && run === undefined && app === undefined && data === undefined) {
    process.env.ALIASMODE_PORTABLE_RUN = randomUUID().replaceAll("-", "");
    process.env.ALIASMODE_PORTABLE_APP = appHex;
    process.env.ALIASMODE_PORTABLE_DATA = dataHex;
  } else if (!run || !valid(run) || app !== appHex || data !== dataHex) {
    throw new Error("Portable launch context mismatch");
  }
}
