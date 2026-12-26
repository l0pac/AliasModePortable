/** First import in the packaged managed MCP host, before runtime-client. */
import { closeSync, openSync } from "node:fs";
import { dirname, join, parse, resolve } from "node:path";
import { plain } from "./layout.ts";
import { launchContext, select } from "./managed-contract.ts";

function start() {
  const app = resolve(dirname(process.execPath), "..", "..");
  const root = resolve(app, "..", "..", "..");
  if (process.execPath !== join(app, "playwright", "node", "node.exe") ||
      process.argv[1] !== join(app, "playwright", "agent", "mcp-host.mjs")) {
    throw new Error("Wrong managed host");
  }
  for (let dir = root; dir !== parse(dir).root; dir = dirname(dir)) plain(dir, true);
  // Node's read handles also conflict with an exclusive CreateFileW open.
  // Keep the session and access descriptors until the host process exits.
  function shared(name: string) {
    const path = join(root, name);
    plain(path, false);
    return openSync(path, "r");
  }
  const gate = shared("gate.lock");
  try {
    shared("session.lock");
    const result = select(root, app, (path, dir = false) => plain(path, dir));
    launchContext(result, false);
    shared("access.lock");
    plain(result.data, true);
    process.env.ALIASMODE_RUNTIME_DESCRIPTOR = join(result.data, "agent-runtime.json");
    process.env.ALIASMODE_DESKTOP_EXE = join(root, "AliasModePortable.exe");
  } finally { closeSync(gate); }
}

try { start(); } catch {
  console.error("Portable MCP host denied. Start aliasmode-mcp.exe from the package root.");
  process.exit(1);
}
