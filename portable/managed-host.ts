/** First import in the packaged managed MCP host, before runtime-client. */
import { createRequire } from "node:module";
import { dirname, join, resolve } from "node:path";
import { physicalPath } from "./layout.ts";

function start() {
  const image = physicalPath(process.execPath, false);
  const app = resolve(dirname(image), "..", "..");
  const root = resolve(app, "..", "..", "..");
  if (image !== join(app, "playwright", "node", "node.exe") ||
      process.argv[1] !== join(app, "playwright", "agent", "mcp-host.mjs")) {
    throw new Error("Wrong managed host");
  }
  // The addon validates the volume, active pair and inherited context, and
  // holds FILE_SHARE_READ handles in node.exe until the OS tears it down.
  const guard = join(app, "playwright", "agent", "managed-host.node");
  if (physicalPath(guard, false) !== guard) throw new Error("Wrong managed guard");
  createRequire(import.meta.url)(guard);
  process.env.ALIASMODE_RUNTIME_DESCRIPTOR = join(dirname(app), "data", "agent-runtime.json");
  return join(root, "AliasModePortable.exe");
}

export const desktop = (() => {
  try { return start(); } catch {
    console.error("Portable MCP host denied. Start aliasmode-mcp.exe from the package root.");
    process.exit(1);
  }
})();
