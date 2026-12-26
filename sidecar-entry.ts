/**
 * Entry point of the compiled desktop program, aliasmode-sidecar. The same program runs the MCP
 * helper when the small aliasmode-mcp launcher next to it starts it with MCP_MODE first, so the
 * desktop app ships one Bun runtime instead of two.
 */

// Portable fork: resolve before importing any runtime module, including MCP.
import { portableLayout } from "./portable/layout.ts";
import { defaultAutomationPort, portableBuild } from "./paths.ts";

// Keep in step with src-tauri/src/bin/aliasmode-mcp.rs.
export const MCP_MODE = "__mcp";

if (import.meta.main) {
  const [mode, ...args] = process.argv.slice(2);
  if (portableBuild) {
    // Import must run before anything creates the destination database.
    if (mode === "portable-import") {
      const { importCommand } = await import("./portable/import.ts");
      await importCommand(args);
      process.exit(0);
    }
    try {
      Object.assign(process.env, portableLayout(process.execPath, process.argv.slice(2)));
      process.env.ALIASMODE_PORTABLE = "1";
      process.env.ALIASMODE_PORT = String(defaultAutomationPort);
    } catch (error) {
      console.error("AliasMode Portable cannot open its data folder:", (error as Error).message);
      process.exit(1);
    }
  }
  if (mode === MCP_MODE) {
    const { runAgentHelper } = await import("./agent/aliasmode-mcp.ts");
    await runAgentHelper(args);
  } else {
    const { runCli } = await import("./cli.ts");
    runCli();
  }
}
