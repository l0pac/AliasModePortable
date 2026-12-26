/**
 * Entry point of the compiled desktop program, aliasmode-sidecar. The same program runs the MCP
 * helper when the small aliasmode-mcp launcher next to it starts it with MCP_MODE first, so the
 * desktop app ships one Bun runtime instead of two.
 */

// Portable fork: resolve before importing any runtime module, including MCP.
import { portableLayout } from "./portable/layout.ts";
import { defaultAutomationPort, portableBuild } from "./paths.ts";
declare const ALIASMODE_MANAGED_BUILD: boolean;

// Keep in step with src-tauri/src/bin/aliasmode-mcp.rs.
export const MCP_MODE = "__mcp";

if (import.meta.main) {
  const [mode, ...args] = process.argv.slice(2);
  if (portableBuild) {
    try {
      const managed = typeof ALIASMODE_MANAGED_BUILD !== "undefined" && ALIASMODE_MANAGED_BUILD
        ? (await import("./portable/managed.ts")).admit(process.execPath, mode === "portable-import")
        : undefined;
      // Import needs admission too, but never initialize the empty destination first.
      if (mode === "portable-import") {
        const { importCommand } = await import("./portable/import.ts");
        await importCommand(args, managed);
        process.exit(0);
      }
      Object.assign(process.env, portableLayout(process.execPath, process.argv.slice(2), managed?.pair));
      if (managed) {
        const { join } = await import("node:path");
        process.env.ALIASMODE_DESKTOP_EXE = join(managed.root, "AliasModePortable.exe");
        process.env.ALIASMODE_FIREFOX_BINARY_PATH = join(managed.app, "firefox", "aliasmode.exe");
      }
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
