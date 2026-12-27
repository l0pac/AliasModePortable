/**
 * Entry point of the compiled desktop program, aliasmode-sidecar. The same program runs the MCP
 * helper when the small aliasmode-mcp launcher next to it starts it with MCP_MODE first, so the
 * desktop app ships one Bun runtime instead of two.
 */

// Portable fork: resolve before importing any runtime module, including MCP.
import { portableLayout } from "./portable/layout.ts";
import { defaultAutomationPort, managedBuild, portableBuild } from "./paths.ts";

// Keep in step with src-tauri/src/bin/aliasmode-mcp.rs.
export const MCP_MODE = "__mcp";

if (import.meta.main) {
  const [mode, ...args] = process.argv.slice(2);
  if (portableBuild) {
    const probing = mode === "__portable-migrate" || mode === "__portable-check";
    try {
      const managed = managedBuild
        ? (await import("./portable/managed.ts")).admit(mode === "portable-import" || probing)
        : undefined;
      if (managed) {
        const { basename, dirname, join } = await import("node:path");
        const { existsSync } = await import("node:fs");
        if (basename(managed.root) === "update-work" &&
            ["update.block", "import.block"].some(name => existsSync(join(dirname(managed.root), name))) &&
            !probing && !(mode === MCP_MODE && args.length === 1 && args[0] === "version")) throw new Error();
      }
      // Import needs admission too, but never initialize the empty destination first.
      if (mode === "portable-import") {
        if (managed) throw new Error("Use the root aliasmode-cli.exe portable-import command.");
        const { importCommand } = await import("./portable/import.ts");
        await importCommand(args);
        process.exit(0);
      }
      Object.assign(process.env, portableLayout(process.execPath, process.argv.slice(2), managed?.pair));
      if (managed) {
        const { join } = await import("node:path");
        process.env.ALIASMODE_DESKTOP_EXE = join(managed.root, "AliasModePortable.exe");
      }
      if (probing) {
        if (!managed || args.length !== 1) throw new Error();
        const { checkCandidate } = await import("./portable/candidate.ts");
        checkCandidate(managed, args[0]!, mode === "__portable-migrate");
        process.exit(42);
      }
      process.env.ALIASMODE_PORTABLE = "1";
      process.env.ALIASMODE_PORT = String(defaultAutomationPort);
    } catch (error) {
      if (probing) process.exit(1);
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
