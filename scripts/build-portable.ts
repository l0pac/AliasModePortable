/** Build a clean local test package, never overlay an existing profile. */
import { cpSync, existsSync, mkdirSync, mkdtempSync, renameSync } from "node:fs";
import { join, resolve } from "node:path";
import { compileSidecar, prepareWindowsBundle } from "./prepare-windows-bundle.ts";
import { marker } from "../portable/layout.ts";

const repo = resolve(import.meta.dir, "..");

async function assemble(destination: string, profile: "debug" | "release") {
  const out = resolve(destination);
  if (existsSync(out)) throw new Error("Choose an unused output path. Never overwrite an existing package.");
  const target = join(repo, "src-tauri", "target", profile);
  const parent = resolve(out, "..");
  mkdirSync(parent, { recursive: true });
  const stage = mkdtempSync(join(parent, ".portable-build-"));
  const app = join(stage, "app");
  mkdirSync(app);
  const copy = (src: string, dst: string) => cpSync(src, dst, { recursive: true, errorOnExist: true, force: false });
  for (const file of ["aliasmode.exe", "aliasmode-mcp.exe"]) copy(join(target, file), join(app, file));
  for (const dir of ["playwright", "firefox"]) copy(join(repo, "src-tauri", "resources", dir), join(app, dir));
  // Compile separately so a subsequent installer build cannot pick up a portable sidecar.
  await compileSidecar(repo, join(app, "aliasmode-sidecar.exe"), undefined, true);
  for (const file of ["LICENSE", "NOTICE", "firefox-data/LICENSE", "web/fonts/Inter-LICENSE.txt"]) {
    copy(join(repo, file), join(stage, file));
  }
  copy(join(repo, "portable", marker), join(stage, marker));
  renameSync(stage, out);
  console.log(out);
}

if (import.meta.main) {
  if (Bun.version !== "1.2.21") throw new Error("Portable builds require Bun 1.2.21 (MCP compatibility).");
  const profile = process.argv.includes("--debug") ? "debug" : "release";
  const out = join(repo, "dist", "AliasModePortable-" + profile);
  if (existsSync(out)) throw new Error("Output already exists: " + out);
  // Pin the matching archive and its executable independently of the caller.
  process.env.ALIASMODE_FIREFOX_ARCHIVE_SHA256 = "1d8716f122d075209dc2b681885e8570fab980bf673f5b6a8dbce9bf3a6cc23f";
  process.env.ALIASMODE_FIREFOX_EXECUTABLE_SHA256 = "b6fd16ae4f34bc8941a4237fd728b973d0b304a405bf7db0305fbbb433a4a5db";
  await prepareWindowsBundle();
  const cargo = Bun.spawn(["cargo", "build", "--bins", "--locked", "--features", "portable",
    "--manifest-path", "src-tauri/Cargo.toml", "--target-dir", "src-tauri/target",
    ...(profile === "debug" ? [] : ["--release"])],
  { cwd: repo, stdout: "inherit", stderr: "inherit" });
  if (await cargo.exited !== 0) throw new Error("Portable desktop build failed");
  await assemble(out, profile);
}
