/** Build a clean local test package, never overlay an existing profile. */
import { createHash } from "node:crypto";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { basename, join, resolve } from "node:path";
import { compileSidecar, prepareWindowsBundle, stageAgentRuntime } from "./prepare-windows-bundle.ts";
import slimBrowser from "../portable/slim-browser.json";
import { firefoxSha256, marker, plain } from "../portable/layout.ts";
import { bootstrapOrigin, originFile } from "../portable/update/origin.ts";
import { initialize } from "../portable/managed.ts";
import { importSchemaDescriptor, importSchemaFile } from "../portable/import-schema.ts";
import { compileUpdater, managedBuildTrust } from "../portable/update/compile.ts";
import { buildForkReleaseIdentity, FORK_RELEASE_FILE } from "../portable/update/contract.ts";
import { stageNotices } from "./portable-notices.ts";

const repo = resolve(import.meta.dir, "..");
const managed = process.argv.includes("--managed");
const slim = process.argv.includes("--slim");
const resources = join(repo, "src-tauri", "resources");

// Offline use of an already prepared workspace. Verify the pinned archive,
// packaged Firefox and Node 22.23.2 x64 before reusing local build inputs.
function checkCachedInputs() {
  const hash = (path: string) => createHash("sha256").update(readFileSync(path)).digest("hex");
  if (hash(process.env.ALIASMODE_FIREFOX_ARCHIVE!) !== process.env.ALIASMODE_FIREFOX_ARCHIVE_SHA256 ||
      hash(join(resources, "firefox", "aliasmode.exe")) !== process.env.ALIASMODE_FIREFOX_EXECUTABLE_SHA256 ||
      hash(join(resources, "playwright", "node", "node.exe")) !==
        "0d0f5e39f9f3d9587bc19f73eab3c2c9c4903fd02d6dbf9c853dd81b3d95fad4") {
    throw new Error("Unverified local portable build inputs");
  }
}

// Bundle in memory before Cargo. The native programs embed the digests of
// these exact bytes, including the updater's validated public trust config.
async function slimBundles(trustJson: string) {
  const assets = new Map<string, Buffer>();
  // Bun's standalone HTML loader and virtual filesystem aren't present in
  // a JS bundle. Keep both dashboards inside the pinned sidecar as responses.
  const web = await Bun.build({ entrypoints: ["web/index.html", "web/tray-panel.html"], target: "browser" });
  if (!web.success) throw new AggregateError(web.logs, "Slim dashboard");
  const routes: string[] = [];
  for (const file of web.outputs) {
    const name = basename(file.path);
    const route = name === "index.html" ? "/" : name === "tray-panel.html" ? "/tray-panel" : "/" + name;
    const type = name.endsWith(".js") ? "text/javascript" : name.endsWith(".css") ? "text/css" :
      name.endsWith(".html") ? "text/html" : file.type;
    const encoded = Buffer.from(await file.arrayBuffer()).toString("base64");
    routes.push(`${JSON.stringify(route)}:new Response(Buffer.from("${encoded}","base64"),{headers:{"Content-Type":${JSON.stringify(type)}}})`);
  }
  async function bundle(entry: string, define: Record<string, string>, external: string[] = []) {
    const result = await Bun.build({
      entrypoints: [join(repo, entry)], target: "bun", external,
      plugins: [{ name: "portable-assets", setup(builder) {
        builder.onResolve({ filter: /\.html$/ }, ({ path }) => ({ namespace: "dashboard", path: path + ".js" }));
        builder.onLoad({ filter: /.*/, namespace: "dashboard" }, ({ path }) => ({
          loader: "js", contents: path.endsWith("index.html.js") ? "export default {" + routes.join(",") + "}" : "export default null",
        }));
        builder.onLoad({ filter: /\.(zip|db)$/ }, ({ path }) => {
          const name = basename(path);
          if (name === "webgl_data.db") return { loader: "js", contents: `import {dirname,join} from "node:path";
            export default join(dirname(process.execPath),${JSON.stringify(name)});` };
          const bytes = readFileSync(path);
          if (assets.has(name) && !assets.get(name)!.equals(bytes)) throw new Error("Duplicate asset " + name);
          assets.set(name, bytes);
          return { loader: "js", contents: `import {dirname,join} from "node:path";
            export default join(dirname(process.execPath),"..","slim",${JSON.stringify(name)});` };
        });
      } }],
      define: { ALIASMODE_PORTABLE_BUILD: "true", ALIASMODE_MANAGED_BUILD: "true",
        ALIASMODE_PORTABLE_SLIM: "true", ...define },
    });
    if (!result.success || result.outputs.length !== 1) throw new AggregateError(result.logs, entry);
    return Buffer.from(await result.outputs[0]!.arrayBuffer());
  }
  const side = await bundle("sidecar-entry.ts", { ALIASMODE_COMPILED: "true" },
    ["playwright-core", "chromium-bidi", "electron"]);
  const update = await bundle("portable/update/cli.ts", {
    ALIASMODE_UPDATE_COMPILED: "true", ALIASMODE_UPDATE_TRUST_JSON: JSON.stringify(trustJson),
  });
  return { side, update, assets };
}

async function assemble(destination: string, profile: "debug" | "release", trust: ReturnType<typeof managedBuildTrust>,
  bundles?: Awaited<ReturnType<typeof slimBundles>>) {
  const out = resolve(destination);
  if (existsSync(out)) throw new Error("Choose an unused output path. Never overwrite an existing package.");
  const target = join(repo, "src-tauri", "target", profile);
  const parent = resolve(out, "..");
  mkdirSync(parent, { recursive: true });
  const stage = mkdtempSync(join(parent, ".portable-build-"));
  const app = join(managed ? initialize(stage) : stage, "app");
  mkdirSync(app);
  if (managed) {
    const packageVersion = (JSON.parse(readFileSync(join(repo, "package.json"), "utf8")) as { version: string }).version;
    const revision = Bun.spawnSync(["git", "rev-parse", "HEAD"], { cwd: repo, stdout: "pipe", stderr: "pipe" });
    if (revision.exitCode !== 0) throw new Error("Cannot identify source revision for managed build");
    const gitRevision = revision.stdout.toString("utf8").trim();
    const forkBuild = Number(process.env.ALIASMODE_FORK_BUILD ?? "1");
    const { channel, minRevocationSequence } = trust;
    const publishedAt = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
    const identity = buildForkReleaseIdentity({
      channel,
      appVersion: packageVersion,
      forkBuild,
      gitRevision,
      minRevocationSequence,
      publishedAt,
    });
    const release = Buffer.from(JSON.stringify(identity));
    writeFileSync(join(app, FORK_RELEASE_FILE), release, { flag: "wx" });
    writeFileSync(join(app, "..", originFile), bootstrapOrigin(release), { flag: "wx" });
  }
  const copy = (src: string, dst: string) => cpSync(src, dst, { recursive: true, errorOnExist: true, force: false });
  for (const file of ["aliasmode.exe", "aliasmode-mcp.exe"]) copy(join(target, file), join(app, file));
  if (!slim) copy(join(resources, "firefox"), join(app, "firefox"));
  const runtime = join(app, "playwright");
  if (!slim) copy(join(resources, "playwright", "node", "node.exe"), join(runtime, "node", "node.exe"));
  stageAgentRuntime(repo, runtime, slim);
  const agent = join(runtime, "agent");
  const host = join(agent, "mcp-host.mjs");
  if (managed) {
    writeFileSync(join(app, importSchemaFile), importSchemaDescriptor(), { flag: "wx" });
    copy(join(target, "examples", "managed_host.dll"), join(agent, "managed-host.node"));
    const guard = await Bun.build({
      entrypoints: [join(repo, "portable", "managed-host.ts")],
      target: "node", outdir: agent, naming: "managed-host.mjs",
      define: {
        ALIASMODE_PORTABLE_BUILD: "true",
        ALIASMODE_MANAGED_BUILD: "true",
        ALIASMODE_PORTABLE_SLIM: slim ? "true" : "false",
      },
    });
    if (!guard.success) throw new AggregateError(guard.logs, "Cannot build managed MCP admission");
  }
  const binding = managed
    ? 'import { desktop as ALIASMODE_PACKAGED_DESKTOP } from "./managed-host.mjs";'
    : 'const ALIASMODE_PACKAGED_DESKTOP = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "aliasmode.exe");';
  writeFileSync(host, binding + "\n" + readFileSync(host, "utf8"));
  // Compile separately so a subsequent installer build cannot pick up a portable sidecar.
  if (bundles) {
    copy(join(target, "slim-helper.exe"), join(app, "aliasmode-sidecar.exe"));
    copy(join(target, "slim-helper.exe"), join(stage, "AliasModeUpdate.exe"));
    writeFileSync(join(agent, "sidecar.js"), bundles.side, { flag: "wx" });
    mkdirSync(join(stage, "slim"));
    for (const [file, bytes] of bundles.assets) writeFileSync(join(stage, "slim", file), bytes, { flag: "wx" });
    writeFileSync(join(stage, "slim", "AliasModeUpdate.js"), bundles.update, { flag: "wx" });
  } else await compileSidecar(repo, join(app, "aliasmode-sidecar.exe"), undefined, managed ? "managed" : true);
  for (const file of ["LICENSE", "NOTICE", "firefox-data/LICENSE", "web/fonts/Inter-LICENSE.txt"]) {
    copy(join(repo, file), join(stage, file));
  }
  if (managed) {
    copy(join(target, "portable-gui.exe"), join(stage, "AliasModePortable.exe"));
    for (const name of ["aliasmode-cli.exe", "aliasmode-mcp.exe"]) {
      copy(join(target, "portable-console.exe"), join(stage, name));
    }
    if (!bundles) await compileUpdater(repo, join(stage, "AliasModeUpdate.exe"), {
      trustJson: trust.trustJson,
    });
    stageNotices(app, process.argv.includes("--offline"), slim);
  } else copy(join(repo, "portable", marker), join(stage, marker));
  // Keep the receipt outside the installation. Packaging can detect even a
  // single added, changed or missing runtime file before it reads the tree.
  if (process.argv.includes("--record-tree")) {
    const { treeHash } = await import("../portable/update/tree.ts");
    writeFileSync(out + ".tree-sha256", treeHash(stage), { flag: "wx" });
  }
  renameSync(stage, out);
  console.log(out);
}

if (import.meta.main) {
  if (Bun.version !== "1.2.21") throw new Error("Portable builds require Bun 1.2.21 (MCP compatibility).");
  if (slim && !managed) throw new Error("--slim requires --managed");
  const profile = process.argv.includes("--debug") ? "debug" : "release";
  const index = process.argv.indexOf("--output-name");
  const name = index < 0 ? (managed ? "AliasModePortable-managed-" : "AliasModePortable-") + profile : process.argv[index + 1];
  if (!name || !/^[a-z0-9][a-z0-9_-]*$/i.test(name)) throw new Error("Use one new directory name under dist");
  const trustIndex = process.argv.indexOf("--update-trust-file");
  const updateTrustFile = trustIndex < 0 ? undefined : process.argv[trustIndex + 1];
  if (trustIndex >= 0 && (!managed || !updateTrustFile || updateTrustFile.startsWith("--"))) {
    throw new Error("--update-trust-file requires --managed and a public trust JSON file");
  }
  if (trustIndex !== process.argv.lastIndexOf("--update-trust-file")) throw new Error("Duplicate trust file");
  const trust = managedBuildTrust(updateTrustFile, process.env);
  const dist = join(repo, "dist");
  mkdirSync(dist, { recursive: true });
  plain(dist, true);
  const out = join(dist, name);
  if (existsSync(out)) throw new Error("Output already exists: " + out);
  // Pin the matching archive and its executable independently of the caller.
  process.env.ALIASMODE_FIREFOX_ARCHIVE_SHA256 = slimBrowser.firefox.archiveSha256;
  process.env.ALIASMODE_FIREFOX_EXECUTABLE_SHA256 = firefoxSha256;
  const bundles = slim ? await slimBundles(trust.trustJson) : undefined;
  if (!slim) {
    if (process.argv.includes("--offline")) checkCachedInputs();
    else await prepareWindowsBundle();
  }
  const env = bundles ? {
    ...process.env,
    SLIM_SIGNED_UPDATES: trust.trustJson ? "yes" : "no",
    SLIM_ASSETS: JSON.stringify([...bundles.assets].map(([name, bytes]) =>
      [name, createHash("sha256").update(bytes).digest("hex")])),
    SLIM_SIDE_SHA: createHash("sha256").update(bundles.side).digest("hex"),
    SLIM_UPDATE_SHA: createHash("sha256").update(bundles.update).digest("hex"),
    TAURI_CONFIG: JSON.stringify({ bundle: { externalBin: [], resources: [] } }),
  } : process.env;
  const cargo = Bun.spawn(["cargo", "build", "--bins", "--locked", "--features", slim ? "managed-portable-slim" : managed ? "managed-portable" : "portable",
    ...(managed ? ["--example", "managed_host"] : []),
    ...(slim && profile === "debug" ? ["--config", "profile.dev.package.sha2.opt-level=3",
      "--config", "profile.dev.package.flate2.opt-level=3",
      "--config", "profile.dev.package.miniz_oxide.opt-level=3"] : []),
    ...(process.argv.includes("--offline") ? ["--offline"] : []),
    "--manifest-path", "src-tauri/Cargo.toml", "--target-dir", "src-tauri/target",
    ...(profile === "debug" ? [] : ["--release"])],
  { cwd: repo, env, stdout: "inherit", stderr: "inherit" });
  if (await cargo.exited !== 0) throw new Error("Portable desktop build failed");
  await assemble(out, profile, trust, bundles);
}
