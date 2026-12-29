/** Build-only. No package scripts, runtime executables or Web content are run here. */
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { basename, dirname, join, relative, resolve } from "node:path";
import upstream from "../portable/notices/sources.json";

const repo = resolve(import.meta.dir, "..");
const corpus = join(repo, "portable/notices");
const hash = (bytes: Buffer) => createHash("sha256").update(bytes).digest("hex");
const directory = (app: string) => join(app, "playwright/licenses");
const notice = /^(?:licen[cs]e|unlicense|copying|notice|copyright|third[-_ ]?party|authors)/i;
const portablePath = (root: string, file: string) => relative(root, file).replaceAll("\\", "/");

function files(dir: string, recursive = false): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap(entry => {
    const file = join(dir, entry.name);
    if (entry.isFile()) return [file];
    if (entry.isDirectory()) return recursive ? files(file, true) : [];
    throw new Error("Unexpected link in notice inputs: " + file);
  }).sort();
}

// A cached executable alone cannot identify the browser's DLLs, resources or modified add-on.
export function checkNoticeInputs(app: string, slim = false) {
  if (Bun.revision !== "7c45ed97def1264717a1b55ab0f789f2ea58f986" ||
      (slim ? existsSync(join(app, "playwright/node")) :
      hash(readFileSync(join(app, "playwright/node/node.exe"))) !==
        "0d0f5e39f9f3d9587bc19f73eab3c2c9c4903fd02d6dbf9c853dd81b3d95fad4")) {
    throw new Error("Portable Bun or Node runtime does not match notices");
  }
  if (slim) return;
  const ff = join(app, "firefox");
  const tree = createHash("sha256");
  // SHA256 of sorted 'hex  archive/path\n' records from the pinned r3 Windows ZIP.
  for (const path of files(ff, true).map(file => portablePath(ff, file)).sort()) {
    tree.update(hash(readFileSync(join(ff, path))) + "  " + path + "\n");
  }
  if (tree.digest("hex") !== "58f3327665edf681502d1f9cdaeceda13a9e413b0ef0289c5cc52c1f293fc4aa") {
    throw new Error("Firefox tree does not match notice sources");
  }
}

type Crate = { name: string; version: string; license: string | null; manifest_path: string; license_file: string | null };
type Component = {
  scope: string; name: string; version: string; license: string; source: string;
  notices: Record<string, string>;
};

function collect(app: string, offline: boolean, slim = false) {
  const components: Component[] = [];
  const texts = new Map<string, Buffer>();
  function add(component: Omit<Component, "notices">, root: string, paths: string[]) {
    const notices: Record<string, string> = {};
    for (const path of paths) {
      const bytes = readFileSync(path);
      if (!bytes.length) continue;
      const key = hash(bytes);
      notices[portablePath(root, path)] = key;
      texts.set(key, bytes);
    }
    components.push({ ...component, notices });
  }

  const metadata = execFileSync("cargo", ["metadata", "--locked", "--format-version", "1",
    "--manifest-path", "src-tauri/Cargo.toml", "--features", slim ? "managed-portable-slim" : "managed-portable",
    "--filter-platform", "x86_64-pc-windows-msvc", ...(offline ? ["--offline"] : [])],
  { cwd: repo, encoding: "utf8", maxBuffer: 32 * 1024 * 1024, windowsHide: true });
  for (const crate of JSON.parse(metadata).packages as Crate[]) {
    const { name, version, license, manifest_path, license_file } = crate;
    if (name === "aliasmode-desktop") continue;
    const root = dirname(manifest_path);
    const paths = files(root).filter(file => notice.test(basename(file)));
    if (license_file) paths.push(resolve(root, license_file));
    const source = name === "tauri-plugin-updater" ? "vendor/tauri-plugin-updater (project commit)" :
      "https://static.crates.io/crates/" + name + "/" + name + "-" + version + ".crate";
    add({ scope: "cargo-windows", name, version, license: license ?? "see file", source }, root, paths);
  }

  // Include installed packages as a conservative superset of bundled JS. Separately
  // enumerate the real staged tree (including nested versions) for direct redistribution.
  function packages(parent: string, scope: string) {
    for (const entry of readdirSync(parent, { withFileTypes: true })) {
      if (entry.name.startsWith(".")) continue;
      const root = join(parent, entry.name);
      if (entry.isSymbolicLink()) throw new Error("Linked package: " + root);
      if (!entry.isDirectory()) continue;
      if (entry.name.startsWith("@")) { packages(root, scope); continue; }
      const { name, version, license } = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
      const source = "https://www.npmjs.com/package/" + name + "/v/" + version;
      add({ scope, name, version, license: license ?? "undeclared", source }, root,
        files(root).filter(file => notice.test(basename(file))));
      const nested = join(root, "node_modules");
      if (existsSync(nested)) packages(nested, scope);
    }
  }
  packages(join(repo, "node_modules"), "npm-build");
  packages(join(app, "playwright/node_modules"), "npm-staged");
  if (!slim) {
    const ubo = join(app, "firefox/addons/UBO");
    const { version } = JSON.parse(readFileSync(join(ubo, "manifest.json"), "utf8"));
    add({ scope: "firefox", name: "uBlock Origin", version, license: "GPL-3.0-or-later",
      source: "See SOURCES.txt for the modified distribution" }, ubo,
      files(ubo, true).filter(file => notice.test(basename(file))));
  }
  components.sort((a, b) => [a.scope, a.name, a.version].join("/").localeCompare([b.scope, b.name, b.version].join("/")));
  return { components, texts };
}

const fixed = ["sources.json", "SOURCES.txt", ...Object.keys(upstream)];

export function writeNotices(app: string, { components, texts }: ReturnType<typeof collect>) {
  const root = directory(app);
  mkdirSync(root);
  for (const name of fixed) writeFileSync(join(root, name), readFileSync(join(corpus, name)), { flag: "wx" });
  writeFileSync(join(root, "components.json"), JSON.stringify(components, null, 2) + "\n");
  mkdirSync(join(root, "texts"));
  for (const [digest, bytes] of texts) writeFileSync(join(root, "texts", digest + ".txt"), bytes, { flag: "wx" });
}

export function checkNotices(app: string, slim = false) {
  const root = directory(app);
  for (const name of fixed) {
    const bytes = readFileSync(join(root, name));
    const expected = Object.hasOwn(upstream, name) ? upstream[name as keyof typeof upstream].sha256 :
      hash(readFileSync(join(corpus, name)));
    if (!bytes.length || hash(bytes) !== expected) throw new Error("Incorrect notice: " + name);
  }
  const components: Component[] = JSON.parse(readFileSync(join(root, "components.json"), "utf8"));
  const entries = new Set<string>();
  for (const file of files(join(root, "texts"))) {
    const digest = hash(readFileSync(file));
    if (basename(file) !== digest + ".txt") throw new Error("Damaged dependency notice");
    entries.add(digest);
  }
  for (const scope of ["cargo-windows", "npm-build", "npm-staged", ...(slim ? [] : ["firefox"])]) {
    if (!components.some(item => item.scope === scope && Object.keys(item.notices).length)) {
      throw new Error("Missing component notices: " + scope);
    }
  }
  for (const item of components) {
    for (const digest of Object.values(item.notices)) {
      if (!entries.has(digest)) throw new Error("Missing notice for " + item.name);
    }
  }
}

export function stageNotices(app: string, offline: boolean, slim = false) {
  checkNoticeInputs(app, slim);
  const notices = collect(app, offline, slim);
  writeNotices(app, notices);
  checkNotices(app, slim);
  console.log("Verified notices for " + notices.components.length + " component records, " + notices.texts.size + " distinct texts");
}
