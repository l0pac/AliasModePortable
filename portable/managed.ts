/** Managed Windows packages only. See managed.rs for the native participants. */
import { dlopen } from "bun:ffi";
import { randomUUID } from "node:crypto";
import { closeSync, fsyncSync, mkdirSync, openSync, writeFileSync } from "node:fs";
import { dirname, join, parse, toNamespacedPath } from "node:path";
import { marker, physicalPath, plain } from "./layout.ts";
import { journal, launchContext, pointer, select, type Managed } from "./managed-contract.ts";
import { slimPortableBuild } from "../paths.ts";
import manifest from "./managed-marker.json";

const wide = (name: string) => Buffer.from(name + "\0", "utf16le");
function kernel() {
  if (process.platform !== "win32" || process.arch !== "x64") throw new Error("Windows x64 required");
  return dlopen("kernel32.dll", {
    GetModuleFileNameW: { args: ["ptr", "ptr", "u32"], returns: "u32" },
    GetFileAttributesW: { args: ["ptr"], returns: "u32" },
    GetDriveTypeW: { args: ["ptr"], returns: "u32" },
    GetVolumeInformationW: { args: ["ptr", "ptr", "u32", "ptr", "ptr", "ptr", "ptr", "u32"], returns: "i32" },
    CreateFileW: { args: ["ptr", "u32", "u32", "ptr", "u32", "u32", "ptr"], returns: "i64" },
    CloseHandle: { args: ["i64"], returns: "i32" },
    MoveFileExW: { args: ["ptr", "ptr", "u32"], returns: "i32" },
  }).symbols;
}
let api: ReturnType<typeof kernel> | undefined;
const win = () => api ??= kernel();
const id = () => randomUUID().replaceAll("-", "");
function rejectReparse(path: string) {
  const attributes = win().GetFileAttributesW(wide(toNamespacedPath(path)));
  if (attributes === 0xffffffff || (attributes & 0x400)) {
    throw new Error("Missing or redirected portable component");
  }
}
function checked(path: string, dir = false) {
  rejectReparse(path);
  plain(path, dir);
}

function lock(root: string, name: string, exclusive = false) {
  const path = join(root, name);
  checked(path);
  // OPEN_EXISTING, GENERIC_READ, FILE_SHARE_READ or no sharing. Never wait.
  const handle = win().CreateFileW(wide(toNamespacedPath(path)), 0x80000000, exclusive ? 0 : 1, null, 3, 0x00200000, null);
  if (handle === -1n) throw new Error("FILE_BUSY. Portable launch blocked. Update or import in progress");
  return () => { win().CloseHandle(handle); };
}

// Keep both handles open until process exit, even if a command returns while
// the Bun event loop still owns the server, a worker, or the MCP host.
export function admit(importing: boolean): Managed {
  // Bun's process.execPath can already have followed a junction. Inspect
  // the original loaded module name before resolving the physical path.
  const buffer = Buffer.alloc(32768 * 2);
  const length = win().GetModuleFileNameW(null, buffer, buffer.length / 2);
  if (!length || length >= buffer.length / 2) throw new Error("Cannot identify portable sidecar");
  const image = buffer.toString("utf16le", 0, length * 2);
  const drive = parse(image).root;
  const fs = Buffer.alloc(64);
  if (!/^[a-z]:\\$/i.test(drive) || ![2, 3].includes(win().GetDriveTypeW(wide(drive))) ||
      !win().GetVolumeInformationW(wide(drive), null, 0, null, null, null, fs, 32) ||
      fs.toString("utf16le").split("\0")[0] !== "NTFS") {
    throw new Error("Local or removable NTFS drive required");
  }
  const exe = physicalPath(image, false, rejectReparse);
  const script = slimPortableBuild ? physicalPath(process.argv[1]!, false, rejectReparse) : undefined;
  const app = script ? dirname(dirname(dirname(script))) : dirname(exe);
  const root = dirname(dirname(dirname(app)));
  if (script) {
    const privateProbe = parse(root).base === "update-work" &&
      ["import.block", "update.block"].some(name => {
        try { checked(join(dirname(root), name)); return true; } catch { return false; }
      });
    if (script !== join(app, "playwright/agent/sidecar.js") ||
        exe !== join(privateProbe ? dirname(root) : root, "runtime/bun.exe")) {
      throw new Error("Wrong Slim sidecar runtime");
    }
    checked(join(dirname(exe), "node.exe"));
  }
  const release = lock(root, "gate.lock");
  try {
    lock(root, "session.lock");
    const result = select(root, app, checked);
    if (!script && exe !== physicalPath(join(result.app, "aliasmode-sidecar.exe"), false, rejectReparse)) {
      throw new Error("Misplaced sidecar");
    }
    launchContext(result, !slimPortableBuild);
    lock(root, "access.lock", importing);
    checked(result.data, true);
    return result;
  } finally { release(); }
}

// Called only in the unpublished packaging directory. Never repair on launch.
export function initialize(root: string) {
  const key = id();
  const pair = join(root, "sets", key);
  mkdirSync(join(root, "sets"));
  mkdirSync(pair);
  mkdirSync(join(pair, "data"));
  for (const name of ["gate.lock", "session.lock", "access.lock"]) writeFileSync(join(root, name), "", { flag: "wx" });
  writeFileSync(join(root, marker), JSON.stringify(manifest), { flag: "wx" });
  for (const [name, bytes] of [["journal.json", journal(key)], ["current.json", pointer(key)]] as const) {
    const path = join(root, name);
    const temp = path + ".tmp";
    const fd = openSync(temp, "wx");
    try {
      writeFileSync(fd, bytes);
      fsyncSync(fd);
    } finally { closeSync(fd); }
    // MOVEFILE_WRITE_THROUGH, same directory, never overwrite a package.
    if (!win().MoveFileExW(wide(toNamespacedPath(temp)), wide(toNamespacedPath(path)), 8)) throw new Error("Cannot publish managed metadata");
  }
  return pair;
}
