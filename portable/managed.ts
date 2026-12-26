/** Managed Windows packages only. See managed.rs for the native participants. */
import { dlopen } from "bun:ffi";
import { randomUUID } from "node:crypto";
import { closeSync, fsyncSync, mkdirSync, openSync, writeFileSync } from "node:fs";
import { dirname, join, parse, resolve } from "node:path";
import { marker, plain } from "./layout.ts";
import { journal, launchContext, pointer, select, type Managed } from "./managed-contract.ts";
import manifest from "./managed-marker.json";

const wide = (name: string) => Buffer.from(name + "\0", "utf16le");
function kernel() {
  if (process.platform !== "win32" || process.arch !== "x64") throw new Error("Windows x64 required");
  return dlopen("kernel32.dll", {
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
function checked(path: string, dir = false) {
  const attributes = win().GetFileAttributesW(wide(path));
  if (attributes === 0xffffffff || (attributes & 0x400)) {
    throw new Error("Missing or redirected portable component");
  }
  plain(path, dir);
}

function lock(root: string, name: string, exclusive = false) {
  const path = join(root, name);
  checked(path);
  // OPEN_EXISTING, GENERIC_READ, FILE_SHARE_READ or no sharing. Never wait.
  const handle = win().CreateFileW(wide(path), 0x80000000, exclusive ? 0 : 1, null, 3, 0x00200000, null);
  if (handle === -1n) throw new Error("Portable launch blocked. Update or import in progress");
  return () => { win().CloseHandle(handle); };
}

// Keep both handles open until process exit, even if a command returns while
// the Bun event loop still owns the server, a worker, or the MCP host.
export function admit(executable: string, importing: boolean): Managed {
  const exe = resolve(executable);
  const root = dirname(dirname(dirname(dirname(exe))));
  const drive = parse(root).root;
  const fs = Buffer.alloc(64);
  if (!/^[a-z]:\\$/i.test(drive) || ![2, 3].includes(win().GetDriveTypeW(wide(drive))) ||
      !win().GetVolumeInformationW(wide(drive), null, 0, null, null, null, fs, 32) ||
      fs.toString("utf16le").split("\0")[0] !== "NTFS") {
    throw new Error("Local or removable NTFS drive required");
  }
  for (let dir = root; dir !== drive; dir = dirname(dir)) checked(dir, true);
  const release = lock(root, "gate.lock");
  try {
    lock(root, "session.lock");
    const result = select(root, dirname(exe), checked);
    if (exe !== join(result.app, "aliasmode-sidecar.exe")) throw new Error("Misplaced sidecar");
    launchContext(result, true);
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
    if (!win().MoveFileExW(wide(temp), wide(path), 8)) throw new Error("Cannot publish managed metadata");
  }
  return pair;
}
