import { dlopen } from "bun:ffi";
import {
  closeSync, fsyncSync, lstatSync, mkdirSync, openSync, readFileSync, readdirSync,
  rmdirSync, unlinkSync, writeFileSync,
} from "node:fs";
import { dirname, join, parse } from "node:path";

export class Refusal extends Error {}
export function requireLab(condition: unknown, code: string): asserts condition {
  if (!condition) throw new Refusal(code);
}
export function reason(error: unknown) {
  return error instanceof Refusal ? error.message : "IO_OR_FORMAT";
}

// Lazy loading lets the repository's non-Windows test runner discover this module.
function kernel() {
  requireLab(process.platform === "win32" && process.arch === "x64", "WINDOWS_X64_REQUIRED");
  return dlopen("kernel32.dll", {
    GetFileAttributesW: { args: ["ptr"], returns: "u32" },
    GetDriveTypeW: { args: ["ptr"], returns: "u32" },
    GetVolumeInformationW: { args: ["ptr","ptr","u32","ptr","ptr","ptr","ptr","u32"], returns: "i32" },
    CreateFileW: { args: ["ptr","u32","u32","ptr","u32","u32","ptr"], returns: "i64" },
    CloseHandle: { args: ["i64"], returns: "i32" },
    MoveFileExW: { args: ["ptr","ptr","u32"], returns: "i32" },
  }).symbols;
}
let api: ReturnType<typeof kernel> | undefined;
const win = () => api ??= kernel();
const wide = (name: string) => Buffer.from(name + "\0", "utf16le");

export function plain(path: string, directory: boolean) {
  const attributes = win().GetFileAttributesW(wide(path));
  requireLab(attributes !== 0xffffffff && !(attributes & 0x400), "UNSAFE_PATH");
  const st = lstatSync(path);
  requireLab(directory ? st.isDirectory() : st.isFile() && st.nlink === 1, "UNSAFE_PATH");
  return st.size;
}

export function exists(path: string) {
  return lstatSync(path, { throwIfNoEntry: false }) !== undefined;
}

export function localDirectory(path: string) {
  const drive = parse(path).root;
  const fs = Buffer.alloc(64);
  requireLab(/^[A-Za-z]:\\$/.test(drive) && win().GetDriveTypeW(wide(drive)) === 3 &&
    win().GetVolumeInformationW(wide(drive), null, 0, null, null, null, fs, 32) &&
    fs.toString("utf16le").split("\0")[0] === "NTFS", "LOCAL_NTFS_REQUIRED");
  let current = drive;
  for (const component of path.slice(drive.length).split("\\")) {
    current = join(current, component);
    plain(current, true);
  }
}

// Only names, never caller-selected paths. Even an authentic portable root is out of scope.
export function labRoot(name: string, init = false) {
  requireLab(/^[a-z0-9][a-z0-9-]{0,39}$/.test(name), "LAB_NAME");
  const parent = join(import.meta.dir, ".labs");
  localDirectory(dirname(parent));
  if (init && !exists(parent)) mkdirSync(parent);
  plain(parent, true);
  const root = join(parent, "lab-" + name);
  if (init) requireLab(!exists(root), "LAB_EXISTS");
  else plain(root, true);
  return root;
}

export function read(path: string) {
  requireLab(plain(path, false) <= 1024 * 1024, "OVERSIZE");
  return readFileSync(path);
}

export function create(path: string, data: string | Buffer) {
  const fd = openSync(path, "wx");
  try {
    writeFileSync(fd, data);
    fsyncSync(fd);
  } finally { closeSync(fd); }
}

export function move(from: string, to: string, replace = false) {
  // WRITE_THROUGH, optionally REPLACE_EXISTING. Never COPY_ALLOWED or unlink+rename.
  requireLab(win().MoveFileExW(wide(from), wide(to), replace ? 9 : 8), "RENAME");
}

export function atomic(path: string, data: string, afterFlush?: () => void) {
  const temp = path + ".tmp";
  if (exists(path)) plain(path, false);
  if (exists(temp)) {
    plain(temp, false);
    unlinkSync(temp);
  }
  create(temp, data);
  afterFlush?.();
  move(temp, path, true);
}

// OPEN_EXISTING, GENERIC_READ, share mode 0. Windows closes the handle on process death.
export function tryLock(file: string) {
  plain(file, false);
  const handle = win().CreateFileW(wide(file), 0x80000000, 0, null, 3, 0x00200000, null);
  if (handle === -1n) return null;
  return () => { win().CloseHandle(handle); };
}

export function lock(file: string, code = "BUSY") {
  const close = tryLock(file);
  requireLab(close, code);
  return close;
}

// A crash can leave any subset of a lab tree. Check every existing entry
// without relying on a complete inventory or following a redirected directory.
export function checkedTree(root: string) {
  const pending: [string, boolean][] = [];
  function visit(path: string, depth: number) {
    requireLab(depth <= 8, "UNSAFE_PATH");
    plain(path, true);
    for (const entry of readdirSync(path, { withFileTypes: true })) {
      requireLab(/^[a-zA-Z0-9._-]+$/.test(entry.name) && !entry.name.endsWith("."), "UNSAFE_PATH");
      const child = join(path, entry.name);
      if (entry.isDirectory()) visit(child, depth + 1);
      else {
        plain(child, false);
        pending.push([child, false]);
      }
    }
    pending.push([path, true]);
  }
  if (exists(root)) visit(root, 0);
  return pending;
}

// Validate the whole tree first. Never pass a possibly redirected subtree to recursive rm.
export function removeTree(root: string) {
  for (const [path, dir] of checkedTree(root)) {
    if (dir) rmdirSync(path);
    else unlinkSync(path);
  }
}
