/**
 * Windows x64 local/removable NTFS validation, physical path inspection,
 * reparse-point & hardlink rejection, NTFS Alternate Data Stream (ADS) rejection,
 * write-through atomic moves, and safe verified staging cleanup.
 */
import { dlopen, ptr } from "bun:ffi";
import {
  closeSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmdirSync,
  statfsSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { dirname, isAbsolute, join, parse, relative, resolve, sep, toNamespacedPath } from "node:path";
import { requireUpdate, UpdateRefusal } from "./contract.ts";

export interface HostFs {
  assertPlatform(): void;
  executablePath(): string;
  physicalPath(path: string, directory: boolean): string;
  plain(path: string, directory: boolean): number;
  exists(path: string): boolean;
  readSmallFile(path: string, maxBytes: number): Buffer;
  availableBytes(dir: string): number;
  atomicWrite(path: string, bytes: Uint8Array | string): void;
  withGateLock<T>(root: string, action: () => T): T;
  publishDirectory(tempDir: string, finalDir: string): void;
  removeStagingTree(root: string): void;
}

const wide = (value: string) => Buffer.from(value + "\0", "utf16le");

// Only internal absolute DOS paths get an extended prefix. Never accept device
// syntax at the API boundary, and never prefix command lines or environment.
function fileName(path: string) {
  assertNoWindowsAdsSyntax(path);
  requireUpdate(/^[A-Za-z]:\\/.test(path) && !path.includes("\0") && path.length < 32760,
    "UNSAFE_PATH", "Invalid or oversized DOS path");
  return wide(toNamespacedPath(path));
}

function loadKernel32() {
  requireUpdate(
    process.platform === "win32" && process.arch === "x64",
    "WINDOWS_X64_REQUIRED",
    "AliasMode Portable updates require Windows 10 or 11 x64",
  );
  return dlopen("kernel32.dll", {
    OpenProcess: { args: ["u32", "i32", "u32"], returns: "i64" },
    QueryFullProcessImageNameW: { args: ["i64", "u32", "ptr", "ptr"], returns: "i32" },
    GetStdHandle: { args: ["i32"], returns: "i64" },
    PeekNamedPipe: { args: ["i64", "ptr", "u32", "ptr", "ptr", "ptr"], returns: "i32" },
    ReadFile: { args: ["i64", "ptr", "u32", "ptr", "ptr"], returns: "i32" },
    GetLastError: { args: [], returns: "u32" },
    CopyFileW: { args: ["ptr", "ptr", "i32"], returns: "i32" },
    SetFileAttributesW: { args: ["ptr", "u32"], returns: "i32" },
    CreateJobObjectW: { args: ["ptr", "ptr"], returns: "i64" },
    SetInformationJobObject: { args: ["i64", "i32", "ptr", "u32"], returns: "i32" },
    QueryInformationJobObject: { args: ["i64", "i32", "ptr", "u32", "ptr"], returns: "i32" },
    TerminateJobObject: { args: ["i64", "u32"], returns: "i32" },
    InitializeProcThreadAttributeList: { args: ["ptr", "u32", "u32", "ptr"], returns: "i32" },
    UpdateProcThreadAttribute: { args: ["ptr", "u32", "u64", "ptr", "u64", "ptr", "ptr"], returns: "i32" },
    DeleteProcThreadAttributeList: { args: ["ptr"], returns: "void" },
    CreateProcessW: { args: ["ptr", "ptr", "ptr", "ptr", "i32", "u32", "ptr", "ptr", "ptr", "ptr"], returns: "i32" },
    WaitForSingleObject: { args: ["i64", "u32"], returns: "u32" },
    GetExitCodeProcess: { args: ["i64", "ptr"], returns: "i32" },
    GetModuleFileNameW: { args: ["ptr", "ptr", "u32"], returns: "u32" },
    GetFileAttributesW: { args: ["ptr"], returns: "u32" },
    GetDriveTypeW: { args: ["ptr"], returns: "u32" },
    GetVolumeInformationW: { args: ["ptr", "ptr", "u32", "ptr", "ptr", "ptr", "ptr", "u32"], returns: "i32" },
    CreateFileW: { args: ["ptr", "u32", "u32", "ptr", "u32", "u32", "ptr"], returns: "i64" },
    CloseHandle: { args: ["i64"], returns: "i32" },
    MoveFileExW: { args: ["ptr", "ptr", "u32"], returns: "i32" },
  }).symbols;
}

let cachedKernel: ReturnType<typeof loadKernel32> | undefined;
const win = () => (cachedKernel ??= loadKernel32());

export function assertNoWindowsAdsSyntax(rawPath: string): void {
  requireUpdate(typeof rawPath === "string" && rawPath.length > 0, "UNSAFE_PATH", "Empty host path");
  const rest = /^[A-Za-z]:(?:[\\/]|$)/.test(rawPath) ? rawPath.slice(2) : rawPath;
  requireUpdate(!rest.includes(":"), "ADS_DETECTED", "Alternate Data Stream syntax is forbidden");
}

function assertSupportedWindowsDrive(targetPath: string): string {
  assertNoWindowsAdsSyntax(targetPath);
  requireUpdate(
    !targetPath.startsWith("\\\\") && !targetPath.startsWith("//"),
    "LOCAL_OR_REMOVABLE_NTFS_REQUIRED",
    "UNC, network, and device paths are forbidden",
  );
  const drive = parse(targetPath).root;
  const fsName = Buffer.alloc(64);
  const k32 = win();
  requireUpdate(
    /^[A-Za-z]:\\$/.test(drive) &&
      (k32.GetDriveTypeW(wide(drive)) === 2 || k32.GetDriveTypeW(wide(drive)) === 3) &&
      k32.GetVolumeInformationW(wide(drive), null, 0, null, null, null, fsName, 32) !== 0 &&
      fsName.toString("utf16le").split("\0")[0] === "NTFS",
    "LOCAL_OR_REMOVABLE_NTFS_REQUIRED",
    "Local or removable NTFS volume required",
  );
  return drive;
}

// LastError is only a hint for scheduling another complete inspection.
// No value here can turn a failed call into successful admission.
function inspectionError(code: number): never {
  if (code === 2 || code === 3) { // ERROR_FILE_NOT_FOUND / ERROR_PATH_NOT_FOUND
    throw Object.assign(new Error("Entry disappeared during inspection"), { code: "ENOENT" });
  }
  if (code === 5 || code === 32 || code === 33) throw new UpdateRefusal("FILE_BUSY", "File inaccessible or in use");
  throw new UpdateRefusal("UNSAFE_PATH", "Cannot inspect file");
}

function loadNt() {
  return dlopen("ntdll.dll", {
    NtQueryInformationFile: { args: ["i64", "ptr", "ptr", "u32", "u32"], returns: "u32" },
  }).symbols;
}
let nt: ReturnType<typeof loadNt> | undefined;

export function assertNoNtfsAlternateStreams(targetPath: string, directory: boolean): void {
  const k32 = win();
  // Metadata only, share all (including our own exclusive lock files).
  const handle = k32.CreateFileW(fileName(targetPath), 0, 7, null, 3,
    0x00200000 | (directory ? 0x02000000 : 0), null);
  if (handle === -1n) inspectionError(k32.GetLastError());
  try {
    // FileStreamInformation (22), synchronous handle, x64 IO_STATUS_BLOCK.
    // The entire allowed list is empty for a directory or exactly one
    // FILE_STREAM_INFORMATION header followed by the unnamed UTF-16 stream.
    const io = Buffer.alloc(16, 0xff);
    const streams = Buffer.alloc(1024);
    const status = (nt ??= loadNt()).NtQueryInformationFile(handle, io, streams, streams.length, 22);
    if (status === 0xc0000022 || status === 0xc0000043 || status === 0xc0000054) {
      throw new UpdateRefusal("FILE_BUSY", "Cannot access NTFS streams");
    }
    requireUpdate(status === 0 && io.readUInt32LE() === 0, "UNSAFE_PATH", "Incomplete NTFS stream list");
    const bytes = io.readBigUInt64LE(8);
    requireUpdate(directory ? bytes === 0n :
      bytes === 38n && streams.readUInt32LE() === 0 && streams.readUInt32LE(4) === 14 &&
      streams.toString("utf16le", 24, 38) === "::$DATA", "ADS_DETECTED", "Unexpected NTFS stream list");
  } finally {
    k32.CloseHandle(handle);
  }
}

export function attributes(path: string) {
  const k32 = win();
  const value = k32.GetFileAttributesW(fileName(path));
  if (value === 0xffffffff) inspectionError(k32.GetLastError());
  return value;
}

function checkWrite(ok: number) {
  if (ok) return;
  const code = win().GetLastError();
  if (code === 112 || code === 39) throw new UpdateRefusal("INSUFFICIENT_SPACE", "Disk full");
  if (code === 32 || code === 33) throw new UpdateRefusal("FILE_BUSY", "File in use");
  throw new UpdateRefusal("UNSAFE_PATH", "Windows file operation failed");
}

// Call only on a fresh copy or on a disposable file after full tree preflight.
export function setAttributes(path: string, attrs: number) {
  checkWrite(win().SetFileAttributesW(fileName(path), attrs || 0x80));
}

export function copyExclusive(source: string, dest: string) {
  checkWrite(win().CopyFileW(fileName(source), fileName(dest), 1));
}

function windowsPlain(targetPath: string, directory: boolean): number {
  assertNoWindowsAdsSyntax(targetPath);
  const attrs = attributes(targetPath);
  requireUpdate((attrs & 0x441400) === 0, "UNSAFE_PATH", "Reparse-redirected path");
  const st = lstatSync(targetPath);
  requireUpdate(
    !st.isSymbolicLink() && (directory ? st.isDirectory() : st.isFile() && st.nlink === 1),
    "UNSAFE_PATH",
    "Expected plain unlinked file or directory",
  );
  assertNoNtfsAlternateStreams(targetPath, directory);
  return st.size;
}

function windowsPhysicalPath(rawPath: string, directory: boolean): string {
  requireUpdate(isAbsolute(rawPath), "UNSAFE_PATH", "Expected an absolute path");
  assertSupportedWindowsDrive(rawPath);
  const normalized = resolve(rawPath);
  for (const name of ["OneDrive", "OneDriveConsumer", "OneDriveCommercial"]) {
    const sync = process.env[name];
    requireUpdate(!sync || !isSubpathOf(sync, normalized), "UNSAFE_PATH", "Synchronized path");
  }
  assertSupportedWindowsDrive(normalized);
  assertNoWindowsAdsSyntax(normalized);

  const ancestors: string[] = [];
  for (let dir = dirname(normalized); dir !== dirname(dir); dir = dirname(dir)) {
    ancestors.push(dir);
  }
  for (const dir of ancestors.reverse()) {
    windowsPlain(dir, true);
  }
  windowsPlain(normalized, directory);
  const physical = realpathSync.native(normalized);
  assertSupportedWindowsDrive(physical);
  requireUpdate(relative(normalized, physical) === "", "UNSAFE_PATH", "Redirected path rejected");
  return physical;
}

function collectVerifiedStagingEntries(root: string, plainCheck: (p: string, dir: boolean) => number): Array<[string, boolean]> {
  const entries: Array<[string, boolean]> = [];
  function visit(current: string, depth: number) {
    requireUpdate(depth <= 64, "UNSAFE_PATH", "Staging directory nesting too deep");
    plainCheck(current, true);
    for (const item of readdirSync(current, { withFileTypes: true })) {
      requireUpdate(
        item.name.length >= 1 &&
          item.name.length <= 160 &&
          item.name !== "." &&
          item.name !== ".." &&
          !item.name.endsWith(".") &&
          !item.name.endsWith(" ") &&
          /^[A-Za-z0-9._@+-]+$/.test(item.name),
        "UNSAFE_PATH",
        `Unsafe entry during staging cleanup: ${item.name}`,
      );
      const child = join(current, item.name);
      const st = lstatSync(child);
      if (st.isDirectory()) {
        visit(child, depth + 1);
      } else {
        plainCheck(child, false);
        entries.push([child, false]);
      }
    }
    entries.push([current, true]);
  }
  if (lstatSync(root, { throwIfNoEntry: false }) !== undefined) {
    visit(root, 0);
  }
  return entries;
}

// Probe all sharing modes, including delete, before copying or cleaning.
// Directory handles require FILE_FLAG_BACKUP_SEMANTICS. Never follow a reparse point.
export function probeUnused(path: string, directory: boolean) {
  const k32 = win();
  const handle = k32.CreateFileW(fileName(path), directory || (attributes(path) & 1) ? 0x80010000 : 0xc0010000, 0, null, 3,
    0x00200000 | (directory ? 0x02000000 : 0), null);
  if (handle === -1n) inspectionError(k32.GetLastError());
  k32.CloseHandle(handle);
}

// Read-only sharing probe. Never request write/delete access to an import source.
export function openSource(path: string, shared = false) {
  windowsPlain(path, false);
  const handle = win().CreateFileW(fileName(path), 0x80000000, shared ? 1 : 0, null, 3, 0x00200000, null);
  requireUpdate(handle !== -1n, "FILE_BUSY", "Source is busy or unreadable");
  return () => { win().CloseHandle(handle); };
}

export function withStoppedRoot<T>(root: string, action: () => T, waitMs = 3000): T {
  function exclusive(name: string, wait: number, run: () => T): T {
    const path = join(root, name);
    windowsPlain(path, false);
    const deadline = performance.now() + wait;
    for (;;) {
      const handle = win().CreateFileW(fileName(path), 0x80000000, 0, null, 3, 0x00200000, null);
      if (handle !== -1n) {
        try { return run(); } finally { win().CloseHandle(handle); }
      }
      requireUpdate(performance.now() < deadline, "FILE_BUSY", "Managed session is busy");
      Bun.sleepSync(100);
    }
  }
  return exclusive("session.lock", waitMs, () => exclusive("access.lock", 0, action));
}

// Start only an absolute, checked launcher. Keep the kernel process handle,
// not a PID lookup. No inherited stdio, descriptors, runtime overrides or
// network settings. PROC_THREAD_ATTRIBUTE_JOB_LIST attaches the new process
// atomically, before its first instruction. No suspended orphan on updater death.
export class ProbeStillStopping extends UpdateRefusal {}
export function runProbe(root: string, name: string, args: string[], expected: number, timeout = 60_000) {
  const exe = windowsPhysicalPath(join(root, name), false);
  const vars = {
    APPDATA: join(root, "roaming"), HOME: root, LOCALAPPDATA: join(root, "local"),
    PATH: join(process.env.SystemRoot!, "System32"), SystemRoot: process.env.SystemRoot!,
    TEMP: join(root, "temp"), TMP: join(root, "temp"), USERPROFILE: root, WINDIR: process.env.SystemRoot!,
  };
  const env = wide(Object.entries(vars).map(([k, v]) => k + "=" + v).join("\0") + "\0");
  const k = win();
  const job = k.CreateJobObjectW(null, null);
  requireUpdate(job, "CANDIDATE_FAILED", "Cannot create candidate job");
  const limits = Buffer.alloc(144); // x64 JOBOBJECT_EXTENDED_LIMIT_INFORMATION
  limits.writeUInt32LE(0x2000, 16); // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
  const size = Buffer.alloc(8);
  const jobList = Buffer.alloc(8);
  jobList.writeBigInt64LE(job);
  const info = Buffer.alloc(24);
  const startup = Buffer.alloc(112); // x64 STARTUPINFOEXW
  startup.writeUInt32LE(startup.length);
  const accounting = Buffer.alloc(48);
  function empty() {
    return k.QueryInformationJobObject(job, 1, accounting, accounting.length, null) &&
      accounting.readUInt32LE(40) === 0;
  }
  let attrs: Buffer | undefined;
  try {
    requireUpdate(k.SetInformationJobObject(job, 9, limits, limits.length), "CANDIDATE_FAILED", "Cannot limit job");
    k.InitializeProcThreadAttributeList(null, 1, 0, size);
    const list = Buffer.alloc(Number(size.readBigUInt64LE()));
    requireUpdate(k.InitializeProcThreadAttributeList(list, 1, 0, size), "CANDIDATE_FAILED", "Cannot initialize job list");
    attrs = list;
    requireUpdate(k.UpdateProcThreadAttribute(list, 0, 0x2000dn, jobList, 8n, null, null),
      "CANDIDATE_FAILED", "Cannot attach job");
    startup.writeBigUInt64LE(BigInt(ptr(list)), 104);
    const cmd = wide([exe, ...args].map(a => '"' + a + '"').join(" "));
    // Keep the loaded module name in DOS form for managed admission. Win32
    // returns the exact spelling used here, including any device prefix.
    requireUpdate(k.CreateProcessW(wide(exe), cmd, null, null, 0, 0x08080400, env, wide(root), startup, info),
      "CANDIDATE_FAILED", "Cannot start candidate");
    const handle = info.readBigInt64LE(0);
    k.CloseHandle(info.readBigInt64LE(8));
    try {
      const deadline = performance.now() + timeout;
      const result = k.WaitForSingleObject(handle, timeout);
      const code = Buffer.alloc(4);
      if (result === 0 && k.GetExitCodeProcess(handle, code) && code.readUInt32LE() === expected) {
        while (!empty() && performance.now() < deadline) Bun.sleepSync(10);
        if (empty()) return;
      }
      const timedOut = result === 258 || performance.now() >= deadline;
      const reason = timedOut ? "CANDIDATE_TIMEOUT" : "CANDIDATE_FAILED";
      k.TerminateJobObject(job, 1);
      const stopBy = performance.now() + 5000;
      const stopped = k.WaitForSingleObject(handle, 5000) === 0;
      while (!empty() && performance.now() < stopBy) Bun.sleepSync(10);
      if (!stopped || !empty()) throw new ProbeStillStopping(reason, "Candidate job still stopping");
      throw new UpdateRefusal(reason, timedOut ? "Candidate timed out" : "Candidate probe failed");
    } finally { k.CloseHandle(handle); }
  } finally {
    if (attrs) k.DeleteProcThreadAttributeList(attrs);
    k.CloseHandle(job);
  }
}

export const windowsHostFs: HostFs = {
  assertPlatform() {
    win();
  },
  executablePath() {
    const k32 = win();
    const buf = Buffer.alloc(32768 * 2);
    const len = k32.GetModuleFileNameW(null, buf, buf.length / 2);
    requireUpdate(len > 0 && len < buf.length / 2, "UNSAFE_PATH", "Cannot determine current executable path");
    const rawImage = buf.toString("utf16le", 0, len * 2);
    return windowsPhysicalPath(rawImage, false);
  },
  physicalPath: windowsPhysicalPath,
  plain: windowsPlain,
  exists(targetPath: string) {
    assertNoWindowsAdsSyntax(targetPath);
    return lstatSync(targetPath, { throwIfNoEntry: false }) !== undefined;
  },
  readSmallFile(targetPath: string, maxBytes: number) {
    const physical = windowsPhysicalPath(targetPath, false);
    const size = windowsPlain(physical, false);
    requireUpdate(size <= maxBytes, "CANONICAL_JSON", "File exceeds maximum allowed metadata size");
    return readFileSync(physical);
  },
  availableBytes(dir: string) {
    const stats = statfsSync(dir);
    return stats.bavail * stats.bsize;
  },
  atomicWrite(targetPath: string, bytes: Uint8Array | string) {
    assertNoWindowsAdsSyntax(targetPath);
    const parent = windowsPhysicalPath(dirname(targetPath), true);
    const dest = join(parent, parse(targetPath).base);
    if (lstatSync(dest, { throwIfNoEntry: false })) windowsPlain(dest, false);
    const temp = dest + ".tmp";
    if (lstatSync(temp, { throwIfNoEntry: false })) {
      windowsPlain(temp, false);
      unlinkSync(temp);
    }
    const fd = openSync(temp, "wx");
    try {
      writeFileSync(fd, bytes);
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    // MOVEFILE_WRITE_THROUGH | MOVEFILE_REPLACE_EXISTING (8 | 1 = 9)
    checkWrite(win().MoveFileExW(fileName(temp), fileName(dest), 9));
  },
  withGateLock<T>(root: string, action: () => T): T {
    const physicalRoot = windowsPhysicalPath(root, true);
    const gatePath = join(physicalRoot, "gate.lock");
    windowsPlain(gatePath, false);
    const k32 = win();
    const handle = k32.CreateFileW(fileName(gatePath), 0x80000000, 0, null, 3, 0x00200000, null);
    requireUpdate(handle !== -1n, "FILE_BUSY", "Portable gate is busy");
    try { return action(); } finally { k32.CloseHandle(handle); }
  },
  publishDirectory(tempDir: string, finalDir: string) {
    windowsPlain(tempDir, true);
    requireUpdate(!this.exists(finalDir), "UNSAFE_PATH", "Target staging directory already exists");
    // MOVEFILE_WRITE_THROUGH (8), never replace existing directory
    checkWrite(win().MoveFileExW(fileName(tempDir), fileName(finalDir), 8));
  },
  removeStagingTree(root: string) {
    for (const [entryPath, isDir] of collectVerifiedStagingEntries(root, windowsPlain)) {
      if (isDir) rmdirSync(entryPath);
      else unlinkSync(entryPath);
    }
  },
};

export function createPortableTestHostFs(): HostFs {
  const gateLocks = new Set<string>();
  function plain(targetPath: string, directory: boolean): number {
    assertNoWindowsAdsSyntax(targetPath);
    const st = lstatSync(targetPath);
    requireUpdate(
      !st.isSymbolicLink() && (directory ? st.isDirectory() : st.isFile() && st.nlink === 1),
      "UNSAFE_PATH",
      "Expected plain unlinked file or directory",
    );
    requireUpdate(relative(targetPath, realpathSync.native(targetPath)) === "", "UNSAFE_PATH", "Redirected path rejected");
    return st.size;
  }
  function physicalPath(rawPath: string, directory: boolean): string {
    requireUpdate(isAbsolute(rawPath), "UNSAFE_PATH", "Expected an absolute path");
    assertNoWindowsAdsSyntax(rawPath);
    const resolved = resolve(rawPath);
    const ancestors: string[] = [];
    for (let dir = dirname(resolved); dir !== dirname(dir); dir = dirname(dir)) ancestors.push(dir);
    for (const dir of ancestors.reverse()) {
      const st = lstatSync(dir);
      requireUpdate(!st.isSymbolicLink() && st.isDirectory(), "UNSAFE_PATH", "Redirected ancestor directory");
    }
    plain(resolved, directory);
    return realpathSync.native(resolved);
  }
  return {
    assertPlatform() {},
    executablePath() {
      return physicalPath(process.execPath, false);
    },
    physicalPath,
    plain,
    exists(targetPath: string) {
      assertNoWindowsAdsSyntax(targetPath);
      return lstatSync(targetPath, { throwIfNoEntry: false }) !== undefined;
    },
    readSmallFile(targetPath: string, maxBytes: number) {
      const p = physicalPath(targetPath, false);
      const size = plain(p, false);
      requireUpdate(size <= maxBytes, "CANONICAL_JSON", "Oversized metadata file");
      return readFileSync(p);
    },
    availableBytes(dir: string) {
      const stats = statfsSync(dir);
      return stats.bavail * stats.bsize;
    },
    atomicWrite(targetPath: string, bytes: Uint8Array | string) {
      assertNoWindowsAdsSyntax(targetPath);
      const parent = physicalPath(dirname(targetPath), true);
      const dest = join(parent, parse(targetPath).base);
      const temp = dest + ".tmp";
      if (lstatSync(temp, { throwIfNoEntry: false })) unlinkSync(temp);
      const fd = openSync(temp, "wx");
      try {
        writeFileSync(fd, bytes);
        fsyncSync(fd);
      } finally {
        closeSync(fd);
      }
      renameSync(temp, dest);
    },
    withGateLock<T>(root: string, action: () => T): T {
      const physicalRoot = physicalPath(root, true);
      const key = join(physicalRoot, "gate.lock");
      plain(key, false);
      requireUpdate(!gateLocks.has(key), "FILE_BUSY", "Portable gate is busy");
      gateLocks.add(key);
      try { return action(); } finally { gateLocks.delete(key); }
    },
    publishDirectory(tempDir: string, finalDir: string) {
      plain(tempDir, true);
      requireUpdate(lstatSync(finalDir, { throwIfNoEntry: false }) === undefined, "UNSAFE_PATH", "Target directory exists");
      renameSync(tempDir, finalDir);
    },
    removeStagingTree(root: string) {
      for (const [entryPath, isDir] of collectVerifiedStagingEntries(root, plain)) {
        if (isDir) rmdirSync(entryPath);
        else unlinkSync(entryPath);
      }
    },
  };
}

export function isSubpathOf(parent: string, candidate: string): boolean {
  const rel = relative(parent, candidate);
  return rel === "" || (!isAbsolute(rel) && rel !== ".." && !rel.startsWith(".." + sep));
}

export function createVerifiedSubdirectories(baseDir: string, relativeFilePath: string, host: HostFs): string {
  const parts = relativeFilePath.split("/");
  let current = baseDir;
  for (let i = 0; i < parts.length - 1; i++) {
    current = join(current, parts[i]!);
    if (!host.exists(current)) {
      mkdirSync(current);
    }
    host.plain(current, true);
  }
  return join(current, parts[parts.length - 1]!);
}

// Separate from admission. Hold across async downloads, including both metadata checks.
export async function withFeedLease<T>(root: string, run: () => Promise<T>) {
  const file = join(root, "feed.lock");
  const handle = windowsHostFs.withGateLock(root, () => {
    if (!windowsHostFs.exists(file)) closeSync(openSync(file, "wx"));
    requireUpdate(windowsPlain(file, false) === 0, "UNSAFE_PATH", "Invalid feed lock");
    const lock = win().CreateFileW(fileName(file), 0x80000000, 0, null, 3, 0x00200000, null);
    requireUpdate(lock !== -1n, "FILE_BUSY", "Update already running");
    return lock;
  });
  try { return await run(); } finally { win().CloseHandle(handle); }
}

// Hold the original process object. A reused PID, an ordinary GUI close, a crash,
// or an unconfirmed sidecar shutdown must never authorize the switch.
export function waitForDesktop(exe: string, pid: number, ready: () => void) {
  const k = win();
  const processHandle = k.OpenProcess(0x101000, 0, pid); // SYNCHRONIZE | QUERY_LIMITED_INFORMATION
  requireUpdate(processHandle, "SHUTDOWN_FAILED", "Desktop unavailable");
  try {
    const path = Buffer.alloc(65536);
    const size = Buffer.alloc(4);
    size.writeUInt32LE(path.length / 2);
    requireUpdate(k.QueryFullProcessImageNameW(processHandle, 0, path, size) &&
      relative(windowsPhysicalPath(exe, false), path.toString("utf16le", 0, size.readUInt32LE() * 2)) === "" &&
      k.WaitForSingleObject(processHandle, 0) === 258, "SHUTDOWN_FAILED", "Unexpected desktop");
    const pipe = k.GetStdHandle(-10);
    const byte = Buffer.alloc(1);
    const count = Buffer.alloc(4);
    ready();
    const deadline = performance.now() + 510_000; // sidecar timeout is eight minutes
    for (;;) {
      requireUpdate(performance.now() < deadline && k.PeekNamedPipe(pipe, null, 0, null, count, null),
        "SHUTDOWN_FAILED", "Desktop did not confirm shutdown");
      if (count.readUInt32LE()) break;
      Bun.sleepSync(50);
    }
    const code = Buffer.alloc(4);
    requireUpdate(k.ReadFile(pipe, byte, 1, count, null) && count.readUInt32LE() === 1 && byte[0] === 43 &&
      k.WaitForSingleObject(processHandle, 30_000) === 0 && k.GetExitCodeProcess(processHandle, code) &&
      code.readUInt32LE() === 43, "SHUTDOWN_FAILED", "Desktop did not exit cleanly");
  } finally { k.CloseHandle(processHandle); }
}

// Rust launches the updater without the old session and WebView environment.
// No inherited pipe handles, arguments from the package or working directory in a set.
export function restartDesktop(root: string, background: boolean) {
  const exe = windowsPhysicalPath(join(root, "AliasModePortable.exe"), false);
  const startup = Buffer.alloc(104);
  startup.writeUInt32LE(startup.length);
  const info = Buffer.alloc(24);
  const k = win();
  requireUpdate(k.CreateProcessW(wide(exe), wide('"' + exe + '"' + (background ? " --background" : "")),
    null, null, 0, 0x08000000, null, wide(root), startup, info), "SHUTDOWN_FAILED", "Restart failed");
  k.CloseHandle(info.readBigInt64LE(8));
  k.CloseHandle(info.readBigInt64LE(0));
}
