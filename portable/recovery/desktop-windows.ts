import { dlopen } from "bun:ffi";
import { requireLab } from "./windows";

const tcp = dlopen("iphlpapi.dll", {
  GetExtendedTcpTable: { args: ["ptr", "ptr", "i32", "u32", "u32", "u32"], returns: "u32" },
}).symbols;

// TCP_TABLE_OWNER_PID_LISTENER, both address families. Do not probe a busy endpoint.
export function listeners(port: number) {
  const result: number[] = [];
  for (const family of [2, 23]) {
    const size = new Uint32Array(1);
    const query = (table: Buffer | null) => tcp.GetExtendedTcpTable(table, size, 0, family, 3, 0);
    requireLab(query(null) === 122, "TCP_TABLE_SIZE");
    const table = Buffer.alloc(size[0]!);
    requireLab(query(table) === 0, "TCP_TABLE");
    // MIB_TCPROW_OWNER_PID or MIB_TCP6ROW_OWNER_PID
    const width = family === 2 ? 24 : 56;
    for (let i = 0, row = 4; i < table.readUInt32LE(0); i++, row += width) {
      if (table.readUInt16BE(row + (family === 2 ? 8 : 20)) !== port) continue;
      requireLab(family === 2 && table.readUInt32BE(row + 4) === 0x7f000001, "NOT_LOOPBACK");
      result.push(table.readUInt32LE(row + 20));
    }
  }
  return result;
}

const kernel = dlopen("kernel32.dll", {
  OpenProcess: { args: ["u32", "i32", "u32"], returns: "i64" },
  QueryFullProcessImageNameW: { args: ["i64", "u32", "ptr", "ptr"], returns: "i32" },
  WaitForSingleObject: { args: ["i64", "u32"], returns: "u32" },
  CloseHandle: { args: ["i64"], returns: "i32" },
}).symbols;

// Query + synchronize only. Keep the same handle through shutdown.
export function observeSidecar(pid: number, expected: string) {
  const handle = kernel.OpenProcess(0x101000, 0, pid);
  requireLab(handle !== 0n, "SIDECAR_PID");
  const path = Buffer.alloc(2048);
  const size = new Uint32Array([path.length / 2]);
  if (!kernel.QueryFullProcessImageNameW(handle, 0, path, size) ||
      path.toString("utf16le", 0, size[0]! * 2).toLowerCase() !== expected.toLowerCase()) {
    kernel.CloseHandle(handle);
    throw Error("SIDECAR_PATH");
  }
  return () => {
    try { requireLab(kernel.WaitForSingleObject(handle, 15000) === 0, "SIDECAR_EXIT"); }
    finally { kernel.CloseHandle(handle); }
  };
}

const user = dlopen("user32.dll", {
  FindWindowExW: { args: ["i64", "i64", "ptr", "ptr"], returns: "i64" },
  GetWindowThreadProcessId: { args: ["i64", "ptr"], returns: "u32" },
  PostMessageW: { args: ["i64", "u32", "i64", "i64"], returns: "i32" },
}).symbols;

// WM_CLOSE, as in scripts/test-portable.ps1. Never kill by name or by descriptor PID.
export async function closeDesktop(child: Bun.Subprocess) {
  const name = Buffer.from("Tauri Window\0", "utf16le");
  const owner = new Uint32Array(1);
  const deadline = Date.now() + 20000;
  while (child.exitCode === null && Date.now() < deadline) {
    let window = 0n;
    while ((window = user.FindWindowExW(0n, window, name, null)) !== 0n) {
      if (user.GetWindowThreadProcessId(window, owner) && owner[0] === child.pid) {
        user.PostMessageW(window, 16, 0n, 0n);
      }
    }
    await Bun.sleep(250);
  }
  requireLab(child.exitCode === 0, "DESKTOP_EXIT_" + child.pid);
}
