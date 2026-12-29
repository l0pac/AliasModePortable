import { createHash } from "node:crypto";
import {
  closeSync, fsyncSync, mkdirSync, openSync, readdirSync, rmdirSync, unlinkSync,
} from "node:fs";
import { join } from "node:path";
import { RESERVED_DEVICE_PATTERN, requireUpdate, type UpdateManifest } from "./contract.ts";
import { hashFileOnDisk } from "./verify.ts";
import { attributes, copyExclusive, setAttributes, probeUnused, windowsHostFs as fs } from "./windows.ts";

type Entry = { path: string; dir: boolean; size: number };
const buffer = Buffer.allocUnsafe(1024 * 1024);

// Always finish the walk before the first copy/delete. No globbing, following
// links, locale-dependent sorting, or calling recursive rm on a partial tree.
export function inventory(root: string, probe = false, maxDepth = 84, rejectName?: (name: string) => boolean) {
  const entries: Entry[] = [];
  function visit(path: string, dir: boolean, depth: number) {
    const full = join(root, path);
    requireUpdate(depth <= maxDepth && entries.length < 1_000_000 && full.length < 32760,
      "UNSAFE_PATH", "Tree limit exceeded");
    const size = fs.plain(full, dir);
    if (probe) probeUnused(full, dir);
    entries.push({ path, dir, size: dir ? 0 : size });
    if (!dir) return;
    const items = readdirSync(full, { withFileTypes: true });
    const names = new Set<string>();
    for (const item of items.sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0)) {
      const n = item.name;
      requireUpdate(!rejectName?.(n) && n.length > 0 && n.length <= 255 && !/[\u0000-\u001f<>:"/\|?*\uFFFD]|[. ]$/u.test(n) &&
        !RESERVED_DEVICE_PATTERN.test(n) && !names.has(n.toUpperCase()), "UNSAFE_PATH", "Unsafe tree entry");
      names.add(n.toUpperCase());
      visit(path ? path + "/" + n : n, item.isDirectory(), depth + 1);
    }
  }
  visit("", true, 0);
  return entries;
}

export function treeCost(root: string) {
  return inventory(root, false, 76).reduce((sum, item) => sum + item.size + 65536, 0);
}

export function treeHash(root: string, manifest?: UpdateManifest) {
  const expected = new Map(manifest?.files.map(f => [f.path, f]));
  const hash = createHash("sha256");
  for (const { path, dir, size } of inventory(root)) {
    const digest = dir ? null : hashFileOnDisk(join(root, path), buffer);
    if (manifest && !dir) {
      const entry = expected.get(path);
      requireUpdate(entry && entry.sha256 === digest && entry.size === size, "FILE_HASH_MISMATCH", "Candidate changed");
      expected.delete(path);
    }
    hash.update(JSON.stringify([path, size, digest]) + "\n");
  }
  requireUpdate(!expected.size, "FILE_HASH_MISMATCH", "Incomplete candidate");
  return hash.digest("hex");
}

export function copyFile(source: string, dest: string) {
  fs.plain(source, false);
  const attrs = attributes(source);
  copyExclusive(source, dest);
  fs.plain(dest, false);
  // CopyFileW can assign ARCHIVE to a new file even when the source has
  // NORMAL or has ARCHIVE cleared. Normalize all mutable attributes on the
  // destination before opening it for the durable flush. Never touch source.
  setAttributes(dest, attrs & ~1);
  try {
    const fd = openSync(dest, "r+");
    try { fsyncSync(fd); } finally { closeSync(fd); }
  } finally {
    setAttributes(dest, attrs);
  }
  requireUpdate(attributes(dest) === attrs, "FILE_HASH_MISMATCH", "Copy attributes changed");
}

export function copyTree(source: string, target: string) {
  const original = treeHash(source);
  for (const { path, dir } of inventory(source)) {
    const dest = join(target, path);
    if (dir) mkdirSync(dest);
    else copyFile(join(source, path), dest);
  }
  requireUpdate(treeHash(target) === original, "FILE_HASH_MISMATCH", "Backup verification failed");
  return original;
}

export function discard(root: string) {
  if (!fs.exists(root)) return;
  for (const { path, dir } of inventory(root, true).reverse()) {
    if (dir) {
      const directory = join(root, path);
      const attrs = attributes(directory);
      if (attrs & 1) setAttributes(directory, attrs & ~1);
      rmdirSync(directory);
    }
    else {
      const file = join(root, path);
      const attrs = attributes(file);
      if (attrs & 1) setAttributes(file, attrs & ~1);
      unlinkSync(file);
    }
  }
}
