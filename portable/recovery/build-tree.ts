import { constants, copyFileSync, lstatSync, mkdirSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { hash } from "./journal";
import { fileHash } from "./sidecar";
import { plain, requireLab } from "./windows";

// Sorted, slash-separated relative names, including empty directories.
// Validate every component before descending or copying. No links, including hard links.
export function walk(root: string, visit: (name: string, directory: boolean, size: number) => void,
  names?: string[]) {
  function descend(prefix: string, children: string[], depth: number) {
    for (const child of children.sort()) {
      requireLab(depth <= 64 && child.length > 0 && !/[\\/:*?"<>|\x00-\x1f]|[. ]$/.test(child) &&
        !/^(?:con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³]) *(?:\.|$)/i.test(child), "UNSAFE_PATH");
      const name = prefix + child;
      const path = join(root, name);
      const directory = lstatSync(path).isDirectory();
      visit(name, directory, plain(path, directory));
      if (directory) descend(name + "/", readdirSync(path), depth + 1);
    }
  }
  plain(root, true);
  descend("", names ?? readdirSync(root), 1);
}

export function treeHash(root: string, names?: string[]) {
  const entries: [string, string | null][] = [];
  const buffer = Buffer.alloc(1024 * 1024);
  walk(root, (name, dir, size) => {
    const file = join(root, name);
    entries.push([name, dir ? null : size < buffer.length ? hash(readFileSync(file)) : fileHash(file, buffer)]);
  }, names);
  return hash(JSON.stringify(entries));
}

export function copyTree(from: string, to: string, names?: string[]) {
  mkdirSync(to);
  walk(from, (name, dir) => {
    const target = join(to, name);
    if (dir) mkdirSync(target);
    else copyFileSync(join(from, name), target, constants.COPYFILE_EXCL);
  }, names);
}
