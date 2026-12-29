import { expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { UpdateRefusal } from "./contract.ts";
import { retryInspection, verifyReleasedWorkspace } from "./transaction.ts";
import { assertNoNtfsAlternateStreams, openSource, probeUnused, windowsHostFs as fs } from "./windows.ts";

function isolated(run: (dir: string, file: string) => void) {
  const parent = join(import.meta.dir, "../../target");
  mkdirSync(parent, { recursive: true });
  const dir = mkdtempSync(join(parent, "inspection-"));
  const file = join(dir, "plain");
  try { writeFileSync(file, ""); run(dir, file); }
  finally { rmSync(dir, { recursive: true }); }
}

test("NTFS accepts only a complete unnamed stream list, including under an exclusive lock", () => {
  isolated((dir, file) => {
    const release = openSource(file);
    try {
      for (let i = 0; i < 500; ++i) {
        assertNoNtfsAlternateStreams(dir, true);
        assertNoNtfsAlternateStreams(file, false);
      }
      expect(() => probeUnused(file, false)).toThrow();
    } finally { release(); }
    for (const path of [file, dir]) {
      writeFileSync(path + ":hidden", "");
      expect(() => assertNoNtfsAlternateStreams(path, path === dir)).toThrow("Unexpected NTFS");
      for (let i = 0; i < 40; ++i) writeFileSync(path + ":extra" + i, "x");
      expect(() => assertNoNtfsAlternateStreams(path, path === dir)).toThrow();
    }
    expect(() => assertNoNtfsAlternateStreams(file + "-missing", false)).toThrow();
  });
});

test.each(["EACCES", "EPERM", "FILE_BUSY"])("retry full release inspection on %s and refuse persistent errors", code => {
  isolated((dir, file) => {
    const { plain } = fs;
    let walks = 0;
    const fail = () => {
      if (code === "FILE_BUSY") throw new UpdateRefusal(code, "denied");
      throw Object.assign(new Error("denied"), { code });
    };
    fs.plain = (path, directory) => {
      if (path === dir) walks++;
      if (path === file && walks === 1) fail();
      return plain(path, directory);
    };
    try { verifyReleasedWorkspace(dir); } finally { fs.plain = plain; }
    expect(walks).toBe(2);
    expect(() => retryInspection(fail, 60)).toThrow("denied");
    let tries = 0;
    expect(() => retryInspection(() => {
      tries++;
      throw new UpdateRefusal("ADS_DETECTED", "unsafe");
    }, 1000)).toThrow("unsafe");
    expect(tries).toBe(1);
  });
});
