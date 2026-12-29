/** Windows pipe + process-object test. The synthetic desktop and launcher are
 * private test programs. Neither they nor their fixture enter the shipping build. */
import { test, expect } from "bun:test";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { compileUpdater } from "./compile.ts";
import { discard } from "./tree.ts";

test("compiled helper refuses unconfigured feed, waits for ACK AND process exit, restarts stable image only", async () => {
  const repo = resolve(import.meta.dir, "../..");
  const target = join(repo, "target");
  mkdirSync(target, { recursive: true });
  const dir = mkdtempSync(join(target, "handoff-"));
  const root = join(dir, "Копия");
  mkdirSync(root);
  const helper = join(root, "AliasModeUpdate.exe");
  const desktop = join(root, "aliasmode.exe");
  const env = { ...process.env, APPDATA: join(dir, "roaming"), LOCALAPPDATA: join(dir, "local"),
    TEMP: join(dir, "temp"), TMP: join(dir, "temp"), TMPDIR: join(dir, "temp") };
  for (const folder of [env.APPDATA, env.LOCALAPPDATA, env.TEMP]) mkdirSync(folder);
  function run(args: string[], code = 0) {
    const child = Bun.spawnSync(args, { env, cwd: root, windowsHide: true });
    console.log("PID", child.pid, "exit", child.exitCode, child.stderr.toString().slice(-300));
    expect(child.exitCode).toBe(code);
    return child.stdout.toString();
  }
  await compileUpdater(repo, helper);
  expect(JSON.parse(run([helper, "feed-check"], 1))).toEqual({ state: "refused", code: "UNTRUSTED_BUILD" });

  const mock = join(dir, "mock.rs");
  writeFileSync(mock, String.raw`
use std::{io::{BufRead, BufReader, Write}, os::windows::process::CommandExt,
    process::{self, Command, Stdio}, env, fs};
fn main() {
    let args: Vec<_> = env::args().skip(1).collect();
    assert_eq!(args[0], "--background");
    if args.len() == 1 {
        fs::write("restart", process::id().to_string()).unwrap();
        return;
    }
    let mut child = Command::new(env::current_dir().unwrap().join("pipe.exe"))
        .creation_flags(0x08000000).arg(process::id().to_string())
        .stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    println!("helper PID {}", child.id());
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap()).read_line(&mut line).unwrap();
    assert_eq!(line.trim(), "drain");
    if args[1] != "missing" { child.stdin.take().unwrap().write_all(&[43]).unwrap(); }
    process::exit(if args[1] == "ordinary" { 0 } else { 43 });
}
`);
  run(["rustc", mock, "-o", desktop]);
  copyFileSync(desktop, join(root, "AliasModePortable.exe"));
  const script = join(dir, "pipe.ts");
  writeFileSync(script, `
import { waitForDesktop, restartDesktop, windowsHostFs as fs } from "../../portable/update/windows.ts";
import { writeFileSync, writeSync } from "node:fs";
import { dirname, join } from "node:path";
const root = dirname(fs.executablePath());
try {
  waitForDesktop(join(root, "aliasmode.exe"), Number(process.argv[2]), () => writeSync(1, "drain\\n"));
  restartDesktop(root, true);
} catch (error) {
  writeFileSync("refused-" + process.pid, String(error));
}
`);
  run([process.execPath, "build", "--compile", "--target=bun-windows-x64-baseline", script,
    "--outfile", join(root, "pipe.exe")]);
  for (const mode of ["missing", "ordinary", "confirmed"]) {
    const stdout = run([desktop, "--background", mode], mode === "ordinary" ? 0 : 43);
    console.log(stdout.trim());
    const pid = /^helper PID (\d+)/.exec(stdout)?.[1];
    expect(pid).toBeTruthy();
    const refused = join(root, "refused-" + pid);
    const restart = join(root, "restart");
    const deadline = performance.now() + 10000;
    while (!existsSync(refused) && !existsSync(restart) && performance.now() < deadline) await Bun.sleep(50);
    if (existsSync(refused)) console.log(readFileSync(refused, "utf8"));
    if (existsSync(restart)) console.log("launcher PID", readFileSync(restart, "utf8"));
    expect(existsSync(refused)).toBe(mode !== "confirmed");
    expect(existsSync(restart)).toBe(mode === "confirmed");
  }
  await Bun.sleep(300);
  discard(dir);
}, 120_000);
