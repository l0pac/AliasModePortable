/**
 * Build-time compiler helper for AliasModeUpdate.exe.
 * Injects only validated public Ed25519 trust JSON (or empty string for
 * untrusted local builds, which fail closed on every update check).
 */
import { readFileSync } from "node:fs";
import { parseAndValidateTrustConfig } from "./trust.ts";

export const WINDOWS_UPDATER_TARGET = "bun-windows-x64-baseline";

export function canonicalBuildTrustJson(trustFilePath?: string, inlineTrustJson?: string): string {
  if (trustFilePath !== undefined && inlineTrustJson !== undefined) {
    throw new Error("Specify at most one compile-time trust input");
  }
  const source =
    trustFilePath !== undefined
      ? readFileSync(trustFilePath, "utf8")
      : (inlineTrustJson ?? "");
  if (!source.trim() && trustFilePath === undefined) return "";
  const validated = parseAndValidateTrustConfig(source);
  return JSON.stringify(validated.raw);
}

export function managedBuildTrust(file: string | undefined, env: NodeJS.ProcessEnv) {
  const trust = file === undefined ? undefined : parseAndValidateTrustConfig(readFileSync(file, "utf8"));
  const channel = env.ALIASMODE_FORK_CHANNEL ?? trust?.channel ?? "test-local";
  const minRevocationSequence = Number(env.ALIASMODE_MIN_REVOCATION_SEQUENCE ?? trust?.minRevocationSequence ?? 1);
  if (trust && (channel !== trust.channel || minRevocationSequence !== trust.minRevocationSequence)) {
    throw new Error("Managed release metadata conflicts with compile-time update trust");
  }
  return { channel, minRevocationSequence, trustJson: trust ? JSON.stringify(trust.raw) : "" };
}

export async function compileUpdater(
  cwd: string,
  output: string,
  options: {
    target?: string;
    trustFilePath?: string;
    trustJson?: string;
    slim?: boolean;
  } = {},
): Promise<void> {
  const embeddedJson = canonicalBuildTrustJson(options.trustFilePath, options.trustJson);
  const target = options.target ?? WINDOWS_UPDATER_TARGET;
  const child = Bun.spawn(
    [
      process.execPath,
      "build",
      "--compile",
      `--target=${target}`,
      "--define=ALIASMODE_UPDATE_COMPILED=true",
      `--define=ALIASMODE_UPDATE_TRUST_JSON=${JSON.stringify(embeddedJson)}`,
      ...(options.slim ? [
        "--define=ALIASMODE_PORTABLE_BUILD=true",
        "--define=ALIASMODE_MANAGED_BUILD=true",
        "--define=ALIASMODE_PORTABLE_SLIM=true",
      ] : []),
      "portable/update/cli.ts",
      "--outfile",
      output,
    ],
    { cwd, stdout: "inherit", stderr: "inherit" },
  );
  const code = await child.exited;
  if (code !== 0) throw new Error(`AliasModeUpdate.exe compilation exited with code ${code}`);
}
