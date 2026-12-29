import { mkdirSync } from "node:fs";
import { resolve } from "node:path";
// Portable fork: compiled paths are pinned by sidecar-entry, independent of cwd.
declare const ALIASMODE_PORTABLE_BUILD: boolean;
declare const ALIASMODE_MANAGED_BUILD: boolean;
declare const ALIASMODE_PORTABLE_SLIM: boolean;
export const portableBuild = typeof ALIASMODE_PORTABLE_BUILD !== "undefined" && ALIASMODE_PORTABLE_BUILD;
export const managedBuild = portableBuild && typeof ALIASMODE_MANAGED_BUILD !== "undefined" && ALIASMODE_MANAGED_BUILD;
export const slimPortableBuild = managedBuild && typeof ALIASMODE_PORTABLE_SLIM !== "undefined" && ALIASMODE_PORTABLE_SLIM;
export const defaultAutomationPort = portableBuild ? 50401 : 50400;

export interface StatePaths {
  root: string;
  database: string;
  profiles: string;
  cloudDatabase: string;
  cloudProfiles: string;
  extensions: string;
  inbox: string;
  reports: string;
  browser: string;
  runtimes: string;
  config: string;
  operatorId: string;
  pendingSync: string;
  pendingSyncKey: string;
  localApiKey: string;
  migration: string;
}

function flag(args: readonly string[], name: string): string | undefined {
  const index = args.indexOf(`--${name}`);
  return index >= 0 ? args[index + 1] : undefined;
}

export function resolvePortableStateRoot(
  args: readonly string[],
  env: Record<string, string | undefined> = process.env,
  cwd = process.cwd(),
): string | undefined {
  return args.includes("--portable") || env.ALIASMODE_PORTABLE === "1"
    ? resolve(cwd, "data")
    : undefined;
}

function nonblank(value: string | undefined): string | undefined {
  const trimmed = value?.trim();
  return trimmed ? trimmed : undefined;
}

export function resolveStateRoot(
  args: readonly string[],
  env: Record<string, string | undefined> = process.env,
  cwd = process.cwd(),
): string {
  if (portableBuild) {
    if (!env.ALIASMODE_STATE_ROOT) throw new Error("Missing portable storage root");
    return env.ALIASMODE_STATE_ROOT;
  }
  return resolve(
    cwd,
    flag(args, "state-root") ?? resolvePortableStateRoot(args, env, cwd)
      ?? nonblank(env.ALIASMODE_DATA_DIR) ?? nonblank(env.ALIASMODE_STATE_ROOT) ?? ".",
  );
}

export function resolveDefaultStateRoot(
  args: readonly string[],
  env: Record<string, string | undefined> = process.env,
  cwd = process.cwd(),
): string {
  if (portableBuild) return resolveStateRoot(args, env, cwd);
  return resolve(
    cwd,
    flag(args, "default-state-root")
      ?? resolvePortableStateRoot(args, env, cwd)
      ?? nonblank(env.ALIASMODE_DEFAULT_DATA_DIR)
      ?? flag(args, "state-root")
      ?? nonblank(env.ALIASMODE_STATE_ROOT)
      ?? ".",
  );
}

export function statePaths(root: string, runtimesRoot?: string): StatePaths {
  const absolute = resolve(root);
  return {
    root: absolute,
    database: resolve(absolute, "profiles.sqlite"),
    profiles: resolve(absolute, "profiles"),
    cloudDatabase: resolve(absolute, "cloud-cache", "profiles.sqlite"),
    cloudProfiles: resolve(absolute, "cloud-cache", "profiles"),
    extensions: resolve(absolute, "extensions"),
    inbox: resolve(absolute, "inbox"),
    reports: resolve(absolute, "reports"),
    browser: resolve(absolute, "browser"),
    runtimes: nonblank(runtimesRoot) ? resolve(runtimesRoot!) : resolve(absolute, "runtimes"),
    config: resolve(absolute, "config.json"),
    operatorId: resolve(absolute, ".operator-id"),
    pendingSync: resolve(absolute, "pending-sync.sqlite"),
    pendingSyncKey: resolve(absolute, "pending-sync.key"),
    localApiKey: resolve(absolute, "local-api-key.json"),
    migration: resolve(absolute, "migration.json"),
  };
}

export function profileDataPaths(
  paths: StatePaths,
  cloud: boolean,
  explicitDatabase?: string,
  explicitProfiles?: string,
): { database: string; profiles: string } {
  const local = {
    database: explicitDatabase ? resolve(explicitDatabase) : paths.database,
    profiles: explicitProfiles ? resolve(explicitProfiles) : paths.profiles,
  };
  return cloud
    ? {
        database: explicitDatabase ? `${local.database}.cloud-cache` : paths.cloudDatabase,
        profiles: explicitProfiles ? resolve(local.profiles, "cloud-cache") : paths.cloudProfiles,
      }
    : local;
}

export function ensureStateDirectories(paths: StatePaths): void {
  for (const path of [paths.root, paths.profiles, paths.cloudProfiles, paths.extensions, paths.inbox, paths.reports, paths.browser]) {
    mkdirSync(path, { recursive: true });
  }
}
