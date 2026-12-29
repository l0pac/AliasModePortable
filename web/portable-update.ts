export interface PortableOffer {
  build: number;
  size: number;
  sha256: string;
  digest: string;
}

export function parsePortableOffer(value: Record<string, unknown>): PortableOffer {
  const { build, size, sha256, digest } = value;
  if (typeof build !== "number" || !Number.isSafeInteger(build) || build < 1 ||
    typeof size !== "number" || !Number.isSafeInteger(size) || size < 1 ||
    typeof sha256 !== "string" || !/^[0-9a-f]{64}$/.test(sha256) ||
    typeof digest !== "string" || !/^[0-9a-f]{64}$/.test(digest)) {
    throw new Error("portable:INVALID_OFFER");
  }
  return { build, size, sha256, digest };
}

export const offlineNotice = "Offline, Portable cannot learn about new revocations until it reconnects and checks again.";

export function portableError(code: string) {
  switch (code) {
    case "UNTRUSTED_BUILD": return "Portable updates are not configured in this build.";
    case "FEED_UNAVAILABLE": return "Cannot reach the Portable update feed. Check your connection and try again.";
    case "FEED_RESPONSE": return "Portable rejected a redirect, incomplete file or unexpected server response.";
    case "KEY_UNTRUSTED":
    case "SIGNATURE_INVALID":
    case "PUBLISHER_MISMATCH": return "Portable could not confirm the update publisher or signature.";
    case "PACKAGE_CORRUPT":
    case "PACKAGE_HASH_MISMATCH":
    case "FILE_HASH_MISMATCH": return "The downloaded files do not match the signed release.";
    case "FILE_BUSY": return "Portable files are busy. Close other sessions and check again.";
    case "SHUTDOWN_FAILED": return "Safe shutdown was not confirmed. The update was cancelled.";
    case "INSUFFICIENT_SPACE": return "Free up space for the download, backup and new version.";
    case "PINNED_HASH_MISMATCH": return "The offered update changed. Check again before installing.";
    case "REVOCATION_STALE":
    case "REVOCATION_ROLLBACK": return "The revocation list is expired or outdated. Check the clock and reconnect.";
    case "KEY_REVOKED":
    case "RELEASE_REVOKED": return "This release or signing key was revoked. Installation is blocked.";
    case "BUILD_NOT_MONOTONIC":
    case "VERSION_DOWNGRADE": return "Portable blocked an older or conflicting build.";
    case "INVALID_INSTALLED_ROOT":
    case "UNSAFE_PATH":
    case "LOCAL_OR_REMOVABLE_NTFS_REQUIRED": return "Check the Portable folder, update helper and NTFS drive.";
    case "CANDIDATE_FAILED":
    case "CANDIDATE_TIMEOUT": return "The new version failed its startup checks.";
    case "INTERRUPTED": return "The previous update was interrupted.";
    default: return "Portable could not verify the update. Check again later.";
  }
}

export function portableResult(result: Record<string, unknown>, t: (key: string) => string) {
  if (result.state !== "portable" || (result.kind !== "apply" && result.kind !== "rollback") ||
    (result.result !== "committed" && result.result !== "restored")) throw new Error("portable:INVALID_RESULT");
  if (result.result === "committed") return {
    tone: "success" as const,
    title: t(result.kind === "apply" ? "Portable update installed." : "Portable rollback completed."),
    detail: t("The active version passed its startup checks."),
  };
  return {
    tone: "warning" as const,
    title: t("Portable kept the previous version."),
    detail: t(portableError(String(result.reason))),
  };
}
