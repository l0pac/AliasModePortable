import { join } from "node:path";
import {
  FORK_RELEASE_FILE, MANIFEST_DOMAIN, MAX_METADATA_BYTES, MAX_SIGNATURE_BYTES,
  parseUpdateManifest, requireUpdate, sha256Hex,
} from "./contract.ts";
import { verifyDetachedEd25519, type ValidatedTrustConfig } from "./trust.ts";
import type { VerifiedUpdateReport } from "./verify.ts";
import type { HostFs } from "./windows.ts";

// This file belongs to the pair, outside both signed app/ and mutable data/.
// Its exact bytes participate in source, destination, archive and undo hashes.
export const originFile = "package-origin.json";

export function bootstrapOrigin(release: Uint8Array) {
  return JSON.stringify({ schema: 1, kind: "bootstrap", releaseSha256: sha256Hex(release) });
}

export function packageOrigin(report: Pick<VerifiedUpdateReport,
  "manifest" | "manifestSha256" | "manifestSignerKeyId" | "manifestSignature">) {
  return JSON.stringify({
    schema: 1, kind: "package", manifestSha256: report.manifestSha256,
    packageSha256: report.manifest.package.sha256, signerKeyId: report.manifestSignerKeyId,
    manifestJson: JSON.stringify(report.manifest), signatureJson: report.manifestSignature,
  });
}

export function readOrigin(pair: string, host: HostFs, trust?: ValidatedTrustConfig) {
  const path = join(pair, originFile);
  requireUpdate(host.exists(path), "INVALID_INSTALLED_ROOT", "Missing package origin");
  const raw = host.readSmallFile(path, 2 * (MAX_METADATA_BYTES + MAX_SIGNATURE_BYTES) + 512);
  const release = host.readSmallFile(join(pair, "app", FORK_RELEASE_FILE), 4096);
  if (raw.equals(Buffer.from(bootstrapOrigin(release)))) return null;
  let value;
  try { value = JSON.parse(raw.toString()); } catch { value = null; }
  requireUpdate(trust && value?.kind === "package" && typeof value.manifestJson === "string" &&
    typeof value.signatureJson === "string", "INVALID_INSTALLED_ROOT", "Invalid package origin");
  const bytes = Buffer.from(value.manifestJson);
  const { signature, payloadSha256 } = verifyDetachedEd25519(bytes, Buffer.from(value.signatureJson),
    MANIFEST_DOMAIN, "release", trust);
  const manifest = parseUpdateManifest(bytes);
  const expected = packageOrigin({ manifest, manifestSha256: payloadSha256,
    manifestSignerKeyId: signature.keyId, manifestSignature: value.signatureJson });
  requireUpdate(raw.equals(Buffer.from(expected)) && manifest.channel === trust.channel &&
    manifest.files.find(file => file.path === FORK_RELEASE_FILE)?.sha256 === sha256Hex(release),
    "INVALID_INSTALLED_ROOT", "Package origin does not match release");
  return { manifest, signerKeyId: signature.keyId, manifestSha256: payloadSha256, packageSha256: manifest.package.sha256 };
}
