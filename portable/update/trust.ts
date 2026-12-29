/**
 * Compile-time Ed25519 trust anchor and detached signature verification.
 * Never reads public keys or channels from runtime CLI flags or environment variables.
 * Client-safe: contains zero private keys and zero signing routines.
 */
import { createPublicKey, verify, type KeyObject } from "node:crypto";
import {
  ED25519_SPKI_PREFIX,
  FORK_PRODUCT,
  FORK_PUBLISHER,
  FORK_REPOSITORY,
  isChannelName,
  isSha256Hex,
  parseDetachedSignature,
  parseUtcTimestamp,
  requireUpdate,
  sha256Hex,
  signingMessage,
  UpdateRefusal,
  type DetachedSignature,
  type SignatureDomain,
} from "./contract.ts";

declare const ALIASMODE_UPDATE_TRUST_JSON: string | undefined;

export type KeyRole = "release" | "revocation";

export interface TrustedPublicKeyInput {
  keyId: string;
  spkiBase64: string;
  roles: KeyRole[];
}

export interface TrustConfigInput {
  schema: 1;
  repository: typeof FORK_REPOSITORY;
  publisher: typeof FORK_PUBLISHER;
  product: typeof FORK_PRODUCT;
  channel: string;
  minRevocationSequence: number;
  minRevocationIssuedAt?: string;
  keys: TrustedPublicKeyInput[];
}

export interface CompiledTrustedKey {
  keyId: string;
  spkiBase64: string;
  roles: ReadonlySet<KeyRole>;
  publicKey: KeyObject;
}

export interface ValidatedTrustConfig {
  raw: TrustConfigInput;
  channel: string;
  minRevocationSequence: number;
  minRevocationIssuedAtMs: number | null;
  keys: ReadonlyMap<string, CompiledTrustedKey>;
}

const ALLOWED_TRUST_FIELDS = new Set([
  "schema",
  "repository",
  "publisher",
  "product",
  "channel",
  "minRevocationSequence",
  "minRevocationIssuedAt",
  "keys",
]);

const ALLOWED_KEY_FIELDS = new Set(["keyId", "spkiBase64", "roles"]);

const FORBIDDEN_SECRET_FIELDS = new Set([
  "privateKey",
  "privateKeyPem",
  "privateKeyDer",
  "secretKey",
  "seed",
  "pkcs8",
  "d",
]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function parseAndValidateTrustConfig(jsonText: string): ValidatedTrustConfig {
  const trimmed = jsonText.trim();
  if (!trimmed) {
    throw new UpdateRefusal(
      "UNTRUSTED_BUILD",
      "Updates are disabled in this local unsigned build (no compile-time trusted public key)",
    );
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    throw new UpdateRefusal("UNTRUSTED_BUILD", "Malformed compile-time update trust configuration");
  }
  requireUpdate(isRecord(parsed), "UNTRUSTED_BUILD", "Invalid trust configuration object");
  for (const field of Object.keys(parsed)) {
    requireUpdate(!FORBIDDEN_SECRET_FIELDS.has(field), "UNTRUSTED_BUILD", "Private key material is forbidden in trust config");
  }
  requireUpdate(parsed.schema === 1, "UNTRUSTED_BUILD", "Unsupported trust schema");
  requireUpdate(parsed.repository === FORK_REPOSITORY, "REPOSITORY_MISMATCH", "Trust config must target l0pac/AliasModePortable");
  requireUpdate(parsed.publisher === FORK_PUBLISHER, "PUBLISHER_MISMATCH", "Trust config must target publisher l0pac");
  requireUpdate(parsed.product === FORK_PRODUCT, "PRODUCT_MISMATCH", "Trust config must target product AliasModePortable");
  requireUpdate(isChannelName(parsed.channel), "CHANNEL_MISMATCH", "Invalid compile-time update channel");
  requireUpdate(
    typeof parsed.minRevocationSequence === "number" &&
      Number.isSafeInteger(parsed.minRevocationSequence) &&
      parsed.minRevocationSequence >= 1,
    "UNTRUSTED_BUILD",
    "Invalid compile-time minRevocationSequence",
  );
  let minRevocationIssuedAt: string | undefined;
  let minRevocationIssuedAtMs: number | null = null;
  if (parsed.minRevocationIssuedAt !== undefined) {
    minRevocationIssuedAtMs = parseUtcTimestamp(parsed.minRevocationIssuedAt, "UNTRUSTED_BUILD");
    minRevocationIssuedAt = parsed.minRevocationIssuedAt as string;
  }

  requireUpdate(Array.isArray(parsed.keys) && parsed.keys.length >= 1 && parsed.keys.length <= 8, "UNTRUSTED_BUILD", "Trust config must declare 1..8 Ed25519 public keys");

  const keyMap = new Map<string, CompiledTrustedKey>();
  const normalizedKeys: TrustedPublicKeyInput[] = [];
  let hasReleaseRole = false;
  let hasRevocationRole = false;

  for (const entry of parsed.keys) {
    requireUpdate(isRecord(entry), "UNTRUSTED_BUILD", "Invalid trusted key entry");
    for (const field of Object.keys(entry)) {
      requireUpdate(!FORBIDDEN_SECRET_FIELDS.has(field) && ALLOWED_KEY_FIELDS.has(field), "UNTRUSTED_BUILD", "Unexpected or secret field in key entry");
    }
    requireUpdate(isSha256Hex(entry.keyId), "UNTRUSTED_BUILD", "Invalid trusted keyId");
    requireUpdate(!keyMap.has(entry.keyId), "UNTRUSTED_BUILD", "Duplicate trusted keyId");
    requireUpdate(typeof entry.spkiBase64 === "string" && entry.spkiBase64.length === 60, "UNTRUSTED_BUILD", "Invalid Ed25519 SPKI base64 length");
    const der = Buffer.from(entry.spkiBase64, "base64");
    requireUpdate(
      der.byteLength === 44 &&
        der.toString("base64") === entry.spkiBase64 &&
        der.subarray(0, ED25519_SPKI_PREFIX.length).equals(ED25519_SPKI_PREFIX),
      "UNTRUSTED_BUILD",
      "Public key must be canonical 44-byte Ed25519 SPKI DER",
    );
    requireUpdate(sha256Hex(der) === entry.keyId, "UNTRUSTED_BUILD", "Trusted keyId does not match SPKI SHA-256");

    requireUpdate(Array.isArray(entry.roles) && entry.roles.length >= 1 && entry.roles.length <= 2, "UNTRUSTED_BUILD", "Invalid key roles");
    const roles = new Set<KeyRole>();
    for (const role of entry.roles) {
      requireUpdate(role === "release" || role === "revocation", "UNTRUSTED_BUILD", "Unknown key role");
      requireUpdate(!roles.has(role), "UNTRUSTED_BUILD", "Duplicate key role");
      roles.add(role);
    }
    if (roles.has("release")) hasReleaseRole = true;
    if (roles.has("revocation")) hasRevocationRole = true;

    const publicKey = createPublicKey({ key: der, format: "der", type: "spki" });
    requireUpdate(publicKey.asymmetricKeyType === "ed25519", "UNTRUSTED_BUILD", "KeyObject is not Ed25519");

    const orderedRoles: KeyRole[] = (["release", "revocation"] as const).filter((r) => roles.has(r));
    normalizedKeys.push({ keyId: entry.keyId, spkiBase64: entry.spkiBase64, roles: orderedRoles });
    keyMap.set(entry.keyId, {
      keyId: entry.keyId,
      spkiBase64: entry.spkiBase64,
      roles,
      publicKey,
    });
  }

  requireUpdate(hasReleaseRole && hasRevocationRole, "UNTRUSTED_BUILD", "Trust config must include both release and revocation verification roles");
  normalizedKeys.sort((a, b) => (a.keyId < b.keyId ? -1 : a.keyId > b.keyId ? 1 : 0));

  const raw: TrustConfigInput = {
    schema: 1,
    repository: FORK_REPOSITORY,
    publisher: FORK_PUBLISHER,
    product: FORK_PRODUCT,
    channel: parsed.channel,
    minRevocationSequence: parsed.minRevocationSequence,
    ...(minRevocationIssuedAt !== undefined ? { minRevocationIssuedAt } : {}),
    keys: normalizedKeys,
  };

  for (const field of Object.keys(parsed)) {
    requireUpdate(ALLOWED_TRUST_FIELDS.has(field), "UNTRUSTED_BUILD", `Unexpected field in trust config: ${field}`);
  }

  return {
    raw,
    channel: raw.channel,
    minRevocationSequence: raw.minRevocationSequence,
    minRevocationIssuedAtMs,
    keys: keyMap,
  };
}

export function embeddedTrust(): ValidatedTrustConfig {
  const rawJson = typeof ALIASMODE_UPDATE_TRUST_JSON === "string" ? ALIASMODE_UPDATE_TRUST_JSON : "";
  return parseAndValidateTrustConfig(rawJson);
}

// Only an explicitly keyless local bootstrap can import without update trust.
// Malformed nonempty configurations always fail, including during recovery.
export function importTrust() {
  return typeof ALIASMODE_UPDATE_TRUST_JSON === "string" && ALIASMODE_UPDATE_TRUST_JSON === ""
    ? undefined : embeddedTrust();
}

export function verifyDetachedEd25519(
  payloadBytes: Uint8Array,
  signatureBytes: Uint8Array,
  expectedDomain: SignatureDomain,
  requiredRole: KeyRole,
  trust: ValidatedTrustConfig,
): { signature: DetachedSignature; payloadSha256: string } {
  const parsedSig = parseDetachedSignature(signatureBytes, expectedDomain);
  const actualSha = sha256Hex(payloadBytes);
  requireUpdate(actualSha === parsedSig.payloadSha256, "SIGNATURE_INVALID", "Signed payload SHA-256 mismatch");

  const key = trust.keys.get(parsedSig.keyId);
  requireUpdate(key !== undefined, "KEY_UNTRUSTED", `Untrusted signing key ${parsedSig.keyId}`);
  requireUpdate(key.roles.has(requiredRole), "KEY_UNTRUSTED", `Signing key ${parsedSig.keyId} is not authorized for ${requiredRole}`);

  const message = signingMessage(expectedDomain, payloadBytes);
  const rawSig = Buffer.from(parsedSig.signature, "hex");
  const ok = verify(null, message, key.publicKey, rawSig);
  requireUpdate(ok, "SIGNATURE_INVALID", "Ed25519 cryptographic signature verification failed");

  return { signature: parsedSig, payloadSha256: actualSha };
}
