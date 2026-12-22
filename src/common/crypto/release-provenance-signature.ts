import {
  createHmac,
  createPrivateKey,
  createPublicKey,
  sign as cryptoSign,
  verify as cryptoVerify,
} from "crypto";
import { canonicalize } from "./canonicalize";
import { sha256 } from "./hash";
import { safeEqual } from "./timing-safe";

export const RELEASE_PROVENANCE_SCHEMA = "earnproof.release-provenance";
export const RELEASE_PROVENANCE_SCHEMA_VERSION = 1;
export const RELEASE_PROVENANCE_CANONICALIZATION = "json-sorted-keys";
export const RELEASE_PROVENANCE_DIGEST_ALGORITHM = "sha256";
export const RELEASE_PROVENANCE_SIGNING_DOMAIN =
  "earnproof.release-provenance.v1";

export type ReleaseProvenanceSignatureAlgorithm = "ed25519" | "hmac-sha256";

export interface ReleaseProvenanceIntegrity {
  canonicalization: typeof RELEASE_PROVENANCE_CANONICALIZATION;
  digestAlgorithm: typeof RELEASE_PROVENANCE_DIGEST_ALGORITHM;
  digest: string;
  signatureAlgorithm: ReleaseProvenanceSignatureAlgorithm;
  keyId: string;
  signature: string;
  signedAt: string;
}

export type ReleaseProvenanceSigningKey =
  | {
      algorithm: "hmac-sha256";
      keyId: string;
      secret: string | Buffer;
    }
  | {
      algorithm: "ed25519";
      keyId: string;
      privateKeyPem: string;
    };

export type ReleaseProvenanceVerificationKey =
  | {
      algorithm: "hmac-sha256";
      keyId: string;
      secret: string | Buffer;
    }
  | {
      algorithm: "ed25519";
      keyId: string;
      publicKeyPem: string;
    };

export type ReleaseProvenanceVerificationFailureReason =
  | "unsupported_canonicalization"
  | "unsupported_digest_algorithm"
  | "digest_mismatch"
  | "algorithm_mismatch"
  | "key_id_mismatch"
  | "invalid_signature_encoding"
  | "invalid_signature"
  | "invalid_signed_at"
  | "signature_from_future"
  | "signature_expired";

export type ReleaseProvenanceVerificationResult =
  | { valid: true; digest: string }
  | { valid: false; reason: ReleaseProvenanceVerificationFailureReason };

export interface VerifyReleaseProvenanceOptions {
  now?: Date;
  maxAgeMs?: number;
  maxFutureSkewMs?: number;
}

const DEFAULT_MAX_FUTURE_SKEW_MS = 60_000;
const HEX_64_PATTERN = /^[a-f0-9]{64}$/;
const BASE64_PATTERN = /^[A-Za-z0-9+/]+={0,2}$/;

/**
 * Canonicalizes a release provenance document using sorted JSON keys.
 */
export function canonicalizeReleaseProvenance(payload: unknown): string {
  return canonicalize(payload);
}

/**
 * Computes the hex-encoded SHA-256 digest of a canonicalized provenance payload.
 */
export function computeReleaseProvenanceDigest(payload: unknown): string {
  return sha256(canonicalizeReleaseProvenance(payload));
}

function signingMessage(digest: string): Buffer {
  return Buffer.from(`${RELEASE_PROVENANCE_SIGNING_DOMAIN}\n${digest}`, "utf8");
}

/**
 * Signs a release provenance payload with domain separation and returns the
 * integrity block to attach to the published envelope.
 */
export function signReleaseProvenance(
  payload: unknown,
  signingKey: ReleaseProvenanceSigningKey,
  signedAt: Date = new Date(),
): ReleaseProvenanceIntegrity {
  const digest = computeReleaseProvenanceDigest(payload);
  const message = signingMessage(digest);
  let signature: string;

  if (signingKey.algorithm === "hmac-sha256") {
    signature = createHmac("sha256", signingKey.secret)
      .update(message)
      .digest("base64");
  } else {
    const privateKey = createPrivateKey(signingKey.privateKeyPem);
    signature = cryptoSign(null, message, privateKey).toString("base64");
  }

  return Object.freeze({
    canonicalization: RELEASE_PROVENANCE_CANONICALIZATION,
    digestAlgorithm: RELEASE_PROVENANCE_DIGEST_ALGORITHM,
    digest,
    signatureAlgorithm: signingKey.algorithm,
    keyId: signingKey.keyId,
    signature,
    signedAt: signedAt.toISOString(),
  });
}

/**
 * Verifies the digest, cryptographic signature, key binding, and optional
 * freshness window of a signed release provenance envelope.
 */
export function verifyReleaseProvenanceSignature(
  payload: unknown,
  integrity: ReleaseProvenanceIntegrity,
  verifier: ReleaseProvenanceVerificationKey,
  options: VerifyReleaseProvenanceOptions = {},
): ReleaseProvenanceVerificationResult {
  if (integrity.canonicalization !== RELEASE_PROVENANCE_CANONICALIZATION) {
    return { valid: false, reason: "unsupported_canonicalization" };
  }

  if (integrity.digestAlgorithm !== RELEASE_PROVENANCE_DIGEST_ALGORITHM) {
    return { valid: false, reason: "unsupported_digest_algorithm" };
  }

  if (
    typeof integrity.digest !== "string" ||
    !HEX_64_PATTERN.test(integrity.digest)
  ) {
    return { valid: false, reason: "digest_mismatch" };
  }

  const expectedDigest = computeReleaseProvenanceDigest(payload);
  if (!safeEqual(integrity.digest, expectedDigest)) {
    return { valid: false, reason: "digest_mismatch" };
  }

  if (integrity.signatureAlgorithm !== verifier.algorithm) {
    return { valid: false, reason: "algorithm_mismatch" };
  }

  if (!safeEqual(integrity.keyId, verifier.keyId)) {
    return { valid: false, reason: "key_id_mismatch" };
  }

  if (
    typeof integrity.signature !== "string" ||
    integrity.signature.length === 0 ||
    integrity.signature.length % 4 !== 0 ||
    !BASE64_PATTERN.test(integrity.signature)
  ) {
    return { valid: false, reason: "invalid_signature_encoding" };
  }

  const signedAtMs = Date.parse(integrity.signedAt);
  if (!Number.isFinite(signedAtMs)) {
    return { valid: false, reason: "invalid_signed_at" };
  }

  const nowMs = (options.now ?? new Date()).getTime();
  const maxFutureSkewMs =
    options.maxFutureSkewMs ?? DEFAULT_MAX_FUTURE_SKEW_MS;
  if (signedAtMs - nowMs > maxFutureSkewMs) {
    return { valid: false, reason: "signature_from_future" };
  }

  if (
    typeof options.maxAgeMs === "number" &&
    Number.isFinite(options.maxAgeMs) &&
    nowMs - signedAtMs > options.maxAgeMs
  ) {
    return { valid: false, reason: "signature_expired" };
  }

  const message = signingMessage(expectedDigest);

  if (verifier.algorithm === "hmac-sha256") {
    const expectedSignature = createHmac("sha256", verifier.secret)
      .update(message)
      .digest("base64");
    if (!safeEqual(integrity.signature, expectedSignature)) {
      return { valid: false, reason: "invalid_signature" };
    }
    return { valid: true, digest: expectedDigest };
  }

  try {
    const publicKey = createPublicKey(verifier.publicKeyPem);
    const signatureBuffer = Buffer.from(integrity.signature, "base64");
    const verified = cryptoVerify(null, message, publicKey, signatureBuffer);
    if (!verified) {
      return { valid: false, reason: "invalid_signature" };
    }
    return { valid: true, digest: expectedDigest };
  } catch {
    return { valid: false, reason: "invalid_signature" };
  }
}
