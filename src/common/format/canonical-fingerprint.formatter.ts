import {
  compareCanonicalFingerprints,
  CRYPTO_FINGERPRINT_CONTRACT_VERSION,
  CRYPTO_FINGERPRINT_LIMITS,
  FingerprintAuthorizationError,
  FingerprintFormatError,
  formatCanonicalFingerprint,
  type CanonicalFingerprint,
  type CryptoFingerprintAlgorithm,
  type FingerprintComparisonResult,
  type FingerprintInputEncoding,
  type FormatCanonicalFingerprintParams,
} from "../crypto/cryptographic-fingerprint";

export interface FormatBatchContext {
  readonly tenantId?: string;
  readonly contractVersion?: string;
}

export interface FormattedFingerprintBatchResult {
  readonly contractVersion: string;
  readonly count: number;
  readonly items: readonly CanonicalFingerprint[];
}

/**
 * Formats a cryptographic key fingerprint (e.g., Ed25519 public key or SHA-256/HMAC key digest).
 */
export function formatKeyFingerprint(params: {
  input: Uint8Array | Buffer | string;
  algorithm?: Extract<CryptoFingerprintAlgorithm, "sha256" | "sha384" | "sha512" | "ed25519" | "hmac-sha256">;
  encoding?: FingerprintInputEncoding;
  tenantId?: string;
  contractVersion?: string;
}): CanonicalFingerprint {
  return formatCanonicalFingerprint({
    contractVersion: params.contractVersion ?? CRYPTO_FINGERPRINT_CONTRACT_VERSION,
    kind: "key",
    algorithm: params.algorithm ?? "sha256",
    input: params.input,
    encoding: params.encoding,
    tenantId: params.tenantId,
  });
}

/**
 * Formats a cryptographic hash digest fingerprint (SHA-256, SHA-384, SHA-512, or HMAC-SHA256).
 */
export function formatHashFingerprint(params: {
  input: Uint8Array | Buffer | string;
  algorithm?: Extract<CryptoFingerprintAlgorithm, "sha256" | "sha384" | "sha512" | "hmac-sha256">;
  encoding?: FingerprintInputEncoding;
  tenantId?: string;
  contractVersion?: string;
}): CanonicalFingerprint {
  return formatCanonicalFingerprint({
    contractVersion: params.contractVersion ?? CRYPTO_FINGERPRINT_CONTRACT_VERSION,
    kind: "hash",
    algorithm: params.algorithm ?? "sha256",
    input: params.input,
    encoding: params.encoding,
    tenantId: params.tenantId,
  });
}

/**
 * Formats a cryptographic signature fingerprint (Ed25519 64-byte or HMAC-SHA256 32-byte).
 */
export function formatSignatureFingerprint(params: {
  input: Uint8Array | Buffer | string;
  algorithm?: Extract<CryptoFingerprintAlgorithm, "ed25519" | "hmac-sha256">;
  encoding?: FingerprintInputEncoding;
  tenantId?: string;
  contractVersion?: string;
}): CanonicalFingerprint {
  return formatCanonicalFingerprint({
    contractVersion: params.contractVersion ?? CRYPTO_FINGERPRINT_CONTRACT_VERSION,
    kind: "signature",
    algorithm: params.algorithm ?? "ed25519",
    input: params.input,
    encoding: params.encoding,
    tenantId: params.tenantId,
  });
}

/**
 * Formats a Stellar/Soroban contract identifier (`C...` strkey or 32-byte hash).
 */
export function formatContractIdentifierFingerprint(params: {
  input: Uint8Array | Buffer | string;
  algorithm?: Extract<CryptoFingerprintAlgorithm, "strkey-contract" | "sha256">;
  encoding?: FingerprintInputEncoding;
  tenantId?: string;
  contractVersion?: string;
}): CanonicalFingerprint {
  return formatCanonicalFingerprint({
    contractVersion: params.contractVersion ?? CRYPTO_FINGERPRINT_CONTRACT_VERSION,
    kind: "contract_id",
    algorithm: params.algorithm ?? "strkey-contract",
    input: params.input,
    encoding: params.encoding,
    tenantId: params.tenantId,
  });
}

/**
 * Bounded, tenant-safe batch formatter for cryptographic fingerprints.
 * Rejects batches exceeding `maxBatchItems` (100) and any cross-tenant item.
 */
export function formatFingerprintBatch(
  items: readonly FormatCanonicalFingerprintParams[],
  context: FormatBatchContext = {},
): FormattedFingerprintBatchResult {
  if (!Array.isArray(items) || items.length === 0) {
    throw new FingerprintFormatError(
      "FINGERPRINT_EMPTY_INPUT",
      "Fingerprint batch must contain at least one item.",
    );
  }

  if (items.length > CRYPTO_FINGERPRINT_LIMITS.maxBatchItems) {
    throw new FingerprintFormatError(
      "FINGERPRINT_BATCH_LIMIT_EXCEEDED",
      `Fingerprint batch exceeds maximum of ${CRYPTO_FINGERPRINT_LIMITS.maxBatchItems} items (received ${items.length}).`,
    );
  }

  const formatted = items.map((item) => {
    if (
      context.tenantId &&
      item.tenantId &&
      item.tenantId !== context.tenantId
    ) {
      throw new FingerprintAuthorizationError(
        "FINGERPRINT_TENANT_MISMATCH",
        "Batch contains a fingerprint item belonging to a different tenant.",
      );
    }

    return formatCanonicalFingerprint({
      ...item,
      contractVersion:
        item.contractVersion ??
        context.contractVersion ??
        CRYPTO_FINGERPRINT_CONTRACT_VERSION,
      tenantId: item.tenantId ?? context.tenantId,
    });
  });

  return {
    contractVersion:
      context.contractVersion ?? CRYPTO_FINGERPRINT_CONTRACT_VERSION,
    count: formatted.length,
    items: formatted,
  };
}

export {
  compareCanonicalFingerprints,
  type CanonicalFingerprint,
  type FingerprintComparisonResult,
};
