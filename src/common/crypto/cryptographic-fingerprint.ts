import { BadRequestException, ForbiddenException, ConflictException } from "@nestjs/common";
import { canonicalize } from "./canonicalize";
import { sha256 } from "./hash";
import { safeEqual } from "./timing-safe";

/**
 * Versioned contract identifier for canonical cryptographic fingerprint formatting.
 */
export const CRYPTO_FINGERPRINT_CONTRACT_VERSION = "crypto-fingerprint.v1" as const;

export const SUPPORTED_CRYPTO_FINGERPRINT_VERSIONS = [
  CRYPTO_FINGERPRINT_CONTRACT_VERSION,
] as const;

export type CryptoFingerprintContractVersion =
  (typeof SUPPORTED_CRYPTO_FINGERPRINT_VERSIONS)[number];

export const CRYPTO_FINGERPRINT_KINDS = [
  "key",
  "hash",
  "signature",
  "contract_id",
] as const;

export type CryptoFingerprintKind = (typeof CRYPTO_FINGERPRINT_KINDS)[number];

export const CRYPTO_FINGERPRINT_ALGORITHMS = [
  "sha256",
  "sha384",
  "sha512",
  "ed25519",
  "hmac-sha256",
  "strkey-contract",
] as const;

export type CryptoFingerprintAlgorithm =
  (typeof CRYPTO_FINGERPRINT_ALGORITHMS)[number];

export type FingerprintInputEncoding =
  | "raw"
  | "hex"
  | "grouped-hex"
  | "base64"
  | "base64url"
  | "strkey";

/**
 * Operational bounds for canonical fingerprint formatting.
 */
export const CRYPTO_FINGERPRINT_LIMITS = {
  /** Minimum byte length accepted across all supported algorithms. */
  minBytes: 16,
  /** Maximum byte length accepted (64 bytes = SHA-512 / Ed25519 signature). */
  maxBytes: 64,
  /** Maximum string input length accepted before decoding. */
  maxInputChars: 256,
  /** Maximum items in a single bounded batch formatting call. */
  maxBatchItems: 100,
  /** Canonical hex characters per visual group (`xxxx:xxxx:...`). */
  groupSizeHexChars: 4,
  /** Number of groups included in `shortDisplay`. */
  shortDisplayGroups: 4,
} as const;

export type FingerprintErrorCode =
  | "FINGERPRINT_UNSUPPORTED_VERSION"
  | "FINGERPRINT_UNSUPPORTED_KIND"
  | "FINGERPRINT_UNSUPPORTED_ALGORITHM"
  | "FINGERPRINT_INVALID_ENCODING"
  | "FINGERPRINT_EMPTY_INPUT"
  | "FINGERPRINT_INPUT_TOO_LARGE"
  | "FINGERPRINT_BYTE_LENGTH_MISMATCH"
  | "FINGERPRINT_INVALID_CONTRACT_ID"
  | "FINGERPRINT_INCOMPATIBLE_COMPARISON"
  | "FINGERPRINT_STALE_VERSION"
  | "FINGERPRINT_TENANT_MISMATCH"
  | "FINGERPRINT_BATCH_LIMIT_EXCEEDED";

export class FingerprintFormatError extends BadRequestException {
  readonly code: FingerprintErrorCode;

  constructor(code: FingerprintErrorCode, message: string) {
    super({ code, message });
    this.code = code;
    this.name = "FingerprintFormatError";
  }
}

export class FingerprintAuthorizationError extends ForbiddenException {
  readonly code: FingerprintErrorCode;

  constructor(code: FingerprintErrorCode, message: string) {
    super({ code, message });
    this.code = code;
    this.name = "FingerprintAuthorizationError";
  }
}

export class FingerprintStateError extends ConflictException {
  readonly code: FingerprintErrorCode;

  constructor(code: FingerprintErrorCode, message: string) {
    super({ code, message });
    this.code = code;
    this.name = "FingerprintStateError";
  }
}

export interface FingerprintGroupingMetadata {
  readonly scheme: "hex4-colon";
  readonly groupSize: 4;
  readonly groupCount: number;
  readonly separator: ":";
  readonly case: "lower";
}

export interface FingerprintComparisonMetadata {
  readonly mode: "constant-time-bytes";
  readonly comparableKey: string;
  readonly strictAlgorithmMatch: true;
  readonly strictKindMatch: true;
  readonly byteLength: number;
}

export interface CanonicalFingerprint {
  readonly contractVersion: CryptoFingerprintContractVersion;
  readonly kind: CryptoFingerprintKind;
  readonly algorithm: CryptoFingerprintAlgorithm;
  readonly byteLength: number;
  readonly rawHex: string;
  readonly grouped: string;
  readonly prefixed: string;
  readonly shortDisplay: string;
  readonly comparisonDigest: string;
  readonly grouping: FingerprintGroupingMetadata;
  readonly comparison: FingerprintComparisonMetadata;
  readonly tenantId?: string;
}

export interface FormatCanonicalFingerprintParams {
  readonly contractVersion?: string;
  readonly kind: CryptoFingerprintKind;
  readonly algorithm: string;
  readonly input: Uint8Array | Buffer | string;
  readonly encoding?: FingerprintInputEncoding;
  readonly tenantId?: string;
}

export interface FingerprintComparisonResult {
  readonly equal: boolean;
  readonly comparableKey: string;
  readonly byteLength: number;
  readonly comparisonMode: "constant-time-bytes";
}

/** Exact expected byte lengths per (algorithm, kind) pair. */
const EXPECTED_BYTE_LENGTHS: Record<
  CryptoFingerprintAlgorithm,
  Partial<Record<CryptoFingerprintKind, number>>
> = {
  sha256: { key: 32, hash: 32, contract_id: 32 },
  sha384: { key: 48, hash: 48 },
  sha512: { key: 64, hash: 64 },
  ed25519: { key: 32, signature: 64 },
  "hmac-sha256": { key: 32, hash: 32, signature: 32 },
  "strkey-contract": { contract_id: 32 },
};

const KIND_SET = new Set<string>(CRYPTO_FINGERPRINT_KINDS);
const ALGORITHM_SET = new Set<string>(CRYPTO_FINGERPRINT_ALGORITHMS);
const HEX_PATTERN = /^[0-9a-fA-F]+$/;
const GROUPED_HEX_PATTERN = /^[0-9a-fA-F]{4}(:[0-9a-fA-F]{4})*$/;
const BASE64_PATTERN = /^[A-Za-z0-9+/]+={0,2}$/;
const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/;
const STELLAR_CONTRACT_STRKEY_PATTERN = /^C[A-Z2-7]{55}$/;

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/**
 * Decodes a standard RFC-4648 base32 string (no padding) into raw bytes.
 * Used for lossless extraction of the 32-byte payload from Stellar `C...` contract IDs.
 */
function decodeBase32(input: string): Uint8Array {
  let bits = 0;
  let value = 0;
  const bytes: number[] = [];

  for (let i = 0; i < input.length; i += 1) {
    const idx = BASE32_ALPHABET.indexOf(input[i]);
    if (idx === -1) {
      throw new FingerprintFormatError(
        "FINGERPRINT_INVALID_CONTRACT_ID",
        "Contract identifier contains invalid base32 characters.",
      );
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }

  return Uint8Array.from(bytes);
}

/**
 * Decodes input into an immutable fresh copy of the underlying raw bytes.
 * Never mutates caller-supplied buffers.
 */
export function decodeFingerprintBytes(
  input: Uint8Array | Buffer | string,
  encoding: FingerprintInputEncoding = typeof input === "string" ? "hex" : "raw",
): Uint8Array {
  if (input instanceof Uint8Array) {
    if (input.byteLength === 0) {
      throw new FingerprintFormatError(
        "FINGERPRINT_EMPTY_INPUT",
        "Fingerprint byte input must not be empty.",
      );
    }
    if (input.byteLength > CRYPTO_FINGERPRINT_LIMITS.maxBytes) {
      throw new FingerprintFormatError(
        "FINGERPRINT_INPUT_TOO_LARGE",
        `Fingerprint byte input exceeds maximum of ${CRYPTO_FINGERPRINT_LIMITS.maxBytes} bytes.`,
      );
    }
    // Defensive copy so subsequent mutations by caller never affect formatted bytes
    return Uint8Array.from(input);
  }

  if (typeof input !== "string") {
    throw new FingerprintFormatError(
      "FINGERPRINT_INVALID_ENCODING",
      "Fingerprint input must be a Buffer, Uint8Array, or string.",
    );
  }

  const trimmed = input.trim();
  if (trimmed.length === 0) {
    throw new FingerprintFormatError(
      "FINGERPRINT_EMPTY_INPUT",
      "Fingerprint input string must not be empty.",
    );
  }
  if (trimmed.length > CRYPTO_FINGERPRINT_LIMITS.maxInputChars) {
    throw new FingerprintFormatError(
      "FINGERPRINT_INPUT_TOO_LARGE",
      `Fingerprint input exceeds maximum of ${CRYPTO_FINGERPRINT_LIMITS.maxInputChars} characters.`,
    );
  }

  if (encoding === "hex") {
    const stripped = trimmed.startsWith("0x") || trimmed.startsWith("0X")
      ? trimmed.slice(2)
      : trimmed;
    if (stripped.length === 0 || stripped.length % 2 !== 0 || !HEX_PATTERN.test(stripped)) {
      throw new FingerprintFormatError(
        "FINGERPRINT_INVALID_ENCODING",
        "Fingerprint hex input must be an even-length hexadecimal string.",
      );
    }
    return Uint8Array.from(Buffer.from(stripped, "hex"));
  }

  if (encoding === "grouped-hex") {
    if (!GROUPED_HEX_PATTERN.test(trimmed)) {
      throw new FingerprintFormatError(
        "FINGERPRINT_INVALID_ENCODING",
        "Grouped hex fingerprint must match 4-character colon-separated groups.",
      );
    }
    return Uint8Array.from(Buffer.from(trimmed.replace(/:/g, ""), "hex"));
  }

  if (encoding === "base64") {
    if (!BASE64_PATTERN.test(trimmed) || trimmed.length % 4 !== 0) {
      throw new FingerprintFormatError(
        "FINGERPRINT_INVALID_ENCODING",
        "Fingerprint base64 input is malformed.",
      );
    }
    return Uint8Array.from(Buffer.from(trimmed, "base64"));
  }

  if (encoding === "base64url") {
    if (!BASE64URL_PATTERN.test(trimmed)) {
      throw new FingerprintFormatError(
        "FINGERPRINT_INVALID_ENCODING",
        "Fingerprint base64url input is malformed.",
      );
    }
    return Uint8Array.from(Buffer.from(trimmed, "base64url"));
  }

  if (encoding === "strkey") {
    if (!STELLAR_CONTRACT_STRKEY_PATTERN.test(trimmed)) {
      throw new FingerprintFormatError(
        "FINGERPRINT_INVALID_CONTRACT_ID",
        "Contract strkey must be a 56-character C-prefixed base32 identifier.",
      );
    }
    // Stellar strkey layout: 1 version byte + 32 payload bytes + 2 CRC16 checksum bytes = 35 bytes
    const decoded = decodeBase32(trimmed);
    if (decoded.byteLength !== 35) {
      throw new FingerprintFormatError(
        "FINGERPRINT_INVALID_CONTRACT_ID",
        "Contract strkey decoded to an unexpected byte length.",
      );
    }
    return decoded.slice(1, 33);
  }

  throw new FingerprintFormatError(
    "FINGERPRINT_INVALID_ENCODING",
    `Unsupported fingerprint input encoding "${String(encoding)}".`,
  );
}

/**
 * Formats raw bytes into canonical lowercase 4-hex-character colon-separated groups.
 * Pure and lossless: does not alter underlying bytes.
 */
export function groupHexFingerprint(rawHex: string): string {
  const lower = rawHex.toLowerCase();
  const groups: string[] = [];
  const step = CRYPTO_FINGERPRINT_LIMITS.groupSizeHexChars;
  for (let i = 0; i < lower.length; i += step) {
    groups.push(lower.slice(i, i + step));
  }
  return groups.join(":");
}

/**
 * Decodes a canonically grouped hex fingerprint back to its exact underlying bytes.
 */
export function decodeGroupedFingerprintToBytes(grouped: string): Uint8Array {
  return decodeFingerprintBytes(grouped, "grouped-hex");
}

/**
 * Formats a cryptographic key, hash, signature, or contract identifier into a
 * versioned canonical fingerprint with grouping and comparison metadata.
 *
 * Guarantees:
 * - Never changes underlying bytes (exact lossless representation).
 * - Rejects unsupported versions, kinds, algorithms, and byte-length mismatches
 *   with stable error codes.
 */
export function formatCanonicalFingerprint(
  params: FormatCanonicalFingerprintParams,
): CanonicalFingerprint {
  const version = params.contractVersion ?? CRYPTO_FINGERPRINT_CONTRACT_VERSION;
  if (
    !(SUPPORTED_CRYPTO_FINGERPRINT_VERSIONS as readonly string[]).includes(
      version,
    )
  ) {
    throw new FingerprintFormatError(
      "FINGERPRINT_UNSUPPORTED_VERSION",
      `Unsupported fingerprint contractVersion "${version}".`,
    );
  }

  if (!KIND_SET.has(params.kind)) {
    throw new FingerprintFormatError(
      "FINGERPRINT_UNSUPPORTED_KIND",
      `Unsupported fingerprint kind "${String(params.kind)}".`,
    );
  }

  if (!ALGORITHM_SET.has(params.algorithm)) {
    throw new FingerprintFormatError(
      "FINGERPRINT_UNSUPPORTED_ALGORITHM",
      `Unsupported cryptographic algorithm "${params.algorithm}".`,
    );
  }

  const algorithm = params.algorithm as CryptoFingerprintAlgorithm;
  const expectedLength = EXPECTED_BYTE_LENGTHS[algorithm]?.[params.kind];
  if (expectedLength === undefined) {
    throw new FingerprintFormatError(
      "FINGERPRINT_UNSUPPORTED_ALGORITHM",
      `Algorithm "${algorithm}" is not supported for kind "${params.kind}".`,
    );
  }

  const inferredEncoding: FingerprintInputEncoding =
    params.encoding ??
    (params.input instanceof Uint8Array
      ? "raw"
      : algorithm === "strkey-contract" &&
          typeof params.input === "string" &&
          params.input.trim().startsWith("C")
        ? "strkey"
        : "hex");

  const bytes = decodeFingerprintBytes(params.input, inferredEncoding);

  if (
    bytes.byteLength < CRYPTO_FINGERPRINT_LIMITS.minBytes ||
    bytes.byteLength > CRYPTO_FINGERPRINT_LIMITS.maxBytes ||
    bytes.byteLength !== expectedLength
  ) {
    throw new FingerprintFormatError(
      "FINGERPRINT_BYTE_LENGTH_MISMATCH",
      `Expected exactly ${expectedLength} bytes for ${params.kind}/${algorithm}, received ${bytes.byteLength}.`,
    );
  }

  const rawHex = Buffer.from(bytes).toString("hex").toLowerCase();
  const grouped = groupHexFingerprint(rawHex);
  const groupCount = rawHex.length / CRYPTO_FINGERPRINT_LIMITS.groupSizeHexChars;
  const shortDisplay = grouped
    .split(":")
    .slice(0, CRYPTO_FINGERPRINT_LIMITS.shortDisplayGroups)
    .join(":");

  const prefixed = `${algorithm}:${rawHex}`;
  const comparableKey = `${version}:${params.kind}:${algorithm}`;
  const comparisonDigest = sha256(
    canonicalize({
      contractVersion: version,
      kind: params.kind,
      algorithm,
      rawHex,
    }),
  );

  return {
    contractVersion: version as CryptoFingerprintContractVersion,
    kind: params.kind,
    algorithm,
    byteLength: bytes.byteLength,
    rawHex,
    grouped,
    prefixed,
    shortDisplay,
    comparisonDigest,
    grouping: {
      scheme: "hex4-colon",
      groupSize: 4,
      groupCount,
      separator: ":",
      case: "lower",
    },
    comparison: {
      mode: "constant-time-bytes",
      comparableKey,
      strictAlgorithmMatch: true,
      strictKindMatch: true,
      byteLength: bytes.byteLength,
    },
    ...(params.tenantId ? { tenantId: params.tenantId } : {}),
  };
}

/**
 * Compares two canonical fingerprints in constant time, enforcing version,
 * kind, algorithm, and optional tenant isolation guarantees.
 */
export function compareCanonicalFingerprints(
  left: CanonicalFingerprint,
  right: CanonicalFingerprint,
  options: { expectedTenantId?: string } = {},
): FingerprintComparisonResult {
  if (left.contractVersion !== right.contractVersion) {
    throw new FingerprintStateError(
      "FINGERPRINT_STALE_VERSION",
      `Cannot compare fingerprints across contract versions ("${left.contractVersion}" vs "${right.contractVersion}").`,
    );
  }

  if (options.expectedTenantId) {
    if (
      (left.tenantId && left.tenantId !== options.expectedTenantId) ||
      (right.tenantId && right.tenantId !== options.expectedTenantId)
    ) {
      throw new FingerprintAuthorizationError(
        "FINGERPRINT_TENANT_MISMATCH",
        "Cannot compare fingerprints belonging to a different tenant.",
      );
    }
  } else if (left.tenantId && right.tenantId && left.tenantId !== right.tenantId) {
    throw new FingerprintAuthorizationError(
      "FINGERPRINT_TENANT_MISMATCH",
      "Cannot compare fingerprints from different tenants.",
    );
  }

  if (left.kind !== right.kind || left.algorithm !== right.algorithm) {
    throw new FingerprintFormatError(
      "FINGERPRINT_INCOMPATIBLE_COMPARISON",
      `Cannot compare incompatible fingerprints (${left.kind}/${left.algorithm} vs ${right.kind}/${right.algorithm}).`,
    );
  }

  const equal =
    left.byteLength === right.byteLength &&
    safeEqual(left.rawHex, right.rawHex);

  return {
    equal,
    comparableKey: left.comparison.comparableKey,
    byteLength: left.byteLength,
    comparisonMode: "constant-time-bytes",
  };
}
