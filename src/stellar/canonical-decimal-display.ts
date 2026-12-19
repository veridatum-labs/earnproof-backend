import {
  BadRequestException,
  ConflictException,
  ForbiddenException,
} from "@nestjs/common";
import { canonicalize } from "../common/crypto/canonicalize";
import { sha256 } from "../common/crypto/hash";
import {
  buildCanonicalUtcDisplayMetadata,
  DISPLAY_METADATA_CONTRACT_VERSION,
  SUPPORTED_DISPLAY_METADATA_VERSIONS,
  validateLocaleHint,
  type CanonicalUtcDisplayMetadata,
  type DisplayMetadataContractVersion,
} from "../common/time/canonical-utc-display";
import {
  formatStellarAmount,
  parseStellarAmount,
  STELLAR_AMOUNT_SCALE,
  StellarAmountError,
} from "../common/validation/stellar-amount";
import {
  passphraseMatchesNetwork,
  STELLAR_NETWORK_PASSPHRASES,
  type StellarNetworkName,
} from "./stellar-network";

export const DECIMAL_ROUNDING_MODES = [
  "NONE",
  "HALF_EVEN",
  "FLOOR",
  "CEIL",
] as const;

export type DecimalRoundingMode = (typeof DECIMAL_ROUNDING_MODES)[number];

export const DECIMAL_DISPLAY_LIMITS = {
  minDisplayScale: 0,
  maxDisplayScale: STELLAR_AMOUNT_SCALE,
  maxAssetCodeLength: 12,
} as const;

export type DecimalDisplayErrorCode =
  | "DISPLAY_UNSUPPORTED_VERSION"
  | "DISPLAY_INVALID_AMOUNT"
  | "DISPLAY_EXCESS_PRECISION"
  | "DISPLAY_AMOUNT_OUT_OF_RANGE"
  | "DISPLAY_INVALID_ASSET_CODE"
  | "DISPLAY_INVALID_ASSET_ISSUER"
  | "DISPLAY_UNSUPPORTED_NETWORK"
  | "DISPLAY_NETWORK_PASSPHRASE_MISMATCH"
  | "DISPLAY_INVALID_ROUNDING_MODE"
  | "DISPLAY_INVALID_SCALE"
  | "DISPLAY_ROUNDING_REQUIRED"
  | "DISPLAY_TENANT_MISMATCH"
  | "DISPLAY_STALE_CONTRACT_VERSION";

export class DecimalDisplayMetadataError extends BadRequestException {
  readonly code: DecimalDisplayErrorCode;

  constructor(code: DecimalDisplayErrorCode, message: string) {
    super({ code, message });
    this.code = code;
    this.name = "DecimalDisplayMetadataError";
  }
}

export class DecimalDisplayAuthorizationError extends ForbiddenException {
  readonly code: DecimalDisplayErrorCode;

  constructor(code: DecimalDisplayErrorCode, message: string) {
    super({ code, message });
    this.code = code;
    this.name = "DecimalDisplayAuthorizationError";
  }
}

export class DecimalDisplayStateError extends ConflictException {
  readonly code: DecimalDisplayErrorCode;

  constructor(code: DecimalDisplayErrorCode, message: string) {
    super({ code, message });
    this.code = code;
    this.name = "DecimalDisplayStateError";
  }
}

export interface DisplayAssetMetadata {
  readonly code: string;
  readonly issuer: string | null;
  readonly isNative: boolean;
}

export interface DisplayNetworkMetadata {
  readonly name: StellarNetworkName;
  readonly passphrase: string;
}

export interface DecimalRoundingMetadata {
  readonly mode: DecimalRoundingMode;
  readonly displayScale: number;
  readonly displayDecimal: string;
  readonly lossless: boolean;
}

export interface LocalizedDecimalDisplayHints {
  readonly clientRenderOnly: true;
  readonly groupingRecommended: boolean;
  readonly minFractionDigits: number;
  readonly maxFractionDigits: number;
  readonly trimTrailingZeros: boolean;
  readonly numberingSystem: "latn";
  readonly localeHint?: string;
}

export interface CanonicalDecimalDisplayMetadata {
  readonly contractVersion: DisplayMetadataContractVersion;
  readonly canonicalDecimal: string;
  readonly stroops: string;
  readonly scale: 7;
  readonly asset: DisplayAssetMetadata;
  readonly network: DisplayNetworkMetadata;
  readonly rounding: DecimalRoundingMetadata;
  readonly nonAuthoritative: true;
  readonly mutatesSignedValue: false;
  readonly serverLocaleIndependent: true;
  readonly signedValueDigest: string;
  readonly localizedDisplayHints: LocalizedDecimalDisplayHints;
  readonly tenantId?: string;
}

export interface HighRiskDisplayMetadata {
  readonly contractVersion: DisplayMetadataContractVersion;
  readonly nonAuthoritative: true;
  readonly mutatesSignedValue: false;
  readonly serverLocaleIndependent: true;
  readonly timestamp: CanonicalUtcDisplayMetadata;
  readonly amount: CanonicalDecimalDisplayMetadata;
  readonly tenantId?: string;
}

export interface BuildCanonicalDecimalDisplayParams {
  readonly amount: string;
  readonly assetCode: string;
  readonly assetIssuer?: string | null;
  readonly network: StellarNetworkName;
  readonly networkPassphrase?: string;
  readonly roundingMode?: DecimalRoundingMode;
  readonly displayScale?: number;
  readonly trimTrailingZeros?: boolean;
  readonly groupingRecommended?: boolean;
  readonly localeHint?: string;
  readonly contractVersion?: string;
  readonly tenantId?: string;
  readonly expectedTenantId?: string;
}

const ASSET_CODE_PATTERN = /^[A-Za-z0-9]{1,12}$/;
const STELLAR_ISSUER_PATTERN = /^G[A-Z2-7]{55}$/;
const ROUNDING_MODE_SET = new Set<string>(DECIMAL_ROUNDING_MODES);

/**
 * Pure BigInt decimal rounding from 7-decimal stroops to `displayScale` (0..7).
 * Never uses floating-point arithmetic or server locale APIs.
 */
function roundStroopsToScale(
  stroops: bigint,
  displayScale: number,
  mode: DecimalRoundingMode,
): { displayDecimal: string; lossless: boolean } {
  const dropDigits = STELLAR_AMOUNT_SCALE - displayScale;
  if (dropDigits === 0) {
    return {
      displayDecimal: formatStellarAmount(stroops),
      lossless: true,
    };
  }

  const divisor = BigInt(10) ** BigInt(dropDigits);
  const quotient = stroops / divisor;
  const remainder = stroops % divisor;
  const lossless = remainder === BigInt(0);

  if (mode === "NONE" && !lossless) {
    throw new DecimalDisplayMetadataError(
      "DISPLAY_ROUNDING_REQUIRED",
      `Amount cannot be represented at displayScale ${displayScale} without rounding when roundingMode is NONE.`,
    );
  }

  let roundedUnits = quotient;
  if (!lossless) {
    if (mode === "CEIL") {
      roundedUnits = quotient + BigInt(1);
    } else if (mode === "HALF_EVEN") {
      const doubledRemainder = remainder * BigInt(2);
      if (doubledRemainder > divisor) {
        roundedUnits = quotient + BigInt(1);
      } else if (
        doubledRemainder === divisor &&
        quotient % BigInt(2) === BigInt(1)
      ) {
        roundedUnits = quotient + BigInt(1);
      }
    }
    // FLOOR keeps quotient as-is (stroops are strictly non-negative).
  }

  if (displayScale === 0) {
    return {
      displayDecimal: roundedUnits.toString(),
      lossless,
    };
  }

  const scaleFactor = BigInt(10) ** BigInt(displayScale);
  const whole = roundedUnits / scaleFactor;
  const fraction = (roundedUnits % scaleFactor)
    .toString()
    .padStart(displayScale, "0");

  return {
    displayDecimal: `${whole.toString()}.${fraction}`,
    lossless,
  };
}

/**
 * Builds canonical Stellar decimal display metadata without altering the
 * authoritative signed/persisted amount and without using server locale.
 */
export function buildCanonicalDecimalDisplayMetadata(
  params: BuildCanonicalDecimalDisplayParams,
): CanonicalDecimalDisplayMetadata {
  const version = params.contractVersion ?? DISPLAY_METADATA_CONTRACT_VERSION;
  if (
    !(SUPPORTED_DISPLAY_METADATA_VERSIONS as readonly string[]).includes(
      version,
    )
  ) {
    throw new DecimalDisplayMetadataError(
      "DISPLAY_UNSUPPORTED_VERSION",
      `Unsupported display metadata contractVersion "${version}".`,
    );
  }

  // Tenant isolation check
  if (
    params.expectedTenantId &&
    params.tenantId &&
    params.tenantId !== params.expectedTenantId
  ) {
    throw new DecimalDisplayAuthorizationError(
      "DISPLAY_TENANT_MISMATCH",
      "Display metadata tenantId does not match the authorized tenant scope.",
    );
  }

  // Parse canonical Stellar amount (never echoes raw amount in error messages)
  let stroops: bigint;
  try {
    stroops = parseStellarAmount(params.amount);
  } catch (error) {
    if (error instanceof StellarAmountError) {
      if (error.code === "excess_precision") {
        throw new DecimalDisplayMetadataError(
          "DISPLAY_EXCESS_PRECISION",
          "Amount exceeds maximum 7 fractional digits for Stellar assets.",
        );
      }
      if (error.code === "out_of_range") {
        throw new DecimalDisplayMetadataError(
          "DISPLAY_AMOUNT_OUT_OF_RANGE",
          "Amount exceeds the representable Stellar int64 stroop range.",
        );
      }
    }
    throw new DecimalDisplayMetadataError(
      "DISPLAY_INVALID_AMOUNT",
      "Amount must be a canonical unsigned Stellar decimal string.",
    );
  }

  const assetCode = params.assetCode?.trim() ?? "";
  if (!ASSET_CODE_PATTERN.test(assetCode)) {
    throw new DecimalDisplayMetadataError(
      "DISPLAY_INVALID_ASSET_CODE",
      "assetCode must be 1..12 alphanumeric ASCII characters.",
    );
  }

  const isNative = assetCode === "XLM" && !params.assetIssuer;
  const normalizedIssuer = params.assetIssuer?.trim() || null;
  if (normalizedIssuer && !STELLAR_ISSUER_PATTERN.test(normalizedIssuer)) {
    throw new DecimalDisplayMetadataError(
      "DISPLAY_INVALID_ASSET_ISSUER",
      "assetIssuer must be a valid 56-character Stellar G-address.",
    );
  }

  const passphrase = STELLAR_NETWORK_PASSPHRASES[params.network];
  if (!passphrase) {
    throw new DecimalDisplayMetadataError(
      "DISPLAY_UNSUPPORTED_NETWORK",
      `Unsupported Stellar network "${String(params.network)}".`,
    );
  }

  if (
    params.networkPassphrase &&
    !passphraseMatchesNetwork(params.network, params.networkPassphrase)
  ) {
    throw new DecimalDisplayMetadataError(
      "DISPLAY_NETWORK_PASSPHRASE_MISMATCH",
      `Provided networkPassphrase does not match Stellar network "${params.network}".`,
    );
  }

  const roundingMode: DecimalRoundingMode = params.roundingMode ?? "NONE";
  if (!ROUNDING_MODE_SET.has(roundingMode)) {
    throw new DecimalDisplayMetadataError(
      "DISPLAY_INVALID_ROUNDING_MODE",
      `Unsupported roundingMode "${String(roundingMode)}".`,
    );
  }

  const displayScale = params.displayScale ?? STELLAR_AMOUNT_SCALE;
  if (
    !Number.isInteger(displayScale) ||
    displayScale < DECIMAL_DISPLAY_LIMITS.minDisplayScale ||
    displayScale > DECIMAL_DISPLAY_LIMITS.maxDisplayScale
  ) {
    throw new DecimalDisplayMetadataError(
      "DISPLAY_INVALID_SCALE",
      `displayScale must be an integer between ${DECIMAL_DISPLAY_LIMITS.minDisplayScale} and ${DECIMAL_DISPLAY_LIMITS.maxDisplayScale}.`,
    );
  }

  const sanitizedLocale = validateLocaleHint(params.localeHint);
  const canonicalDecimal = formatStellarAmount(stroops);
  const { displayDecimal, lossless } = roundStroopsToScale(
    stroops,
    displayScale,
    roundingMode,
  );

  const signedValueDigest = sha256(
    canonicalize({
      canonicalDecimal,
      assetCode,
      assetIssuer: normalizedIssuer,
      network: params.network,
    }),
  );

  const trimTrailingZeros = params.trimTrailingZeros ?? false;

  return {
    contractVersion: version as DisplayMetadataContractVersion,
    canonicalDecimal,
    stroops: stroops.toString(),
    scale: STELLAR_AMOUNT_SCALE,
    asset: {
      code: assetCode,
      issuer: normalizedIssuer,
      isNative,
    },
    network: {
      name: params.network,
      passphrase,
    },
    rounding: {
      mode: roundingMode,
      displayScale,
      displayDecimal,
      lossless,
    },
    nonAuthoritative: true,
    mutatesSignedValue: false,
    serverLocaleIndependent: true,
    signedValueDigest,
    localizedDisplayHints: {
      clientRenderOnly: true,
      groupingRecommended: params.groupingRecommended ?? true,
      minFractionDigits: trimTrailingZeros ? 0 : displayScale,
      maxFractionDigits: displayScale,
      trimTrailingZeros,
      numberingSystem: "latn",
      ...(sanitizedLocale ? { localeHint: sanitizedLocale } : {}),
    },
    ...(params.tenantId ? { tenantId: params.tenantId } : {}),
  };
}

/**
 * Builds the combined versioned UTC + decimal display metadata envelope for
 * high-risk API responses (proofs, payments, settlements).
 */
export function buildHighRiskResponseDisplayMetadata(params: {
  timestamp: Date | string | number;
  amount: string;
  assetCode: string;
  assetIssuer?: string | null;
  network: StellarNetworkName;
  networkPassphrase?: string;
  roundingMode?: DecimalRoundingMode;
  displayScale?: number;
  localeHint?: string;
  contractVersion?: string;
  expectedContractVersion?: string;
  tenantId?: string;
  expectedTenantId?: string;
}): HighRiskDisplayMetadata {
  const version = params.contractVersion ?? DISPLAY_METADATA_CONTRACT_VERSION;
  if (
    params.expectedContractVersion &&
    params.expectedContractVersion !== version
  ) {
    throw new DecimalDisplayStateError(
      "DISPLAY_STALE_CONTRACT_VERSION",
      `Expected display metadata version "${params.expectedContractVersion}", received "${version}".`,
    );
  }

  const timestampMeta = buildCanonicalUtcDisplayMetadata({
    timestamp: params.timestamp,
    contractVersion: version,
    localeHint: params.localeHint,
  });

  const amountMeta = buildCanonicalDecimalDisplayMetadata({
    amount: params.amount,
    assetCode: params.assetCode,
    assetIssuer: params.assetIssuer,
    network: params.network,
    networkPassphrase: params.networkPassphrase,
    roundingMode: params.roundingMode,
    displayScale: params.displayScale,
    localeHint: params.localeHint,
    contractVersion: version,
    tenantId: params.tenantId,
    expectedTenantId: params.expectedTenantId,
  });

  return {
    contractVersion: amountMeta.contractVersion,
    nonAuthoritative: true,
    mutatesSignedValue: false,
    serverLocaleIndependent: true,
    timestamp: timestampMeta,
    amount: amountMeta,
    ...(params.tenantId ? { tenantId: params.tenantId } : {}),
  };
}
