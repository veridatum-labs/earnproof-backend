import { BadRequestException } from "@nestjs/common";

/**
 * Versioned contract identifier for canonical UTC and decimal display metadata.
 */
export const DISPLAY_METADATA_CONTRACT_VERSION = "display-metadata.v1" as const;

export const SUPPORTED_DISPLAY_METADATA_VERSIONS = [
  DISPLAY_METADATA_CONTRACT_VERSION,
] as const;

export type DisplayMetadataContractVersion =
  (typeof SUPPORTED_DISPLAY_METADATA_VERSIONS)[number];

/**
 * Exact operational bounds for canonical UTC timestamp display metadata.
 */
export const UTC_DISPLAY_LIMITS = {
  minEpochMs: Date.UTC(1970, 0, 1, 0, 0, 0, 0),
  maxEpochMs: Date.UTC(9999, 11, 31, 23, 59, 59, 999),
  maxLocaleHintLength: 35,
} as const;

export type UtcDisplayErrorCode =
  | "DISPLAY_UNSUPPORTED_VERSION"
  | "DISPLAY_INVALID_TIMESTAMP"
  | "DISPLAY_AMBIGUOUS_TIMEZONE"
  | "DISPLAY_TIMESTAMP_OUT_OF_RANGE"
  | "DISPLAY_INVALID_LOCALE_HINT";

export class UtcDisplayMetadataError extends BadRequestException {
  readonly code: UtcDisplayErrorCode;

  constructor(code: UtcDisplayErrorCode, message: string) {
    super({ code, message });
    this.code = code;
    this.name = "UtcDisplayMetadataError";
  }
}

export interface LocalizedTimestampDisplayHints {
  readonly clientRenderOnly: true;
  readonly recommendedDateStyle: "short" | "medium" | "long";
  readonly recommendedTimeStyle: "short" | "medium" | "long";
  readonly preferredTimezone: "UTC";
  readonly numberingSystem: "latn";
  readonly localeHint?: string;
}

export interface CanonicalUtcDisplayMetadata {
  readonly contractVersion: DisplayMetadataContractVersion;
  readonly canonicalIsoUtc: string;
  readonly epochMs: number;
  readonly timezone: "UTC";
  readonly calendar: "iso8601";
  readonly precision: "millisecond";
  readonly nonAuthoritative: true;
  readonly mutatesSignedValue: false;
  readonly serverLocaleIndependent: true;
  readonly localizedDisplayHints: LocalizedTimestampDisplayHints;
}

export interface BuildCanonicalUtcDisplayParams {
  readonly timestamp: Date | string | number;
  readonly contractVersion?: string;
  readonly localeHint?: string;
  readonly dateStyle?: "short" | "medium" | "long";
  readonly timeStyle?: "short" | "medium" | "long";
}

/**
 * Requires an explicit timezone designator (`Z` or `±HH:MM` / `±HHMM`) on
 * ISO-8601 strings so server local timezone can never silently interpret a
 * naive timestamp.
 */
const EXPLICIT_TZ_ISO_PATTERN =
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})$/;

const BCP47_LOCALE_HINT_PATTERN = /^[A-Za-z]{2,3}(?:-[A-Za-z0-9]{2,8})*$/;

/**
 * Sanitizes an optional BCP-47 locale hint for client-side rendering.
 * Never passed to server-side `Intl` or locale-dependent APIs.
 */
export function validateLocaleHint(localeHint?: string): string | undefined {
  if (localeHint === undefined) return undefined;
  const trimmed = localeHint.trim();
  if (
    trimmed.length === 0 ||
    trimmed.length > UTC_DISPLAY_LIMITS.maxLocaleHintLength ||
    !BCP47_LOCALE_HINT_PATTERN.test(trimmed)
  ) {
    throw new UtcDisplayMetadataError(
      "DISPLAY_INVALID_LOCALE_HINT",
      "localeHint must be a valid BCP-47 tag (up to 35 ASCII characters).",
    );
  }
  return trimmed;
}

/**
 * Builds canonical UTC display metadata without ever consulting server locale
 * or local timezone, and without mutating the input timestamp.
 */
export function buildCanonicalUtcDisplayMetadata(
  params: BuildCanonicalUtcDisplayParams,
): CanonicalUtcDisplayMetadata {
  const version = params.contractVersion ?? DISPLAY_METADATA_CONTRACT_VERSION;
  if (
    !(SUPPORTED_DISPLAY_METADATA_VERSIONS as readonly string[]).includes(
      version,
    )
  ) {
    throw new UtcDisplayMetadataError(
      "DISPLAY_UNSUPPORTED_VERSION",
      `Unsupported display metadata contractVersion "${version}".`,
    );
  }

  let epochMs: number;
  if (params.timestamp instanceof Date) {
    epochMs = params.timestamp.getTime();
  } else if (typeof params.timestamp === "number") {
    if (!Number.isFinite(params.timestamp) || !Number.isInteger(params.timestamp)) {
      throw new UtcDisplayMetadataError(
        "DISPLAY_INVALID_TIMESTAMP",
        "Numeric timestamp must be a finite integer epoch millisecond value.",
      );
    }
    epochMs = params.timestamp;
  } else if (typeof params.timestamp === "string") {
    const trimmed = params.timestamp.trim();
    if (!EXPLICIT_TZ_ISO_PATTERN.test(trimmed)) {
      throw new UtcDisplayMetadataError(
        "DISPLAY_AMBIGUOUS_TIMEZONE",
        "String timestamp must be an ISO-8601 instant with an explicit UTC (Z) or numeric offset.",
      );
    }
    epochMs = Date.parse(trimmed);
  } else {
    throw new UtcDisplayMetadataError(
      "DISPLAY_INVALID_TIMESTAMP",
      "Timestamp must be a Date, ISO-8601 string with timezone, or integer epoch milliseconds.",
    );
  }

  if (!Number.isFinite(epochMs)) {
    throw new UtcDisplayMetadataError(
      "DISPLAY_INVALID_TIMESTAMP",
      "Timestamp is not a valid instant.",
    );
  }

  if (
    epochMs < UTC_DISPLAY_LIMITS.minEpochMs ||
    epochMs > UTC_DISPLAY_LIMITS.maxEpochMs
  ) {
    throw new UtcDisplayMetadataError(
      "DISPLAY_TIMESTAMP_OUT_OF_RANGE",
      `Timestamp epochMs must be between ${UTC_DISPLAY_LIMITS.minEpochMs} and ${UTC_DISPLAY_LIMITS.maxEpochMs}.`,
    );
  }

  const sanitizedLocale = validateLocaleHint(params.localeHint);
  const canonicalIsoUtc = new Date(epochMs).toISOString();

  return {
    contractVersion: version as DisplayMetadataContractVersion,
    canonicalIsoUtc,
    epochMs,
    timezone: "UTC",
    calendar: "iso8601",
    precision: "millisecond",
    nonAuthoritative: true,
    mutatesSignedValue: false,
    serverLocaleIndependent: true,
    localizedDisplayHints: {
      clientRenderOnly: true,
      recommendedDateStyle: params.dateStyle ?? "medium",
      recommendedTimeStyle: params.timeStyle ?? "medium",
      preferredTimezone: "UTC",
      numberingSystem: "latn",
      ...(sanitizedLocale ? { localeHint: sanitizedLocale } : {}),
    },
  };
}
