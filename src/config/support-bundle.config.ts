/**
 * Operational bounds and defaults for privacy-safe support bundle generation (#486).
 *
 * All limits are strictly bounded so a single support bundle request cannot
 * exhaust memory, CPU, or response payload budgets.
 */

export const SUPPORT_BUNDLE_SCHEMA = "earnproof.support-bundle.v1" as const;
export const SUPPORT_BUNDLE_SCHEMA_VERSION = 1 as const;
export const SUPPORT_BUNDLE_API_VERSION = "v1" as const;

export const SUPPORT_BUNDLE_LIMITS = {
  /** Minimum allowed maxBytes for a generated bundle. */
  MIN_BYTES: 1024,
  /** Maximum allowed maxBytes for a generated bundle (64 KiB). */
  MAX_BYTES: 65_536,
  /** Default maxBytes for a generated bundle (32 KiB). */
  DEFAULT_BYTES: 32_768,

  /** Maximum number of redacted failure entries returned in a single bundle. */
  MAX_FAILURES: 50,
  /** Default number of redacted failure entries returned in a single bundle. */
  DEFAULT_FAILURES: 25,

  /** Maximum number of request identifiers returned in a single bundle. */
  MAX_REQUEST_IDS: 50,
  /** Default number of request identifiers returned in a single bundle. */
  DEFAULT_REQUEST_IDS: 25,

  /** Maximum length of a single redacted failure message. */
  MAX_FAILURE_MESSAGE_LENGTH: 256,

  /** Maximum entries retained per tenant in the in-memory diagnostics ring buffer. */
  RING_BUFFER_MAX_FAILURES_PER_TENANT: 100,
  RING_BUFFER_MAX_REQUEST_IDS_PER_TENANT: 100,
  /** Maximum number of distinct tenant buckets retained in memory. */
  RING_BUFFER_MAX_TENANTS: 256,

  /** Replay cache bounds. */
  REPLAY_CACHE_MAX_ENTRIES: 256,
  REPLAY_CACHE_TTL_MS: 5 * 60 * 1000,

  /** Maximum concurrent bundle generations allowed per tenant scope. */
  MAX_CONCURRENT_PER_TENANT: 2,
} as const;

export interface SupportBundleConfig {
  defaultMaxBytes: number;
  maxBytes: number;
  defaultMaxFailures: number;
  maxFailures: number;
  defaultMaxRequestIds: number;
  maxRequestIds: number;
  replayTtlMs: number;
  maxConcurrentPerTenant: number;
}

export function getSupportBundleConfig(): SupportBundleConfig {
  return {
    defaultMaxBytes: SUPPORT_BUNDLE_LIMITS.DEFAULT_BYTES,
    maxBytes: SUPPORT_BUNDLE_LIMITS.MAX_BYTES,
    defaultMaxFailures: SUPPORT_BUNDLE_LIMITS.DEFAULT_FAILURES,
    maxFailures: SUPPORT_BUNDLE_LIMITS.MAX_FAILURES,
    defaultMaxRequestIds: SUPPORT_BUNDLE_LIMITS.DEFAULT_REQUEST_IDS,
    maxRequestIds: SUPPORT_BUNDLE_LIMITS.MAX_REQUEST_IDS,
    replayTtlMs: SUPPORT_BUNDLE_LIMITS.REPLAY_CACHE_TTL_MS,
    maxConcurrentPerTenant: SUPPORT_BUNDLE_LIMITS.MAX_CONCURRENT_PER_TENANT,
  };
}
