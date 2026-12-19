import {
  SAVED_QUERY_BOOKMARK_CONTRACT_VERSION,
  type SavedQueryBookmarkContractVersion,
} from "../crypto/bookmark-integrity";

export { SAVED_QUERY_BOOKMARK_CONTRACT_VERSION };
export type { SavedQueryBookmarkContractVersion };

/**
 * Operational bounds for resumable saved-query bookmarks.
 * Single source of truth shared by DTOs, service, docs, and boundary tests.
 */
export const SAVED_QUERY_BOOKMARK_LIMITS = {
  /** Maximum top-level filter keys. */
  maxFilterKeys: 24,
  /** Maximum nesting depth inside filter objects. */
  maxFilterDepth: 4,
  /** Maximum serialized UTF-8 byte size of the normalized filter object. */
  maxFilterBytes: 4 * 1024,
  /** Maximum sort directives per bookmark. */
  maxSortFields: 4,
  /** Maximum opaque cursor string length. */
  maxCursorLength: 1024,
  /** Maximum bookmark label length. */
  maxLabelLength: 120,
  /** Minimum bookmark TTL in seconds (1 minute). */
  minTtlSeconds: 60,
  /** Default bookmark TTL in seconds (1 hour). */
  defaultTtlSeconds: 3600,
  /** Maximum bookmark TTL in seconds (7 days). */
  maxTtlSeconds: 7 * 24 * 60 * 60,
  /** Maximum active (unexpired, unrevoked) bookmarks per user. */
  maxActiveBookmarksPerUser: 50,
  /** Maximum length of resource name. */
  maxResourceNameLength: 64,
  /** Maximum length of resource version identifier. */
  maxResourceVersionLength: 64,
  /** Maximum length of network identifier. */
  maxNetworkLength: 64,
  /** Maximum length of serialized bookmark token accepted by resume. */
  maxTokenLength: 8 * 1024,
} as const;

export type SortDirection = "asc" | "desc";

export interface NormalizedBookmarkSort {
  readonly field: string;
  readonly direction: SortDirection;
}

export interface NormalizedSavedQueryState {
  readonly resource: string;
  readonly resourceVersion: string;
  readonly network: string;
  readonly tenantId: string | null;
  readonly filter: Record<string, unknown>;
  readonly sort: readonly NormalizedBookmarkSort[];
  readonly cursor: string | null;
}

export interface SavedQueryBookmarkEnvelope {
  readonly contractVersion: SavedQueryBookmarkContractVersion;
  readonly bookmarkId: string;
  readonly keyVersion: number;
  readonly userId: string;
  readonly tenantId: string | null;
  readonly network: string;
  readonly resource: string;
  readonly resourceVersion: string;
  readonly queryDigest: string;
  readonly filter: Record<string, unknown>;
  readonly sort: readonly NormalizedBookmarkSort[];
  readonly cursor: string | null;
  readonly oneTimeUse: boolean;
  readonly issuedAtMs: number;
  readonly expiresAtMs: number;
  readonly signature: string;
}

export interface SavedQueryBookmarkRecord {
  readonly bookmarkId: string;
  readonly contractVersion: SavedQueryBookmarkContractVersion;
  readonly keyVersion: number;
  readonly userId: string;
  readonly tenantId: string | null;
  readonly network: string;
  readonly resource: string;
  readonly resourceVersion: string;
  readonly queryDigest: string;
  readonly oneTimeUse: boolean;
  readonly label?: string;
  readonly issuedAtMs: number;
  readonly expiresAtMs: number;
  consumedAtMs: number | null;
  revokedAtMs: number | null;
}

export type SavedQueryBookmarkErrorCode =
  | "BOOKMARK_UNSUPPORTED_VERSION"
  | "BOOKMARK_RESULT_DATA_FORBIDDEN"
  | "BOOKMARK_DISALLOWED_KEY"
  | "BOOKMARK_FILTER_TOO_LARGE"
  | "BOOKMARK_FILTER_TOO_DEEP"
  | "BOOKMARK_TOO_MANY_FILTER_KEYS"
  | "BOOKMARK_TOO_MANY_SORT_FIELDS"
  | "BOOKMARK_INVALID_SORT"
  | "BOOKMARK_TTL_OUT_OF_BOUNDS"
  | "BOOKMARK_QUOTA_EXCEEDED"
  | "BOOKMARK_MALFORMED_TOKEN"
  | "BOOKMARK_INVALID_SIGNATURE"
  | "BOOKMARK_EXPIRED"
  | "BOOKMARK_REVOKED"
  | "BOOKMARK_NOT_FOUND"
  | "BOOKMARK_USER_MISMATCH"
  | "BOOKMARK_TENANT_MISMATCH"
  | "BOOKMARK_NETWORK_MISMATCH"
  | "BOOKMARK_RESOURCE_MISMATCH"
  | "BOOKMARK_RESOURCE_VERSION_STALE"
  | "BOOKMARK_REPLAY_DETECTED"
  | "BOOKMARK_CONCURRENT_MODIFICATION";
