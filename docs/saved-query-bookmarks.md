# Resumable Saved-Query Bookmarks (`saved-query-bookmark.v1`)

This document specifies the versioned, tenant-safe, operationally bounded saved-query bookmark contract implemented for issue #504.

## Endpoints

All routes are served under `/api/v1` with `AuthGuard` and `@AuthenticatedRoute({ ownership: "user" })`:

- `POST /api/v1/bookmarks/queries` — Issues an expiring, integrity-protected bookmark bound to the authenticated user, tenant, network, resource, and `resourceVersion`.
- `POST /api/v1/bookmarks/queries/resume` — Verifies signature integrity, expiry, user/tenant binding, network/resource/`resourceVersion` freshness, revocation, and one-time replay protection, returning normalized query parameters without result data.
- `DELETE /api/v1/bookmarks/queries/:bookmarkId` — Revokes a bookmark owned by the authenticated user in the current tenant (non-owned or unknown IDs return `404 Not Found`).

## Versioned Contract & Compatibility

- Current contract version: `saved-query-bookmark.v1`
- Unknown or mismatched `contractVersion` values are rejected deterministically with `400 Bad Request` (`BOOKMARK_UNSUPPORTED_VERSION`).
- Additive Prisma model: `SavedQueryBookmark` in [`schema.prisma`](../prisma/schema.prisma) stores only normalized query metadata and lifecycle timestamps (never result data). Existing cursor endpoints (`SignedCursorService`) remain unchanged and share `SignedCursorKeyringService` for staged key rotation.

## Operational Bounds (Exact Boundaries)

Shared constants live in [`saved-query-bookmark.types.ts`](../src/common/pagination/saved-query-bookmark.types.ts):

| Limit | Exact Value | Behavior when exceeded |
|---|---|---|
| `minTtlSeconds` / `maxTtlSeconds` | `60` / `604800` (7 days) | `400` (`BOOKMARK_TTL_OUT_OF_BOUNDS`) |
| `maxFilterKeys` | `24` | `400` (`BOOKMARK_TOO_MANY_FILTER_KEYS`) |
| `maxFilterDepth` | `4` | `400` (`BOOKMARK_FILTER_TOO_DEEP`) |
| `maxFilterBytes` | `4096` (4 KB) | `400` (`BOOKMARK_FILTER_TOO_LARGE`) |
| `maxSortFields` | `4` | `400` (`BOOKMARK_TOO_MANY_SORT_FIELDS`) |
| `maxCursorLength` | `1024` | `400` |
| `maxActiveBookmarksPerUser` | `50` | `429` (`BOOKMARK_QUOTA_EXCEEDED`) |
| `maxTokenLength` | `8192` (8 KB) | `400` (`BOOKMARK_MALFORMED_TOKEN`) |

## Security, Privacy & Deterministic Behavior

- **No result data**: [`bookmark-integrity.ts`](../src/common/crypto/bookmark-integrity.ts) rejects result-data keys (`items`, `results`, `rows`, `records`, `data`, `proofs`, `payments`, `credentials`, `attestations`, `edges`, `nodes`, `payload`) and prototype-pollution keys on both issuance and resume (`BOOKMARK_RESULT_DATA_FORBIDDEN`, `BOOKMARK_DISALLOWED_KEY`).
- **Integrity protection**: Tokens carry a domain-separated HMAC-SHA256 (`earnproof:saved-query-bookmark:v1:`) over canonicalized JSON, signed by `SignedCursorKeyringService` and verified in constant time via [`timing-safe.ts`](../src/common/crypto/timing-safe.ts) (`BOOKMARK_INVALID_SIGNATURE`). Key rotation supports active + verify-only keys seamlessly.
- **User & tenant isolation**: Bookmarks cannot cross users (`BOOKMARK_USER_MISMATCH` / `403`) or tenants (`BOOKMARK_TENANT_MISMATCH` / `403`).
- **Exact-boundary expiry**: A bookmark is valid when `now <= expiresAt` and rejected with `410 Gone` (`BOOKMARK_EXPIRED`) when `now > expiresAt`.
- **Stale-state detection**: Network (`BOOKMARK_NETWORK_MISMATCH`), resource (`BOOKMARK_RESOURCE_MISMATCH`), and resource version (`BOOKMARK_RESOURCE_VERSION_STALE`) mismatches are rejected with `409 Conflict`.
- **Replay & concurrency**: `oneTimeUse` bookmarks are consumed once under a per-`bookmarkId` in-flight lock; concurrent modifications return `409` (`BOOKMARK_CONCURRENT_MODIFICATION`) and subsequent replays return `409` (`BOOKMARK_REPLAY_DETECTED`). Revoked bookmarks return `409` (`BOOKMARK_REVOKED`).
