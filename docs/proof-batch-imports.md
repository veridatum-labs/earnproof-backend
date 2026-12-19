# Proof Batch Import Validation (`proof-batch-import.v1`)

This document specifies the versioned, tenant-safe, operationally bounded proof batch import validation and execution contract implemented for issue #503.

## Endpoints

All routes are served under the global `/api/v1` prefix and require authentication (`AuthGuard`) with explicit organization ownership policy (`@AuthenticatedRoute({ ownership: "organization" })`):

- `POST /api/v1/imports/proof-batches/dry-run` — Bounded zero-mutation validation returning stable row references, categorized findings, quota projections, a canonical `batchHash`, and an ephemeral `planId`.
- `POST /api/v1/imports/proof-batches/execute` — Atomic gated execution pinned to `reviewedBatchHash` (and optionally `planId`). Re-validates live before mutating and rejects invalid batches without partial execution.

## Versioned Contract & Compatibility

- Current contract version: `proof-batch-import.v1`
- Unsupported `contractVersion` values are rejected deterministically with `400 Bad Request` (`INVALID_INPUT`).
- Migration & compatibility: This capability is strictly additive under `/api/v1/imports/proof-batches/*` and requires no breaking database schema migrations. Existing single-proof creation endpoints under `/api/v1/proofs/*` remain unchanged.

## Operational Bounds (Exact Boundaries)

Shared constants live in [`batch-import.validator.ts`](../src/common/validation/batch-import.validator.ts):

| Limit | Exact Value | Behavior when exceeded |
|---|---|---|
| `maxRows` | `100` | `PARSE_ROW_LIMIT_EXCEEDED` (exact 100 rows accepted; 101 rejected) |
| `maxPayloadBytes` | `65536` (64 KB) | `PARSE_PAYLOAD_TOO_LARGE` |
| `maxRowDepth` | `6` | `PARSE_ROW_TOO_DEEP` |
| `maxFindingsPerRow` | `16` | Additional findings for that row capped; `findingsTruncated: true` |
| `maxTotalFindings` | `500` | Additional findings capped; `findingsTruncated: true` |
| `maxPaymentIdsPerRow` | `50` | `SCHEMA_TOO_MANY_PAYMENT_IDS` |
| `minExpiresInDays` / `maxExpiresInDays` | `1` / `365` | `POLICY_EXPIRY_OUT_OF_BOUNDS` |
| `maxPeriodSpanDays` | `366` | `POLICY_PERIOD_WINDOW_EXCEEDED` |
| `planTtlMs` | `900000` (15 min) | `PLAN_EXPIRED` (`409 Conflict`) |
| `maxStoredPlans` | `500` | Oldest ephemeral plan evicted (bounded memory) |

## Stable Row References

Every parsed row receives a deterministic `StableRowReference`:

- `rowIndex`: zero-based index (`0..N-1`)
- `rowNumber`: one-based human-friendly line/row number (`1..N`)
- `rowRef`: `row:<rowNumber>` or `row:<rowNumber>:<sanitizedClientRowId>` when `clientRowId` matches `^[A-Za-z0-9._:-]{1,64}$`
- `rowFingerprint`: SHA-256 of the canonicalized row object (safe to log; never exposes private values)

## Finding Categories

1. **Parse (`parse`)**: empty batch, oversized payload/line, row cap exceeded, malformed JSON/NDJSON/CSV, non-object rows, excessive nesting, prototype-pollution keys (`__proto__`, `constructor`, `prototype`), unsupported format.
2. **Schema (`schema`)**: missing required fields per `ProofType`, unknown fields, invalid `proofType`, invalid `assetCode`, invalid `clientRowId`, invalid dates/date ranges, non-integer `expiresInDays`, invalid `paymentIds` type or count.
3. **Duplicate (`duplicate`)**: duplicate `clientRowId`, duplicate `idempotencyKey`, duplicate semantic row payload within the same batch, or `credentialHash` already existing in storage.
4. **Authorization (`authorization`)**: missing/inactive organization membership, archived/deleted or inactive organization, insufficient role (`VIEWER`), cross-tenant row `organizationId` mismatch, cross-tenant `subjectUserId` without admin role, or payments not owned by the subject user.
5. **Amount (`amount`)**: canonical Stellar decimal validation via [`stellar-amount.ts`](../src/common/validation/stellar-amount.ts) — malformed syntax, excess precision (> 7 fractional digits), out of int64 stroop range, non-positive thresholds, or inverted income range (`minAmount > maxAmount`).
6. **Policy (`policy`)**: inactive/unsupported `assetCode`, `EXCLUDED` payment classification, expiry outside `[1, 365]` days, period span > `366` days, paused anchoring contract, or stale contract pause state.
7. **Quota (`quota`)**: exhausted daily `proof_requests` quota (`QUOTA_EXHAUSTED`) or batch size exceeding remaining quota (`QUOTA_BATCH_EXCEEDS_REMAINING`) attributed to each overflow row with its stable `rowRef`.
8. **State (`state`)**: optimistic revision mismatch (`PLAN_STALE_STATE`).

## Deterministic Safety Guarantees

- **Zero-mutation dry-run**: `dryRun` issues read-only database queries only. It never invokes `create`, `update`, `upsert`, `delete`, or `$transaction`.
- **Privacy & redaction**: Raw private rows (amounts, payment IDs, wallet material, memos) are never echoed in finding messages or structured logs. Logs record only counts, finding category totals, `batchHashPrefix`, `planId`, and tenant identifiers via `buildSafeImportLogSummary`.
- **No partial execution**: `executeBatch` re-validates live and throws `422 Unprocessable Entity` (`BATCH_INVALID_CANNOT_EXECUTE`) if any finding is an error. When valid, quota consumption and the redacted `AuditLog` record run inside a single `prisma.$transaction`.
- **Stale-state detection**: Pinning `reviewedBatchHash`, checking `planExpiresAt`, and comparing `expectedStateRevision` / `plan.organizationRevision` against live `Organization.revision` deterministically rejects stale commits with `409 Conflict` (`PLAN_HASH_MISMATCH`, `PLAN_EXPIRED`, `PLAN_STALE_STATE`).
- **Replay protection**: Committed `(tenantScope, batchHash)` keys and executed `planId`s are rejected deterministically with `409 Conflict` (`PLAN_ALREADY_EXECUTED`).
- **Concurrency control**: In-flight executions on the same `(tenantScope, batchHash)` are guarded so concurrent duplicate commits receive `409 Conflict` (`BATCH_CONCURRENT_EXECUTION`).
