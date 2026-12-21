# Contract Event Indexing Lag SLOs (#502)

## Overview

The backend measures contract event indexing lag against explicit freshness SLOs via:
- `ContractEventIndexingLagService` (`src/metrics/contract-event-indexing-lag.service.ts`)
- `GET /metrics/contracts/indexing-lag` (`src/metrics/contract-indexing-lag.controller.ts`)
- Versioned contract types (`src/contracts/indexing-lag-slo.types.ts`, `schemaVersion: 1`)

Each evaluation tracks:
- **Live ledger** (`liveLedger`, `liveLedgerObservedAt`)
- **Projected ledger** (`projectedLedger`): contiguous projected ledger derived from `ContractEventCursor.highestSeenLedger` bounded by `oldestGap.fromLedger - 1` when unresolved gaps exist
- **Oldest gap** (`oldestGap`): oldest unresolved `ContractEventGap` (`DETECTED`, `BACKFILLING`, or `IRRECOVERABLE`), including `fromLedger`, `toLedger`, `ledgerSpan`, `ageMs`, and `attempts`
- **Backfill progress** (`backfillProgress`): open, backfilling, irrecoverable, and resolved gap counts, `totalMissingLedgers`, and `backfillCompletionRatio`
- **Freshness objective** (`freshnessObjective`): `maxLedgerLag`, `maxGapAgeMs`, `maxStaleMeasurementMs`
- **Affected capabilities** (`affectedCapabilities`): capabilities impacted whenever a stream is not `healthy`

## Exact-Boundary Semantics

| Dimension | Within SLO | Breached / Stale |
|---|---|---|
| Ledger lag (`liveLedger - projectedLedger`) | `ledgerLag <= maxLedgerLag` | `ledgerLag > maxLedgerLag` (`LEDGER_LAG_EXCEEDED`, `breached`) |
| Oldest gap age (`nowMs - detectedAt`) | `ageMs <= maxGapAgeMs` | `ageMs > maxGapAgeMs` (`GAP_AGE_EXCEEDED`, `breached`) |
| Live observation freshness (`nowMs - observedAtMs`) | `obsAgeMs <= maxStaleMeasurementMs` | `obsAgeMs > maxStaleMeasurementMs` (`LIVE_OBSERVATION_STALE`, `stale`) |
| Irrecoverable gaps | `0` | `> 0` (`IRRECOVERABLE_GAP_PRESENT`, `breached`) |

Overall status precedence: `breached > stale > unknown > degraded > healthy`.

## Operational Guarantees

- **Cached success cannot hide lag**: `measure()` always queries durable `ContractEventCursor` and `ContractEventGap` state and evaluates live-ledger freshness against the current clock. Stale observations transition to `stale` rather than returning a cached `healthy` verdict.
- **Bounded cardinality**:
  - `MetricsRegistry` only receives bounded `network` (`mainnet`, `testnet`, `futurenet`, `local`, `other`) and `slo_status` labels—never raw contract IDs or stream keys.
  - In-memory live-ledger tracking is capped at `MAX_TRACKED_INDEXING_STREAMS` (64) with deterministic oldest-entry eviction.
  - API snapshots cap returned stream entries at `MAX_RETURNED_INDEXING_STREAMS` (50) and report `summary.truncated`.
- **Replay & concurrency safety**: `recordLiveLedger()` is monotonic (`Math.max`) so replayed or out-of-order observations cannot regress `liveLedger` or `observedAtMs`.
- **Authorization**: `GET /metrics/contracts/indexing-lag` requires authenticated `ADMIN` role via `AuthGuard` + `RoleGuard`.
- **Failure behavior**: Database read failures propagate deterministically rather than falling back to cached success; invalid `streamKey` parameters return `400 Bad Request`.
