/**
 * Versioned types, bounded cardinality helpers, and deterministic SLO
 * evaluation for contract event indexing lag (#502).
 *
 * Design guarantees:
 * - Versioned contract (`schemaVersion: 1`) for forward-compatible evolution.
 * - High-cardinality contract identifiers are never emitted as metric labels;
 *   only bounded network classes and SLO statuses reach MetricsRegistry.
 * - Cached success can never hide lag: every evaluation checks live-ledger
 *   freshness against the current clock and open/irrecoverable gap state.
 * - Exact-boundary semantics are deterministic and documented.
 */

export const CONTRACT_INDEXING_LAG_SLO_VERSION = 1 as const;

/** Maximum number of distinct streams tracked in memory for live-ledger observations. */
export const MAX_TRACKED_INDEXING_STREAMS = 64;

/** Maximum number of stream entries returned in a single API snapshot. */
export const MAX_RETURNED_INDEXING_STREAMS = 50;

/** Bounded network labels permitted in operational metrics. */
export type BoundedNetworkLabel =
  | "mainnet"
  | "testnet"
  | "futurenet"
  | "local"
  | "other";

export type IndexingLagSloStatus =
  | "healthy"
  | "degraded"
  | "breached"
  | "stale"
  | "unknown";

export type IndexingLagReasonCode =
  | "BACKFILL_IN_PROGRESS"
  | "GAP_AGE_EXCEEDED"
  | "IRRECOVERABLE_GAP_PRESENT"
  | "LEDGER_LAG_EXCEEDED"
  | "LIVE_LEDGER_UNAVAILABLE"
  | "LIVE_OBSERVATION_STALE"
  | "NO_PROJECTION_BASELINE";

export interface FreshnessObjective {
  /**
   * Maximum tolerated ledger lag (`liveLedger - projectedLedger`).
   * Exact boundary: `ledgerLag <= maxLedgerLag` is within SLO;
   * `ledgerLag > maxLedgerLag` breaches SLO.
   */
  readonly maxLedgerLag: number;
  /**
   * Maximum tolerated age (ms) of the oldest open gap.
   * Exact boundary: `ageMs <= maxGapAgeMs` is within SLO;
   * `ageMs > maxGapAgeMs` breaches SLO.
   */
  readonly maxGapAgeMs: number;
  /**
   * Maximum tolerated age (ms) of the latest live-ledger observation.
   * Exact boundary: `observationAgeMs <= maxStaleMeasurementMs` is fresh;
   * `observationAgeMs > maxStaleMeasurementMs` marks the stream `stale`.
   */
  readonly maxStaleMeasurementMs: number;
}

export const DEFAULT_FRESHNESS_OBJECTIVE: FreshnessObjective = {
  maxLedgerLag: 20,
  maxGapAgeMs: 5 * 60_000,
  maxStaleMeasurementMs: 60_000,
};

export interface OldestGapSnapshot {
  readonly fromLedger: number;
  readonly toLedger: number;
  readonly ledgerSpan: number;
  readonly status: "DETECTED" | "BACKFILLING" | "IRRECOVERABLE";
  readonly detectedAt: string;
  readonly ageMs: number;
  readonly attempts: number;
}

export interface BackfillProgressSnapshot {
  readonly openGapCount: number;
  readonly backfillingGapCount: number;
  readonly irrecoverableGapCount: number;
  readonly resolvedGapCount: number;
  readonly totalMissingLedgers: number;
  /**
   * Ratio in [0, 1] representing resolved gaps over total observed gaps.
   * Deterministic: `1` when no gaps exist; `0` when all gaps are open/irrecoverable.
   */
  readonly backfillCompletionRatio: number;
}

export interface StreamIndexingLagSnapshot {
  readonly streamKey: string;
  readonly network: BoundedNetworkLabel;
  readonly liveLedger: number | null;
  readonly liveLedgerObservedAt: string | null;
  readonly projectedLedger: number | null;
  readonly ledgerLag: number | null;
  readonly oldestGap: OldestGapSnapshot | null;
  readonly backfillProgress: BackfillProgressSnapshot;
  readonly freshnessObjective: FreshnessObjective;
  readonly sloStatus: IndexingLagSloStatus;
  readonly reasonCodes: readonly IndexingLagReasonCode[];
  readonly affectedCapabilities: readonly string[];
}

export interface IndexingLagAggregateSummary {
  readonly totalStreams: number;
  readonly healthyStreams: number;
  readonly degradedStreams: number;
  readonly breachedStreams: number;
  readonly staleStreams: number;
  readonly unknownStreams: number;
  readonly maxLedgerLag: number | null;
  readonly oldestGapAgeMs: number | null;
  readonly totalOpenGaps: number;
  readonly totalIrrecoverableGaps: number;
  readonly truncated: boolean;
}

export interface ContractIndexingLagSloSnapshot {
  readonly schemaVersion: typeof CONTRACT_INDEXING_LAG_SLO_VERSION;
  readonly measuredAt: string;
  readonly overallStatus: IndexingLagSloStatus;
  readonly freshnessObjective: FreshnessObjective;
  readonly affectedCapabilities: readonly string[];
  readonly summary: IndexingLagAggregateSummary;
  readonly streams: readonly StreamIndexingLagSnapshot[];
}

/**
 * Default capabilities affected when contract event indexing falls behind or
 * loses projection completeness.
 */
export const DEFAULT_AFFECTED_CAPABILITIES: readonly string[] = [
  "contract_event_projection",
  "proof_anchoring_verification",
  "revocation_propagation",
] as const;

/**
 * Valid streamKey pattern: `<network>:<contractId>` with safe ASCII characters
 * and bounded length (prevents unbounded or malformed keys).
 */
export const STREAM_KEY_PATTERN = /^[a-z0-9_-]{1,32}:[A-Za-z0-9_-]{1,96}$/;

/**
 * Maps an arbitrary streamKey (`<network>:<contractId>`) to a bounded network
 * label suitable for low-cardinality operational metrics.
 */
export function extractBoundedNetworkLabel(
  streamKey: string,
): BoundedNetworkLabel {
  const prefix = streamKey.split(":")[0]?.toLowerCase() ?? "";
  switch (prefix) {
    case "mainnet":
    case "public":
      return "mainnet";
    case "testnet":
      return "testnet";
    case "futurenet":
      return "futurenet";
    case "local":
    case "standalone":
      return "local";
    default:
      return "other";
  }
}

/**
 * Severity ordering for aggregating stream statuses into an overall verdict.
 * Worst status wins: breached > stale > unknown > degraded > healthy.
 */
const STATUS_SEVERITY: Record<IndexingLagSloStatus, number> = {
  healthy: 0,
  degraded: 1,
  unknown: 2,
  stale: 3,
  breached: 4,
};

export function worstSloStatus(
  statuses: readonly IndexingLagSloStatus[],
): IndexingLagSloStatus {
  if (statuses.length === 0) return "unknown";
  let worst: IndexingLagSloStatus = "healthy";
  for (const status of statuses) {
    if (STATUS_SEVERITY[status] > STATUS_SEVERITY[worst]) {
      worst = status;
    }
  }
  return worst;
}

export function assertValidFreshnessObjective(
  objective: FreshnessObjective,
): void {
  if (
    !Number.isSafeInteger(objective.maxLedgerLag) ||
    objective.maxLedgerLag < 0
  ) {
    throw new RangeError("maxLedgerLag must be a non-negative safe integer");
  }
  if (
    !Number.isSafeInteger(objective.maxGapAgeMs) ||
    objective.maxGapAgeMs < 0
  ) {
    throw new RangeError("maxGapAgeMs must be a non-negative safe integer");
  }
  if (
    !Number.isSafeInteger(objective.maxStaleMeasurementMs) ||
    objective.maxStaleMeasurementMs < 0
  ) {
    throw new RangeError(
      "maxStaleMeasurementMs must be a non-negative safe integer",
    );
  }
}
