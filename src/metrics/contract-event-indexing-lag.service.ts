import { Injectable, Optional } from "@nestjs/common";
import { ContractEventGapStatus } from "@prisma/client";
import { Clock, SystemClock } from "../common/time/clock";
import { MetricsRegistry } from "../common/observability/metrics.registry";
import { PrismaService } from "../database/prisma.service";
import {
  assertValidFreshnessObjective,
  BackfillProgressSnapshot,
  CONTRACT_INDEXING_LAG_SLO_VERSION,
  ContractIndexingLagSloSnapshot,
  DEFAULT_AFFECTED_CAPABILITIES,
  DEFAULT_FRESHNESS_OBJECTIVE,
  extractBoundedNetworkLabel,
  FreshnessObjective,
  IndexingLagReasonCode,
  IndexingLagSloStatus,
  MAX_RETURNED_INDEXING_STREAMS,
  MAX_TRACKED_INDEXING_STREAMS,
  OldestGapSnapshot,
  STREAM_KEY_PATTERN,
  StreamIndexingLagSnapshot,
  worstSloStatus,
} from "../contracts/indexing-lag-slo.types";

const EVALUATIONS_COUNTER = "contract_event_indexing_lag_evaluations_total";
const LAG_HISTOGRAM = "contract_event_indexing_lag_ledgers";
const LAG_BUCKETS = [0, 1, 5, 10, 20, 50, 100, 500, 1_000, 5_000] as const;

interface LiveLedgerObservation {
  liveLedger: number;
  observedAtMs: number;
}

interface GapRow {
  streamKey: string;
  fromLedger: number;
  toLedger: number;
  status: ContractEventGapStatus;
  attempts: number;
  detectedAt: Date;
}

/**
 * Measures contract event indexing lag against freshness SLOs (#502).
 *
 * - Never serves cached "healthy" results: every measurement reads durable
 *   cursor and gap state from Prisma and evaluates against the current clock.
 * - Bounds high-cardinality contract identifiers: in-memory live-ledger
 *   tracking is capped at `MAX_TRACKED_INDEXING_STREAMS`, API output is capped
 *   at `MAX_RETURNED_INDEXING_STREAMS`, and MetricsRegistry only receives
 *   bounded `network` and `slo_status` labels.
 * - Replay-safe: live-ledger updates are monotonic and never regress on
 *   out-of-order or replayed observations.
 */
@Injectable()
export class ContractEventIndexingLagService {
  private readonly liveObservations = new Map<string, LiveLedgerObservation>();
  private readonly streamCapabilities = new Map<string, readonly string[]>();
  private readonly clock: Clock;
  private freshnessObjective: FreshnessObjective = {
    ...DEFAULT_FRESHNESS_OBJECTIVE,
  };

  constructor(
    private readonly prisma: PrismaService,
    @Optional() private readonly metrics?: MetricsRegistry,
    @Optional() clock?: Clock,
  ) {
    this.clock = clock ?? new SystemClock();
    this.registerMetrics();
  }

  /**
   * Configures the freshness SLO thresholds. Validates exact non-negative
   * integer boundaries.
   */
  setFreshnessObjective(objective: Partial<FreshnessObjective>): void {
    const next: FreshnessObjective = {
      maxLedgerLag: objective.maxLedgerLag ?? this.freshnessObjective.maxLedgerLag,
      maxGapAgeMs: objective.maxGapAgeMs ?? this.freshnessObjective.maxGapAgeMs,
      maxStaleMeasurementMs:
        objective.maxStaleMeasurementMs ??
        this.freshnessObjective.maxStaleMeasurementMs,
    };
    assertValidFreshnessObjective(next);
    this.freshnessObjective = next;
  }

  /**
   * Associates a stream with the contract capabilities affected when its
   * event projection lags or has gaps.
   */
  registerStreamCapabilities(
    streamKey: string,
    capabilities: readonly string[],
  ): void {
    this.assertValidStreamKey(streamKey);
    const normalized = Array.from(
      new Set(capabilities.map((c) => c.trim()).filter((c) => c.length > 0)),
    ).sort();
    this.streamCapabilities.set(streamKey, normalized);
  }

  /**
   * Records a live network ledger observation for a stream.
   *
   * Replay-safe & monotonic:
   * - If an older or equal `liveLedger` arrives, `liveLedger` never regresses.
   * - `observedAtMs` advances only if the incoming timestamp is newer.
   * - Enforces `MAX_TRACKED_INDEXING_STREAMS` via deterministic oldest-entry
   *   eviction so unbounded contract IDs cannot exhaust memory.
   */
  recordLiveLedger(
    streamKey: string,
    liveLedger: number,
    observedAtMs?: number,
  ): void {
    this.assertValidStreamKey(streamKey);
    if (!Number.isSafeInteger(liveLedger) || liveLedger < 0) {
      throw new RangeError("liveLedger must be a non-negative safe integer");
    }
    const timestamp = observedAtMs ?? this.clock.now();
    if (!Number.isSafeInteger(timestamp) || timestamp < 0) {
      throw new RangeError("observedAtMs must be a non-negative safe integer");
    }

    const existing = this.liveObservations.get(streamKey);
    if (existing) {
      this.liveObservations.set(streamKey, {
        liveLedger: Math.max(existing.liveLedger, liveLedger),
        observedAtMs: Math.max(existing.observedAtMs, timestamp),
      });
      return;
    }

    if (this.liveObservations.size >= MAX_TRACKED_INDEXING_STREAMS) {
      this.evictOldestObservation();
    }

    this.liveObservations.set(streamKey, {
      liveLedger,
      observedAtMs: timestamp,
    });
  }

  /**
   * Measures indexing lag SLOs across all known streams (or a single filtered
   * stream). Always reads fresh durable state from Prisma — cached success
   * never hides lag.
   */
  async measure(options?: {
    streamKey?: string;
    objective?: Partial<FreshnessObjective>;
  }): Promise<ContractIndexingLagSloSnapshot> {
    if (options?.streamKey !== undefined) {
      this.assertValidStreamKey(options.streamKey);
    }

    const objective: FreshnessObjective = options?.objective
      ? {
          maxLedgerLag:
            options.objective.maxLedgerLag ??
            this.freshnessObjective.maxLedgerLag,
          maxGapAgeMs:
            options.objective.maxGapAgeMs ?? this.freshnessObjective.maxGapAgeMs,
          maxStaleMeasurementMs:
            options.objective.maxStaleMeasurementMs ??
            this.freshnessObjective.maxStaleMeasurementMs,
        }
      : { ...this.freshnessObjective };
    assertValidFreshnessObjective(objective);

    const nowMs = this.clock.now();
    const filterKey = options?.streamKey;

    const [cursors, gaps] = await Promise.all([
      this.prisma.contractEventCursor.findMany({
        where: filterKey ? { streamKey: filterKey } : undefined,
        orderBy: { streamKey: "asc" },
      }),
      this.prisma.contractEventGap.findMany({
        where: filterKey ? { streamKey: filterKey } : undefined,
        orderBy: [{ streamKey: "asc" }, { fromLedger: "asc" }],
      }),
    ]);

    const cursorByStream = new Map<string, number>();
    for (const cursor of cursors) {
      cursorByStream.set(cursor.streamKey, cursor.highestSeenLedger);
    }

    const gapsByStream = new Map<string, GapRow[]>();
    for (const gap of gaps) {
      const list = gapsByStream.get(gap.streamKey) ?? [];
      list.push(gap);
      gapsByStream.set(gap.streamKey, list);
    }

    const streamKeysSet = new Set<string>();
    if (filterKey) {
      if (
        cursorByStream.has(filterKey) ||
        gapsByStream.has(filterKey) ||
        this.liveObservations.has(filterKey)
      ) {
        streamKeysSet.add(filterKey);
      }
    } else {
      for (const key of cursorByStream.keys()) streamKeysSet.add(key);
      for (const key of gapsByStream.keys()) streamKeysSet.add(key);
      for (const key of this.liveObservations.keys()) streamKeysSet.add(key);
    }

    const sortedKeys = Array.from(streamKeysSet).sort();
    const allSnapshots: StreamIndexingLagSnapshot[] = sortedKeys.map((key) =>
      this.evaluateStream(
        key,
        cursorByStream.get(key) ?? null,
        gapsByStream.get(key) ?? [],
        this.liveObservations.get(key) ?? null,
        objective,
        nowMs,
      ),
    );

    for (const snap of allSnapshots) {
      this.emitMetrics(snap);
    }

    const truncated = allSnapshots.length > MAX_RETURNED_INDEXING_STREAMS;
    const returnedStreams = truncated
      ? allSnapshots.slice(0, MAX_RETURNED_INDEXING_STREAMS)
      : allSnapshots;

    const overallStatus =
      allSnapshots.length === 0
        ? "unknown"
        : worstSloStatus(allSnapshots.map((s) => s.sloStatus));

    const affectedSet = new Set<string>();
    let healthyStreams = 0;
    let degradedStreams = 0;
    let breachedStreams = 0;
    let staleStreams = 0;
    let unknownStreams = 0;
    let maxLedgerLag: number | null = null;
    let oldestGapAgeMs: number | null = null;
    let totalOpenGaps = 0;
    let totalIrrecoverableGaps = 0;

    for (const snap of allSnapshots) {
      for (const cap of snap.affectedCapabilities) {
        affectedSet.add(cap);
      }
      switch (snap.sloStatus) {
        case "healthy":
          healthyStreams += 1;
          break;
        case "degraded":
          degradedStreams += 1;
          break;
        case "breached":
          breachedStreams += 1;
          break;
        case "stale":
          staleStreams += 1;
          break;
        case "unknown":
          unknownStreams += 1;
          break;
      }
      if (snap.ledgerLag !== null) {
        maxLedgerLag =
          maxLedgerLag === null
            ? snap.ledgerLag
            : Math.max(maxLedgerLag, snap.ledgerLag);
      }
      if (snap.oldestGap !== null) {
        oldestGapAgeMs =
          oldestGapAgeMs === null
            ? snap.oldestGap.ageMs
            : Math.max(oldestGapAgeMs, snap.oldestGap.ageMs);
      }
      totalOpenGaps += snap.backfillProgress.openGapCount;
      totalIrrecoverableGaps += snap.backfillProgress.irrecoverableGapCount;
    }

    return {
      schemaVersion: CONTRACT_INDEXING_LAG_SLO_VERSION,
      measuredAt: new Date(nowMs).toISOString(),
      overallStatus,
      freshnessObjective: objective,
      affectedCapabilities: Array.from(affectedSet).sort(),
      summary: {
        totalStreams: allSnapshots.length,
        healthyStreams,
        degradedStreams,
        breachedStreams,
        staleStreams,
        unknownStreams,
        maxLedgerLag,
        oldestGapAgeMs,
        totalOpenGaps,
        totalIrrecoverableGaps,
        truncated,
      },
      streams: returnedStreams,
    };
  }

  // ─── internals ────────────────────────────────────────────────────────────

  private evaluateStream(
    streamKey: string,
    highestSeenLedger: number | null,
    gaps: readonly GapRow[],
    liveObs: LiveLedgerObservation | null,
    objective: FreshnessObjective,
    nowMs: number,
  ): StreamIndexingLagSnapshot {
    const network = extractBoundedNetworkLabel(streamKey);

    let openGapCount = 0;
    let backfillingGapCount = 0;
    let irrecoverableGapCount = 0;
    let resolvedGapCount = 0;
    let totalMissingLedgers = 0;
    let oldestUnresolved: GapRow | null = null;

    for (const gap of gaps) {
      const span = Math.max(0, gap.toLedger - gap.fromLedger + 1);
      if (gap.status === "RESOLVED") {
        resolvedGapCount += 1;
        continue;
      }
      if (gap.status === "DETECTED") {
        openGapCount += 1;
        totalMissingLedgers += span;
      } else if (gap.status === "BACKFILLING") {
        openGapCount += 1;
        backfillingGapCount += 1;
        totalMissingLedgers += span;
      } else if (gap.status === "IRRECOVERABLE") {
        irrecoverableGapCount += 1;
        totalMissingLedgers += span;
      }

      if (
        oldestUnresolved === null ||
        gap.fromLedger < oldestUnresolved.fromLedger
      ) {
        oldestUnresolved = gap;
      }
    }

    const totalGaps = openGapCount + irrecoverableGapCount + resolvedGapCount;
    const backfillCompletionRatio =
      totalGaps === 0
        ? 1
        : Number((resolvedGapCount / totalGaps).toFixed(4));

    const backfillProgress: BackfillProgressSnapshot = {
      openGapCount,
      backfillingGapCount,
      irrecoverableGapCount,
      resolvedGapCount,
      totalMissingLedgers,
      backfillCompletionRatio,
    };

    const oldestGap: OldestGapSnapshot | null = oldestUnresolved
      ? {
          fromLedger: oldestUnresolved.fromLedger,
          toLedger: oldestUnresolved.toLedger,
          ledgerSpan: Math.max(
            0,
            oldestUnresolved.toLedger - oldestUnresolved.fromLedger + 1,
          ),
          status: oldestUnresolved.status as
            | "DETECTED"
            | "BACKFILLING"
            | "IRRECOVERABLE",
          detectedAt: oldestUnresolved.detectedAt.toISOString(),
          ageMs: Math.max(0, nowMs - oldestUnresolved.detectedAt.getTime()),
          attempts: oldestUnresolved.attempts,
        }
      : null;

    // Contiguous projected ledger cannot advance past an unresolved gap.
    let projectedLedger: number | null = highestSeenLedger;
    if (projectedLedger !== null && oldestGap !== null) {
      projectedLedger = Math.min(
        projectedLedger,
        Math.max(0, oldestGap.fromLedger - 1),
      );
    }

    const liveLedger = liveObs ? liveObs.liveLedger : null;
    const liveLedgerObservedAt = liveObs
      ? new Date(liveObs.observedAtMs).toISOString()
      : null;
    const ledgerLag =
      liveLedger !== null && projectedLedger !== null
        ? Math.max(0, liveLedger - projectedLedger)
        : null;

    const reasons = new Set<IndexingLagReasonCode>();
    let breached = false;
    let stale = false;
    let unknown = false;
    let degraded = false;

    if (irrecoverableGapCount > 0) {
      reasons.add("IRRECOVERABLE_GAP_PRESENT");
      breached = true;
    }

    if (oldestGap !== null && oldestGap.ageMs > objective.maxGapAgeMs) {
      reasons.add("GAP_AGE_EXCEEDED");
      breached = true;
    }

    if (ledgerLag !== null && ledgerLag > objective.maxLedgerLag) {
      reasons.add("LEDGER_LAG_EXCEEDED");
      breached = true;
    }

    if (liveObs === null) {
      reasons.add("LIVE_LEDGER_UNAVAILABLE");
      unknown = true;
    } else {
      const obsAgeMs = Math.max(0, nowMs - liveObs.observedAtMs);
      if (obsAgeMs > objective.maxStaleMeasurementMs) {
        reasons.add("LIVE_OBSERVATION_STALE");
        stale = true;
      }
    }

    if (projectedLedger === null) {
      reasons.add("NO_PROJECTION_BASELINE");
      unknown = true;
    }

    if (openGapCount > 0) {
      reasons.add("BACKFILL_IN_PROGRESS");
      degraded = true;
    }

    let sloStatus: IndexingLagSloStatus;
    if (breached) {
      sloStatus = "breached";
    } else if (stale) {
      sloStatus = "stale";
    } else if (unknown) {
      sloStatus = "unknown";
    } else if (degraded) {
      sloStatus = "degraded";
    } else {
      sloStatus = "healthy";
    }

    const capabilitiesForStream =
      this.streamCapabilities.get(streamKey) ?? DEFAULT_AFFECTED_CAPABILITIES;
    const affectedCapabilities =
      sloStatus === "healthy" ? [] : [...capabilitiesForStream];

    return {
      streamKey,
      network,
      liveLedger,
      liveLedgerObservedAt,
      projectedLedger,
      ledgerLag,
      oldestGap,
      backfillProgress,
      freshnessObjective: objective,
      sloStatus,
      reasonCodes: Array.from(reasons).sort(),
      affectedCapabilities,
    };
  }

  private evictOldestObservation(): void {
    let oldestKey: string | null = null;
    let oldestTs = Infinity;
    for (const [key, obs] of this.liveObservations.entries()) {
      if (obs.observedAtMs < oldestTs) {
        oldestTs = obs.observedAtMs;
        oldestKey = key;
      }
    }
    if (oldestKey !== null) {
      this.liveObservations.delete(oldestKey);
    }
  }

  private assertValidStreamKey(streamKey: string): void {
    if (typeof streamKey !== "string" || !STREAM_KEY_PATTERN.test(streamKey)) {
      throw new RangeError(
        "Invalid streamKey: expected '<network>:<contractId>' with bounded ASCII characters",
      );
    }
  }

  private registerMetrics(): void {
    if (!this.metrics) return;
    try {
      this.metrics.registerCounter({
        name: EVALUATIONS_COUNTER,
        help: "Count of contract event indexing lag SLO evaluations by bounded network and status.",
        labelNames: ["network", "slo_status"],
      });
    } catch {
      // Already registered in shared registry
    }
    try {
      this.metrics.registerHistogram({
        name: LAG_HISTOGRAM,
        help: "Observed contract event indexing ledger lag by bounded network.",
        labelNames: ["network"],
        buckets: LAG_BUCKETS,
      });
    } catch {
      // Already registered in shared registry
    }
  }

  private emitMetrics(snap: StreamIndexingLagSnapshot): void {
    if (!this.metrics) return;
    this.metrics.increment(EVALUATIONS_COUNTER, {
      network: snap.network,
      slo_status: snap.sloStatus,
    });
    if (snap.ledgerLag !== null) {
      this.metrics.observe(LAG_HISTOGRAM, snap.ledgerLag, {
        network: snap.network,
      });
    }
  }
}
