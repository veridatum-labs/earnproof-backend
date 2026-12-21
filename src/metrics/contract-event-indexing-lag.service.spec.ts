import { MetricsRegistry } from "../common/observability/metrics.registry";
import { Clock } from "../common/time/clock";
import { PrismaService } from "../database/prisma.service";
import {
  CONTRACT_INDEXING_LAG_SLO_VERSION,
  DEFAULT_AFFECTED_CAPABILITIES,
  MAX_RETURNED_INDEXING_STREAMS,
  MAX_TRACKED_INDEXING_STREAMS,
} from "../contracts/indexing-lag-slo.types";
import { ContractEventIndexingLagService } from "./contract-event-indexing-lag.service";

class FakeClock implements Clock {
  constructor(private currentMs: number) {}
  now(): number {
    return this.currentMs;
  }
  advance(ms: number): void {
    this.currentMs += ms;
  }
}

interface FakeCursor {
  streamKey: string;
  highestSeenLedger: number;
}

interface FakeGap {
  streamKey: string;
  fromLedger: number;
  toLedger: number;
  status: "DETECTED" | "BACKFILLING" | "RESOLVED" | "IRRECOVERABLE";
  attempts: number;
  detectedAt: Date;
}

function makeFakePrisma(
  cursors: FakeCursor[] = [],
  gaps: FakeGap[] = [],
  failWith?: Error,
): PrismaService {
  return {
    contractEventCursor: {
      findMany: jest.fn(async (args?: { where?: { streamKey?: string } }) => {
        if (failWith) throw failWith;
        const filter = args?.where?.streamKey;
        return filter
          ? cursors.filter((c) => c.streamKey === filter)
          : [...cursors];
      }),
    },
    contractEventGap: {
      findMany: jest.fn(async (args?: { where?: { streamKey?: string } }) => {
        if (failWith) throw failWith;
        const filter = args?.where?.streamKey;
        return filter ? gaps.filter((g) => g.streamKey === filter) : [...gaps];
      }),
    },
  } as unknown as PrismaService;
}

describe("ContractEventIndexingLagService", () => {
  const BASE_TIME = 1_700_000_000_000;
  const STREAM_TESTNET = "testnet:CONTRACT_ALPHA_001";
  const STREAM_MAINNET = "mainnet:CONTRACT_BETA_002";

  it("reports healthy status when within exact freshness boundaries and no open gaps", async () => {
    const clock = new FakeClock(BASE_TIME);
    const metrics = new MetricsRegistry();
    const prisma = makeFakePrisma([
      { streamKey: STREAM_TESTNET, highestSeenLedger: 1_000 },
    ]);
    const service = new ContractEventIndexingLagService(prisma, metrics, clock);

    service.recordLiveLedger(STREAM_TESTNET, 1_020, BASE_TIME);
    // Exact boundary: obsAgeMs === maxStaleMeasurementMs (60_000), ledgerLag === maxLedgerLag (20)
    clock.advance(60_000);

    const snap = await service.measure();

    expect(snap.schemaVersion).toBe(CONTRACT_INDEXING_LAG_SLO_VERSION);
    expect(snap.overallStatus).toBe("healthy");
    expect(snap.affectedCapabilities).toEqual([]);
    expect(snap.summary.healthyStreams).toBe(1);
    expect(snap.summary.maxLedgerLag).toBe(20);
    expect(snap.streams).toHaveLength(1);
    expect(snap.streams[0]).toMatchObject({
      streamKey: STREAM_TESTNET,
      network: "testnet",
      liveLedger: 1_020,
      projectedLedger: 1_000,
      ledgerLag: 20,
      oldestGap: null,
      sloStatus: "healthy",
      reasonCodes: [],
      affectedCapabilities: [],
    });
    expect(snap.streams[0].backfillProgress.backfillCompletionRatio).toBe(1);
  });

  it("breaches SLO at exact boundary + 1 for ledger lag", async () => {
    const clock = new FakeClock(BASE_TIME);
    const prisma = makeFakePrisma([
      { streamKey: STREAM_TESTNET, highestSeenLedger: 1_000 },
    ]);
    const service = new ContractEventIndexingLagService(
      prisma,
      undefined,
      clock,
    );

    service.recordLiveLedger(STREAM_TESTNET, 1_021, BASE_TIME);
    const snap = await service.measure();

    expect(snap.overallStatus).toBe("breached");
    expect(snap.streams[0].ledgerLag).toBe(21);
    expect(snap.streams[0].reasonCodes).toContain("LEDGER_LAG_EXCEEDED");
    expect(snap.affectedCapabilities).toEqual([...DEFAULT_AFFECTED_CAPABILITIES]);
  });

  it("cached success cannot hide lag when observation becomes stale or lag increases", async () => {
    const clock = new FakeClock(BASE_TIME);
    const cursors: FakeCursor[] = [
      { streamKey: STREAM_TESTNET, highestSeenLedger: 1_000 },
    ];
    const prisma = makeFakePrisma(cursors);
    const service = new ContractEventIndexingLagService(
      prisma,
      undefined,
      clock,
    );

    service.recordLiveLedger(STREAM_TESTNET, 1_005, BASE_TIME);
    const first = await service.measure();
    expect(first.overallStatus).toBe("healthy");

    // Advance past maxStaleMeasurementMs (60_001 ms) without new live observation
    clock.advance(60_001);
    const second = await service.measure();
    expect(second.overallStatus).toBe("stale");
    expect(second.streams[0].reasonCodes).toContain("LIVE_OBSERVATION_STALE");
    expect(second.affectedCapabilities.length).toBeGreaterThan(0);
  });

  it("bounds projectedLedger by oldest unresolved gap and tracks backfill progress", async () => {
    const clock = new FakeClock(BASE_TIME);
    const prisma = makeFakePrisma(
      [{ streamKey: STREAM_MAINNET, highestSeenLedger: 2_000 }],
      [
        {
          streamKey: STREAM_MAINNET,
          fromLedger: 1_900,
          toLedger: 1_910,
          status: "BACKFILLING",
          attempts: 1,
          detectedAt: new Date(BASE_TIME - 10_000),
        },
        {
          streamKey: STREAM_MAINNET,
          fromLedger: 1_800,
          toLedger: 1_810,
          status: "RESOLVED",
          attempts: 0,
          detectedAt: new Date(BASE_TIME - 30_000),
        },
      ],
    );
    const service = new ContractEventIndexingLagService(
      prisma,
      undefined,
      clock,
    );
    service.registerStreamCapabilities(STREAM_MAINNET, [
      "revocation_propagation",
      "proof_anchoring_verification",
    ]);
    service.recordLiveLedger(STREAM_MAINNET, 2_005, BASE_TIME);

    const snap = await service.measure();

    // projectedLedger is bounded by oldestGap.fromLedger - 1 = 1899
    expect(snap.streams[0].projectedLedger).toBe(1_899);
    expect(snap.streams[0].ledgerLag).toBe(106);
    expect(snap.streams[0].oldestGap).toMatchObject({
      fromLedger: 1_900,
      toLedger: 1_910,
      ledgerSpan: 11,
      status: "BACKFILLING",
      ageMs: 10_000,
      attempts: 1,
    });
    expect(snap.streams[0].backfillProgress).toEqual({
      openGapCount: 1,
      backfillingGapCount: 1,
      irrecoverableGapCount: 0,
      resolvedGapCount: 1,
      totalMissingLedgers: 11,
      backfillCompletionRatio: 0.5,
    });
    expect(snap.streams[0].sloStatus).toBe("breached");
    expect(snap.streams[0].affectedCapabilities).toEqual([
      "proof_anchoring_verification",
      "revocation_propagation",
    ]);
  });

  it("marks stream degraded when open gap is within lag and age boundaries", async () => {
    const clock = new FakeClock(BASE_TIME);
    const prisma = makeFakePrisma(
      [{ streamKey: STREAM_TESTNET, highestSeenLedger: 1_010 }],
      [
        {
          streamKey: STREAM_TESTNET,
          fromLedger: 1_000,
          toLedger: 1_005,
          status: "DETECTED",
          attempts: 0,
          detectedAt: new Date(BASE_TIME - 300_000), // exact maxGapAgeMs boundary
        },
      ],
    );
    const service = new ContractEventIndexingLagService(
      prisma,
      undefined,
      clock,
    );
    service.recordLiveLedger(STREAM_TESTNET, 1_015, BASE_TIME); // lag = 1015 - 999 = 16 <= 20

    const snap = await service.measure();
    expect(snap.streams[0].sloStatus).toBe("degraded");
    expect(snap.streams[0].reasonCodes).toEqual(["BACKFILL_IN_PROGRESS"]);
  });

  it("marks stream breached on irrecoverable gap or gap age > maxGapAgeMs", async () => {
    const clock = new FakeClock(BASE_TIME);
    const prisma = makeFakePrisma(
      [{ streamKey: STREAM_TESTNET, highestSeenLedger: 1_005 }],
      [
        {
          streamKey: STREAM_TESTNET,
          fromLedger: 1_000,
          toLedger: 1_001,
          status: "IRRECOVERABLE",
          attempts: 5,
          detectedAt: new Date(BASE_TIME - 300_001),
        },
      ],
    );
    const service = new ContractEventIndexingLagService(
      prisma,
      undefined,
      clock,
    );
    service.recordLiveLedger(STREAM_TESTNET, 1_005, BASE_TIME);

    const snap = await service.measure();
    expect(snap.streams[0].sloStatus).toBe("breached");
    expect(snap.streams[0].reasonCodes).toContain("IRRECOVERABLE_GAP_PRESENT");
    expect(snap.streams[0].reasonCodes).toContain("GAP_AGE_EXCEEDED");
    expect(snap.summary.totalIrrecoverableGaps).toBe(1);
  });

  it("is replay-safe and monotonic when older live ledgers arrive out of order", async () => {
    const clock = new FakeClock(BASE_TIME);
    const prisma = makeFakePrisma([
      { streamKey: STREAM_TESTNET, highestSeenLedger: 500 },
    ]);
    const service = new ContractEventIndexingLagService(
      prisma,
      undefined,
      clock,
    );

    service.recordLiveLedger(STREAM_TESTNET, 510, BASE_TIME + 1_000);
    // Replay older ledger and older timestamp
    service.recordLiveLedger(STREAM_TESTNET, 490, BASE_TIME);

    const snap = await service.measure();
    expect(snap.streams[0].liveLedger).toBe(510);
    expect(snap.streams[0].liveLedgerObservedAt).toBe(
      new Date(BASE_TIME + 1_000).toISOString(),
    );
  });

  it("bounds high-cardinality contract identifiers in memory, API output, and MetricsRegistry", async () => {
    const clock = new FakeClock(BASE_TIME);
    const metrics = new MetricsRegistry();
    const prisma = makeFakePrisma([]);
    const service = new ContractEventIndexingLagService(prisma, metrics, clock);

    const total = MAX_TRACKED_INDEXING_STREAMS + 10;
    for (let i = 0; i < total; i += 1) {
      service.recordLiveLedger(
        `testnet:CONTRACT_SYNTHETIC_${String(i).padStart(4, "0")}`,
        1_000 + i,
        BASE_TIME + i,
      );
    }

    const snap = await service.measure();
    expect(snap.summary.totalStreams).toBe(MAX_TRACKED_INDEXING_STREAMS);
    expect(snap.streams.length).toBe(MAX_RETURNED_INDEXING_STREAMS);
    expect(snap.summary.truncated).toBe(true);

    // Verify MetricsRegistry only contains bounded network/slo_status labels (no contract IDs)
    const counter = metrics
      .snapshot()
      .find((m) => m.name === "contract_event_indexing_lag_evaluations_total");
    expect(counter).toBeDefined();
    for (const series of counter!.series) {
      expect(Object.keys(series.labels).sort()).toEqual([
        "network",
        "slo_status",
      ]);
      expect(series.labels.network).toBe("testnet");
    }
  });

  it("rejects invalid streamKey and invalid freshness objectives deterministically", async () => {
    const prisma = makeFakePrisma([]);
    const service = new ContractEventIndexingLagService(prisma);

    expect(() => service.recordLiveLedger("invalid-no-colon", 10)).toThrow(
      RangeError,
    );
    expect(() => service.recordLiveLedger(STREAM_TESTNET, -1)).toThrow(
      RangeError,
    );
    expect(() => service.setFreshnessObjective({ maxLedgerLag: -5 })).toThrow(
      RangeError,
    );
    await expect(service.measure({ streamKey: "bad key!" })).rejects.toThrow(
      RangeError,
    );
  });

  it("propagates database errors rather than falling back to cached success", async () => {
    const prisma = makeFakePrisma([], [], new Error("db unavailable"));
    const service = new ContractEventIndexingLagService(prisma);

    await expect(service.measure()).rejects.toThrow("db unavailable");
  });
});
