import {
  BadRequestException,
  ConflictException,
  ForbiddenException,
  NotFoundException,
} from "@nestjs/common";
import { CircuitBreakerRegistry } from "../common/resilience/circuit-breaker.registry";
import { FederatedDependencyIncidentService } from "./federated-dependency-incident.service";
import {
  FEDERATED_INCIDENT_LIMITS,
  FEDERATED_INCIDENT_SCHEMA_VERSION,
} from "./federated-dependency-incident.types";
import {
  buildSyntheticIncidentSignal,
  SYNTHETIC_BASE_TIME_MS,
  SYNTHETIC_DOMAIN_SIGNALS,
  SYNTHETIC_GLOBAL_TENANT,
  SYNTHETIC_STALE_OFFSET_MS,
  SYNTHETIC_TENANT_A,
  SYNTHETIC_TENANT_B,
} from "./federated-dependency-incident.fixtures";

describe("FederatedDependencyIncidentService", () => {
  let service: FederatedDependencyIncidentService;
  let nowMs: number;

  beforeEach(() => {
    nowMs = SYNTHETIC_BASE_TIME_MS;
    service = new FederatedDependencyIncidentService();
    service.configureForTesting({ nowFn: () => nowMs });
  });

  describe("domain normalization and capability aggregation", () => {
    it("normalizes bounded incident state across all five dependency domains", () => {
      const contract = service.ingestSignal(
        SYNTHETIC_DOMAIN_SIGNALS.contractOutage,
      );
      const stellar = service.ingestSignal(
        SYNTHETIC_DOMAIN_SIGNALS.stellarDegraded,
      );
      const notification = service.ingestSignal(
        SYNTHETIC_DOMAIN_SIGNALS.notificationBacklog,
      );
      const storage = service.ingestSignal(
        SYNTHETIC_DOMAIN_SIGNALS.storageOutage,
      );
      const identity = service.ingestSignal(
        SYNTHETIC_DOMAIN_SIGNALS.identityDegraded,
      );

      expect(contract.schemaVersion).toBe(FEDERATED_INCIDENT_SCHEMA_VERSION);
      expect(contract.status).toBe("OUTAGE");
      expect(stellar.status).toBe("DEGRADED");
      expect(notification.status).toBe("DEGRADED");
      expect(storage.status).toBe("OUTAGE");
      expect(identity.status).toBe("DEGRADED");

      const listed = service.listIncidents({
        tenantId: SYNTHETIC_TENANT_A,
        actorRole: "ORG_ADMIN",
      });
      expect(listed.count).toBe(5);

      const summary = service.getCapabilitySummary({
        tenantId: SYNTHETIC_TENANT_A,
        actorRole: "ORG_ADMIN",
      });
      const attestation = summary.capabilities.find(
        (c) => c.capability === "attestation_anchoring",
      );
      // Both contract (OUTAGE) and stellar (DEGRADED) affect attestation_anchoring -> worst-case OUTAGE
      expect(attestation?.status).toBe("OUTAGE");
      expect(attestation?.affectedDependencies).toHaveLength(2);
    });

    it("falls back to domain default capabilities when affectedCapabilities is omitted", () => {
      const record = service.ingestSignal(
        buildSyntheticIncidentSignal({
          domain: "identity",
          dependencyId: "oidc-fallback",
          affectedCapabilities: undefined,
        }),
      );
      expect(record.affectedCapabilities).toEqual([
        "identity_verification",
        "session_authentication",
      ]);
    });
  });

  describe("untrusted detail redaction", () => {
    it("redacts raw upstream details and unknown reason codes without leaking secrets", () => {
      const record = service.ingestSignal(
        SYNTHETIC_DOMAIN_SIGNALS.untrustedDetailSignal,
      );

      expect(record.redacted).toBe(true);
      expect(record.reasonCode).toBe("UNTRUSTED_DETAIL_REDACTED");
      const serialized = JSON.stringify(record);
      expect(serialized).not.toContain("supersecret");
      expect(serialized).not.toContain("postgresql://");
      expect(serialized).not.toContain("eyJhbGciOiJIUzI1NiJ9");
      expect(serialized).not.toContain("RAW_UNTRUSTED_SQL_ERROR");
      expect(record.sanitizedSummary).toBe(
        "storage:archive-object-store status=OUTAGE reason=UNTRUSTED_DETAIL_REDACTED",
      );
    });
  });

  describe("stale-state exact boundary and persistence", () => {
    it("remains active at staleAfterMs - 1 and becomes STALE at exact staleAfterMs", () => {
      service.ingestSignal(
        buildSyntheticIncidentSignal({
          eventId: "evt-stale-1",
          reportedStatus: "DEGRADED",
          observedAt: nowMs,
          sequenceNumber: 1,
        }),
      );

      // Exact boundary - 1ms: still DEGRADED, not stale
      nowMs = SYNTHETIC_BASE_TIME_MS + SYNTHETIC_STALE_OFFSET_MS - 1;
      const beforeBoundary = service.getIncident({
        tenantId: SYNTHETIC_TENANT_A,
        domain: "stellar",
        dependencyId: "horizon-primary",
        actorRole: "ORG_ADMIN",
      });
      expect(beforeBoundary.status).toBe("DEGRADED");
      expect(beforeBoundary.isStale).toBe(false);

      // Exact boundary: becomes STALE
      nowMs = SYNTHETIC_BASE_TIME_MS + SYNTHETIC_STALE_OFFSET_MS;
      const atBoundary = service.getIncident({
        tenantId: SYNTHETIC_TENANT_A,
        domain: "stellar",
        dependencyId: "horizon-primary",
        actorRole: "ORG_ADMIN",
      });
      expect(atBoundary.status).toBe("STALE");
      expect(atBoundary.isStale).toBe(true);
      expect(atBoundary.reasonCode).toBe("STALE_SIGNAL_EXPIRED");
    });

    it("keeps stale incidents STALE until sustained recovery evidence is met", () => {
      service.ingestSignal(
        buildSyntheticIncidentSignal({
          eventId: "evt-stale-rec-1",
          reportedStatus: "OUTAGE",
          observedAt: nowMs,
          sequenceNumber: 1,
        }),
      );

      // Advance past stale threshold
      nowMs += SYNTHETIC_STALE_OFFSET_MS + 10_000;

      // 1st healthy observation: still STALE (1/3)
      const h1 = service.ingestSignal(
        buildSyntheticIncidentSignal({
          eventId: "evt-stale-rec-2",
          reportedStatus: "HEALTHY",
          reasonCode: "DEPENDENCY_HEALTHY",
          observedAt: nowMs,
          sequenceNumber: 2,
        }),
      );
      expect(h1.status).toBe("STALE");
      expect(h1.isStale).toBe(true);
      expect(h1.consecutiveHealthyCount).toBe(1);
      expect(h1.reasonCode).toBe("RECOVERY_EVIDENCE_PENDING");

      // 2nd healthy observation: still STALE (2/3)
      nowMs += 15_000;
      const h2 = service.ingestSignal(
        buildSyntheticIncidentSignal({
          eventId: "evt-stale-rec-3",
          reportedStatus: "HEALTHY",
          reasonCode: "DEPENDENCY_HEALTHY",
          observedAt: nowMs,
          sequenceNumber: 3,
        }),
      );
      expect(h2.status).toBe("STALE");
      expect(h2.isStale).toBe(true);
      expect(h2.consecutiveHealthyCount).toBe(2);

      // 3rd consecutive healthy observation: transitions to HEALTHY
      nowMs += 15_000;
      const h3 = service.ingestSignal(
        buildSyntheticIncidentSignal({
          eventId: "evt-stale-rec-4",
          reportedStatus: "HEALTHY",
          reasonCode: "DEPENDENCY_HEALTHY",
          observedAt: nowMs,
          sequenceNumber: 4,
        }),
      );
      expect(h3.status).toBe("HEALTHY");
      expect(h3.isStale).toBe(false);
      expect(h3.reasonCode).toBe("SUSTAINED_RECOVERY_CONFIRMED");
      expect(h3.recoveredAt).not.toBeNull();
    });
  });

  describe("sustained recovery and regression on failure", () => {
    it("resets recovery evidence if a failure occurs during RECOVERING", () => {
      service.ingestSignal(
        buildSyntheticIncidentSignal({
          eventId: "evt-rec-1",
          reportedStatus: "DEGRADED",
          observedAt: nowMs,
          sequenceNumber: 1,
        }),
      );

      nowMs += 10_000;
      const recovering = service.ingestSignal(
        buildSyntheticIncidentSignal({
          eventId: "evt-rec-2",
          reportedStatus: "HEALTHY",
          observedAt: nowMs,
          sequenceNumber: 2,
        }),
      );
      expect(recovering.status).toBe("RECOVERING");
      expect(recovering.consecutiveHealthyCount).toBe(1);

      // Regression back to OUTAGE resets consecutiveHealthyCount
      nowMs += 10_000;
      const regressed = service.ingestSignal(
        buildSyntheticIncidentSignal({
          eventId: "evt-rec-3",
          reportedStatus: "OUTAGE",
          reasonCode: "STELLAR_RPC_UNREACHABLE",
          observedAt: nowMs,
          sequenceNumber: 3,
        }),
      );
      expect(regressed.status).toBe("OUTAGE");
      expect(regressed.consecutiveHealthyCount).toBe(0);
    });

    it("resets recovery window when healthy signals are spaced beyond recoveryWindowMs", () => {
      service.configureForTesting({
        policy: { recoveryThreshold: 2, recoveryWindowMs: 60_000 },
      });

      service.ingestSignal(
        buildSyntheticIncidentSignal({
          eventId: "evt-win-1",
          reportedStatus: "DEGRADED",
          observedAt: nowMs,
          sequenceNumber: 1,
        }),
      );

      nowMs += 10_000;
      const h1 = service.ingestSignal(
        buildSyntheticIncidentSignal({
          eventId: "evt-win-2",
          reportedStatus: "HEALTHY",
          observedAt: nowMs,
          sequenceNumber: 2,
        }),
      );
      expect(h1.consecutiveHealthyCount).toBe(1);

      // Advance past recoveryWindowMs (60_001ms later) -> window resets to 1
      nowMs += 60_001;
      const h2 = service.ingestSignal(
        buildSyntheticIncidentSignal({
          eventId: "evt-win-3",
          reportedStatus: "HEALTHY",
          observedAt: nowMs,
          sequenceNumber: 3,
        }),
      );
      expect(h2.status).toBe("RECOVERING");
      expect(h2.consecutiveHealthyCount).toBe(1);
    });
  });

  describe("replay, out-of-order, and optimistic concurrency", () => {
    it("rejects duplicate eventId, non-monotonic sequenceNumber, regressing observedAt, and stale version", () => {
      const first = service.ingestSignal(
        buildSyntheticIncidentSignal({
          eventId: "evt-seq-1",
          observedAt: nowMs,
          sequenceNumber: 5,
          expectedVersion: 0,
        }),
      );
      expect(first.version).toBe(1);

      // Duplicate eventId
      expect(() =>
        service.ingestSignal(
          buildSyntheticIncidentSignal({
            eventId: "evt-seq-1",
            observedAt: nowMs + 1000,
            sequenceNumber: 6,
          }),
        ),
      ).toThrow(ConflictException);

      // Equal or lower sequenceNumber
      expect(() =>
        service.ingestSignal(
          buildSyntheticIncidentSignal({
            eventId: "evt-seq-2",
            observedAt: nowMs + 1000,
            sequenceNumber: 5,
          }),
        ),
      ).toThrow(ConflictException);

      // Regressing observedAt
      expect(() =>
        service.ingestSignal(
          buildSyntheticIncidentSignal({
            eventId: "evt-seq-3",
            observedAt: nowMs - 1,
            sequenceNumber: 6,
          }),
        ),
      ).toThrow(ConflictException);

      // Stale expectedVersion
      expect(() =>
        service.ingestSignal(
          buildSyntheticIncidentSignal({
            eventId: "evt-seq-4",
            observedAt: nowMs + 1000,
            sequenceNumber: 6,
            expectedVersion: 99,
          }),
        ),
      ).toThrow(ConflictException);
    });
  });

  describe("authorization and tenant isolation", () => {
    it("enforces role authorization and isolates tenants while exposing global incidents", () => {
      expect(() =>
        service.ingestSignal(
          buildSyntheticIncidentSignal({ actorRole: "MEMBER" }),
        ),
      ).toThrow(ForbiddenException);

      expect(() =>
        service.ingestSignal(
          buildSyntheticIncidentSignal({
            tenantId: SYNTHETIC_GLOBAL_TENANT,
            actorRole: "ORG_ADMIN",
          }),
        ),
      ).toThrow(ForbiddenException);

      service.ingestSignal(
        buildSyntheticIncidentSignal({
          eventId: "evt-tenant-a",
          tenantId: SYNTHETIC_TENANT_A,
          dependencyId: "tenant-a-webhook",
          domain: "notification",
        }),
      );
      service.ingestSignal(
        buildSyntheticIncidentSignal({
          eventId: "evt-global-1",
          tenantId: SYNTHETIC_GLOBAL_TENANT,
          dependencyId: "horizon-global",
          domain: "stellar",
          actorRole: "INCIDENT_FEDERATOR",
        }),
      );

      // Tenant B sees global incident, never Tenant A's incident
      const tenantBList = service.listIncidents({
        tenantId: SYNTHETIC_TENANT_B,
        actorRole: "ORG_ADMIN",
      });
      expect(tenantBList.count).toBe(1);
      expect(tenantBList.incidents[0].dependencyId).toBe("horizon-global");

      expect(() =>
        service.getIncident({
          tenantId: SYNTHETIC_TENANT_B,
          domain: "notification",
          dependencyId: "tenant-a-webhook",
          actorRole: "ORG_ADMIN",
        }),
      ).toThrow(NotFoundException);

      expect(() =>
        service.listIncidents({
          tenantId: SYNTHETIC_TENANT_B,
          actorRole: "GUEST",
        }),
      ).toThrow(ForbiddenException);
    });
  });

  describe("validation and operational bounds", () => {
    it("rejects invalid domain, capability, and sequence numbers", () => {
      expect(() =>
        service.ingestSignal(
          buildSyntheticIncidentSignal({
            domain: "unknown_domain" as any,
          }),
        ),
      ).toThrow(BadRequestException);

      expect(() =>
        service.ingestSignal(
          buildSyntheticIncidentSignal({
            affectedCapabilities: ["invalid_cap" as any],
          }),
        ),
      ).toThrow(BadRequestException);

      expect(() =>
        service.ingestSignal(
          buildSyntheticIncidentSignal({ sequenceNumber: 0 }),
        ),
      ).toThrow(BadRequestException);
    });

    it("caps timeline length at MAX_TIMELINE_ENTRIES", () => {
      let last;
      for (let i = 1; i <= FEDERATED_INCIDENT_LIMITS.MAX_TIMELINE_ENTRIES + 10; i++) {
        nowMs += 1_000;
        last = service.ingestSignal(
          buildSyntheticIncidentSignal({
            eventId: `evt-bound-${i}`,
            reportedStatus: i % 2 === 0 ? "DEGRADED" : "OUTAGE",
            observedAt: nowMs,
            sequenceNumber: i,
          }),
        );
      }
      expect(last?.timeline.length).toBe(
        FEDERATED_INCIDENT_LIMITS.MAX_TIMELINE_ENTRIES,
      );
    });
  });

  describe("CircuitBreakerRegistry federation bridge", () => {
    it("normalizes open circuit breakers into global OUTAGE incidents", async () => {
      const registry = new CircuitBreakerRegistry();
      const breaker = registry.getOrCreate({
        name: "stellar-horizon",
        failureThreshold: 1,
        cooldownMs: 30_000,
      });

      await expect(
        breaker.execute(
          async () => {
            throw new Error("simulated timeout");
          },
          () => "trip",
        ),
      ).rejects.toThrow("simulated timeout");

      const bridgedService = new FederatedDependencyIncidentService(registry);
      bridgedService.configureForTesting({ nowFn: () => nowMs });

      const synced = bridgedService.syncFromCircuitBreakers({
        actorRole: "INCIDENT_FEDERATOR",
        actorId: "resilience-bridge",
        domainResolver: (name) =>
          name.startsWith("stellar-") ? "stellar" : null,
        sequenceNumber: 1,
      });

      expect(synced).toHaveLength(1);
      expect(synced[0].status).toBe("OUTAGE");
      expect(synced[0].reasonCode).toBe("CIRCUIT_BREAKER_OPEN");
      expect(synced[0].tenantId).toBe("global");
    });
  });
});
