import {
  BadRequestException,
  ConflictException,
  ForbiddenException,
  Injectable,
  NotFoundException,
  Optional,
} from "@nestjs/common";
import { CircuitBreakerRegistry } from "../common/resilience/circuit-breaker.registry";
import {
  AFFECTED_CAPABILITIES,
  AffectedCapability,
  CapabilityIncidentSummary,
  DEFAULT_DOMAIN_CAPABILITIES,
  DEPENDENCY_DOMAINS,
  DependencyDomain,
  FEDERATED_INCIDENT_LIMITS,
  FEDERATED_INCIDENT_SCHEMA_VERSION,
  FEDERATED_REASON_CODES,
  FederatedCapabilitiesStatusResponse,
  FederatedDependencyIncident,
  FederatedIncidentListResponse,
  FederatedIncidentPolicy,
  FederatedIncidentStatus,
  FederatedReasonCode,
  FederatedTransitionRecord,
  IngestDependencyIncidentInput,
} from "./federated-dependency-incident.types";

const WRITE_ROLES = new Set([
  "INCIDENT_FEDERATOR",
  "SECURITY_OFFICER",
  "ADMIN",
  "ORG_ADMIN",
]);

const GLOBAL_WRITE_ROLES = new Set([
  "INCIDENT_FEDERATOR",
  "SECURITY_OFFICER",
  "ADMIN",
]);

const READ_ROLES = new Set([
  "INCIDENT_FEDERATOR",
  "SECURITY_OFFICER",
  "ADMIN",
  "ORG_ADMIN",
  "AUDITOR",
  "OPERATOR",
]);

const DOMAIN_SET = new Set<string>(DEPENDENCY_DOMAINS);
const CAPABILITY_SET = new Set<string>(AFFECTED_CAPABILITIES);
const REASON_CODE_SET = new Set<string>(FEDERATED_REASON_CODES);
const SAFE_ID_PATTERN = /^[a-zA-Z0-9._-]{1,64}$/;
const SAFE_EVENT_ID_PATTERN = /^[a-zA-Z0-9._:-]{1,128}$/;

const STATUS_SEVERITY_RANK: Record<FederatedIncidentStatus, number> = {
  HEALTHY: 0,
  RECOVERING: 1,
  DEGRADED: 2,
  STALE: 3,
  OUTAGE: 4,
};

interface InternalIncidentState {
  id: string;
  tenantId: string;
  domain: DependencyDomain;
  dependencyId: string;
  status: FederatedIncidentStatus;
  reasonCode: FederatedReasonCode;
  affectedCapabilities: AffectedCapability[];
  redacted: boolean;
  sanitizedSummary: string;
  consecutiveHealthyCount: number;
  recoveryWindowStartMs: number | null;
  lastSequenceNumber: number;
  lastObservedAtMs: number;
  openedAtMs: number | null;
  recoveredAtMs: number | null;
  version: number;
  updatedAtMs: number;
  timeline: FederatedTransitionRecord[];
  seenEventIds: string[];
  seenEventIdSet: Set<string>;
}

/**
 * Normalizes and federates bounded dependency incident status across contract,
 * Stellar, notification, storage, and identity dependencies.
 *
 * Guarantees:
 * - Untrusted detail is stripped/redacted before storage or emission.
 * - Stale incidents remain stale until sustained recovery evidence is observed.
 * - Recovery requires consecutive healthy observations within a bounded window.
 * - Replay, out-of-order signals, and stale version writes are deterministically rejected.
 * - Strict tenant isolation and role-based authorization on all operations.
 */
@Injectable()
export class FederatedDependencyIncidentService {
  private readonly store = new Map<string, InternalIncidentState>();
  private readonly policy: FederatedIncidentPolicy;
  private nowFn: () => number;

  constructor(
    @Optional()
    private readonly circuitBreakerRegistry?: CircuitBreakerRegistry,
  ) {
    this.policy = {
      staleAfterMs: FEDERATED_INCIDENT_LIMITS.DEFAULT_STALE_AFTER_MS,
      recoveryThreshold: FEDERATED_INCIDENT_LIMITS.DEFAULT_RECOVERY_THRESHOLD,
      recoveryWindowMs: FEDERATED_INCIDENT_LIMITS.DEFAULT_RECOVERY_WINDOW_MS,
    };
    this.nowFn = () => Date.now();
  }

  /**
   * Configure deterministic clock and policy overrides (primarily for testing
   * and controlled operational drills).
   */
  configureForTesting(options: {
    nowFn?: () => number;
    policy?: Partial<FederatedIncidentPolicy>;
  }): void {
    if (options.nowFn) {
      this.nowFn = options.nowFn;
    }
    if (options.policy) {
      if (
        options.policy.staleAfterMs !== undefined &&
        options.policy.staleAfterMs <= 0
      ) {
        throw new BadRequestException("staleAfterMs must be positive");
      }
      if (
        options.policy.recoveryThreshold !== undefined &&
        options.policy.recoveryThreshold < 1
      ) {
        throw new BadRequestException("recoveryThreshold must be at least 1");
      }
      if (
        options.policy.recoveryWindowMs !== undefined &&
        options.policy.recoveryWindowMs <= 0
      ) {
        throw new BadRequestException("recoveryWindowMs must be positive");
      }
      Object.assign(this.policy, options.policy);
    }
  }

  /**
   * Ingest a dependency incident signal, normalizing status, redacting untrusted
   * details, enforcing replay/sequence/concurrency guards, and applying
   * stale-state and sustained-recovery rules.
   */
  ingestSignal(
    input: IngestDependencyIncidentInput,
  ): FederatedDependencyIncident {
    this.assertWriteAuthorized(input.actorRole, input.tenantId);
    this.validateIngestInput(input);

    const nowMs = this.nowFn();
    const observedAtMs = this.parseTimestamp(input.observedAt);
    const key = this.makeKey(input.tenantId, input.domain, input.dependencyId);
    const existing = this.store.get(key);

    if (existing) {
      if (
        input.expectedVersion !== undefined &&
        existing.version !== input.expectedVersion
      ) {
        throw new ConflictException(
          `Stale incident version: expected ${input.expectedVersion}, actual ${existing.version}`,
        );
      }

      if (existing.seenEventIdSet.has(input.eventId)) {
        throw new ConflictException(
          `Duplicate incident eventId: ${input.eventId}`,
        );
      }

      if (input.sequenceNumber <= existing.lastSequenceNumber) {
        throw new ConflictException(
          `Out-of-order or replayed sequenceNumber: received ${input.sequenceNumber}, last ${existing.lastSequenceNumber}`,
        );
      }

      if (observedAtMs < existing.lastObservedAtMs) {
        throw new ConflictException(
          `Out-of-order observedAt timestamp: received ${new Date(observedAtMs).toISOString()}, last ${new Date(existing.lastObservedAtMs).toISOString()}`,
        );
      }
    } else if (
      input.expectedVersion !== undefined &&
      input.expectedVersion !== 0
    ) {
      throw new ConflictException(
        `Stale incident version: expected ${input.expectedVersion}, actual 0`,
      );
    }

    const { reasonCode, redacted } = this.normalizeReasonAndRedaction(
      input.reportedStatus,
      input.reasonCode,
      input.rawDetail,
    );

    const affectedCapabilities = this.normalizeCapabilities(
      input.domain,
      input.affectedCapabilities,
    );

    const previousEvaluatedStatus: FederatedIncidentStatus = existing
      ? this.evaluateEffectiveStatus(existing, nowMs)
      : "HEALTHY";

    const transition = this.computeNextState({
      existing,
      previousEvaluatedStatus,
      reportedStatus: input.reportedStatus,
      normalizedReason: reasonCode,
      observedAtMs,
    });

    const sanitizedSummary = this.buildSanitizedSummary(
      input.domain,
      input.dependencyId,
      transition.nextStatus,
      transition.nextReason,
    );

    const transitionRecord: FederatedTransitionRecord = {
      eventId: input.eventId,
      sequenceNumber: input.sequenceNumber,
      previousStatus: previousEvaluatedStatus,
      nextStatus: transition.nextStatus,
      reasonCode: transition.nextReason,
      redacted,
      observedAt: new Date(observedAtMs).toISOString(),
      recordedAt: new Date(nowMs).toISOString(),
      consecutiveHealthyCount: transition.consecutiveHealthyCount,
    };

    const nextTimeline = existing
      ? [...existing.timeline, transitionRecord].slice(
          -FEDERATED_INCIDENT_LIMITS.MAX_TIMELINE_ENTRIES,
        )
      : [transitionRecord];

    const seenEventIds = existing ? [...existing.seenEventIds] : [];
    const seenEventIdSet = existing
      ? new Set(existing.seenEventIdSet)
      : new Set<string>();
    seenEventIds.push(input.eventId);
    seenEventIdSet.add(input.eventId);
    while (seenEventIds.length > FEDERATED_INCIDENT_LIMITS.MAX_REPLAY_IDS) {
      const evicted = seenEventIds.shift();
      if (evicted !== undefined) {
        seenEventIdSet.delete(evicted);
      }
    }

    const nextState: InternalIncidentState = {
      id: existing?.id ?? key,
      tenantId: input.tenantId,
      domain: input.domain,
      dependencyId: input.dependencyId,
      status: transition.nextStatus,
      reasonCode: transition.nextReason,
      affectedCapabilities,
      redacted,
      sanitizedSummary,
      consecutiveHealthyCount: transition.consecutiveHealthyCount,
      recoveryWindowStartMs: transition.recoveryWindowStartMs,
      lastSequenceNumber: input.sequenceNumber,
      lastObservedAtMs: observedAtMs,
      openedAtMs: transition.openedAtMs,
      recoveredAtMs: transition.recoveredAtMs,
      version: existing ? existing.version + 1 : 1,
      updatedAtMs: nowMs,
      timeline: nextTimeline,
      seenEventIds,
      seenEventIdSet,
    };

    this.store.set(key, nextState);
    return this.toPublicRecord(nextState, nowMs);
  }

  /**
   * List normalized incidents visible to a tenant (tenant-owned + global
   * platform dependencies). Cross-tenant incidents are never returned.
   */
  listIncidents(params: {
    tenantId: string;
    actorRole: string;
    domain?: DependencyDomain;
    capability?: AffectedCapability;
  }): FederatedIncidentListResponse {
    this.assertReadAuthorized(params.actorRole);
    this.assertValidTenantId(params.tenantId);

    const nowMs = this.nowFn();
    const incidents: FederatedDependencyIncident[] = [];

    for (const state of this.store.values()) {
      if (state.tenantId !== params.tenantId && state.tenantId !== "global") {
        continue;
      }
      if (params.domain && state.domain !== params.domain) {
        continue;
      }
      if (
        params.capability &&
        !state.affectedCapabilities.includes(params.capability)
      ) {
        continue;
      }
      incidents.push(this.toPublicRecord(state, nowMs));
    }

    incidents.sort((a, b) => {
      const sevDiff =
        STATUS_SEVERITY_RANK[b.status] - STATUS_SEVERITY_RANK[a.status];
      if (sevDiff !== 0) return sevDiff;
      return a.id.localeCompare(b.id);
    });

    return {
      schemaVersion: FEDERATED_INCIDENT_SCHEMA_VERSION,
      tenantId: params.tenantId,
      evaluatedAt: new Date(nowMs).toISOString(),
      count: incidents.length,
      incidents,
    };
  }

  /**
   * Retrieve a single tenant-scoped or global dependency incident.
   */
  getIncident(params: {
    tenantId: string;
    domain: DependencyDomain;
    dependencyId: string;
    actorRole: string;
  }): FederatedDependencyIncident {
    this.assertReadAuthorized(params.actorRole);
    this.assertValidTenantId(params.tenantId);

    const nowMs = this.nowFn();
    const tenantKey = this.makeKey(
      params.tenantId,
      params.domain,
      params.dependencyId,
    );
    const globalKey = this.makeKey(
      "global",
      params.domain,
      params.dependencyId,
    );

    const found = this.store.get(tenantKey) ?? this.store.get(globalKey);
    if (!found) {
      throw new NotFoundException(
        `Federated incident not found for ${params.domain}:${params.dependencyId}`,
      );
    }

    return this.toPublicRecord(found, nowMs);
  }

  /**
   * Aggregate normalized dependency incidents by affected capability, computing
   * the worst-case operational status per capability.
   */
  getCapabilitySummary(params: {
    tenantId: string;
    actorRole: string;
  }): FederatedCapabilitiesStatusResponse {
    const listed = this.listIncidents({
      tenantId: params.tenantId,
      actorRole: params.actorRole,
    });

    const capabilities: CapabilityIncidentSummary[] = AFFECTED_CAPABILITIES.map(
      (capability) => {
        const matching = listed.incidents.filter((inc) =>
          inc.affectedCapabilities.includes(capability),
        );

        let worstStatus: FederatedIncidentStatus = "HEALTHY";
        for (const inc of matching) {
          if (STATUS_SEVERITY_RANK[inc.status] > STATUS_SEVERITY_RANK[worstStatus]) {
            worstStatus = inc.status;
          }
        }

        return {
          schemaVersion: FEDERATED_INCIDENT_SCHEMA_VERSION,
          capability,
          status: worstStatus,
          affectedDependencies: matching.map((inc) => ({
            domain: inc.domain,
            dependencyId: inc.dependencyId,
            status: inc.status,
            reasonCode: inc.reasonCode,
            isStale: inc.isStale,
          })),
        };
      },
    );

    return {
      schemaVersion: FEDERATED_INCIDENT_SCHEMA_VERSION,
      tenantId: params.tenantId,
      evaluatedAt: listed.evaluatedAt,
      capabilities,
    };
  }

  /**
   * Project current in-process circuit breaker states from CircuitBreakerRegistry
   * into normalized global incident signals (opt-in bridge to src/common/resilience).
   */
  syncFromCircuitBreakers(params: {
    actorRole: string;
    actorId: string;
    domainResolver: (circuitName: string) => DependencyDomain | null;
    sequenceNumber: number;
  }): FederatedDependencyIncident[] {
    this.assertWriteAuthorized(params.actorRole, "global");
    if (!this.circuitBreakerRegistry) {
      return [];
    }

    const nowMs = this.nowFn();
    const snapshots = this.circuitBreakerRegistry.snapshotAll();
    const results: FederatedDependencyIncident[] = [];

    for (const snap of snapshots) {
      const domain = params.domainResolver(snap.name);
      if (!domain) continue;

      const reportedStatus: "HEALTHY" | "DEGRADED" | "OUTAGE" =
        snap.state === "open"
          ? "OUTAGE"
          : snap.state === "half_open"
            ? "DEGRADED"
            : "HEALTHY";

      const reasonCode: FederatedReasonCode =
        snap.state === "open"
          ? "CIRCUIT_BREAKER_OPEN"
          : snap.state === "half_open"
            ? "CIRCUIT_BREAKER_HALF_OPEN"
            : "DEPENDENCY_HEALTHY";

      const record = this.ingestSignal({
        eventId: `cb:${snap.name}:${params.sequenceNumber}`,
        tenantId: "global",
        domain,
        dependencyId: snap.name,
        reportedStatus,
        reasonCode,
        observedAt: nowMs,
        sequenceNumber: params.sequenceNumber,
        actorRole: params.actorRole,
        actorId: params.actorId,
      });
      results.push(record);
    }

    return results;
  }

  // ─── Private helpers ────────────────────────────────────────────────────────

  private computeNextState(params: {
    existing: InternalIncidentState | undefined;
    previousEvaluatedStatus: FederatedIncidentStatus;
    reportedStatus: "HEALTHY" | "DEGRADED" | "OUTAGE";
    normalizedReason: FederatedReasonCode;
    observedAtMs: number;
  }): {
    nextStatus: FederatedIncidentStatus;
    nextReason: FederatedReasonCode;
    consecutiveHealthyCount: number;
    recoveryWindowStartMs: number | null;
    openedAtMs: number | null;
    recoveredAtMs: number | null;
  } {
    const {
      existing,
      previousEvaluatedStatus,
      reportedStatus,
      normalizedReason,
      observedAtMs,
    } = params;

    // Failure signal (DEGRADED or OUTAGE) immediately opens or updates incident
    // and resets any in-progress recovery evidence.
    if (reportedStatus === "DEGRADED" || reportedStatus === "OUTAGE") {
      return {
        nextStatus: reportedStatus,
        nextReason: normalizedReason,
        consecutiveHealthyCount: 0,
        recoveryWindowStartMs: null,
        openedAtMs:
          existing?.openedAtMs ??
          (previousEvaluatedStatus === "HEALTHY" ? observedAtMs : observedAtMs),
        recoveredAtMs: null,
      };
    }

    // HEALTHY signal when already HEALTHY
    if (!existing || previousEvaluatedStatus === "HEALTHY") {
      return {
        nextStatus: "HEALTHY",
        nextReason: "DEPENDENCY_HEALTHY",
        consecutiveHealthyCount: 0,
        recoveryWindowStartMs: null,
        openedAtMs: null,
        recoveredAtMs: existing?.recoveredAtMs ?? null,
      };
    }

    // HEALTHY signal while DEGRADED, OUTAGE, RECOVERING, or STALE:
    // Require sustained recovery evidence within recoveryWindowMs.
    let recoveryWindowStartMs = existing.recoveryWindowStartMs ?? observedAtMs;
    let consecutiveHealthyCount = existing.consecutiveHealthyCount;

    if (
      existing.recoveryWindowStartMs !== null &&
      observedAtMs - existing.recoveryWindowStartMs >
        this.policy.recoveryWindowMs
    ) {
      // Recovery window expired; restart evidence accumulation.
      recoveryWindowStartMs = observedAtMs;
      consecutiveHealthyCount = 1;
    } else {
      consecutiveHealthyCount += 1;
    }

    if (consecutiveHealthyCount >= this.policy.recoveryThreshold) {
      return {
        nextStatus: "HEALTHY",
        nextReason: "SUSTAINED_RECOVERY_CONFIRMED",
        consecutiveHealthyCount,
        recoveryWindowStartMs: null,
        openedAtMs: existing.openedAtMs,
        recoveredAtMs: observedAtMs,
      };
    }

    // Stale incidents remain STALE until sustained recovery is confirmed.
    const nextStatus: FederatedIncidentStatus =
      previousEvaluatedStatus === "STALE" ? "STALE" : "RECOVERING";

    return {
      nextStatus,
      nextReason: "RECOVERY_EVIDENCE_PENDING",
      consecutiveHealthyCount,
      recoveryWindowStartMs,
      openedAtMs: existing.openedAtMs,
      recoveredAtMs: null,
    };
  }

  private evaluateEffectiveStatus(
    state: InternalIncidentState,
    nowMs: number,
  ): FederatedIncidentStatus {
    if (state.status === "HEALTHY") {
      return "HEALTHY";
    }
    if (state.status === "STALE") {
      return "STALE";
    }
    const ageMs = Math.max(0, nowMs - state.lastObservedAtMs);
    if (ageMs >= this.policy.staleAfterMs) {
      return "STALE";
    }
    return state.status;
  }

  private toPublicRecord(
    state: InternalIncidentState,
    nowMs: number,
  ): FederatedDependencyIncident {
    const observationAgeMs = Math.max(0, nowMs - state.lastObservedAtMs);
    const effectiveStatus = this.evaluateEffectiveStatus(state, nowMs);
    const isStale = effectiveStatus === "STALE";
    const effectiveReason: FederatedReasonCode =
      isStale && state.status !== "STALE"
        ? "STALE_SIGNAL_EXPIRED"
        : state.reasonCode;

    return {
      schemaVersion: FEDERATED_INCIDENT_SCHEMA_VERSION,
      id: state.id,
      tenantId: state.tenantId,
      domain: state.domain,
      dependencyId: state.dependencyId,
      status: effectiveStatus,
      reasonCode: effectiveReason,
      affectedCapabilities: [...state.affectedCapabilities],
      redacted: state.redacted,
      sanitizedSummary: this.buildSanitizedSummary(
        state.domain,
        state.dependencyId,
        effectiveStatus,
        effectiveReason,
      ),
      consecutiveHealthyCount: state.consecutiveHealthyCount,
      recoveryThreshold: this.policy.recoveryThreshold,
      isStale,
      observationAgeMs,
      lastSequenceNumber: state.lastSequenceNumber,
      lastObservedAt: new Date(state.lastObservedAtMs).toISOString(),
      openedAt:
        state.openedAtMs !== null
          ? new Date(state.openedAtMs).toISOString()
          : null,
      recoveredAt:
        state.recoveredAtMs !== null
          ? new Date(state.recoveredAtMs).toISOString()
          : null,
      version: state.version,
      updatedAt: new Date(state.updatedAtMs).toISOString(),
      timeline: state.timeline.map((entry) => ({ ...entry })),
    };
  }

  private normalizeReasonAndRedaction(
    reportedStatus: "HEALTHY" | "DEGRADED" | "OUTAGE",
    rawReasonCode?: string,
    rawDetail?: string,
  ): { reasonCode: FederatedReasonCode; redacted: boolean } {
    const hasUntrustedDetail =
      rawDetail !== undefined && rawDetail.trim().length > 0;

    if (rawReasonCode && REASON_CODE_SET.has(rawReasonCode)) {
      return {
        reasonCode: rawReasonCode as FederatedReasonCode,
        redacted: hasUntrustedDetail,
      };
    }

    if (reportedStatus === "HEALTHY") {
      return {
        reasonCode: "DEPENDENCY_HEALTHY",
        redacted: hasUntrustedDetail || Boolean(rawReasonCode),
      };
    }

    return {
      reasonCode: "UNTRUSTED_DETAIL_REDACTED",
      redacted: true,
    };
  }

  private normalizeCapabilities(
    domain: DependencyDomain,
    requested?: AffectedCapability[],
  ): AffectedCapability[] {
    if (!requested || requested.length === 0) {
      return [...DEFAULT_DOMAIN_CAPABILITIES[domain]];
    }

    const deduped: AffectedCapability[] = [];
    for (const cap of requested) {
      if (!CAPABILITY_SET.has(cap)) {
        throw new BadRequestException(`Unsupported capability: ${cap}`);
      }
      if (!deduped.includes(cap)) {
        deduped.push(cap);
      }
    }

    if (deduped.length > FEDERATED_INCIDENT_LIMITS.MAX_CAPABILITIES_PER_INCIDENT) {
      throw new BadRequestException(
        `affectedCapabilities exceeds maximum of ${FEDERATED_INCIDENT_LIMITS.MAX_CAPABILITIES_PER_INCIDENT}`,
      );
    }

    return deduped;
  }

  private buildSanitizedSummary(
    domain: DependencyDomain,
    dependencyId: string,
    status: FederatedIncidentStatus,
    reasonCode: FederatedReasonCode,
  ): string {
    const summary = `${domain}:${dependencyId} status=${status} reason=${reasonCode}`;
    return summary.slice(0, FEDERATED_INCIDENT_LIMITS.MAX_SUMMARY_LENGTH);
  }

  private validateIngestInput(input: IngestDependencyIncidentInput): void {
    if (!input.eventId || !SAFE_EVENT_ID_PATTERN.test(input.eventId)) {
      throw new BadRequestException(
        "eventId must be a safe identifier (1-128 alphanumeric, '.', '_', ':', '-' chars)",
      );
    }
    this.assertValidTenantId(input.tenantId);

    if (!DOMAIN_SET.has(input.domain)) {
      throw new BadRequestException(
        `Unsupported dependency domain: ${String(input.domain)}`,
      );
    }

    if (!input.dependencyId || !SAFE_ID_PATTERN.test(input.dependencyId)) {
      throw new BadRequestException(
        "dependencyId must be a safe identifier (1-64 alphanumeric, '.', '_', '-' chars)",
      );
    }

    if (
      input.reportedStatus !== "HEALTHY" &&
      input.reportedStatus !== "DEGRADED" &&
      input.reportedStatus !== "OUTAGE"
    ) {
      throw new BadRequestException(
        `Invalid reportedStatus: ${String(input.reportedStatus)}`,
      );
    }

    if (
      !Number.isInteger(input.sequenceNumber) ||
      input.sequenceNumber < 1
    ) {
      throw new BadRequestException(
        "sequenceNumber must be a positive integer",
      );
    }

    if (!input.actorId || !SAFE_ID_PATTERN.test(input.actorId)) {
      throw new BadRequestException("actorId must be a safe identifier");
    }
  }

  private parseTimestamp(value: string | number): number {
    const parsed = typeof value === "number" ? value : Date.parse(value);
    if (!Number.isFinite(parsed) || parsed <= 0) {
      throw new BadRequestException("observedAt must be a valid timestamp");
    }
    return parsed;
  }

  private assertValidTenantId(tenantId: string): void {
    if (!tenantId || !SAFE_ID_PATTERN.test(tenantId)) {
      throw new BadRequestException("tenantId must be a safe identifier");
    }
  }

  private assertWriteAuthorized(actorRole: string, tenantId: string): void {
    if (!WRITE_ROLES.has(actorRole)) {
      throw new ForbiddenException(
        "Actor role is not authorized to ingest dependency incident status",
      );
    }
    if (tenantId === "global" && !GLOBAL_WRITE_ROLES.has(actorRole)) {
      throw new ForbiddenException(
        "Actor role is not authorized to mutate global dependency incident status",
      );
    }
  }

  private assertReadAuthorized(actorRole: string): void {
    if (!READ_ROLES.has(actorRole)) {
      throw new ForbiddenException(
        "Actor role is not authorized to read dependency incident status",
      );
    }
  }

  private makeKey(
    tenantId: string,
    domain: DependencyDomain,
    dependencyId: string,
  ): string {
    return `${tenantId}:${domain}:${dependencyId}`;
  }
}
