/**
 * Versioned contract for Federated Dependency Incident Status (Issue #488).
 *
 * Normalizes bounded incident state across the five core dependency domains
 * (contract, stellar, notification, storage, identity) for affected platform
 * capabilities. All untrusted details are stripped/redacted before storage or
 * emission.
 */

export const FEDERATED_INCIDENT_SCHEMA_VERSION = "1.0.0" as const;

export const DEPENDENCY_DOMAINS = [
  "contract",
  "stellar",
  "notification",
  "storage",
  "identity",
] as const;

export type DependencyDomain = (typeof DEPENDENCY_DOMAINS)[number];

export const AFFECTED_CAPABILITIES = [
  "proof_generation",
  "proof_verification",
  "attestation_anchoring",
  "webhook_delivery",
  "security_notifications",
  "artifact_storage",
  "audit_archival",
  "identity_verification",
  "session_authentication",
] as const;

export type AffectedCapability = (typeof AFFECTED_CAPABILITIES)[number];

export const FEDERATED_INCIDENT_STATUSES = [
  "HEALTHY",
  "DEGRADED",
  "OUTAGE",
  "STALE",
  "RECOVERING",
] as const;

export type FederatedIncidentStatus =
  (typeof FEDERATED_INCIDENT_STATUSES)[number];

export const FEDERATED_REASON_CODES = [
  "DEPENDENCY_HEALTHY",
  "CONTRACT_DRIFT_DETECTED",
  "CONTRACT_EXECUTION_FAILURE",
  "STELLAR_HORIZON_DEGRADED",
  "STELLAR_RPC_UNREACHABLE",
  "NOTIFICATION_DELIVERY_BACKLOG",
  "NOTIFICATION_PROVIDER_ERROR",
  "STORAGE_LATENCY_DEGRADED",
  "STORAGE_UNAVAILABLE",
  "IDENTITY_PROVIDER_DEGRADED",
  "IDENTITY_VERIFICATION_UNAVAILABLE",
  "CIRCUIT_BREAKER_OPEN",
  "CIRCUIT_BREAKER_HALF_OPEN",
  "STALE_SIGNAL_EXPIRED",
  "RECOVERY_EVIDENCE_PENDING",
  "SUSTAINED_RECOVERY_CONFIRMED",
  "UNTRUSTED_DETAIL_REDACTED",
] as const;

export type FederatedReasonCode = (typeof FEDERATED_REASON_CODES)[number];

export const FEDERATED_INCIDENT_LIMITS = {
  /** Maximum timeline entries retained per dependency incident. */
  MAX_TIMELINE_ENTRIES: 50,
  /** Maximum replay event IDs retained per dependency key. */
  MAX_REPLAY_IDS: 256,
  /** Maximum affected capabilities per incident record. */
  MAX_CAPABILITIES_PER_INCIDENT: 9,
  /** Default stale threshold in milliseconds (5 minutes). */
  DEFAULT_STALE_AFTER_MS: 300_000,
  /** Default consecutive healthy observations required for sustained recovery. */
  DEFAULT_RECOVERY_THRESHOLD: 3,
  /** Default recovery observation window in milliseconds (10 minutes). */
  DEFAULT_RECOVERY_WINDOW_MS: 600_000,
  /** Maximum sanitized summary length. */
  MAX_SUMMARY_LENGTH: 160,
} as const;

export const DEFAULT_DOMAIN_CAPABILITIES: Record<
  DependencyDomain,
  readonly AffectedCapability[]
> = {
  contract: ["proof_generation", "proof_verification", "attestation_anchoring"],
  stellar: ["proof_generation", "attestation_anchoring"],
  notification: ["webhook_delivery", "security_notifications"],
  storage: ["artifact_storage", "audit_archival"],
  identity: ["identity_verification", "session_authentication"],
};

export interface FederatedIncidentPolicy {
  staleAfterMs: number;
  recoveryThreshold: number;
  recoveryWindowMs: number;
}

export interface IngestDependencyIncidentInput {
  /** Unique idempotency/replay-protection identifier for this observation. */
  eventId: string;
  /** Tenant scope, or "global" for shared platform infrastructure. */
  tenantId: string;
  /** Canonical dependency domain. */
  domain: DependencyDomain;
  /** Stable dependency identifier within the domain (e.g. "soroban-rpc"). */
  dependencyId: string;
  /** Reported operational state from the upstream source. */
  reportedStatus: "HEALTHY" | "DEGRADED" | "OUTAGE";
  /** Bounded reason code; unknown or untrusted values are normalized and redacted. */
  reasonCode?: string;
  /** Optional untrusted diagnostic detail (always redacted, never persisted raw). */
  rawDetail?: string;
  /** Affected capabilities; falls back to domain defaults if omitted. */
  affectedCapabilities?: AffectedCapability[];
  /** ISO-8601 timestamp or epoch ms when the upstream source observed this state. */
  observedAt: string | number;
  /** Monotonic source sequence number for replay/out-of-order protection. */
  sequenceNumber: number;
  /** Optional optimistic concurrency check against current incident version. */
  expectedVersion?: number;
  /** Caller role for authorization enforcement. */
  actorRole: string;
  /** Opaque actor identifier. */
  actorId: string;
}

export interface FederatedTransitionRecord {
  eventId: string;
  sequenceNumber: number;
  previousStatus: FederatedIncidentStatus;
  nextStatus: FederatedIncidentStatus;
  reasonCode: FederatedReasonCode;
  redacted: boolean;
  observedAt: string;
  recordedAt: string;
  consecutiveHealthyCount: number;
}

export interface FederatedDependencyIncident {
  schemaVersion: typeof FEDERATED_INCIDENT_SCHEMA_VERSION;
  id: string;
  tenantId: string;
  domain: DependencyDomain;
  dependencyId: string;
  status: FederatedIncidentStatus;
  reasonCode: FederatedReasonCode;
  affectedCapabilities: AffectedCapability[];
  /** True when untrusted raw detail or unknown reason codes were stripped. */
  redacted: boolean;
  /** Bounded, sanitized operational summary (never contains raw upstream errors). */
  sanitizedSummary: string;
  /** Consecutive healthy observations collected toward sustained recovery. */
  consecutiveHealthyCount: number;
  /** Required consecutive healthy observations before transitioning to HEALTHY. */
  recoveryThreshold: number;
  /** True when the incident has exceeded staleAfterMs without a fresh signal. */
  isStale: boolean;
  /** Age of the last observation in milliseconds at evaluation time. */
  observationAgeMs: number;
  lastSequenceNumber: number;
  lastObservedAt: string;
  openedAt: string | null;
  recoveredAt: string | null;
  version: number;
  updatedAt: string;
  timeline: FederatedTransitionRecord[];
}

export interface CapabilityIncidentSummary {
  schemaVersion: typeof FEDERATED_INCIDENT_SCHEMA_VERSION;
  capability: AffectedCapability;
  status: FederatedIncidentStatus;
  affectedDependencies: Array<{
    domain: DependencyDomain;
    dependencyId: string;
    status: FederatedIncidentStatus;
    reasonCode: FederatedReasonCode;
    isStale: boolean;
  }>;
}

export interface FederatedIncidentListResponse {
  schemaVersion: typeof FEDERATED_INCIDENT_SCHEMA_VERSION;
  tenantId: string;
  evaluatedAt: string;
  count: number;
  incidents: FederatedDependencyIncident[];
}

export interface FederatedCapabilitiesStatusResponse {
  schemaVersion: typeof FEDERATED_INCIDENT_SCHEMA_VERSION;
  tenantId: string;
  evaluatedAt: string;
  capabilities: CapabilityIncidentSummary[];
}
