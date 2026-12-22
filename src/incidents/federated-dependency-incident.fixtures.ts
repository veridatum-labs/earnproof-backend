import {
  IngestDependencyIncidentInput,
  FEDERATED_INCIDENT_LIMITS,
} from "./federated-dependency-incident.types";

/**
 * Synthetic fixtures for federated dependency incident status testing and
 * operational verification. Contains zero secrets, wallet material, private
 * proof data, or production credentials.
 */
export const SYNTHETIC_BASE_TIME_MS = Date.parse("2026-01-15T12:00:00.000Z");

export const SYNTHETIC_TENANT_A = "tenant-synthetic-alpha";
export const SYNTHETIC_TENANT_B = "tenant-synthetic-beta";
export const SYNTHETIC_GLOBAL_TENANT = "global";

export function buildSyntheticIncidentSignal(
  overrides: Partial<IngestDependencyIncidentInput> = {},
): IngestDependencyIncidentInput {
  return {
    eventId: "evt-synthetic-001",
    tenantId: SYNTHETIC_TENANT_A,
    domain: "stellar",
    dependencyId: "horizon-primary",
    reportedStatus: "DEGRADED",
    reasonCode: "STELLAR_HORIZON_DEGRADED",
    affectedCapabilities: ["proof_generation", "attestation_anchoring"],
    observedAt: SYNTHETIC_BASE_TIME_MS,
    sequenceNumber: 1,
    actorRole: "INCIDENT_FEDERATOR",
    actorId: "svc-federator-synthetic",
    ...overrides,
  };
}

export const SYNTHETIC_DOMAIN_SIGNALS: Record<
  string,
  IngestDependencyIncidentInput
> = {
  contractOutage: buildSyntheticIncidentSignal({
    eventId: "evt-contract-001",
    domain: "contract",
    dependencyId: "soroban-verifier-v2",
    reportedStatus: "OUTAGE",
    reasonCode: "CONTRACT_EXECUTION_FAILURE",
    affectedCapabilities: ["proof_verification", "attestation_anchoring"],
    sequenceNumber: 1,
  }),
  stellarDegraded: buildSyntheticIncidentSignal({
    eventId: "evt-stellar-001",
    domain: "stellar",
    dependencyId: "horizon-primary",
    reportedStatus: "DEGRADED",
    reasonCode: "STELLAR_HORIZON_DEGRADED",
    affectedCapabilities: ["proof_generation", "attestation_anchoring"],
    sequenceNumber: 1,
  }),
  notificationBacklog: buildSyntheticIncidentSignal({
    eventId: "evt-notification-001",
    domain: "notification",
    dependencyId: "webhook-dispatcher",
    reportedStatus: "DEGRADED",
    reasonCode: "NOTIFICATION_DELIVERY_BACKLOG",
    affectedCapabilities: ["webhook_delivery", "security_notifications"],
    sequenceNumber: 1,
  }),
  storageOutage: buildSyntheticIncidentSignal({
    eventId: "evt-storage-001",
    domain: "storage",
    dependencyId: "archive-object-store",
    reportedStatus: "OUTAGE",
    reasonCode: "STORAGE_UNAVAILABLE",
    affectedCapabilities: ["artifact_storage", "audit_archival"],
    sequenceNumber: 1,
  }),
  identityDegraded: buildSyntheticIncidentSignal({
    eventId: "evt-identity-001",
    domain: "identity",
    dependencyId: "oidc-provider",
    reportedStatus: "DEGRADED",
    reasonCode: "IDENTITY_PROVIDER_DEGRADED",
    affectedCapabilities: ["identity_verification", "session_authentication"],
    sequenceNumber: 1,
  }),
  untrustedDetailSignal: buildSyntheticIncidentSignal({
    eventId: "evt-untrusted-001",
    domain: "storage",
    dependencyId: "archive-object-store",
    reportedStatus: "OUTAGE",
    reasonCode: "RAW_UNTRUSTED_SQL_ERROR",
    rawDetail:
      "postgresql://admin:supersecret@10.0.0.42:5432/prod?sslmode=require Bearer eyJhbGciOiJIUzI1NiJ9.fake.sig",
    sequenceNumber: 1,
  }),
};

export const SYNTHETIC_STALE_OFFSET_MS =
  FEDERATED_INCIDENT_LIMITS.DEFAULT_STALE_AFTER_MS;
