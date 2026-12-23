# Federated Dependency Incident Status (`v1.0.0`)

## Overview

The Federated Dependency Incident Status capability normalizes bounded incident state across the five core platform dependency domains:

- `contract` (`proof_generation`, `proof_verification`, `attestation_anchoring`)
- `stellar` (`proof_generation`, `attestation_anchoring`)
- `notification` (`webhook_delivery`, `security_notifications`)
- `storage` (`artifact_storage`, `audit_archival`)
- `identity` (`identity_verification`, `session_authentication`)

All responses carry `schemaVersion: "1.0.0"` and are additive to existing `/health` and `/health/incidents` endpoints, preserving backwards compatibility with existing probes and dashboards.

## Versioned HTTP Interface

Base path: `/api/v1/incidents/dependencies` (requires `ApiKeyGuard`, `ScopesGuard`, and `ORG_ADMIN` scope).

- `GET /api/v1/incidents/dependencies?domain=&capability=` — Lists normalized dependency incidents visible to the authenticated tenant (`tenantId` + `global`).
- `GET /api/v1/incidents/dependencies/capabilities` — Aggregates worst-case operational status per affected capability.
- `GET /api/v1/incidents/dependencies/:domain/:dependencyId` — Fetches a single tenant-scoped or global dependency incident.
- `POST /api/v1/incidents/dependencies/ingest` — Ingests a dependency incident signal with redaction, replay protection, and optimistic concurrency.

## Deterministic State & Exact-Boundary Semantics

### Untrusted Detail Redaction
- Raw upstream diagnostic strings (`rawDetail`) are never persisted or emitted.
- Unknown `reasonCode` values are replaced with `UNTRUSTED_DETAIL_REDACTED` (for non-healthy signals) or `DEPENDENCY_HEALTHY` (for healthy signals), and `redacted: true` is recorded.
- `sanitizedSummary` is generated deterministically from `{domain, dependencyId, status, reasonCode}` only (max 160 chars).

### Stale-State Semantics
- Default `staleAfterMs`: `300000` (5 minutes).
- Exact boundary:
  - `nowMs - lastObservedAtMs < staleAfterMs` -> incident remains in its active state (`DEGRADED`, `OUTAGE`, or `RECOVERING`, `isStale: false`).
  - `nowMs - lastObservedAtMs >= staleAfterMs` -> incident evaluates as `STALE` (`isStale: true`, `reasonCode: STALE_SIGNAL_EXPIRED`).
- **Stale incidents remain stale**: A `STALE` incident stays `STALE` across repeated reads and remains `STALE` even after receiving healthy signals until `recoveryThreshold` consecutive healthy observations are recorded within `recoveryWindowMs`.

### Sustained Recovery Evidence
- Default `recoveryThreshold`: `3` consecutive healthy observations.
- Default `recoveryWindowMs`: `600000` (10 minutes).
- A fresh `DEGRADED` or `OUTAGE` incident transitions to `RECOVERING` (`RECOVERY_EVIDENCE_PENDING`) on healthy observations below threshold, and transitions to `HEALTHY` (`SUSTAINED_RECOVERY_CONFIRMED`) once `consecutiveHealthyCount >= recoveryThreshold`.
- Any `DEGRADED` or `OUTAGE` signal during `RECOVERING` resets `consecutiveHealthyCount` to `0`.
- If a healthy signal arrives more than `recoveryWindowMs` after the start of the recovery window, the window resets and `consecutiveHealthyCount` restarts at `1`.

### Replay, Ordering, and Concurrency
- Duplicate `eventId` (within the bounded 256-entry FIFO cache per dependency) -> `409 Conflict`.
- Non-monotonic `sequenceNumber` (`<= lastSequenceNumber`) -> `409 Conflict`.
- Regressing `observedAt` (`< lastObservedAt`) -> `409 Conflict`.
- Optimistic concurrency: when `expectedVersion` is provided and does not match the current `version` -> `409 Conflict`.

### Authorization & Tenant Isolation
- Read roles: `INCIDENT_FEDERATOR`, `SECURITY_OFFICER`, `ADMIN`, `ORG_ADMIN`, `AUDITOR`, `OPERATOR`.
- Write roles: `INCIDENT_FEDERATOR`, `SECURITY_OFFICER`, `ADMIN`, `ORG_ADMIN`.
- Global (`tenantId: "global"`) writes are restricted to `INCIDENT_FEDERATOR`, `SECURITY_OFFICER`, and `ADMIN`.
- Tenant queries return only incidents owned by the caller's `tenantId` plus `global` platform incidents. Cross-tenant records are never exposed.

### Operational Bounds
- Timeline history is capped at `50` transitions per dependency.
- Replay deduplication cache is capped at `256` event IDs per dependency.
- Circuit breaker state from `CircuitBreakerRegistry` (`src/common/resilience`) can be projected into normalized `global` incidents via `syncFromCircuitBreakers`.
