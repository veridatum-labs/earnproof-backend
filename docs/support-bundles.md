# Privacy-Safe Support Bundles (`earnproof.support-bundle.v1`)

## Overview

The support bundle capability (`POST /api/v1/support/bundles`, `GET /api/v1/support/bundles/schema`) assembles bounded, tenant-safe diagnostic bundles for incident triage without exposing sensitive data.

## Explicit Schema (`earnproof.support-bundle.v1`)

Every generated bundle conforms to a strict allowlisted schema (`schemaVersion: 1`):

- `schema`: `"earnproof.support-bundle.v1"`
- `schemaVersion`: `1`
- `bundleId`: opaque bundle identifier (`sb_<16-hex>`)
- `generatedAt`: ISO-8601 timestamp
- `tenantScope`: `{ scope: "organization" | "global", organizationId: string | null }`
- `versions`: `serviceVersion`, `nodeVersion`, `environment`, `apiSchemaVersion`, `deploymentVersion`, `stellarNetwork`
- `featureState`: explicit allowlisted booleans (`hostValidationEnabled`, `webhooksEnabled`, `capabilityBitmapEnabled`, `maintenanceMode`)
- `requestIdentifiers`: bounded list of opaque request IDs, `totalObserved`, `truncated`
- `redactedFailures`: bounded list of redacted failure entries (`id`, `occurredAt`, `category`, `code`, `requestId`, `message`, `httpStatus`), `totalObserved`, `truncated`
- `bounds`: `maxFailures`, `maxRequestIds`, `maxBytes`, `actualBytes`, `truncated`
- `replay`: `idempotencyKey`, `replayed`, `snapshotRevision`
- `integrity`: `{ canonicalization: "json-sorted-keys", digestAlgorithm: "sha256", contentHash }`

## Privacy Exclusions

Bundles strictly exclude:
- **Tokens**: JWTs, Bearer/Basic auth tokens, prefixed API keys
- **Secrets**: Stellar secret seeds (`S...`), PEM blocks, secret/password key-value pairs
- **Wallet data**: Stellar public keys (`G...`), muxed addresses (`M...`), Soroban contract IDs (`C...`), EVM hex addresses (`0x...`)
- **Claim values**: monetary amounts, currency values, `claim`/`income`/`salary`/`balance` fields
- **Full URLs**: any `scheme://...` URL
- **Arbitrary environment variables**: `process.env` is never enumerated; `KEY=VALUE` patterns are scrubbed

Defense-in-depth validation (`finalizeSupportBundle`) rejects any candidate bundle that violates either the strict Zod schema or the forbidden-pattern scanner before returning.

## Deterministic Operational Semantics

- **Authorization & Tenant Isolation**: Requires `ADMIN` or `SUPPORT` role. `SUPPORT` users and org-scoped `ADMIN` users are restricted to their own `organizationId`; cross-tenant requests return `403 Forbidden` (`SUPPORT_BUNDLE_TENANT_FORBIDDEN`).
- **Stale-State Detection**: Supplying `expectedRevision` compares against the tenant's monotonic diagnostics revision. Mismatches return `409 Conflict` (`SUPPORT_BUNDLE_STALE_STATE`).
- **Replay (Idempotency)**: Supplying `idempotencyKey` caches the generated bundle per tenant for 5 minutes (bounded to 256 entries). Replaying with identical parameters returns the cached bundle with `replay.replayed = true`. Reusing the key with different parameters returns `409 Conflict` (`SUPPORT_BUNDLE_REPLAY_CONFLICT`).
- **Concurrency**: Limited to 2 concurrent generations per tenant scope; excess concurrent requests return `503 Service Unavailable` (`SUPPORT_BUNDLE_CONCURRENCY_LIMIT`).
- **Exact-Boundary Truncation**:
  - `maxFailures` (`0..50`, default `25`): `count === maxFailures` sets `truncated: false`; `count > maxFailures` keeps the most recent `maxFailures` entries and sets `truncated: true`.
  - `maxRequestIds` (`0..50`, default `25`): same exact-boundary semantics.
  - `maxBytes` (`1024..65536`, default `32768`): if serialized UTF-8 bytes exceed `maxBytes`, oldest failures then oldest request IDs are trimmed until `actualBytes <= maxBytes`. If the minimal envelope still exceeds `maxBytes`, returns `400 Bad Request` (`SUPPORT_BUNDLE_SIZE_EXCEEDED`).
