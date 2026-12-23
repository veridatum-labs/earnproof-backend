# Wallet Signing Request Origin Binding (v1)

## Purpose

This document specifies the versioned, tenant-safe, and operationally bounded
wallet signing intent origin-binding contract for `earnproof-backend`.

Every wallet signing intent is bound to:
- **Schema version** (`v1`)
- **Authenticated session** (`sessionId`, `userId`, `walletAddress`)
- **Tenant boundary** (`organizationId` / `tenantId`, or `null` for non-tenant sessions)
- **Normalized origin** (`scheme://host[:port]` via `normalizeOrigin`)
- **Canonical route** (e.g. `/v1/stellar/transactions/submit`)
- **Stellar network & passphrase** (`testnet`, `mainnet`, or `futurenet`, verified against `STELLAR_NETWORK_PASSPHRASES`)
- **Soroban contract address** (strkey `C[A-Z2-7]{55}`)
- **Operation name** (`^[a-zA-Z0-9_.:-]{1,128}$`)
- **Payload digest** (`sha256:<64-lowercase-hex>` over canonicalized JSON)
- **Single-use nonce** (24 random bytes, base64url)
- **Bounded expiry** (`issuedAt`, `expiresAt`)
- **Domain-separated binding digest** (`earnproof.wallet.signing-intent.v1`)

## Versioned Endpoints

Protected by `AuthGuard` (`Authorization: Bearer <session-token>`):

- `POST /v1/auth/wallet-signing-intents` — issues a bound signing intent and SEP-53 signing message.
- `POST /v1/auth/wallet-signing-intents/:intentId/validate` — validates all bindings, atomically consumes the intent, and verifies the Ed25519 SEP-53 wallet signature.

## Compatibility and Migration

- Supported versions are explicitly enumerated in `SUPPORTED_WALLET_SIGNING_INTENT_VERSIONS` (`["v1"]`).
- Any missing/legacy unbound intent or unknown version is rejected deterministically with `SIGNING_INTENT_UNSUPPORTED_VERSION` (HTTP 400).
- Future schema versions must introduce a new domain separator (`earnproof.wallet.signing-intent.v2`) and explicit dual-version validation during migration windows.

## Deterministic Failure, Boundary, Concurrency, and Stale-State Behavior

| Condition | HTTP Status | Error Code |
|---|---|---|
| Unsupported schema version | 400 | `SIGNING_INTENT_UNSUPPORTED_VERSION` |
| Invalid/opaque/wildcard/non-HTTPS origin | 400 | `SIGNING_INTENT_INVALID_ORIGIN` |
| Invalid route, network, contract, operation, payload, nonce, or TTL | 400 | `SIGNING_INTENT_INVALID_*` |
| Unknown intent ID | 401 | `SIGNING_INTENT_NOT_FOUND` |
| Exact-boundary expiry (`now >= expiresAt`) | 401 | `SIGNING_INTENT_EXPIRED` |
| Revoked session intent (stale-state) | 401 | `SIGNING_INTENT_REVOKED` |
| Nonce or binding digest mismatch | 401 | `SIGNING_INTENT_NONCE_MISMATCH` / `SIGNING_INTENT_BINDING_DIGEST_MISMATCH` |
| Invalid Ed25519 signature (intent is still consumed to prevent oracle retries) | 401 | `SIGNING_INTENT_INVALID_SIGNATURE` |
| Cross-tenant, cross-session, cross-origin, cross-route, cross-network, cross-contract, cross-operation, or tampered payload | 403 | `SIGNING_INTENT_*_MISMATCH` |
| Replay or losing concurrent validation attempt | 409 | `SIGNING_INTENT_REPLAYED` |
| Per-session or global store capacity exceeded | 429 | `SIGNING_INTENT_CAPACITY_EXCEEDED` |

### Exact-Boundary Semantics

- An intent is valid while `clock.nowMs() < expiresAtMs` (e.g. `expiresAt - 1ms` succeeds).
- An intent is expired at `clock.nowMs() >= expiresAtMs` (exact `expiresAt` fails with `SIGNING_INTENT_EXPIRED`).

### Concurrency and Replay Protection

- Intents are single-use and marked consumed atomically before Ed25519 signature verification.
- Concurrent validation attempts for the same `intentId` allow at most one winner; all other attempts fail deterministically with `SIGNING_INTENT_REPLAYED`.
- Failed signature verification leaves the intent consumed so attackers cannot use it as a signature oracle.

### Operational Bounds

- Default TTL: `300,000 ms` (5 minutes); bounded to `[10,000 ms, 900,000 ms]`.
- Per-session active intent cap: `32`.
- Global tracked intent cap: `10,000`, with expired entries pruned automatically before issuing new intents.
- Stellar secret seed patterns (`S[A-Z2-7]{55}`) are rejected in routes, contracts, operations, and payloads.
