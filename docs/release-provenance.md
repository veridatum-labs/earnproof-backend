# Signed Release Provenance Metadata

## Overview

The backend publishes immutable, cryptographically signed release provenance metadata (`earnproof.release-provenance`, schema version `1`) so operators and external verifiers can audit:

- **Source revision**: repository slug, 40-character commit SHA, optional branch and tag.
- **Build workflow**: CI provider, workflow name/ref, run ID, run attempt, and UTC build timestamp.
- **Artifact**: artifact name, `sha256:` digest, and optional media type.
- **Signer**: signer identity, OIDC issuer, key ID, and signature algorithm (`ed25519` or `hmac-sha256`).
- **SBOM**: format (`spdx-json` or `cyclonedx-json`), `sha256:` digest, and spec version.
- **Deployment environment**: environment (`development`, `staging`, `production`, `test`), Stellar network, optional region, and UTC deployment timestamp.

## Endpoints

| Method | Path | Authorization | Description |
| --- | --- | --- | --- |
| `GET` | `/api/v1/releases/provenance` | Public | Returns the signed provenance envelope with `ETag` and `Cache-Control: public, max-age=60, must-revalidate`. Supports `If-None-Match` (`304 Not Modified`). Returns `503` when absent or invalid. |
| `GET` | `/health/release-provenance` | Public | Health-surface alias returning the same signed provenance envelope and ETag behavior. |
| `GET` | `/api/v1/releases/provenance/status` | `ORG_ADMIN` API key | Returns operational status (`absent`, `invalid`, `valid`), stable failure reason codes, release version, digest, key ID, and signature algorithm. |
| `POST` | `/api/v1/releases/provenance/verify` | `ORG_ADMIN` API key | Verifies a submitted provenance envelope against the configured verification key and immutability registry. |

## Configuration

| Environment Variable | Required | Description |
| --- | --- | --- |
| `RELEASE_PROVENANCE_METADATA` | Optional | JSON document (max `16384` bytes) conforming to `schemaVersion: 1`. |
| `RELEASE_PROVENANCE_SIGNING_PRIVATE_KEY` | Optional | PKCS#8 PEM Ed25519 private key for signing. |
| `RELEASE_PROVENANCE_SIGNING_PUBLIC_KEY` | Optional | SPKI PEM Ed25519 public key for verification. |
| `RELEASE_PROVENANCE_SIGNING_SECRET` | Optional | HMAC-SHA256 signing/verification secret (min 16 chars) when Ed25519 is not used. |
| `RELEASE_PROVENANCE_SIGNING_KEY_ID` | Optional | Key identifier (defaults to `release-signer-v1`). |
| `RELEASE_PROVENANCE_MAX_AGE_SECONDS` | Optional | Positive integer bounding maximum acceptable provenance age. |

## Security and Operational Guarantees

- **Immutability per release**: Once a `releaseVersion` is sealed with a digest, any subsequent attempt to publish or verify a different digest for the same `releaseVersion` fails deterministically with `provenance_immutable_conflict`. All returned envelopes are deeply frozen.
- **Zero secret exposure**: Payloads are scanned before schema validation for Stellar seeds, PEM private keys, CI/cloud tokens, credentialed database/Redis URLs, JWTs, and secret-named keys (`provenance_contains_secret_material`). Failure reasons are stable codes and never echo operator-supplied values.
- **Canonical signing**: Documents are canonicalized via sorted-key JSON (`json-sorted-keys`), hashed with SHA-256, and signed with domain separation (`earnproof.release-provenance.v1\n<digest>`).
- **Exact boundaries**: Raw metadata size is bounded at `16384` bytes; `builtAt` must not exceed `deployedAt`; stale-state (`maxAgeMs`) and future-skew (`60000` ms default) checks are exact.
