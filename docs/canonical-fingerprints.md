# Canonical Cryptographic Fingerprint Formatting (`crypto-fingerprint.v1`)

This document specifies the versioned, tenant-safe, operationally bounded canonical fingerprint formatting and comparison contract implemented for issue #505.

## Versioned Contract & Compatibility

- Contract version: `crypto-fingerprint.v1`
- Supported artifact kinds: `key`, `hash`, `signature`, `contract_id`
- Supported algorithms and exact byte lengths:
  - `sha256`: `32` bytes (`key`, `hash`, `contract_id`)
  - `sha384`: `48` bytes (`key`, `hash`)
  - `sha512`: `64` bytes (`key`, `hash`)
  - `ed25519`: `32` bytes (`key`), `64` bytes (`signature`)
  - `hmac-sha256`: `32` bytes (`key`, `hash`, `signature`)
  - `strkey-contract`: `32` bytes (`contract_id`, decoded from 56-char `C...` Stellar strkey or raw 32-byte payload)
- Migration & compatibility: Strictly additive under [`src/common/crypto/cryptographic-fingerprint.ts`](../src/common/crypto/cryptographic-fingerprint.ts), [`src/common/format/canonical-fingerprint.formatter.ts`](../src/common/format/canonical-fingerprint.formatter.ts), and [`src/common/dto/canonical-fingerprint.dto.ts`](../src/common/dto/canonical-fingerprint.dto.ts). Existing hash and signature formats remain unchanged.

## Grouping & Comparison Metadata

Every formatted fingerprint returns:

- `rawHex`: lossless lowercase hex of the exact underlying bytes
- `grouped`: lowercase 4-hex-character colon-separated canonical string (`xxxx:xxxx:...`)
- `prefixed`: `${algorithm}:${rawHex}`
- `shortDisplay`: first 4 groups (`xxxx:xxxx:xxxx:xxxx`) for compact operator/audit display
- `comparisonDigest`: SHA-256 of canonicalized `{ contractVersion, kind, algorithm, rawHex }`
- `grouping`: `{ scheme: "hex4-colon", groupSize: 4, groupCount, separator: ":", case: "lower" }`
- `comparison`: `{ mode: "constant-time-bytes", comparableKey, strictAlgorithmMatch: true, strictKindMatch: true, byteLength }`

## Operational Bounds & Deterministic Guarantees

- **Lossless byte preservation**: Formatting never mutates caller-supplied buffers and never alters underlying bytes; `decodeGroupedFingerprintToBytes(fp.grouped)` reproduces the exact input bytes.
- **Unsupported algorithms & versions**: Unknown algorithms (e.g., `md5`, `sha1`) or unsupported `(algorithm, kind)` pairs fail deterministically with `FINGERPRINT_UNSUPPORTED_ALGORITHM` (`400`). Unsupported versions fail with `FINGERPRINT_UNSUPPORTED_VERSION` (`400`).
- **Exact boundaries**:
  - `minBytes`: `16`, `maxBytes`: `64` (exact 64-byte SHA-512/Ed25519 signature accepted; 65 rejected with `FINGERPRINT_INPUT_TOO_LARGE`).
  - `maxInputChars`: `256`
  - `maxBatchItems`: `100` (exact 100 accepted; 101 rejected with `FINGERPRINT_BATCH_LIMIT_EXCEEDED`).
- **Authorization & tenant isolation**: `compareCanonicalFingerprints` and `formatFingerprintBatch` reject cross-tenant comparisons or batch items with `FINGERPRINT_TENANT_MISMATCH` (`403`).
- **Stale-state & concurrency**: Comparing across contract versions fails with `FINGERPRINT_STALE_VERSION` (`409`). All formatting and comparison functions are pure, stateless, and safe under arbitrary concurrency.
