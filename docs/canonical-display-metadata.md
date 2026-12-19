# Canonical UTC and Decimal Display Metadata (`display-metadata.v1`)

This document specifies the versioned, tenant-safe, server-locale-independent UTC timestamp and Stellar decimal display metadata contract implemented for issue #506.

## Versioned Contract & Compatibility

- Contract version: `display-metadata.v1`
- Implementation modules:
  - [`src/common/time/canonical-utc-display.ts`](../src/common/time/canonical-utc-display.ts)
  - [`src/stellar/canonical-decimal-display.ts`](../src/stellar/canonical-decimal-display.ts)
  - [`src/common/dto/display-metadata.dto.ts`](../src/common/dto/display-metadata.dto.ts)
- Migration & compatibility: Strictly additive display metadata envelope (`HighRiskDisplayMetadataDto`) attached to high-risk proof, payment, and settlement responses. Existing signed and persisted canonical values remain untouched.

## Guarantees

- **Zero mutation of signed or persisted values**: Every response carries `nonAuthoritative: true`, `mutatesSignedValue: false`, the exact 7-decimal `canonicalDecimal` and `stroops`, and `signedValueDigest` (SHA-256 over canonical `{ canonicalDecimal, assetCode, assetIssuer, network }`).
- **Zero server locale dependency**: All timestamp serialization uses `Date#toISOString()` and UTC epoch milliseconds; all decimal rounding (`NONE`, `HALF_EVEN`, `FLOOR`, `CEIL`) uses exact `BigInt` integer arithmetic. Server `LC_ALL` / `TZ` / `Intl` settings never affect output. `localeHint` is validated against BCP-47 syntax (`^[A-Za-z]{2,3}(?:-[A-Za-z0-9]{2,8})*$`, max 35 chars) and echoed solely as a client-side rendering hint (`clientRenderOnly: true`).
- **Deterministic failure & exact boundaries**:
  - Ambiguous naive date strings without `Z` or numeric offset fail with `DISPLAY_AMBIGUOUS_TIMEZONE` (`400`).
  - Epoch ms bounds: `[0, 253402300799999]` (`1970-01-01T00:00:00.000Z` to `9999-12-31T23:59:59.999Z`); out of range fails with `DISPLAY_TIMESTAMP_OUT_OF_RANGE` (`400`).
  - Stellar scale bounds: `displayScale` in `[0, 7]`; `roundingMode: "NONE"` with non-zero dropped digits fails with `DISPLAY_ROUNDING_REQUIRED` (`400`).
  - Network/passphrase mismatch fails with `DISPLAY_NETWORK_PASSPHRASE_MISMATCH` (`400`).
  - Cross-tenant mismatch fails with `DISPLAY_TENANT_MISMATCH` (`403`).
  - Stale contract version fails with `DISPLAY_STALE_CONTRACT_VERSION` (`409`).
- **Concurrency & replay safety**: All builders are pure, stateless, and deterministic under concurrent execution.
