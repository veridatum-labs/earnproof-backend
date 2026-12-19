import {
  buildCanonicalDecimalDisplayMetadata,
  buildHighRiskResponseDisplayMetadata,
  DecimalDisplayAuthorizationError,
  DecimalDisplayMetadataError,
  DecimalDisplayStateError,
} from "./canonical-decimal-display";
import { DISPLAY_METADATA_CONTRACT_VERSION } from "../common/time/canonical-utc-display";
import {
  SYNTHETIC_DISPLAY_ISSUER,
  SYNTHETIC_DISPLAY_TENANT_A,
  SYNTHETIC_DISPLAY_TENANT_B,
  SYNTHETIC_DISPLAY_TIMESTAMP_ISO,
  SYNTHETIC_MAINNET_PASSPHRASE,
  SYNTHETIC_TESTNET_PASSPHRASE,
} from "../../test/fixtures/display-metadata.fixtures";

describe("canonical-decimal-display", () => {
  describe("positive formatting, BigInt rounding, and immutability of signed values", () => {
    it("preserves canonical 7-decimal Stellar amount verbatim while computing HALF_EVEN, FLOOR, and CEIL display values", () => {
      // 1234.5650000 -> HALF_EVEN at scale 2 rounds to even (1234.56); 1234.5750000 -> 1234.58
      const halfEvenDown = buildCanonicalDecimalDisplayMetadata({
        amount: "1234.565",
        assetCode: "USDC",
        assetIssuer: SYNTHETIC_DISPLAY_ISSUER,
        network: "testnet",
        networkPassphrase: SYNTHETIC_TESTNET_PASSPHRASE,
        roundingMode: "HALF_EVEN",
        displayScale: 2,
        localeHint: "de-DE",
        tenantId: SYNTHETIC_DISPLAY_TENANT_A,
      });

      expect(halfEvenDown.canonicalDecimal).toBe("1234.5650000");
      expect(halfEvenDown.stroops).toBe("12345650000");
      expect(halfEvenDown.scale).toBe(7);
      expect(halfEvenDown.rounding).toEqual({
        mode: "HALF_EVEN",
        displayScale: 2,
        displayDecimal: "1234.56",
        lossless: false,
      });
      expect(halfEvenDown.nonAuthoritative).toBe(true);
      expect(halfEvenDown.mutatesSignedValue).toBe(false);
      expect(halfEvenDown.serverLocaleIndependent).toBe(true);
      expect(halfEvenDown.signedValueDigest).toMatch(/^[a-f0-9]{64}$/);
      expect(halfEvenDown.localizedDisplayHints.localeHint).toBe("de-DE");

      const halfEvenUp = buildCanonicalDecimalDisplayMetadata({
        amount: "1234.575",
        assetCode: "USDC",
        network: "testnet",
        roundingMode: "HALF_EVEN",
        displayScale: 2,
      });
      expect(halfEvenUp.rounding.displayDecimal).toBe("1234.58");

      const floor = buildCanonicalDecimalDisplayMetadata({
        amount: "1234.5699999",
        assetCode: "XLM",
        network: "testnet",
        roundingMode: "FLOOR",
        displayScale: 2,
      });
      expect(floor.asset.isNative).toBe(true);
      expect(floor.canonicalDecimal).toBe("1234.5699999");
      expect(floor.rounding.displayDecimal).toBe("1234.56");

      const ceil = buildCanonicalDecimalDisplayMetadata({
        amount: "1234.5600001",
        assetCode: "XLM",
        network: "testnet",
        roundingMode: "CEIL",
        displayScale: 2,
      });
      expect(ceil.rounding.displayDecimal).toBe("1234.57");

      // Exact scale 0 and scale 7 boundaries
      const scale0 = buildCanonicalDecimalDisplayMetadata({
        amount: "42.0000000",
        assetCode: "XLM",
        network: "testnet",
        roundingMode: "NONE",
        displayScale: 0,
      });
      expect(scale0.rounding).toEqual({
        mode: "NONE",
        displayScale: 0,
        displayDecimal: "42",
        lossless: true,
      });
    });

    it("builds combined high-risk response display metadata deterministically", () => {
      const combined = buildHighRiskResponseDisplayMetadata({
        timestamp: SYNTHETIC_DISPLAY_TIMESTAMP_ISO,
        amount: "922337203685.4775807", // exact MAX_STELLAR_STROOPS boundary
        assetCode: "USDC",
        assetIssuer: SYNTHETIC_DISPLAY_ISSUER,
        network: "mainnet",
        networkPassphrase: SYNTHETIC_MAINNET_PASSPHRASE,
        tenantId: SYNTHETIC_DISPLAY_TENANT_A,
        expectedTenantId: SYNTHETIC_DISPLAY_TENANT_A,
        expectedContractVersion: DISPLAY_METADATA_CONTRACT_VERSION,
      });

      expect(combined.contractVersion).toBe(DISPLAY_METADATA_CONTRACT_VERSION);
      expect(combined.timestamp.canonicalIsoUtc).toBe(SYNTHETIC_DISPLAY_TIMESTAMP_ISO);
      expect(combined.amount.canonicalDecimal).toBe("922337203685.4775807");
      expect(combined.amount.stroops).toBe("9223372036854775807");
      expect(combined.amount.rounding.lossless).toBe(true);
    });
  });

  describe("negative, authorization, stale-state, and boundary cases", () => {
    it("rejects roundingMode=NONE when non-zero digits would be truncated", () => {
      try {
        buildCanonicalDecimalDisplayMetadata({
          amount: "10.1234567",
          assetCode: "USDC",
          network: "testnet",
          roundingMode: "NONE",
          displayScale: 2,
        });
        fail("Expected DecimalDisplayMetadataError");
      } catch (err) {
        expect(err).toBeInstanceOf(DecimalDisplayMetadataError);
        expect((err as DecimalDisplayMetadataError).code).toBe("DISPLAY_ROUNDING_REQUIRED");
      }
    });

    it("rejects excess precision, out-of-range amounts, invalid scale, and network/passphrase mismatch", () => {
      expect(() =>
        buildCanonicalDecimalDisplayMetadata({
          amount: "1.12345678",
          assetCode: "USDC",
          network: "testnet",
        }),
      ).toThrow(DecimalDisplayMetadataError);

      expect(() =>
        buildCanonicalDecimalDisplayMetadata({
          amount: "922337203685.4775808",
          assetCode: "USDC",
          network: "testnet",
        }),
      ).toThrow(DecimalDisplayMetadataError);

      expect(() =>
        buildCanonicalDecimalDisplayMetadata({
          amount: "10.00",
          assetCode: "USDC",
          network: "testnet",
          displayScale: 8,
        }),
      ).toThrow(DecimalDisplayMetadataError);

      expect(() =>
        buildCanonicalDecimalDisplayMetadata({
          amount: "10.00",
          assetCode: "USDC",
          network: "testnet",
          networkPassphrase: SYNTHETIC_MAINNET_PASSPHRASE,
        }),
      ).toThrow(DecimalDisplayMetadataError);
    });

    it("rejects cross-tenant mismatch (403) and stale contract version (409)", () => {
      expect(() =>
        buildCanonicalDecimalDisplayMetadata({
          amount: "10.00",
          assetCode: "USDC",
          network: "testnet",
          tenantId: SYNTHETIC_DISPLAY_TENANT_B,
          expectedTenantId: SYNTHETIC_DISPLAY_TENANT_A,
        }),
      ).toThrow(DecimalDisplayAuthorizationError);

      expect(() =>
        buildHighRiskResponseDisplayMetadata({
          timestamp: SYNTHETIC_DISPLAY_TIMESTAMP_ISO,
          amount: "10.00",
          assetCode: "USDC",
          network: "testnet",
          expectedContractVersion: "display-metadata.v2",
        }),
      ).toThrow(DecimalDisplayStateError);
    });
  });
});
