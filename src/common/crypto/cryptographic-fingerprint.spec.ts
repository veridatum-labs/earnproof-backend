import {
  compareCanonicalFingerprints,
  CRYPTO_FINGERPRINT_CONTRACT_VERSION,
  CRYPTO_FINGERPRINT_LIMITS,
  decodeGroupedFingerprintToBytes,
  FingerprintAuthorizationError,
  FingerprintFormatError,
  FingerprintStateError,
  formatCanonicalFingerprint,
} from "./cryptographic-fingerprint";
import {
  SYNTHETIC_32_BYTE_ALT_HEX,
  SYNTHETIC_32_BYTE_HEX,
  SYNTHETIC_32_BYTE_UPPER_HEX,
  SYNTHETIC_48_BYTE_HEX,
  SYNTHETIC_64_BYTE_HEX,
  SYNTHETIC_CONTRACT_STRKEY,
  SYNTHETIC_TENANT_A,
  SYNTHETIC_TENANT_B,
} from "../../../test/fixtures/canonical-fingerprint.fixtures";

describe("cryptographic-fingerprint", () => {
  describe("positive formatting and lossless byte preservation", () => {
    it("formats keys, hashes, signatures, and contract IDs canonically without altering underlying bytes", () => {
      const originalBuffer = Buffer.from(SYNTHETIC_32_BYTE_HEX, "hex");
      const snapshot = Uint8Array.from(originalBuffer);

      const fp = formatCanonicalFingerprint({
        kind: "hash",
        algorithm: "sha256",
        input: originalBuffer,
        tenantId: SYNTHETIC_TENANT_A,
      });

      // Mutate caller's buffer after formatting to verify defensive copy
      originalBuffer.fill(0);

      expect(fp.contractVersion).toBe(CRYPTO_FINGERPRINT_CONTRACT_VERSION);
      expect(fp.byteLength).toBe(32);
      expect(fp.rawHex).toBe(SYNTHETIC_32_BYTE_HEX);
      expect(fp.grouped).toBe(
        "0011:2233:4455:6677:8899:aabb:ccdd:eeff:0011:2233:4455:6677:8899:aabb:ccdd:eeff",
      );
      expect(fp.prefixed).toBe(`sha256:${SYNTHETIC_32_BYTE_HEX}`);
      expect(fp.shortDisplay).toBe("0011:2233:4455:6677");
      expect(fp.grouping).toEqual({
        scheme: "hex4-colon",
        groupSize: 4,
        groupCount: 16,
        separator: ":",
        case: "lower",
      });
      expect(fp.comparison).toEqual({
        mode: "constant-time-bytes",
        comparableKey: "crypto-fingerprint.v1:hash:sha256",
        strictAlgorithmMatch: true,
        strictKindMatch: true,
        byteLength: 32,
      });

      // Round-trip grouped string back to bytes and assert exact byte equality
      const roundTripped = decodeGroupedFingerprintToBytes(fp.grouped);
      expect(Buffer.from(roundTripped).equals(Buffer.from(snapshot))).toBe(true);
    });

    it("produces identical canonical output across hex, uppercase hex, 0x-hex, base64, base64url, and grouped-hex", () => {
      const raw = Buffer.from(SYNTHETIC_32_BYTE_HEX, "hex");
      const fromHex = formatCanonicalFingerprint({ kind: "key", algorithm: "ed25519", input: SYNTHETIC_32_BYTE_HEX });
      const fromUpper = formatCanonicalFingerprint({ kind: "key", algorithm: "ed25519", input: `0x${SYNTHETIC_32_BYTE_UPPER_HEX}` });
      const fromB64 = formatCanonicalFingerprint({ kind: "key", algorithm: "ed25519", input: raw.toString("base64"), encoding: "base64" });
      const fromB64Url = formatCanonicalFingerprint({ kind: "key", algorithm: "ed25519", input: raw.toString("base64url"), encoding: "base64url" });
      const fromGrouped = formatCanonicalFingerprint({ kind: "key", algorithm: "ed25519", input: fromHex.grouped, encoding: "grouped-hex" });

      expect(fromUpper).toEqual(fromHex);
      expect(fromB64).toEqual(fromHex);
      expect(fromB64Url).toEqual(fromHex);
      expect(fromGrouped).toEqual(fromHex);
    });

    it("supports sha384 (48 bytes), sha512/ed25519 signature (64 bytes exact max boundary), and Stellar contract strkey", () => {
      const sha384 = formatCanonicalFingerprint({ kind: "hash", algorithm: "sha384", input: SYNTHETIC_48_BYTE_HEX });
      expect(sha384.byteLength).toBe(48);
      expect(sha384.grouping.groupCount).toBe(24);

      const edSig = formatCanonicalFingerprint({ kind: "signature", algorithm: "ed25519", input: SYNTHETIC_64_BYTE_HEX });
      expect(edSig.byteLength).toBe(CRYPTO_FINGERPRINT_LIMITS.maxBytes);
      expect(edSig.grouping.groupCount).toBe(32);

      const contractFp = formatCanonicalFingerprint({
        kind: "contract_id",
        algorithm: "strkey-contract",
        input: SYNTHETIC_CONTRACT_STRKEY,
      });
      expect(contractFp.byteLength).toBe(32);
      expect(contractFp.kind).toBe("contract_id");
      expect(contractFp.algorithm).toBe("strkey-contract");
    });
  });

  describe("negative, unsupported algorithm, and exact boundary cases", () => {
    it("rejects unsupported algorithms and mismatched algorithm/kind pairs with stable error codes", () => {
      try {
        formatCanonicalFingerprint({ kind: "hash", algorithm: "md5", input: SYNTHETIC_32_BYTE_HEX });
        fail("Expected FingerprintFormatError");
      } catch (err) {
        expect(err).toBeInstanceOf(FingerprintFormatError);
        expect((err as FingerprintFormatError).code).toBe("FINGERPRINT_UNSUPPORTED_ALGORITHM");
      }

      try {
        formatCanonicalFingerprint({ kind: "signature", algorithm: "sha512", input: SYNTHETIC_64_BYTE_HEX });
        fail("Expected FingerprintFormatError");
      } catch (err) {
        expect(err).toBeInstanceOf(FingerprintFormatError);
        expect((err as FingerprintFormatError).code).toBe("FINGERPRINT_UNSUPPORTED_ALGORITHM");
      }
    });

    it("rejects unsupported contractVersion, empty input, 65-byte overflow, and byte-length mismatch", () => {
      expect(() =>
        formatCanonicalFingerprint({
          contractVersion: "crypto-fingerprint.v99",
          kind: "hash",
          algorithm: "sha256",
          input: SYNTHETIC_32_BYTE_HEX,
        }),
      ).toThrow(FingerprintFormatError);

      expect(() =>
        formatCanonicalFingerprint({ kind: "hash", algorithm: "sha256", input: "" }),
      ).toThrow(FingerprintFormatError);

      // 65 bytes (exact maxBytes + 1)
      expect(() =>
        formatCanonicalFingerprint({
          kind: "hash",
          algorithm: "sha512",
          input: Buffer.alloc(CRYPTO_FINGERPRINT_LIMITS.maxBytes + 1, 1),
        }),
      ).toThrow(FingerprintFormatError);

      // Wrong byte length for sha256 (31 bytes)
      expect(() =>
        formatCanonicalFingerprint({
          kind: "hash",
          algorithm: "sha256",
          input: Buffer.alloc(31, 1),
        }),
      ).toThrow(FingerprintFormatError);
    });
  });

  describe("comparison, authorization, stale-state, and concurrency", () => {
    it("compares compatible fingerprints in constant time and rejects incompatible/cross-tenant/stale-version comparisons", () => {
      const a1 = formatCanonicalFingerprint({
        kind: "hash",
        algorithm: "sha256",
        input: SYNTHETIC_32_BYTE_HEX,
        tenantId: SYNTHETIC_TENANT_A,
      });
      const a2 = formatCanonicalFingerprint({
        kind: "hash",
        algorithm: "sha256",
        input: SYNTHETIC_32_BYTE_UPPER_HEX,
        tenantId: SYNTHETIC_TENANT_A,
      });
      const aDiff = formatCanonicalFingerprint({
        kind: "hash",
        algorithm: "sha256",
        input: SYNTHETIC_32_BYTE_ALT_HEX,
        tenantId: SYNTHETIC_TENANT_A,
      });
      const b1 = formatCanonicalFingerprint({
        kind: "hash",
        algorithm: "sha256",
        input: SYNTHETIC_32_BYTE_HEX,
        tenantId: SYNTHETIC_TENANT_B,
      });
      const keyFp = formatCanonicalFingerprint({
        kind: "key",
        algorithm: "sha256",
        input: SYNTHETIC_32_BYTE_HEX,
        tenantId: SYNTHETIC_TENANT_A,
      });

      expect(compareCanonicalFingerprints(a1, a2, { expectedTenantId: SYNTHETIC_TENANT_A }).equal).toBe(true);
      expect(compareCanonicalFingerprints(a1, aDiff, { expectedTenantId: SYNTHETIC_TENANT_A }).equal).toBe(false);

      // Cross-tenant comparison rejected
      expect(() => compareCanonicalFingerprints(a1, b1)).toThrow(FingerprintAuthorizationError);
      expect(() =>
        compareCanonicalFingerprints(a1, a2, { expectedTenantId: SYNTHETIC_TENANT_B }),
      ).toThrow(FingerprintAuthorizationError);

      // Incompatible kind rejected
      expect(() => compareCanonicalFingerprints(a1, keyFp)).toThrow(FingerprintFormatError);

      // Stale contract version rejected
      const stale = { ...a2, contractVersion: "crypto-fingerprint.v0" as never };
      expect(() => compareCanonicalFingerprints(a1, stale)).toThrow(FingerprintStateError);
    });

    it("is deterministic under concurrent parallel formatting", async () => {
      const results = await Promise.all(
        Array.from({ length: 20 }, () =>
          Promise.resolve(
            formatCanonicalFingerprint({
              kind: "hash",
              algorithm: "sha256",
              input: SYNTHETIC_32_BYTE_HEX,
              tenantId: SYNTHETIC_TENANT_A,
            }),
          ),
        ),
      );

      for (const res of results) {
        expect(res).toEqual(results[0]);
      }
    });
  });
});
