import {
  CRYPTO_FINGERPRINT_LIMITS,
  FingerprintAuthorizationError,
  FingerprintFormatError,
} from "../crypto/cryptographic-fingerprint";
import {
  formatContractIdentifierFingerprint,
  formatFingerprintBatch,
  formatHashFingerprint,
  formatKeyFingerprint,
  formatSignatureFingerprint,
} from "./canonical-fingerprint.formatter";
import {
  SYNTHETIC_32_BYTE_HEX,
  SYNTHETIC_64_BYTE_HEX,
  SYNTHETIC_CONTRACT_STRKEY,
  SYNTHETIC_TENANT_A,
  SYNTHETIC_TENANT_B,
} from "../../../test/fixtures/canonical-fingerprint.fixtures";

describe("canonical-fingerprint.formatter", () => {
  it("formats keys, hashes, signatures, and contract IDs via typed helpers", () => {
    const k = formatKeyFingerprint({ input: SYNTHETIC_32_BYTE_HEX, algorithm: "ed25519", tenantId: SYNTHETIC_TENANT_A });
    const h = formatHashFingerprint({ input: SYNTHETIC_32_BYTE_HEX, algorithm: "sha256", tenantId: SYNTHETIC_TENANT_A });
    const s = formatSignatureFingerprint({ input: SYNTHETIC_64_BYTE_HEX, algorithm: "ed25519", tenantId: SYNTHETIC_TENANT_A });
    const c = formatContractIdentifierFingerprint({ input: SYNTHETIC_CONTRACT_STRKEY, tenantId: SYNTHETIC_TENANT_A });

    expect(k.kind).toBe("key");
    expect(h.kind).toBe("hash");
    expect(s.kind).toBe("signature");
    expect(c.kind).toBe("contract_id");
  });

  it("enforces exact batch size boundary (100 allowed, 101 rejected) and tenant isolation", () => {
    const exactBatch = Array.from({ length: CRYPTO_FINGERPRINT_LIMITS.maxBatchItems }, () => ({
      kind: "hash" as const,
      algorithm: "sha256",
      input: SYNTHETIC_32_BYTE_HEX,
    }));

    const ok = formatFingerprintBatch(exactBatch, { tenantId: SYNTHETIC_TENANT_A });
    expect(ok.count).toBe(CRYPTO_FINGERPRINT_LIMITS.maxBatchItems);
    expect(ok.items[0]?.tenantId).toBe(SYNTHETIC_TENANT_A);

    const overBatch = [...exactBatch, exactBatch[0]];
    expect(() =>
      formatFingerprintBatch(overBatch, { tenantId: SYNTHETIC_TENANT_A }),
    ).toThrow(FingerprintFormatError);

    expect(() =>
      formatFingerprintBatch(
        [{ kind: "hash", algorithm: "sha256", input: SYNTHETIC_32_BYTE_HEX, tenantId: SYNTHETIC_TENANT_B }],
        { tenantId: SYNTHETIC_TENANT_A },
      ),
    ).toThrow(FingerprintAuthorizationError);
  });
});
