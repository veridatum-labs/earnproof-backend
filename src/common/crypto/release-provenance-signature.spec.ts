import {
  RELEASE_PROVENANCE_CANONICALIZATION,
  RELEASE_PROVENANCE_DIGEST_ALGORITHM,
  computeReleaseProvenanceDigest,
  signReleaseProvenance,
  verifyReleaseProvenanceSignature,
} from "./release-provenance-signature";
import {
  SYNTHETIC_PROVENANCE_HMAC_SECRET,
  SYNTHETIC_PROVENANCE_KEY_ID,
  createSyntheticEd25519KeyPair,
} from "../../releases/testing/release-provenance.fixtures";

describe("release-provenance-signature", () => {
  const payload = {
    releaseVersion: "1.4.0+build.42",
    sourceRevision: { commitSha: "a".repeat(40), repository: "org/repo" },
    artifact: { digest: `sha256:${"b".repeat(64)}` },
  };

  const fixedTime = new Date("2026-12-22T12:00:00.000Z");

  it("produces deterministic digests regardless of object key order", () => {
    const reordered = {
      artifact: { digest: `sha256:${"b".repeat(64)}` },
      sourceRevision: { repository: "org/repo", commitSha: "a".repeat(40) },
      releaseVersion: "1.4.0+build.42",
    };

    expect(computeReleaseProvenanceDigest(payload)).toBe(
      computeReleaseProvenanceDigest(reordered),
    );
  });

  it("signs and verifies with hmac-sha256", () => {
    const integrity = signReleaseProvenance(
      payload,
      {
        algorithm: "hmac-sha256",
        keyId: SYNTHETIC_PROVENANCE_KEY_ID,
        secret: SYNTHETIC_PROVENANCE_HMAC_SECRET,
      },
      fixedTime,
    );

    expect(integrity.canonicalization).toBe(RELEASE_PROVENANCE_CANONICALIZATION);
    expect(integrity.digestAlgorithm).toBe(RELEASE_PROVENANCE_DIGEST_ALGORITHM);
    expect(integrity.signatureAlgorithm).toBe("hmac-sha256");

    const verification = verifyReleaseProvenanceSignature(
      payload,
      integrity,
      {
        algorithm: "hmac-sha256",
        keyId: SYNTHETIC_PROVENANCE_KEY_ID,
        secret: SYNTHETIC_PROVENANCE_HMAC_SECRET,
      },
      { now: fixedTime },
    );

    expect(verification).toEqual({ valid: true, digest: integrity.digest });
  });

  it("signs and verifies with ed25519 keypair", () => {
    const { privateKeyPem, publicKeyPem } = createSyntheticEd25519KeyPair();

    const integrity = signReleaseProvenance(
      payload,
      {
        algorithm: "ed25519",
        keyId: "ed25519-release-v1",
        privateKeyPem,
      },
      fixedTime,
    );

    const verification = verifyReleaseProvenanceSignature(
      payload,
      integrity,
      {
        algorithm: "ed25519",
        keyId: "ed25519-release-v1",
        publicKeyPem,
      },
      { now: fixedTime },
    );

    expect(verification).toEqual({ valid: true, digest: integrity.digest });
  });

  it("rejects tampered payloads with digest_mismatch", () => {
    const integrity = signReleaseProvenance(
      payload,
      {
        algorithm: "hmac-sha256",
        keyId: SYNTHETIC_PROVENANCE_KEY_ID,
        secret: SYNTHETIC_PROVENANCE_HMAC_SECRET,
      },
      fixedTime,
    );

    const tampered = { ...payload, releaseVersion: "1.4.1" };
    const result = verifyReleaseProvenanceSignature(
      tampered,
      integrity,
      {
        algorithm: "hmac-sha256",
        keyId: SYNTHETIC_PROVENANCE_KEY_ID,
        secret: SYNTHETIC_PROVENANCE_HMAC_SECRET,
      },
      { now: fixedTime },
    );

    expect(result).toEqual({ valid: false, reason: "digest_mismatch" });
  });

  it("rejects wrong verification key with invalid_signature", () => {
    const integrity = signReleaseProvenance(
      payload,
      {
        algorithm: "hmac-sha256",
        keyId: SYNTHETIC_PROVENANCE_KEY_ID,
        secret: SYNTHETIC_PROVENANCE_HMAC_SECRET,
      },
      fixedTime,
    );

    const result = verifyReleaseProvenanceSignature(
      payload,
      integrity,
      {
        algorithm: "hmac-sha256",
        keyId: SYNTHETIC_PROVENANCE_KEY_ID,
        secret: "different-synthetic-secret-value-0000",
      },
      { now: fixedTime },
    );

    expect(result).toEqual({ valid: false, reason: "invalid_signature" });
  });

  it("rejects keyId mismatch and algorithm mismatch", () => {
    const integrity = signReleaseProvenance(
      payload,
      {
        algorithm: "hmac-sha256",
        keyId: SYNTHETIC_PROVENANCE_KEY_ID,
        secret: SYNTHETIC_PROVENANCE_HMAC_SECRET,
      },
      fixedTime,
    );

    expect(
      verifyReleaseProvenanceSignature(
        payload,
        integrity,
        {
          algorithm: "hmac-sha256",
          keyId: "other-key",
          secret: SYNTHETIC_PROVENANCE_HMAC_SECRET,
        },
        { now: fixedTime },
      ),
    ).toEqual({ valid: false, reason: "key_id_mismatch" });

    const { publicKeyPem } = createSyntheticEd25519KeyPair();
    expect(
      verifyReleaseProvenanceSignature(
        payload,
        integrity,
        {
          algorithm: "ed25519",
          keyId: SYNTHETIC_PROVENANCE_KEY_ID,
          publicKeyPem,
        },
        { now: fixedTime },
      ),
    ).toEqual({ valid: false, reason: "algorithm_mismatch" });
  });

  it("enforces exact stale-state and future-skew boundaries", () => {
    const integrity = signReleaseProvenance(
      payload,
      {
        algorithm: "hmac-sha256",
        keyId: SYNTHETIC_PROVENANCE_KEY_ID,
        secret: SYNTHETIC_PROVENANCE_HMAC_SECRET,
      },
      fixedTime,
    );

    // Exact boundary: age === maxAgeMs is valid
    expect(
      verifyReleaseProvenanceSignature(
        payload,
        integrity,
        {
          algorithm: "hmac-sha256",
          keyId: SYNTHETIC_PROVENANCE_KEY_ID,
          secret: SYNTHETIC_PROVENANCE_HMAC_SECRET,
        },
        {
          now: new Date(fixedTime.getTime() + 60_000),
          maxAgeMs: 60_000,
        },
      ),
    ).toEqual({ valid: true, digest: integrity.digest });

    // 1ms past maxAgeMs is expired
    expect(
      verifyReleaseProvenanceSignature(
        payload,
        integrity,
        {
          algorithm: "hmac-sha256",
          keyId: SYNTHETIC_PROVENANCE_KEY_ID,
          secret: SYNTHETIC_PROVENANCE_HMAC_SECRET,
        },
        {
          now: new Date(fixedTime.getTime() + 60_001),
          maxAgeMs: 60_000,
        },
      ),
    ).toEqual({ valid: false, reason: "signature_expired" });

    // 1ms past maxFutureSkewMs is rejected
    expect(
      verifyReleaseProvenanceSignature(
        payload,
        integrity,
        {
          algorithm: "hmac-sha256",
          keyId: SYNTHETIC_PROVENANCE_KEY_ID,
          secret: SYNTHETIC_PROVENANCE_HMAC_SECRET,
        },
        {
          now: new Date(fixedTime.getTime() - 60_001),
          maxFutureSkewMs: 60_000,
        },
      ),
    ).toEqual({ valid: false, reason: "signature_from_future" });
  });
});
