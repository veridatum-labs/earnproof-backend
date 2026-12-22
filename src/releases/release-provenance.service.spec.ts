import { ConfigService } from "@nestjs/config";
import {
  RELEASE_PROVENANCE_MAX_BYTES,
  containsBuildOrDeploymentSecrets,
  loadReleaseProvenance,
} from "./release-provenance";
import { ReleaseProvenanceService } from "./release-provenance.service";
import {
  SYNTHETIC_PROVENANCE_HMAC_SECRET,
  SYNTHETIC_PROVENANCE_KEY_ID,
  createSyntheticEd25519KeyPair,
  createSyntheticReleaseProvenanceInput,
} from "./testing/release-provenance.fixtures";

function createMockConfig(values: Record<string, unknown>): ConfigService {
  return {
    get: (key: string) => values[key],
  } as unknown as ConfigService;
}

describe("ReleaseProvenanceService", () => {
  const fixedNow = new Date("2026-12-22T10:10:00.000Z");

  it("reports absent when RELEASE_PROVENANCE_METADATA is unset", () => {
    const service = new ReleaseProvenanceService(createMockConfig({}));
    expect(service.isConfigured()).toBe(false);
    expect(service.state(fixedNow)).toEqual({ status: "absent" });
    expect(service.getEnvelope(fixedNow)).toBeNull();
    expect(service.operationalStatus(fixedNow)).toEqual({
      configured: false,
      status: "absent",
      reasons: [],
    });
  });

  it("publishes an immutable, signed, verifiable provenance envelope (hmac-sha256)", () => {
    const input = createSyntheticReleaseProvenanceInput();
    const service = new ReleaseProvenanceService(
      createMockConfig({
        "releaseProvenance.metadata": JSON.stringify(input),
        "releaseProvenance.signingSecret": SYNTHETIC_PROVENANCE_HMAC_SECRET,
        "releaseProvenance.keyId": SYNTHETIC_PROVENANCE_KEY_ID,
        "stellar.network": "testnet",
        nodeEnv: "test",
      }),
    );

    const state = service.state(fixedNow);
    expect(state.status).toBe("valid");
    if (state.status !== "valid") return;

    expect(state.envelope.provenance.releaseVersion).toBe(input.releaseVersion);
    expect(state.envelope.provenance.sourceRevision.commitSha).toBe(
      input.sourceRevision.commitSha,
    );
    expect(state.envelope.provenance.sbom.digest).toBe(input.sbom.digest);
    expect(Object.isFrozen(state.envelope)).toBe(true);
    expect(Object.isFrozen(state.envelope.provenance)).toBe(true);
    expect(Object.isFrozen(state.envelope.integrity)).toBe(true);

    // Never leaks signing secret anywhere in serialized output
    expect(JSON.stringify(state.envelope)).not.toContain(
      SYNTHETIC_PROVENANCE_HMAC_SECRET,
    );

    expect(service.verifyEnvelope(state.envelope, fixedNow)).toEqual({
      valid: true,
      digest: state.envelope.integrity.digest,
    });
  });

  it("supports ed25519 signing and public-key verification", () => {
    const { privateKeyPem, publicKeyPem } = createSyntheticEd25519KeyPair();
    const input = createSyntheticReleaseProvenanceInput({
      signer: {
        identity: "https://github.com/veridatum-labs/earnproof-backend",
        issuer: "https://token.actions.githubusercontent.com",
        keyId: "ed25519-key-1",
        algorithm: "ed25519",
      },
    });

    const service = new ReleaseProvenanceService(
      createMockConfig({
        "releaseProvenance.metadata": JSON.stringify(input),
        "releaseProvenance.signingPrivateKey": privateKeyPem,
        "releaseProvenance.signingPublicKey": publicKeyPem,
        "releaseProvenance.keyId": "ed25519-key-1",
        "stellar.network": "testnet",
        nodeEnv: "test",
      }),
    );

    const envelope = service.getEnvelope(fixedNow);
    expect(envelope).not.toBeNull();
    if (!envelope) return;

    expect(envelope.integrity.signatureAlgorithm).toBe("ed25519");
    expect(JSON.stringify(envelope)).not.toContain("PRIVATE KEY");
    expect(service.verifyEnvelope(envelope, fixedNow)).toEqual({
      valid: true,
      digest: envelope.integrity.digest,
    });
  });

  it("enforces per-release immutability and rejects conflicting provenance for the same releaseVersion", () => {
    const initial = createSyntheticReleaseProvenanceInput();
    const store: Record<string, unknown> = {
      "releaseProvenance.metadata": JSON.stringify(initial),
      "releaseProvenance.signingSecret": SYNTHETIC_PROVENANCE_HMAC_SECRET,
      "releaseProvenance.keyId": SYNTHETIC_PROVENANCE_KEY_ID,
      "stellar.network": "testnet",
      nodeEnv: "test",
    };

    const service = new ReleaseProvenanceService(createMockConfig(store));
    const first = service.state(fixedNow);
    expect(first.status).toBe("valid");

    // Mutating artifact digest for the SAME releaseVersion must fail closed
    const conflicting = createSyntheticReleaseProvenanceInput({
      artifact: {
        ...initial.artifact,
        digest: `sha256:${"f".repeat(64)}`,
      },
    });
    store["releaseProvenance.metadata"] = JSON.stringify(conflicting);

    const second = service.state(fixedNow);
    expect(second).toEqual({
      status: "invalid",
      reasons: ["provenance_immutable_conflict"],
    });
  });

  it("rejects payloads containing build or deployment secrets without echoing them", () => {
    const withToken = createSyntheticReleaseProvenanceInput({
      buildWorkflow: {
        ...createSyntheticReleaseProvenanceInput().buildWorkflow,
        workflowRef: "ghp_1234567890abcdefghij1234567890",
      },
    });

    const result = loadReleaseProvenance(JSON.stringify(withToken));
    expect(result).toEqual({
      status: "invalid",
      reasons: ["provenance_contains_secret_material"],
    });

    expect(
      containsBuildOrDeploymentSecrets({
        nested: { apiKey: "synthetic-value" },
      }),
    ).toBe(true);
    expect(
      containsBuildOrDeploymentSecrets({
        url: "postgresql://user:pass@localhost:5432/db",
      }),
    ).toBe(true);
  });

  it("enforces exact byte-size boundary, timestamp ordering, network/env mismatch, and staleness", () => {
    const oversized = "x".repeat(RELEASE_PROVENANCE_MAX_BYTES + 1);
    expect(loadReleaseProvenance(oversized)).toEqual({
      status: "invalid",
      reasons: ["provenance_too_large"],
    });

    const badOrder = createSyntheticReleaseProvenanceInput({
      buildWorkflow: {
        ...createSyntheticReleaseProvenanceInput().buildWorkflow,
        builtAt: "2026-12-22T12:00:00.000Z",
      },
      deploymentEnvironment: {
        ...createSyntheticReleaseProvenanceInput().deploymentEnvironment,
        deployedAt: "2026-12-22T11:00:00.000Z",
      },
    });
    expect(loadReleaseProvenance(JSON.stringify(badOrder))).toEqual({
      status: "invalid",
      reasons: ["provenance_timestamp_order_invalid"],
    });

    const valid = createSyntheticReleaseProvenanceInput();
    expect(
      loadReleaseProvenance(JSON.stringify(valid), {
        network: "mainnet",
        environment: "production",
      }),
    ).toEqual({
      status: "invalid",
      reasons: [
        "provenance_network_mismatch",
        "provenance_environment_mismatch",
      ],
    });

    // Stale check: deployedAt is 10:05:00Z, now is 10:10:01Z (301s > 300s)
    expect(
      loadReleaseProvenance(JSON.stringify(valid), {
        network: "testnet",
        environment: "test",
        maxAgeSeconds: 300,
        now: new Date("2026-12-22T10:10:01.000Z"),
      }),
    ).toEqual({
      status: "invalid",
      reasons: ["provenance_stale"],
    });
  });

  it("is deterministic under concurrent reads", async () => {
    const input = createSyntheticReleaseProvenanceInput();
    const service = new ReleaseProvenanceService(
      createMockConfig({
        "releaseProvenance.metadata": JSON.stringify(input),
        "releaseProvenance.signingSecret": SYNTHETIC_PROVENANCE_HMAC_SECRET,
        "releaseProvenance.keyId": SYNTHETIC_PROVENANCE_KEY_ID,
        "stellar.network": "testnet",
        nodeEnv: "test",
      }),
    );

    const results = await Promise.all(
      Array.from({ length: 20 }, () => Promise.resolve(service.state(fixedNow))),
    );

    const digests = new Set(
      results.map((r) => (r.status === "valid" ? r.envelope.integrity.digest : "")),
    );
    expect(digests.size).toBe(1);
    expect([...digests][0]).toMatch(/^[a-f0-9]{64}$/);
  });
});
