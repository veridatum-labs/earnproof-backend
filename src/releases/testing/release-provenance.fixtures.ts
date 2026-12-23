import { generateKeyPairSync } from "crypto";
import { ReleaseProvenanceInput } from "../release-provenance";

/**
 * Synthetic-only fixtures for release provenance tests.
 * Never contains real secrets, credentials, or production deployment data.
 */
export const SYNTHETIC_PROVENANCE_HMAC_SECRET =
  "synthetic-release-provenance-test-secret-0123456789abcdef";

export const SYNTHETIC_PROVENANCE_KEY_ID = "release-signer-v1";

export function createSyntheticEd25519KeyPair(): {
  privateKeyPem: string;
  publicKeyPem: string;
} {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  return {
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
  };
}

export function createSyntheticReleaseProvenanceInput(
  overrides: Partial<ReleaseProvenanceInput> = {},
): ReleaseProvenanceInput {
  const base: ReleaseProvenanceInput = {
    schemaVersion: 1,
    releaseVersion: "1.4.0+build.42",
    sourceRevision: {
      repository: "veridatum-labs/earnproof-backend",
      commitSha: "a".repeat(40),
      branch: "develop",
      tag: "v1.4.0",
    },
    buildWorkflow: {
      provider: "github-actions",
      workflowName: "release-build",
      workflowRef:
        "veridatum-labs/earnproof-backend/.github/workflows/release.yml@refs/tags/v1.4.0",
      runId: "9876543210",
      runAttempt: 1,
      builtAt: "2026-12-22T10:00:00.000Z",
    },
    artifact: {
      name: "earnproof-backend-1.4.0.tar.gz",
      digest: `sha256:${"b".repeat(64)}`,
      mediaType: "application/vnd.oci.image.manifest.v1+json",
    },
    signer: {
      identity:
        "https://github.com/veridatum-labs/earnproof-backend/.github/workflows/release.yml@refs/tags/v1.4.0",
      issuer: "https://token.actions.githubusercontent.com",
      keyId: SYNTHETIC_PROVENANCE_KEY_ID,
      algorithm: "hmac-sha256",
    },
    sbom: {
      format: "cyclonedx-json",
      digest: `sha256:${"c".repeat(64)}`,
      specVersion: "1.5",
    },
    deploymentEnvironment: {
      environment: "test",
      network: "testnet",
      region: "us-east-1",
      deployedAt: "2026-12-22T10:05:00.000Z",
    },
  };

  return {
    ...base,
    ...overrides,
  };
}
