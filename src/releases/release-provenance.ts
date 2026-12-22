import { z } from "zod";
import {
  RELEASE_PROVENANCE_SCHEMA,
  RELEASE_PROVENANCE_SCHEMA_VERSION,
  ReleaseProvenanceIntegrity,
  ReleaseProvenanceSigningKey,
  ReleaseProvenanceVerificationKey,
  ReleaseProvenanceVerificationResult,
  VerifyReleaseProvenanceOptions,
  signReleaseProvenance,
  verifyReleaseProvenanceSignature,
} from "../common/crypto/release-provenance-signature";
import {
  STELLAR_NETWORK_NAMES,
  STELLAR_SECRET_SEED_PATTERN,
} from "../stellar/stellar-network";

/** Upper bound on raw release provenance JSON, matched by env.validation.ts. */
export const RELEASE_PROVENANCE_MAX_BYTES = 16_384;

const ISO_8601_UTC_PATTERN =
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/;
const SHA256_DIGEST_PATTERN = /^sha256:[a-f0-9]{64}$/;
const GIT_COMMIT_SHA_PATTERN = /^[a-f0-9]{40}$/;
const SAFE_REPO_SLUG_PATTERN =
  /^[A-Za-z0-9_.-]{1,100}\/[A-Za-z0-9_.-]{1,100}$/;
const SAFE_VERSION_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$/;
const SAFE_REF_PATTERN = /^[A-Za-z0-9._/-]{1,128}$/;
const SAFE_REGION_PATTERN = /^[a-z0-9-]{1,64}$/;

const SECRET_KEY_NAME_PATTERN =
  /(secret|password|passwd|token|private[_-]?key|api[_-]?key|credential|authorization|cookie|session[_-]?key)/i;

const SECRET_VALUE_PATTERNS: readonly RegExp[] = [
  STELLAR_SECRET_SEED_PATTERN,
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/,
  /\b(?:ghp|ghs|gho|ghu|github_pat)_[A-Za-z0-9_]{10,}\b/,
  /\bAKIA[0-9A-Z]{16}\b/,
  /\b(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{10,}\b/,
  /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/,
  /\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}\b/i,
  /\b(?:postgres|postgresql|redis|rediss|mysql|mongodb):\/\/[^/\s]+:[^@\s]+@/i,
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/,
];

const isoTimestampSchema = z
  .string()
  .regex(ISO_8601_UTC_PATTERN)
  .refine((val) => Number.isFinite(Date.parse(val)));

const releaseProvenanceInputSchema = z.strictObject({
  schemaVersion: z.literal(RELEASE_PROVENANCE_SCHEMA_VERSION),
  releaseVersion: z.string().regex(SAFE_VERSION_PATTERN),
  sourceRevision: z.strictObject({
    repository: z.string().regex(SAFE_REPO_SLUG_PATTERN),
    commitSha: z.string().regex(GIT_COMMIT_SHA_PATTERN),
    branch: z.string().regex(SAFE_REF_PATTERN).optional(),
    tag: z.string().regex(SAFE_REF_PATTERN).optional(),
  }),
  buildWorkflow: z.strictObject({
    provider: z.enum([
      "github-actions",
      "gitlab-ci",
      "circleci",
      "buildkite",
      "custom",
    ]),
    workflowName: z.string().min(1).max(128),
    workflowRef: z.string().min(1).max(256),
    runId: z.string().min(1).max(128),
    runAttempt: z.number().int().min(1).max(100),
    builtAt: isoTimestampSchema,
  }),
  artifact: z.strictObject({
    name: z.string().min(1).max(128),
    digest: z.string().regex(SHA256_DIGEST_PATTERN),
    mediaType: z.string().min(1).max(128).optional(),
  }),
  signer: z.strictObject({
    identity: z.string().min(1).max(256),
    issuer: z.string().min(1).max(256),
    keyId: z.string().min(1).max(128),
    algorithm: z.enum(["ed25519", "hmac-sha256"]),
  }),
  sbom: z.strictObject({
    format: z.enum(["spdx-json", "cyclonedx-json"]),
    digest: z.string().regex(SHA256_DIGEST_PATTERN),
    specVersion: z.string().min(1).max(32),
  }),
  deploymentEnvironment: z.strictObject({
    environment: z.enum(["development", "staging", "production", "test"]),
    network: z.enum(STELLAR_NETWORK_NAMES),
    region: z.string().regex(SAFE_REGION_PATTERN).optional(),
    deployedAt: isoTimestampSchema,
  }),
});

export type ReleaseProvenanceInput = z.infer<
  typeof releaseProvenanceInputSchema
>;

export interface ReleaseProvenanceDocument {
  schema: typeof RELEASE_PROVENANCE_SCHEMA;
  schemaVersion: typeof RELEASE_PROVENANCE_SCHEMA_VERSION;
  releaseVersion: string;
  sourceRevision: {
    repository: string;
    commitSha: string;
    branch?: string;
    tag?: string;
  };
  buildWorkflow: {
    provider: "github-actions" | "gitlab-ci" | "circleci" | "buildkite" | "custom";
    workflowName: string;
    workflowRef: string;
    runId: string;
    runAttempt: number;
    builtAt: string;
  };
  artifact: {
    name: string;
    digest: string;
    mediaType?: string;
  };
  signer: {
    identity: string;
    issuer: string;
    keyId: string;
    algorithm: "ed25519" | "hmac-sha256";
  };
  sbom: {
    format: "spdx-json" | "cyclonedx-json";
    digest: string;
    specVersion: string;
  };
  deploymentEnvironment: {
    environment: "development" | "staging" | "production" | "test";
    network: (typeof STELLAR_NETWORK_NAMES)[number];
    region?: string;
    deployedAt: string;
  };
}

export interface ReleaseProvenanceEnvelope {
  provenance: ReleaseProvenanceDocument;
  integrity: ReleaseProvenanceIntegrity;
}

export interface ReleaseProvenanceRuntimeContext {
  network?: string;
  environment?: string;
  maxAgeSeconds?: number;
  now?: Date;
}

export type ReleaseProvenanceLoadResult =
  | { status: "absent" }
  | { status: "invalid"; reasons: string[] }
  | { status: "valid"; input: ReleaseProvenanceInput };

/**
 * Recursively scans a parsed JSON value for build or deployment secrets
 * (private keys, tokens, Stellar seeds, credentials in URLs, or secret keys).
 */
export function containsBuildOrDeploymentSecrets(value: unknown): boolean {
  if (typeof value === "string") {
    return SECRET_VALUE_PATTERNS.some((pattern) => pattern.test(value));
  }

  if (Array.isArray(value)) {
    return value.some((item) => containsBuildOrDeploymentSecrets(item));
  }

  if (value !== null && typeof value === "object") {
    for (const [key, entry] of Object.entries(value)) {
      if (SECRET_KEY_NAME_PATTERN.test(key)) {
        return true;
      }
      if (containsBuildOrDeploymentSecrets(entry)) {
        return true;
      }
    }
  }

  return false;
}

/**
 * Parses and validates raw release provenance metadata against the strict
 * schema, secret-leak guard, and runtime environment consistency checks.
 * Never echoes operator-supplied values in failure reasons.
 */
export function loadReleaseProvenance(
  raw: string | undefined,
  runtime: ReleaseProvenanceRuntimeContext = {},
): ReleaseProvenanceLoadResult {
  if (raw === undefined || raw.trim() === "") {
    return { status: "absent" };
  }

  if (Buffer.byteLength(raw, "utf8") > RELEASE_PROVENANCE_MAX_BYTES) {
    return { status: "invalid", reasons: ["provenance_too_large"] };
  }

  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(raw);
  } catch {
    return { status: "invalid", reasons: ["provenance_malformed_json"] };
  }

  if (containsBuildOrDeploymentSecrets(parsedJson)) {
    return {
      status: "invalid",
      reasons: ["provenance_contains_secret_material"],
    };
  }

  const parsed = releaseProvenanceInputSchema.safeParse(parsedJson);
  if (!parsed.success) {
    return { status: "invalid", reasons: ["provenance_schema_invalid"] };
  }

  const input = parsed.data;
  const reasons: string[] = [];

  const builtAtMs = Date.parse(input.buildWorkflow.builtAt);
  const deployedAtMs = Date.parse(input.deploymentEnvironment.deployedAt);
  if (builtAtMs > deployedAtMs) {
    reasons.push("provenance_timestamp_order_invalid");
  }

  if (
    runtime.network &&
    input.deploymentEnvironment.network !== runtime.network
  ) {
    reasons.push("provenance_network_mismatch");
  }

  if (
    runtime.environment &&
    input.deploymentEnvironment.environment !== runtime.environment
  ) {
    reasons.push("provenance_environment_mismatch");
  }

  if (
    typeof runtime.maxAgeSeconds === "number" &&
    Number.isFinite(runtime.maxAgeSeconds) &&
    runtime.maxAgeSeconds > 0
  ) {
    const nowMs = (runtime.now ?? new Date()).getTime();
    if (nowMs - deployedAtMs > runtime.maxAgeSeconds * 1_000) {
      reasons.push("provenance_stale");
    }
  }

  if (reasons.length > 0) {
    return { status: "invalid", reasons };
  }

  return { status: "valid", input };
}

function deepFreeze<T>(value: T): T {
  if (value !== null && typeof value === "object") {
    Object.freeze(value);
    for (const entry of Object.values(value as Record<string, unknown>)) {
      deepFreeze(entry);
    }
  }
  return value;
}

/**
 * Builds the versioned, immutable release provenance document from validated input.
 */
export function buildReleaseProvenanceDocument(
  input: ReleaseProvenanceInput,
): ReleaseProvenanceDocument {
  const document: ReleaseProvenanceDocument = {
    schema: RELEASE_PROVENANCE_SCHEMA,
    schemaVersion: RELEASE_PROVENANCE_SCHEMA_VERSION,
    releaseVersion: input.releaseVersion,
    sourceRevision: {
      repository: input.sourceRevision.repository,
      commitSha: input.sourceRevision.commitSha,
      ...(input.sourceRevision.branch
        ? { branch: input.sourceRevision.branch }
        : {}),
      ...(input.sourceRevision.tag ? { tag: input.sourceRevision.tag } : {}),
    },
    buildWorkflow: {
      provider: input.buildWorkflow.provider,
      workflowName: input.buildWorkflow.workflowName,
      workflowRef: input.buildWorkflow.workflowRef,
      runId: input.buildWorkflow.runId,
      runAttempt: input.buildWorkflow.runAttempt,
      builtAt: input.buildWorkflow.builtAt,
    },
    artifact: {
      name: input.artifact.name,
      digest: input.artifact.digest,
      ...(input.artifact.mediaType
        ? { mediaType: input.artifact.mediaType }
        : {}),
    },
    signer: {
      identity: input.signer.identity,
      issuer: input.signer.issuer,
      keyId: input.signer.keyId,
      algorithm: input.signer.algorithm,
    },
    sbom: {
      format: input.sbom.format,
      digest: input.sbom.digest,
      specVersion: input.sbom.specVersion,
    },
    deploymentEnvironment: {
      environment: input.deploymentEnvironment.environment,
      network: input.deploymentEnvironment.network,
      ...(input.deploymentEnvironment.region
        ? { region: input.deploymentEnvironment.region }
        : {}),
      deployedAt: input.deploymentEnvironment.deployedAt,
    },
  };

  return deepFreeze(document);
}

/**
 * Seals a validated release provenance document with a cryptographic signature.
 */
export function sealReleaseProvenance(
  document: ReleaseProvenanceDocument,
  signingKey: ReleaseProvenanceSigningKey,
  signedAt: Date = new Date(),
): ReleaseProvenanceEnvelope {
  const integrity = signReleaseProvenance(document, signingKey, signedAt);
  return deepFreeze({
    provenance: document,
    integrity,
  });
}

/**
 * Verifies a signed release provenance envelope.
 */
export function verifyReleaseProvenanceEnvelope(
  envelope: ReleaseProvenanceEnvelope,
  verifier: ReleaseProvenanceVerificationKey,
  options: VerifyReleaseProvenanceOptions = {},
): ReleaseProvenanceVerificationResult {
  return verifyReleaseProvenanceSignature(
    envelope.provenance,
    envelope.integrity,
    verifier,
    options,
  );
}
