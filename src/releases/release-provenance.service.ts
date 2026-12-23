import { Injectable } from "@nestjs/common";
import { ConfigService } from "@nestjs/config";
import {
  ReleaseProvenanceSigningKey,
  ReleaseProvenanceVerificationKey,
  computeReleaseProvenanceDigest,
} from "../common/crypto/release-provenance-signature";
import {
  ReleaseProvenanceEnvelope,
  ReleaseProvenanceRuntimeContext,
  buildReleaseProvenanceDocument,
  loadReleaseProvenance,
  sealReleaseProvenance,
  verifyReleaseProvenanceEnvelope,
} from "./release-provenance";

export type ReleaseProvenanceState =
  | { status: "absent" }
  | { status: "invalid"; reasons: string[] }
  | { status: "valid"; envelope: ReleaseProvenanceEnvelope };

export interface ReleaseProvenanceOperationalStatus {
  configured: boolean;
  status: "absent" | "invalid" | "valid";
  reasons: string[];
  releaseVersion?: string;
  digest?: string;
  keyId?: string;
  signatureAlgorithm?: string;
}

export interface VerifyEnvelopeOutcome {
  valid: boolean;
  digest?: string;
  reason?: string;
}

/**
 * Publishes and verifies signed release provenance metadata.
 *
 * Guarantees:
 * - Immutability per release: once a releaseVersion is sealed with a digest,
 *   any attempt to publish a different digest for the same releaseVersion is
 *   rejected deterministically with `provenance_immutable_conflict`.
 * - Secret safety: never exposes signing secrets, private keys, or raw
 *   operator input in responses or failure reasons.
 * - Deterministic derivation: memoized against exact input parameters and
 *   safe under concurrent reads.
 */
@Injectable()
export class ReleaseProvenanceService {
  private cached?: { key: string; state: ReleaseProvenanceState };
  private readonly immutableReleaseDigests = new Map<string, string>();

  constructor(private readonly config: ConfigService) {}

  isConfigured(): boolean {
    return this.state().status !== "absent";
  }

  state(now: Date = new Date()): ReleaseProvenanceState {
    const raw = this.config.get<string>("releaseProvenance.metadata");
    const runtime = this.runtime(now);
    const signingKey = this.resolveSigningKey();

    const cacheKey = JSON.stringify([
      raw ?? null,
      runtime.network ?? null,
      runtime.environment ?? null,
      runtime.maxAgeSeconds ?? null,
      signingKey ? `${signingKey.algorithm}:${signingKey.keyId}` : null,
    ]);

    if (
      this.cached?.key === cacheKey &&
      !runtime.maxAgeSeconds
    ) {
      return this.cached.state;
    }

    const derived = this.derive(raw, runtime, signingKey, now);
    this.cached = { key: cacheKey, state: derived };
    return derived;
  }

  getEnvelope(now: Date = new Date()): ReleaseProvenanceEnvelope | null {
    const current = this.state(now);
    return current.status === "valid" ? current.envelope : null;
  }

  operationalStatus(now: Date = new Date()): ReleaseProvenanceOperationalStatus {
    const current = this.state(now);

    if (current.status === "absent") {
      return {
        configured: false,
        status: "absent",
        reasons: [],
      };
    }

    if (current.status === "invalid") {
      return {
        configured: true,
        status: "invalid",
        reasons: [...current.reasons],
      };
    }

    return {
      configured: true,
      status: "valid",
      reasons: [],
      releaseVersion: current.envelope.provenance.releaseVersion,
      digest: current.envelope.integrity.digest,
      keyId: current.envelope.integrity.keyId,
      signatureAlgorithm: current.envelope.integrity.signatureAlgorithm,
    };
  }

  verifyEnvelope(
    envelope: ReleaseProvenanceEnvelope,
    now: Date = new Date(),
  ): VerifyEnvelopeOutcome {
    const verifier = this.resolveVerificationKey();
    if (!verifier) {
      return {
        valid: false,
        reason: "verification_key_unavailable",
      };
    }

    const maxAgeSeconds = this.config.get<number>(
      "releaseProvenance.maxAgeSeconds",
    );
    const maxAgeMs =
      typeof maxAgeSeconds === "number" &&
      Number.isFinite(maxAgeSeconds) &&
      maxAgeSeconds > 0
        ? maxAgeSeconds * 1_000
        : undefined;

    const result = verifyReleaseProvenanceEnvelope(envelope, verifier, {
      now,
      maxAgeMs,
    });

    if (!result.valid) {
      return {
        valid: false,
        reason: result.reason,
      };
    }

    const recordedDigest = this.immutableReleaseDigests.get(
      envelope.provenance.releaseVersion,
    );
    if (recordedDigest && recordedDigest !== result.digest) {
      return {
        valid: false,
        reason: "provenance_immutable_conflict",
      };
    }

    return {
      valid: true,
      digest: result.digest,
    };
  }

  private derive(
    raw: string | undefined,
    runtime: ReleaseProvenanceRuntimeContext,
    signingKey: ReleaseProvenanceSigningKey | null,
    now: Date,
  ): ReleaseProvenanceState {
    const loaded = loadReleaseProvenance(raw, runtime);

    if (loaded.status !== "valid") {
      return loaded;
    }

    if (!signingKey) {
      return {
        status: "invalid",
        reasons: ["provenance_signing_key_missing"],
      };
    }

    if (loaded.input.signer.algorithm !== signingKey.algorithm) {
      return {
        status: "invalid",
        reasons: ["provenance_signer_algorithm_mismatch"],
      };
    }

    if (loaded.input.signer.keyId !== signingKey.keyId) {
      return {
        status: "invalid",
        reasons: ["provenance_signer_key_id_mismatch"],
      };
    }

    const document = buildReleaseProvenanceDocument(loaded.input);
    const digest = computeReleaseProvenanceDigest(document);

    const existingDigest = this.immutableReleaseDigests.get(
      document.releaseVersion,
    );
    if (existingDigest && existingDigest !== digest) {
      return {
        status: "invalid",
        reasons: ["provenance_immutable_conflict"],
      };
    }

    const envelope = sealReleaseProvenance(document, signingKey, now);
    this.immutableReleaseDigests.set(document.releaseVersion, digest);

    return {
      status: "valid",
      envelope,
    };
  }

  private runtime(now: Date): ReleaseProvenanceRuntimeContext {
    const maxAgeSeconds = this.config.get<number>(
      "releaseProvenance.maxAgeSeconds",
    );
    return {
      network: this.config.get<string>("stellar.network"),
      environment: this.config.get<string>("nodeEnv"),
      maxAgeSeconds:
        typeof maxAgeSeconds === "number" && Number.isFinite(maxAgeSeconds)
          ? maxAgeSeconds
          : undefined,
      now,
    };
  }

  private resolveSigningKey(): ReleaseProvenanceSigningKey | null {
    const keyId =
      this.config.get<string>("releaseProvenance.keyId") ?? "release-signer-v1";
    const privateKeyPem = this.config.get<string>(
      "releaseProvenance.signingPrivateKey",
    );

    if (privateKeyPem && privateKeyPem.trim() !== "") {
      return {
        algorithm: "ed25519",
        keyId,
        privateKeyPem,
      };
    }

    const dedicatedSecret = this.config.get<string>(
      "releaseProvenance.signingSecret",
    );
    if (dedicatedSecret && dedicatedSecret.trim() !== "") {
      return {
        algorithm: "hmac-sha256",
        keyId,
        secret: dedicatedSecret,
      };
    }

    return null;
  }

  private resolveVerificationKey(): ReleaseProvenanceVerificationKey | null {
    const keyId =
      this.config.get<string>("releaseProvenance.keyId") ?? "release-signer-v1";
    const publicKeyPem = this.config.get<string>(
      "releaseProvenance.signingPublicKey",
    );

    if (publicKeyPem && publicKeyPem.trim() !== "") {
      return {
        algorithm: "ed25519",
        keyId,
        publicKeyPem,
      };
    }

    const dedicatedSecret = this.config.get<string>(
      "releaseProvenance.signingSecret",
    );
    if (dedicatedSecret && dedicatedSecret.trim() !== "") {
      return {
        algorithm: "hmac-sha256",
        keyId,
        secret: dedicatedSecret,
      };
    }

    return null;
  }
}
