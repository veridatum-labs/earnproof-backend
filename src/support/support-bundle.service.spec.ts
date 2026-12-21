import {
  BadRequestException,
  ConflictException,
  ForbiddenException,
  ServiceUnavailableException,
} from "@nestjs/common";
import { ConfigService } from "@nestjs/config";
import { AuthenticatedUser } from "../auth/auth.types";
import {
  scanRenderedOutputForSentinels,
  SentinelSpec,
} from "../common/observability/pii-leak-scanner";
import { SupportDiagnosticsRecorder } from "../common/observability/support-diagnostics.recorder";
import {
  SUPPORT_BUNDLE_API_VERSION,
  SUPPORT_BUNDLE_LIMITS,
  SUPPORT_BUNDLE_SCHEMA,
  SUPPORT_BUNDLE_SCHEMA_VERSION,
} from "../config/support-bundle.config";
import {
  computeSupportBundleHash,
  findBundlePrivacyViolations,
  supportBundleDocumentSchema,
} from "./support-bundle.schema";
import { SupportBundleService } from "./support-bundle.service";

function createConfigService(overrides: Record<string, unknown> = {}): ConfigService {
  const values: Record<string, unknown> = {
    nodeEnv: "test",
    "stellar.network": "testnet",
    "hostValidation.enabled": true,
    maintenanceMode: false,
    deploymentVersion: "2026.12.21-rc1",
    // Synthetic secret/URL values that must NEVER appear in bundles
    databaseUrl: "postgresql://synthetic_user:synthetic_pass@db.internal:5432/earnproof",
    redisUrl: "redis://:synthetic_redis_secret@redis.internal:6379/0",
    ...overrides,
  };
  return {
    get: jest.fn((key: string) => values[key]),
  } as unknown as ConfigService;
}

const orgAdmin: AuthenticatedUser = {
  id: "usr_admin_1",
  walletAddress: "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
  walletHash: "synthetic-wallet-hash-1",
  role: "ADMIN",
  organizationId: "org_alpha",
};

const globalAdmin: AuthenticatedUser = {
  id: "usr_global_admin",
  walletAddress: "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
  walletHash: "synthetic-wallet-hash-global",
  role: "ADMIN",
};

const supportUser: AuthenticatedUser = {
  id: "usr_support_1",
  walletAddress: "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
  walletHash: "synthetic-wallet-hash-support",
  role: "SUPPORT",
  organizationId: "org_alpha",
};

const regularUser: AuthenticatedUser = {
  id: "usr_regular_1",
  walletAddress: "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
  walletHash: "synthetic-wallet-hash-user",
  role: "USER",
  organizationId: "org_alpha",
};

describe("SupportBundleService", () => {
  let recorder: SupportDiagnosticsRecorder;
  let service: SupportBundleService;

  beforeEach(() => {
    recorder = new SupportDiagnosticsRecorder();
    service = new SupportBundleService(createConfigService(), recorder);
  });

  describe("positive generation and schema compliance", () => {
    it("generates a valid, versioned, integrity-hashed bundle for an organization", async () => {
      const t1 = new Date("2026-12-20T10:00:00.000Z");
      const t2 = new Date("2026-12-20T10:05:00.000Z");

      recorder.recordRequestId({
        organizationId: "org_alpha",
        requestId: "req-alpha-001",
        observedAt: t1,
      });
      recorder.recordFailure({
        organizationId: "org_alpha",
        category: "DEPENDENCY",
        code: "HORIZON_TIMEOUT",
        error: new Error("Horizon request timed out after attempt 3"),
        requestId: "req-alpha-002",
        httpStatus: 504,
        occurredAt: t2,
      });

      const bundle = await service.generateBundle(
        orgAdmin,
        { organizationId: "org_alpha" },
        { now: new Date("2026-12-20T10:10:00.000Z") },
      );

      expect(supportBundleDocumentSchema.safeParse(bundle).success).toBe(true);
      expect(bundle.schema).toBe(SUPPORT_BUNDLE_SCHEMA);
      expect(bundle.schemaVersion).toBe(SUPPORT_BUNDLE_SCHEMA_VERSION);
      expect(bundle.versions.apiSchemaVersion).toBe(SUPPORT_BUNDLE_API_VERSION);
      expect(bundle.versions.environment).toBe("test");
      expect(bundle.versions.stellarNetwork).toBe("testnet");
      expect(bundle.versions.deploymentVersion).toBe("2026.12.21-rc1");
      expect(bundle.tenantScope).toEqual({
        scope: "organization",
        organizationId: "org_alpha",
      });
      expect(bundle.requestIdentifiers.items).toEqual(["req-alpha-001", "req-alpha-002"]);
      expect(bundle.redactedFailures.items).toHaveLength(1);
      expect(bundle.redactedFailures.items[0].code).toBe("HORIZON_TIMEOUT");
      expect(bundle.bounds.truncated).toBe(false);
      expect(bundle.bounds.actualBytes).toBe(Buffer.byteLength(JSON.stringify(bundle), "utf8"));

      // Verify contentHash matches canonicalized content
      const { integrity, ...content } = bundle;
      expect(integrity.contentHash).toBe(computeSupportBundleHash(content));
    });

    it("returns schema metadata with explicit bounds", () => {
      const meta = service.getSchemaMetadata();
      expect(meta.schema).toBe(SUPPORT_BUNDLE_SCHEMA);
      expect(meta.schemaVersion).toBe(SUPPORT_BUNDLE_SCHEMA_VERSION);
      expect(meta.bounds.maxBytes).toBe(SUPPORT_BUNDLE_LIMITS.MAX_BYTES);
    });
  });

  describe("privacy exclusions and regression checks", () => {
    it("excludes tokens, secrets, wallet data, claim values, full URLs, and env vars", async () => {
      // Synthetic sentinels only
      const syntheticSeed = "SAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
      const syntheticWallet = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";
      const syntheticJwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijk123456";
      const syntheticApiKey = "ep_syntheticTestKey987654321";
      const syntheticUrl = "https://horizon.internal.example/accounts/secret?token=abc";
      const syntheticEnv = "SESSION_SECRET=super_secret_value_123";
      const syntheticClaim = "income=98765.43";

      recorder.recordFailure({
        organizationId: "org_alpha",
        category: "INTERNAL",
        code: "PROOF_VERIFY_ERROR",
        error: new Error(
          `Failed for ${syntheticWallet} seed=${syntheticSeed} Bearer ${syntheticJwt} ` +
            `key=${syntheticApiKey} url=${syntheticUrl} ${syntheticEnv} ${syntheticClaim} balance 420.50 USDC`,
        ),
        requestId: "req-redaction-1",
        httpStatus: 500,
      });

      const bundle = await service.generateBundle(orgAdmin, { organizationId: "org_alpha" });
      const sentinels: SentinelSpec[] = [
        { category: "WALLET", value: syntheticWallet },
        { category: "SIGNATURE", value: syntheticSeed },
        { category: "TOKEN", value: syntheticJwt },
        { category: "TOKEN", value: syntheticApiKey },
        { category: "MEMO", value: syntheticUrl },
        { category: "MEMO", value: syntheticEnv },
        { category: "AMOUNT", value: "98765.43" },
        { category: "AMOUNT", value: "420.50" },
        { category: "MEMO", value: "synthetic_pass" },
        { category: "MEMO", value: "synthetic_redis_secret" },
      ];

      const findings = scanRenderedOutputForSentinels({
        pathLabel: "POST /api/v1/support/bundles",
        outputKind: "ERROR_RESPONSE",
        payload: bundle,
        sentinels,
      });

      expect(findings).toEqual([]);
      expect(findBundlePrivacyViolations(bundle)).toEqual([]);
    });

    it("drops request identifiers that resemble Stellar keys or contain unsafe characters", async () => {
      const ok = recorder.recordRequestId({
        organizationId: "org_alpha",
        requestId: "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
      });
      expect(ok).toBe(false);

      const okUrl = recorder.recordRequestId({
        organizationId: "org_alpha",
        requestId: "https://example.com/leak",
      });
      expect(okUrl).toBe(false);

      const bundle = await service.generateBundle(orgAdmin, { organizationId: "org_alpha" });
      expect(bundle.requestIdentifiers.items).toEqual([]);
    });
  });

  describe("authorization and tenant isolation", () => {
    it("rejects non-ADMIN/non-SUPPORT roles", async () => {
      await expect(
        service.generateBundle(regularUser, { organizationId: "org_alpha" }),
      ).rejects.toThrow(ForbiddenException);
    });

    it("forbids cross-tenant access for SUPPORT and org-scoped ADMIN users", async () => {
      await expect(
        service.generateBundle(supportUser, { organizationId: "org_beta" }),
      ).rejects.toThrow(ForbiddenException);

      await expect(
        service.generateBundle(orgAdmin, { organizationId: "org_beta" }),
      ).rejects.toThrow(ForbiddenException);
    });

    it("forbids unscoped SUPPORT users", async () => {
      const unscopedSupport: AuthenticatedUser = {
        ...supportUser,
        organizationId: undefined,
      };
      await expect(service.generateBundle(unscopedSupport, {})).rejects.toThrow(
        ForbiddenException,
      );
    });

    it("isolates diagnostics between tenants and allows global ADMIN global scope", async () => {
      recorder.recordRequestId({ organizationId: "org_alpha", requestId: "req-a" });
      recorder.recordRequestId({ organizationId: "org_beta", requestId: "req-b" });

      const alphaBundle = await service.generateBundle(supportUser, {});
      expect(alphaBundle.tenantScope).toEqual({
        scope: "organization",
        organizationId: "org_alpha",
      });
      expect(alphaBundle.requestIdentifiers.items).toEqual(["req-a"]);

      const globalBundle = await service.generateBundle(globalAdmin, {});
      expect(globalBundle.tenantScope).toEqual({
        scope: "global",
        organizationId: null,
      });
      expect(globalBundle.requestIdentifiers.items).toEqual([]);
    });
  });

  describe("stale-state, replay, concurrency, and exact-boundary behavior", () => {
    it("detects stale state when expectedRevision does not match current revision", async () => {
      recorder.recordRequestId({ organizationId: "org_alpha", requestId: "req-1" });

      await expect(
        service.generateBundle(orgAdmin, {
          organizationId: "org_alpha",
          expectedRevision: 0,
        }),
      ).rejects.toThrow(ConflictException);

      const okBundle = await service.generateBundle(orgAdmin, {
        organizationId: "org_alpha",
        expectedRevision: 1,
      });
      expect(okBundle.replay.snapshotRevision).toBe(1);
    });

    it("replays identical idempotencyKey deterministically and rejects parameter conflicts", async () => {
      const now = new Date("2026-12-20T12:00:00.000Z");
      recorder.recordRequestId({ organizationId: "org_alpha", requestId: "req-replay-1" });

      const first = await service.generateBundle(
        orgAdmin,
        { organizationId: "org_alpha", idempotencyKey: "idem-001", maxFailures: 10 },
        { now },
      );
      expect(first.replay.replayed).toBe(false);

      // Mutate state; replay within TTL still returns original bundle
      recorder.recordRequestId({ organizationId: "org_alpha", requestId: "req-replay-2" });
      const second = await service.generateBundle(
        orgAdmin,
        { organizationId: "org_alpha", idempotencyKey: "idem-001", maxFailures: 10 },
        { now: new Date(now.getTime() + 10_000) },
      );
      expect(second.replay.replayed).toBe(true);
      expect(second.bundleId).toBe(first.bundleId);
      expect(second.integrity.contentHash).toBe(first.integrity.contentHash);

      // Different parameters with same idempotencyKey -> 409 Conflict
      await expect(
        service.generateBundle(
          orgAdmin,
          { organizationId: "org_alpha", idempotencyKey: "idem-001", maxFailures: 5 },
          { now: new Date(now.getTime() + 10_000) },
        ),
      ).rejects.toThrow(ConflictException);
    });

    it("enforces per-tenant concurrency limits deterministically", async () => {
      let release1!: () => void;
      let release2!: () => void;
      const hold1 = new Promise<void>((resolve) => {
        release1 = resolve;
      });
      const hold2 = new Promise<void>((resolve) => {
        release2 = resolve;
      });

      const p1 = service.generateBundle(
        orgAdmin,
        { organizationId: "org_alpha" },
        { beforeFinalizeHook: () => hold1 },
      );
      const p2 = service.generateBundle(
        orgAdmin,
        { organizationId: "org_alpha" },
        { beforeFinalizeHook: () => hold2 },
      );

      // Third concurrent request for same tenant exceeds MAX_CONCURRENT_PER_TENANT (2)
      await expect(
        service.generateBundle(orgAdmin, { organizationId: "org_alpha" }),
      ).rejects.toThrow(ServiceUnavailableException);

      // Different tenant is not blocked
      const otherTenantBundle = await service.generateBundle(globalAdmin, {
        organizationId: "org_beta",
      });
      expect(otherTenantBundle.tenantScope.organizationId).toBe("org_beta");

      release1();
      release2();
      await Promise.all([p1, p2]);
    });

    it("enforces exact boundaries for maxFailures, maxRequestIds, maxBytes, and time window", async () => {
      for (let i = 1; i <= 5; i++) {
        recorder.recordFailure({
          organizationId: "org_alpha",
          category: "VALIDATION",
          code: `ERR_${i}`,
          error: `Synthetic failure number ${i}`,
          requestId: `req-${i}`,
          httpStatus: 400,
          occurredAt: new Date(`2026-12-20T10:0${i}:00.000Z`),
        });
      }

      // Exact boundary: count === maxFailures (5) -> not truncated
      const exact = await service.generateBundle(orgAdmin, {
        organizationId: "org_alpha",
        maxFailures: 5,
        maxRequestIds: 5,
      });
      expect(exact.redactedFailures.items).toHaveLength(5);
      expect(exact.redactedFailures.truncated).toBe(false);
      expect(exact.requestIdentifiers.items).toHaveLength(5);
      expect(exact.requestIdentifiers.truncated).toBe(false);
      expect(exact.bounds.truncated).toBe(false);

      // Exceeds boundary: maxFailures = 3 -> keeps most recent 3, truncated = true
      const trimmed = await service.generateBundle(orgAdmin, {
        organizationId: "org_alpha",
        maxFailures: 3,
        maxRequestIds: 2,
      });
      expect(trimmed.redactedFailures.items.map((f) => f.code)).toEqual([
        "ERR_3",
        "ERR_4",
        "ERR_5",
      ]);
      expect(trimmed.redactedFailures.truncated).toBe(true);
      expect(trimmed.requestIdentifiers.items).toEqual(["req-4", "req-5"]);
      expect(trimmed.requestIdentifiers.truncated).toBe(true);
      expect(trimmed.bounds.truncated).toBe(true);

      // Tight byte budget trims failures deterministically to stay <= maxBytes
      const tight = await service.generateBundle(orgAdmin, {
        organizationId: "org_alpha",
        maxFailures: 5,
        maxRequestIds: 5,
        maxBytes: 1024,
      });
      expect(tight.bounds.actualBytes).toBeLessThanOrEqual(1024);
      expect(tight.bounds.truncated).toBe(true);

      // Invalid time window (since > until) -> 400 BadRequest
      await expect(
        service.generateBundle(orgAdmin, {
          organizationId: "org_alpha",
          since: "2026-12-21T00:00:00.000Z",
          until: "2026-12-20T00:00:00.000Z",
        }),
      ).rejects.toThrow(BadRequestException);
    });
  });
});
