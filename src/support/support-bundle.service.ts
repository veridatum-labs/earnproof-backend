import {
  BadRequestException,
  ConflictException,
  ForbiddenException,
  Injectable,
  InternalServerErrorException,
  ServiceUnavailableException,
} from "@nestjs/common";
import { ConfigService } from "@nestjs/config";
import { createHash } from "crypto";
import { AuthenticatedUser } from "../auth/auth.types";
import { canonicalize } from "../common/crypto/canonicalize";
import { sha256 } from "../common/crypto/hash";
import {
  RecordedFailure,
  SupportDiagnosticsRecorder,
} from "../common/observability/support-diagnostics.recorder";
import {
  getSupportBundleConfig,
  SUPPORT_BUNDLE_API_VERSION,
  SUPPORT_BUNDLE_LIMITS,
  SUPPORT_BUNDLE_SCHEMA,
  SUPPORT_BUNDLE_SCHEMA_VERSION,
} from "../config/support-bundle.config";
import {
  GenerateSupportBundleDto,
  SupportBundleSchemaMetadataDto,
} from "./dto/support-bundle.dto";
import {
  finalizeSupportBundle,
  SupportBundleContent,
  SupportBundleDocument,
} from "./support-bundle.schema";

interface ReplayCacheEntry {
  requestFingerprint: string;
  bundle: SupportBundleDocument;
  expiresAtMs: number;
}

const ALLOWED_ENVIRONMENTS = new Set(["development", "test", "staging", "production"] as const);
const ALLOWED_NETWORKS = new Set(["testnet", "mainnet", "futurenet", "local"] as const);
const SAFE_DEPLOYMENT_VERSION = /^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$/;
const ALLOWED_ROLES = new Set(["ADMIN", "SUPPORT"]);

/**
 * Generates versioned, tenant-safe, operationally bounded support bundles (#486).
 *
 * Guarantees:
 * - Strict tenant isolation and role authorization.
 * - Deterministic stale-state detection via `expectedRevision`.
 * - Deterministic idempotent replay via `idempotencyKey` with conflict detection.
 * - Per-tenant concurrency bounding.
 * - Exact-boundary truncation for failure count, request ID count, and UTF-8 byte size.
 * - Defense-in-depth schema and privacy validation before returning any bundle.
 */
@Injectable()
export class SupportBundleService {
  private readonly replayCache = new Map<string, ReplayCacheEntry>();
  private readonly activeGenerationsByTenant = new Map<string, number>();
  private readonly bundleConfig = getSupportBundleConfig();

  constructor(
    private readonly configService: ConfigService,
    private readonly diagnosticsRecorder: SupportDiagnosticsRecorder,
  ) {}

  getSchemaMetadata(): SupportBundleSchemaMetadataDto {
    return {
      schema: SUPPORT_BUNDLE_SCHEMA,
      schemaVersion: SUPPORT_BUNDLE_SCHEMA_VERSION,
      apiVersion: SUPPORT_BUNDLE_API_VERSION,
      bounds: {
        minBytes: SUPPORT_BUNDLE_LIMITS.MIN_BYTES,
        maxBytes: SUPPORT_BUNDLE_LIMITS.MAX_BYTES,
        defaultBytes: SUPPORT_BUNDLE_LIMITS.DEFAULT_BYTES,
        maxFailures: SUPPORT_BUNDLE_LIMITS.MAX_FAILURES,
        maxRequestIds: SUPPORT_BUNDLE_LIMITS.MAX_REQUEST_IDS,
      },
    };
  }

  async generateBundle(
    user: AuthenticatedUser,
    dto: GenerateSupportBundleDto,
    options?: { now?: Date; beforeFinalizeHook?: () => Promise<void> },
  ): Promise<SupportBundleDocument> {
    const tenantScope = this.resolveAuthorizedTenantScope(user, dto.organizationId);
    const tenantKey = tenantScope.organizationId ?? "__global__";
    const now = options?.now ?? new Date();

    // Validate time window
    const sinceMs = dto.since ? Date.parse(dto.since) : undefined;
    const untilMs = dto.until ? Date.parse(dto.until) : undefined;
    if (
      (dto.since && Number.isNaN(sinceMs)) ||
      (dto.until && Number.isNaN(untilMs)) ||
      (sinceMs !== undefined && untilMs !== undefined && sinceMs > untilMs)
    ) {
      throw new BadRequestException({
        code: "SUPPORT_BUNDLE_INVALID_TIME_WINDOW",
        message: "The requested time window is invalid (since must be <= until).",
      });
    }

    // Resolve and validate bounds
    const maxFailures = dto.maxFailures ?? this.bundleConfig.defaultMaxFailures;
    const maxRequestIds = dto.maxRequestIds ?? this.bundleConfig.defaultMaxRequestIds;
    const maxBytes = dto.maxBytes ?? this.bundleConfig.defaultMaxBytes;

    if (
      maxFailures < 0 ||
      maxFailures > this.bundleConfig.maxFailures ||
      maxRequestIds < 0 ||
      maxRequestIds > this.bundleConfig.maxRequestIds ||
      maxBytes < SUPPORT_BUNDLE_LIMITS.MIN_BYTES ||
      maxBytes > this.bundleConfig.maxBytes
    ) {
      throw new BadRequestException({
        code: "SUPPORT_BUNDLE_INVALID_BOUNDS",
        message: "Requested support bundle bounds are outside permitted limits.",
      });
    }

    // Check idempotent replay cache
    const idempotencyKey = dto.idempotencyKey ?? null;
    const replayCacheKey = idempotencyKey ? `${tenantKey}:${idempotencyKey}` : null;
    const requestFingerprint = sha256(
      canonicalize({
        organizationId: tenantScope.organizationId,
        expectedRevision: dto.expectedRevision ?? null,
        maxFailures,
        maxRequestIds,
        maxBytes,
        since: dto.since ?? null,
        until: dto.until ?? null,
      }),
    );

    if (replayCacheKey) {
      const cached = this.getReplayEntry(replayCacheKey, now.getTime());
      if (cached) {
        if (cached.requestFingerprint !== requestFingerprint) {
          throw new ConflictException({
            code: "SUPPORT_BUNDLE_REPLAY_CONFLICT",
            message:
              "The idempotencyKey was already used with different support bundle parameters.",
          });
        }
        return {
          ...cached.bundle,
          replay: {
            ...cached.bundle.replay,
            replayed: true,
          },
        };
      }
    }

    // Enforce per-tenant concurrency limit
    const activeCount = this.activeGenerationsByTenant.get(tenantKey) ?? 0;
    if (activeCount >= this.bundleConfig.maxConcurrentPerTenant) {
      throw new ServiceUnavailableException({
        code: "SUPPORT_BUNDLE_CONCURRENCY_LIMIT",
        message: "Too many concurrent support bundle generations for this tenant scope.",
      });
    }

    this.activeGenerationsByTenant.set(tenantKey, activeCount + 1);
    try {
      if (options?.beforeFinalizeHook) {
        await options.beforeFinalizeHook();
      }

      const snapshot = this.diagnosticsRecorder.getSnapshot(tenantScope.organizationId);

      // Deterministic stale-state detection
      if (dto.expectedRevision !== undefined && snapshot.revision !== dto.expectedRevision) {
        throw new ConflictException({
          code: "SUPPORT_BUNDLE_STALE_STATE",
          message: "Diagnostics state revision does not match expectedRevision.",
        });
      }

      // Filter by optional time window
      const filteredFailures = snapshot.failures.filter((f) => {
        const ts = Date.parse(f.occurredAt);
        if (sinceMs !== undefined && ts < sinceMs) return false;
        if (untilMs !== undefined && ts > untilMs) return false;
        return true;
      });

      const filteredRequestIds = snapshot.requestIdentifiers
        .filter((r) => {
          const ts = Date.parse(r.observedAt);
          if (sinceMs !== undefined && ts < sinceMs) return false;
          if (untilMs !== undefined && ts > untilMs) return false;
          return true;
        })
        .map((r) => r.requestId);

      // Exact-boundary slicing: keep most recent items when strictly greater than limit
      let failuresTruncated = filteredFailures.length > maxFailures;
      let selectedFailures: RecordedFailure[] = failuresTruncated
        ? filteredFailures.slice(filteredFailures.length - maxFailures)
        : [...filteredFailures];

      let requestIdsTruncated = filteredRequestIds.length > maxRequestIds;
      let selectedRequestIds: string[] = requestIdsTruncated
        ? filteredRequestIds.slice(filteredRequestIds.length - maxRequestIds)
        : [...filteredRequestIds];

      const versions = this.collectSafeVersions();
      const featureState = this.collectSafeFeatureState();
      const generatedAt = now.toISOString();
      const bundleId = `sb_${createHash("sha256")
        .update(`${tenantKey}:${generatedAt}:${snapshot.revision}:${idempotencyKey ?? ""}`)
        .digest("hex")
        .slice(0, 16)}`;

      // Build and enforce exact byte-size boundary deterministically
      let bundle = this.assembleAndMeasure({
        bundleId,
        generatedAt,
        tenantScope,
        versions,
        featureState,
        selectedRequestIds,
        totalRequestIds: filteredRequestIds.length,
        requestIdsTruncated,
        selectedFailures,
        totalFailures: filteredFailures.length,
        failuresTruncated,
        maxFailures,
        maxRequestIds,
        maxBytes,
        idempotencyKey,
        snapshotRevision: snapshot.revision,
      });

      while (bundle.bounds.actualBytes > maxBytes) {
        if (selectedFailures.length > 0) {
          // Drop oldest failure first
          selectedFailures = selectedFailures.slice(1);
          failuresTruncated = true;
        } else if (selectedRequestIds.length > 0) {
          // Drop oldest requestId next
          selectedRequestIds = selectedRequestIds.slice(1);
          requestIdsTruncated = true;
        } else {
          throw new BadRequestException({
            code: "SUPPORT_BUNDLE_SIZE_EXCEEDED",
            message: "Minimal support bundle envelope exceeds requested maxBytes.",
          });
        }

        bundle = this.assembleAndMeasure({
          bundleId,
          generatedAt,
          tenantScope,
          versions,
          featureState,
          selectedRequestIds,
          totalRequestIds: filteredRequestIds.length,
          requestIdsTruncated,
          selectedFailures,
          totalFailures: filteredFailures.length,
          failuresTruncated,
          maxFailures,
          maxRequestIds,
          maxBytes,
          idempotencyKey,
          snapshotRevision: snapshot.revision,
        });
      }

      if (replayCacheKey) {
        this.storeReplayEntry(replayCacheKey, {
          requestFingerprint,
          bundle,
          expiresAtMs: now.getTime() + this.bundleConfig.replayTtlMs,
        });
      }

      return bundle;
    } finally {
      const current = this.activeGenerationsByTenant.get(tenantKey) ?? 1;
      if (current <= 1) {
        this.activeGenerationsByTenant.delete(tenantKey);
      } else {
        this.activeGenerationsByTenant.set(tenantKey, current - 1);
      }
    }
  }

  private resolveAuthorizedTenantScope(
    user: AuthenticatedUser | undefined,
    requestedOrgId?: string,
  ): { scope: "organization" | "global"; organizationId: string | null } {
    if (!user || !ALLOWED_ROLES.has(user.role)) {
      throw new ForbiddenException({
        code: "SUPPORT_BUNDLE_ROLE_FORBIDDEN",
        message: "Support bundle generation requires ADMIN or SUPPORT role.",
      });
    }

    const userOrgId = user.organizationId?.trim() || null;
    const targetOrgId = requestedOrgId?.trim() || null;

    if (user.role === "SUPPORT") {
      if (!userOrgId) {
        throw new ForbiddenException({
          code: "SUPPORT_BUNDLE_TENANT_FORBIDDEN",
          message: "Support users must be scoped to an organization.",
        });
      }
      if (targetOrgId && targetOrgId !== userOrgId) {
        throw new ForbiddenException({
          code: "SUPPORT_BUNDLE_TENANT_FORBIDDEN",
          message: "Cross-tenant support bundle access is forbidden.",
        });
      }
      return { scope: "organization", organizationId: userOrgId };
    }

    // ADMIN role
    if (userOrgId) {
      if (targetOrgId && targetOrgId !== userOrgId) {
        throw new ForbiddenException({
          code: "SUPPORT_BUNDLE_TENANT_FORBIDDEN",
          message: "Organization admins cannot access another organization's support bundle.",
        });
      }
      return { scope: "organization", organizationId: userOrgId };
    }

    // Global ADMIN (no organizationId bound to session)
    if (targetOrgId) {
      return { scope: "organization", organizationId: targetOrgId };
    }
    return { scope: "global", organizationId: null };
  }

  private collectSafeVersions(): SupportBundleContent["versions"] {
    const rawEnv = String(this.configService.get<string>("nodeEnv") ?? "development");
    const environment = ALLOWED_ENVIRONMENTS.has(
      rawEnv as SupportBundleContent["versions"]["environment"],
    )
      ? (rawEnv as SupportBundleContent["versions"]["environment"])
      : "development";

    const rawNetwork = String(this.configService.get<string>("stellar.network") ?? "testnet");
    const stellarNetwork = ALLOWED_NETWORKS.has(
      rawNetwork as SupportBundleContent["versions"]["stellarNetwork"],
    )
      ? (rawNetwork as SupportBundleContent["versions"]["stellarNetwork"])
      : "testnet";

    const rawDeploymentVersion = this.configService.get<string>("deploymentVersion");
    const deploymentVersion =
      typeof rawDeploymentVersion === "string" &&
      SAFE_DEPLOYMENT_VERSION.test(rawDeploymentVersion.trim())
        ? rawDeploymentVersion.trim()
        : null;

    return {
      serviceVersion: "0.1.0",
      nodeVersion: process.version,
      environment,
      apiSchemaVersion: SUPPORT_BUNDLE_API_VERSION,
      deploymentVersion,
      stellarNetwork,
    };
  }

  private collectSafeFeatureState(): SupportBundleContent["featureState"] {
    return {
      hostValidationEnabled: Boolean(this.configService.get<boolean>("hostValidation.enabled")),
      webhooksEnabled: true,
      capabilityBitmapEnabled: true,
      maintenanceMode: Boolean(this.configService.get<boolean>("maintenanceMode")),
    };
  }

  private assembleAndMeasure(params: {
    bundleId: string;
    generatedAt: string;
    tenantScope: { scope: "organization" | "global"; organizationId: string | null };
    versions: SupportBundleContent["versions"];
    featureState: SupportBundleContent["featureState"];
    selectedRequestIds: string[];
    totalRequestIds: number;
    requestIdsTruncated: boolean;
    selectedFailures: RecordedFailure[];
    totalFailures: number;
    failuresTruncated: boolean;
    maxFailures: number;
    maxRequestIds: number;
    maxBytes: number;
    idempotencyKey: string | null;
    snapshotRevision: number;
  }): SupportBundleDocument {
    const truncated = params.requestIdsTruncated || params.failuresTruncated;

    const buildWithActualBytes = (actualBytes: number): SupportBundleContent => ({
      schema: SUPPORT_BUNDLE_SCHEMA,
      schemaVersion: SUPPORT_BUNDLE_SCHEMA_VERSION,
      bundleId: params.bundleId,
      generatedAt: params.generatedAt,
      tenantScope: params.tenantScope,
      versions: params.versions,
      featureState: params.featureState,
      requestIdentifiers: {
        items: params.selectedRequestIds,
        totalObserved: params.totalRequestIds,
        truncated: params.requestIdsTruncated,
      },
      redactedFailures: {
        items: params.selectedFailures,
        totalObserved: params.totalFailures,
        truncated: params.failuresTruncated,
      },
      bounds: {
        maxFailures: params.maxFailures,
        maxRequestIds: params.maxRequestIds,
        maxBytes: params.maxBytes,
        actualBytes,
        truncated,
      },
      replay: {
        idempotencyKey: params.idempotencyKey,
        replayed: false,
        snapshotRevision: params.snapshotRevision,
      },
    });

    try {
      // Two-pass byte measurement so `bounds.actualBytes` accurately reflects the final JSON byte length
      const pass1 = finalizeSupportBundle(buildWithActualBytes(0));
      const measured1 = Buffer.byteLength(JSON.stringify(pass1), "utf8");
      const pass2 = finalizeSupportBundle(buildWithActualBytes(measured1));
      const measured2 = Buffer.byteLength(JSON.stringify(pass2), "utf8");
      if (measured2 === measured1) {
        return pass2;
      }
      return finalizeSupportBundle(buildWithActualBytes(measured2));
    } catch (error) {
      const msg = error instanceof Error ? error.message : "SUPPORT_BUNDLE_VALIDATION_FAILED";
      throw new InternalServerErrorException({
        code: msg.startsWith("SUPPORT_BUNDLE_") ? msg : "SUPPORT_BUNDLE_VALIDATION_FAILED",
        message: "Failed to assemble a privacy-safe support bundle.",
      });
    }
  }

  private getReplayEntry(key: string, nowMs: number): ReplayCacheEntry | null {
    const entry = this.replayCache.get(key);
    if (!entry) return null;
    if (entry.expiresAtMs <= nowMs) {
      this.replayCache.delete(key);
      return null;
    }
    return entry;
  }

  private storeReplayEntry(key: string, entry: ReplayCacheEntry): void {
    if (this.replayCache.size >= SUPPORT_BUNDLE_LIMITS.REPLAY_CACHE_MAX_ENTRIES) {
      const oldestKey = this.replayCache.keys().next().value;
      if (oldestKey !== undefined) {
        this.replayCache.delete(oldestKey);
      }
    }
    this.replayCache.set(key, entry);
  }
}
