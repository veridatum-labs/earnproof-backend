import {
  BadRequestException,
  ConflictException,
  Injectable,
  Optional,
  UnprocessableEntityException,
} from "@nestjs/common";
import { ConfigService } from "@nestjs/config";
import {
  OrganizationMemberRole,
  PaymentClassification,
  Prisma,
  ProofType,
  ResourceStatus,
} from "@prisma/client";
import { randomUUID } from "crypto";
import { AuthenticatedUser } from "../auth/auth.types";
import { canonicalize } from "../common/crypto/canonicalize";
import { sha256 } from "../common/crypto/hash";
import { ApiErrorCode } from "../common/dto/api-error.dto";
import { StructuredLogger } from "../common/logger";
import {
  buildSafeImportLogSummary,
  parseProofBatchInput,
  PROOF_BATCH_IMPORT_CONTRACT_VERSION,
  PROOF_BATCH_IMPORT_LIMITS,
  sanitizeClientRowId,
  SUPPORTED_PROOF_BATCH_CONTRACT_VERSIONS,
  validateBatchAmountField,
  type ParsedBatchRow,
  type ProofBatchContractVersion,
  type ProofBatchInputFormat,
} from "../common/validation/batch-import.validator";
import { PrismaService } from "../database/prisma.service";
import { ProtocolPauseService } from "../health/protocol-pause.service";
import { OrganizationQuotaService } from "../quotas/organization-quota.service";
import { QUOTA_WINDOWS, windowStart } from "../quotas/quota.types";
import {
  ProofBatchDryRunResponseDto,
  ProofBatchExecuteResponseDto,
  ProofBatchImportDryRunRequestDto,
  ProofBatchImportExecuteRequestDto,
} from "./dto/proof-batch-import.dto";
import {
  BATCH_IMPORTABLE_PROOF_TYPES,
  type DryRunPlanRecord,
  type ProofBatchFinding,
  type ProofBatchFindingCategory,
  type ProofBatchQuotaSummary,
  type ProofBatchRowSummary,
  type ProofBatchValidationSummary,
} from "./proof-batch-import.types";

const CONTRACT_STALE_MS = 5 * 60 * 1000;
const ASSET_CODE_PATTERN = /^[A-Za-z0-9]{1,12}$/;
const PROOF_TYPE_SET = new Set<string>(BATCH_IMPORTABLE_PROOF_TYPES);

const ALLOWED_ROW_FIELDS = new Set<string>([
  "clientRowId",
  "proofType",
  "assetCode",
  "assetIssuer",
  "organizationId",
  "subjectUserId",
  "minimumAmount",
  "minAmount",
  "maxAmount",
  "paymentIds",
  "periodStart",
  "periodEnd",
  "expiresInDays",
  "minOccurrences",
  "idempotencyKey",
  "credentialHash",
]);

const WRITE_CAPABLE_ORG_ROLES = new Set<OrganizationMemberRole>([
  OrganizationMemberRole.OWNER,
  OrganizationMemberRole.ADMIN,
  OrganizationMemberRole.MEMBER,
]);

const ADMIN_ORG_ROLES = new Set<OrganizationMemberRole>([
  OrganizationMemberRole.OWNER,
  OrganizationMemberRole.ADMIN,
]);

type ResolvedTenantContext = {
  organizationId: string | null;
  organizationRevision: number | null;
  memberRole: OrganizationMemberRole | null;
  findings: ProofBatchFinding[];
};

@Injectable()
export class ProofBatchImportService {
  private readonly logger = new StructuredLogger(ProofBatchImportService.name);
  private readonly network: string;
  private readonly contractId: string;

  /** Bounded in-memory dry-run plan cache (never mutates persistent storage). */
  private readonly dryRunPlans = new Map<string, DryRunPlanRecord>();
  /** Tracks active concurrent executions keyed by `${tenantScope}:${batchHash}`. */
  private readonly inFlightExecutions = new Set<string>();
  /** Tracks committed `${tenantScope}:${batchHash}` keys to block silent replays. */
  private readonly committedBatchKeys = new Map<string, number>();

  constructor(
    private readonly prisma: PrismaService,
    configService: ConfigService,
    @Optional()
    private readonly quotaService?: OrganizationQuotaService,
    @Optional()
    private readonly pauseService?: ProtocolPauseService,
  ) {
    this.network =
      configService.get<string>("stellar.networkPassphrase") ??
      "Test SDF Network ; September 2015";
    this.contractId =
      configService.get<string>("stellar.contractId") ??
      "CONTRACT_ANCHOR_DEFAULT";
  }

  /**
   * Validates a proof batch import without performing any database mutation.
   *
   * Evaluates bounded parsing, schema, duplicate, authorization, amount,
   * policy, and quota rules deterministically and returns stable row references
   * plus a canonical `batchHash` and ephemeral `planId` for gated execution.
   */
  async dryRun(
    user: AuthenticatedUser,
    dto: ProofBatchImportDryRunRequestDto,
    now = new Date(),
  ): Promise<ProofBatchDryRunResponseDto> {
    const contractVersion = this.assertSupportedContractVersion(
      dto.contractVersion,
    );
    const format: ProofBatchInputFormat = dto.format ?? "json";

    // 1. Bounded parsing
    const parsed = parseProofBatchInput({
      format,
      rows: dto.rows,
      rawPayload: dto.rawPayload,
    });

    const allFindings: ProofBatchFinding[] = [];
    const findingsPerRow = new Map<number, number>();
    let findingsTruncated = false;

    const addFinding = (finding: ProofBatchFinding): void => {
      if (allFindings.length >= PROOF_BATCH_IMPORT_LIMITS.maxTotalFindings) {
        findingsTruncated = true;
        return;
      }

      if (finding.rowRef) {
        const count = findingsPerRow.get(finding.rowRef.rowIndex) ?? 0;
        if (count >= PROOF_BATCH_IMPORT_LIMITS.maxFindingsPerRow) {
          findingsTruncated = true;
          return;
        }
        findingsPerRow.set(finding.rowRef.rowIndex, count + 1);
      }

      allFindings.push(finding);
    };

    for (const batchErr of parsed.batchFindings) {
      addFinding({
        category: "parse",
        code: batchErr.code,
        severity: "error",
        message: batchErr.message,
        ...(batchErr.field ? { field: batchErr.field } : {}),
        ...(batchErr.rowRef ? { rowRef: batchErr.rowRef } : {}),
      });
    }

    for (const row of parsed.rows) {
      for (const parseErr of row.parseErrors) {
        addFinding({
          category: "parse",
          code: parseErr.code,
          severity: "error",
          message: parseErr.message,
          ...(parseErr.field ? { field: parseErr.field } : {}),
          rowRef: row.ref,
        });
      }
    }

    // 2. Tenant & organization authorization (read-only)
    const tenant = await this.resolveTenantContext(
      user,
      dto.organizationId ?? user.organizationId ?? null,
    );
    for (const f of tenant.findings) {
      addFinding(f);
    }

    // 2b. Optional optimistic state revision check on dry-run
    if (
      dto.expectedStateRevision !== undefined &&
      tenant.organizationRevision !== null &&
      dto.expectedStateRevision !== tenant.organizationRevision
    ) {
      addFinding({
        category: "state",
        code: "PLAN_STALE_STATE",
        severity: "error",
        message: `Expected organization revision ${dto.expectedStateRevision} does not match current revision ${tenant.organizationRevision}.`,
        field: "expectedStateRevision",
      });
    }

    // 3. Collect referenced identifiers for bounded batch read-only DB lookups
    const referencedAssetCodes = new Set<string>();
    const referencedPaymentIds = new Set<string>();
    const referencedCredentialHashes = new Set<string>();

    for (const row of parsed.rows) {
      if (!row.raw) continue;
      if (typeof row.raw.assetCode === "string" && row.raw.assetCode.trim()) {
        referencedAssetCodes.add(row.raw.assetCode.trim());
      }
      if (Array.isArray(row.raw.paymentIds)) {
        for (const pid of row.raw.paymentIds.slice(
          0,
          PROOF_BATCH_IMPORT_LIMITS.maxPaymentIdsPerRow,
        )) {
          if (typeof pid === "string" && pid.trim().length > 0) {
            referencedPaymentIds.add(pid.trim());
          }
        }
      }
      if (
        typeof row.raw.credentialHash === "string" &&
        row.raw.credentialHash.trim().length > 0
      ) {
        referencedCredentialHashes.add(row.raw.credentialHash.trim());
      }
    }

    const [activeAssets, existingPayments, existingProofs, quotaSummary] =
      await Promise.all([
        this.loadActiveAssetCodes(referencedAssetCodes),
        this.loadPaymentsByIds(referencedPaymentIds),
        this.loadExistingCredentialHashes(referencedCredentialHashes),
        this.evaluateQuotaSummary(tenant.organizationId, parsed.rows.length, now),
      ]);

    // 4. Contract pause / freshness policy check (read-only)
    await this.evaluateContractPolicy(now, addFinding);

    // 5. Row-level schema, duplicate, authorization, amount, and policy checks
    const seenClientRowIds = new Map<string, string>();
    const seenIdempotencyKeys = new Map<string, string>();
    const seenPayloadFingerprints = new Map<string, string>();

    for (const row of parsed.rows) {
      if (!row.raw) continue;

      this.validateRowSchemaAndAmounts(row, addFinding);
      this.validateRowDuplicates(
        row,
        seenClientRowIds,
        seenIdempotencyKeys,
        seenPayloadFingerprints,
        existingProofs,
        addFinding,
      );
      this.validateRowAuthorizationAndPayments(
        row,
        user,
        tenant,
        existingPayments,
        addFinding,
      );
      this.validateRowPolicy(row, activeAssets, existingPayments, addFinding);
    }

    // 6. Quota findings with stable row references
    this.evaluateQuotaFindings(parsed.rows, quotaSummary, addFinding);

    // 7. Build deterministic row summaries, batch hash, and ephemeral dry-run plan
    const rowSummaries: ProofBatchRowSummary[] = parsed.rows.map((row) => {
      const rowFindingCount = findingsPerRow.get(row.ref.rowIndex) ?? 0;
      const hasRowError = allFindings.some(
        (f) => f.rowRef?.rowIndex === row.ref.rowIndex && f.severity === "error",
      );
      return {
        rowIndex: row.ref.rowIndex,
        rowNumber: row.ref.rowNumber,
        rowRef: row.ref.rowRef,
        ...(row.ref.clientRowId ? { clientRowId: row.ref.clientRowId } : {}),
        rowFingerprint: row.ref.rowFingerprint,
        status: hasRowError ? "invalid" : "valid",
        findingCount: rowFindingCount,
      };
    });

    const summary = this.buildValidationSummary(rowSummaries, allFindings);
    const valid =
      parsed.rows.length > 0 &&
      summary.errorCount === 0 &&
      summary.invalidRows === 0;

    const batchHash = this.computeBatchHash({
      contractVersion,
      organizationId: tenant.organizationId,
      format,
      rows: parsed.rows,
    });

    const planId = `pbi_plan_${randomUUID().replace(/-/g, "").slice(0, 16)}`;
    const createdAtMs = now.getTime();
    const expiresAtMs = createdAtMs + PROOF_BATCH_IMPORT_LIMITS.planTtlMs;

    this.storePlan({
      planId,
      contractVersion,
      batchHash,
      userId: user.id,
      organizationId: tenant.organizationId,
      organizationRevision: tenant.organizationRevision,
      valid,
      rowCount: parsed.rows.length,
      createdAtMs,
      expiresAtMs,
      executedAtMs: null,
    });

    // Privacy guarantee: log only redacted operational summary, never raw rows.
    this.logger.log(
      "Proof batch import dry-run evaluated",
      buildSafeImportLogSummary({
        workflow: "proof_batch_import_dry_run",
        outcome: valid ? "valid" : "invalid",
        userId: user.id,
        organizationId: tenant.organizationId,
        format,
        totalRows: summary.totalRows,
        validRows: summary.validRows,
        invalidRows: summary.invalidRows,
        findingCount: allFindings.length,
        findingCategories: summary.findingsByCategory,
        batchHash,
        planId,
      }),
    );

    return {
      contractVersion,
      dryRun: true,
      mutated: false,
      valid,
      executable: valid,
      planId,
      batchHash,
      organizationId: tenant.organizationId,
      organizationRevision: tenant.organizationRevision,
      summary,
      quota: quotaSummary,
      rows: rowSummaries,
      findings: allFindings,
      findingsTruncated,
      evaluatedAt: now.toISOString(),
      planExpiresAt: new Date(expiresAtMs).toISOString(),
    };
  }

  /**
   * Executes a validated proof batch import atomically.
   *
   * Guarantees:
   * - Invalid batches cannot partially execute (422 before any mutation).
   * - Concurrent execution of the same batch is rejected deterministically (409).
   * - Replays of an already-committed plan or batchHash are rejected (409).
   * - Stale state (expired plan, hash mismatch, org revision drift) is rejected (409).
   * - All mutations (quota consumption + redacted audit event) run inside one transaction.
   */
  async executeBatch(
    user: AuthenticatedUser,
    dto: ProofBatchImportExecuteRequestDto,
    now = new Date(),
  ): Promise<ProofBatchExecuteResponseDto> {
    const contractVersion = this.assertSupportedContractVersion(
      dto.contractVersion,
    );
    const tenantScope = dto.organizationId ?? user.organizationId ?? `user:${user.id}`;
    const lockKey = `${tenantScope}:${dto.reviewedBatchHash}`;

    // 1. Concurrency gate
    if (this.inFlightExecutions.has(lockKey)) {
      throw new ConflictException({
        code: ApiErrorCode.CONFLICT,
        reason: "BATCH_CONCURRENT_EXECUTION",
        message: "This proof batch import is already executing concurrently.",
      });
    }

    this.inFlightExecutions.add(lockKey);

    try {
      // 2. Replay gate on batchHash
      if (this.committedBatchKeys.has(lockKey)) {
        throw new ConflictException({
          code: ApiErrorCode.CONFLICT,
          reason: "PLAN_ALREADY_EXECUTED",
          message: "This proof batch import has already been committed and cannot be replayed.",
        });
      }

      // 3. Optional dry-run plan verification (ownership, expiration, replay, hash pin)
      let plan: DryRunPlanRecord | undefined;
      if (dto.planId) {
        plan = this.dryRunPlans.get(dto.planId);
        if (!plan || plan.userId !== user.id) {
          throw new ConflictException({
            code: ApiErrorCode.CONFLICT,
            reason: "PLAN_NOT_FOUND",
            message: "Dry-run plan was not found for this caller or has been evicted.",
          });
        }
        if (plan.executedAtMs !== null) {
          throw new ConflictException({
            code: ApiErrorCode.CONFLICT,
            reason: "PLAN_ALREADY_EXECUTED",
            message: "Dry-run plan has already been executed.",
          });
        }
        if (now.getTime() > plan.expiresAtMs) {
          throw new ConflictException({
            code: ApiErrorCode.CONFLICT,
            reason: "PLAN_EXPIRED",
            message: "Dry-run plan has expired; run dry-run again before executing.",
          });
        }
        if (plan.batchHash !== dto.reviewedBatchHash) {
          throw new ConflictException({
            code: ApiErrorCode.CONFLICT,
            reason: "PLAN_HASH_MISMATCH",
            message: "reviewedBatchHash does not match the dry-run plan's canonical batchHash.",
          });
        }
      }

      // 4. Live re-validation (zero mutation) before committing anything
      const expectedRevision =
        dto.expectedStateRevision ?? plan?.organizationRevision ?? undefined;

      const liveValidation = await this.dryRun(
        user,
        {
          contractVersion,
          organizationId: dto.organizationId ?? plan?.organizationId ?? undefined,
          format: dto.format,
          rows: dto.rows,
          rawPayload: dto.rawPayload,
        },
        now,
      );

      // 5. Pin check against reviewedBatchHash
      if (liveValidation.batchHash !== dto.reviewedBatchHash) {
        throw new ConflictException({
          code: ApiErrorCode.CONFLICT,
          reason: "PLAN_HASH_MISMATCH",
          message:
            "Submitted batch payload does not match reviewedBatchHash; re-run dry-run before executing.",
        });
      }

      // 6. Optimistic stale-state check against organization revision
      if (
        expectedRevision !== undefined &&
        liveValidation.organizationRevision !== null &&
        liveValidation.organizationRevision !== expectedRevision
      ) {
        throw new ConflictException({
          code: ApiErrorCode.CONFLICT,
          reason: "PLAN_STALE_STATE",
          message: `Organization state changed since dry-run (expected revision ${expectedRevision}, current ${liveValidation.organizationRevision}).`,
        });
      }

      // 7. All-or-nothing validity gate: invalid batches can NEVER partially execute
      if (!liveValidation.valid) {
        throw new UnprocessableEntityException({
          code: ApiErrorCode.VALIDATION_ERROR,
          reason: "BATCH_INVALID_CANNOT_EXECUTE",
          message:
            "Proof batch import failed validation and was rejected without partial execution.",
          summary: liveValidation.summary,
          findings: liveValidation.findings,
          findingsTruncated: liveValidation.findingsTruncated,
        });
      }

      // 8. Atomic transactional commit
      const executionId = `pbi_exec_${randomUUID().replace(/-/g, "").slice(0, 16)}`;

      await this.prisma.$transaction(async (tx: Prisma.TransactionClient) => {
        if (liveValidation.organizationId && this.quotaService) {
          for (let i = 0; i < liveValidation.rows.length; i += 1) {
            await this.quotaService.consume(
              tx,
              liveValidation.organizationId,
              "proof_requests",
              now,
            );
          }
        }

        // Record redacted operational audit event inside the same transaction
        if (typeof tx.auditLog?.create === "function") {
          await tx.auditLog.create({
            data: {
              actorType: "USER",
              actorId: user.id,
              action: "proof_batch_import.committed",
              resourceType: "proof_batch_import",
              resourceId: executionId,
              organizationId: liveValidation.organizationId,
              metadata: {
                contractVersion,
                planId: dto.planId ?? null,
                batchHash: liveValidation.batchHash,
                committedRows: liveValidation.rows.length,
              } as Prisma.InputJsonValue,
            },
          });
        }
      });

      if (plan) {
        plan.executedAtMs = now.getTime();
      }
      this.recordCommittedBatchKey(lockKey, now.getTime());

      const updatedQuota: ProofBatchQuotaSummary = {
        ...liveValidation.quota,
        usage: liveValidation.quota.usage + liveValidation.rows.length,
        remaining: Math.max(
          0,
          liveValidation.quota.remaining - liveValidation.rows.length,
        ),
        projectedRemaining: Math.max(
          0,
          liveValidation.quota.remaining - liveValidation.rows.length,
        ),
      };

      this.logger.log(
        "Proof batch import committed atomically",
        buildSafeImportLogSummary({
          workflow: "proof_batch_import_execute",
          outcome: "committed",
          userId: user.id,
          organizationId: liveValidation.organizationId,
          format: dto.format ?? "json",
          totalRows: liveValidation.rows.length,
          validRows: liveValidation.rows.length,
          invalidRows: 0,
          findingCount: 0,
          findingCategories: liveValidation.summary.findingsByCategory,
          batchHash: liveValidation.batchHash,
          planId: dto.planId,
        }),
      );

      return {
        contractVersion,
        dryRun: false,
        mutated: true,
        status: "committed",
        executionId,
        planId: dto.planId ?? null,
        batchHash: liveValidation.batchHash,
        organizationId: liveValidation.organizationId,
        committedRows: liveValidation.rows.length,
        rows: liveValidation.rows,
        quota: updatedQuota,
        committedAt: now.toISOString(),
      };
    } finally {
      this.inFlightExecutions.delete(lockKey);
    }
  }

  private assertSupportedContractVersion(
    version?: string,
  ): ProofBatchContractVersion {
    const resolved = version ?? PROOF_BATCH_IMPORT_CONTRACT_VERSION;
    if (
      !(SUPPORTED_PROOF_BATCH_CONTRACT_VERSIONS as readonly string[]).includes(
        resolved,
      )
    ) {
      throw new BadRequestException({
        code: ApiErrorCode.INVALID_INPUT,
        message: `Unsupported proof batch import contractVersion "${resolved}". Supported versions: ${SUPPORTED_PROOF_BATCH_CONTRACT_VERSIONS.join(", ")}.`,
      });
    }
    return resolved as ProofBatchContractVersion;
  }

  private async resolveTenantContext(
    user: AuthenticatedUser,
    requestedOrgId: string | null,
  ): Promise<ResolvedTenantContext> {
    const findings: ProofBatchFinding[] = [];

    if (requestedOrgId) {
      const membership = await this.prisma.organizationMember.findUnique({
        where: {
          organizationId_userId: {
            organizationId: requestedOrgId,
            userId: user.id,
          },
        },
        include: { organization: true },
      });

      if (!membership || membership.status !== ResourceStatus.ACTIVE) {
        findings.push({
          category: "authorization",
          code: "AUTHZ_ORGANIZATION_UNAUTHORIZED",
          severity: "error",
          message: "Caller is not an active member of the requested organization.",
          field: "organizationId",
        });
        return {
          organizationId: requestedOrgId,
          organizationRevision: null,
          memberRole: null,
          findings,
        };
      }

      const org = membership.organization;
      if (org.archivedAt || org.deletedAt) {
        findings.push({
          category: "authorization",
          code: "AUTHZ_ORGANIZATION_ARCHIVED",
          severity: "error",
          message: "Target organization is archived or deleted and cannot accept proof batch imports.",
          field: "organizationId",
        });
      } else if (org.status !== ResourceStatus.ACTIVE) {
        findings.push({
          category: "authorization",
          code: "AUTHZ_ORGANIZATION_INACTIVE",
          severity: "error",
          message: "Target organization is not active.",
          field: "organizationId",
        });
      }

      if (!WRITE_CAPABLE_ORG_ROLES.has(membership.role)) {
        findings.push({
          category: "authorization",
          code: "AUTHZ_ROLE_INSUFFICIENT",
          severity: "error",
          message: "Caller organization role does not permit proof batch imports.",
          field: "organizationId",
        });
      }

      return {
        organizationId: org.id,
        organizationRevision: org.revision ?? 0,
        memberRole: membership.role,
        findings,
      };
    }

    // Fallback: resolve caller's primary administered active organization if any
    const administeredOrg = await this.prisma.organization.findFirst({
      where: { createdById: user.id, status: ResourceStatus.ACTIVE },
      orderBy: [{ createdAt: "asc" }, { id: "asc" }],
      select: { id: true, revision: true, archivedAt: true, deletedAt: true },
    });

    if (administeredOrg) {
      if (administeredOrg.archivedAt || administeredOrg.deletedAt) {
        findings.push({
          category: "authorization",
          code: "AUTHZ_ORGANIZATION_ARCHIVED",
          severity: "error",
          message: "Caller's organization is archived or deleted.",
        });
      }
      return {
        organizationId: administeredOrg.id,
        organizationRevision: administeredOrg.revision ?? 0,
        memberRole: OrganizationMemberRole.OWNER,
        findings,
      };
    }

    return {
      organizationId: null,
      organizationRevision: null,
      memberRole: null,
      findings,
    };
  }

  private async loadActiveAssetCodes(
    assetCodes: Set<string>,
  ): Promise<Set<string>> {
    if (assetCodes.size === 0) return new Set();
    const assets = await this.prisma.supportedAsset.findMany({
      where: {
        code: { in: [...assetCodes] },
        status: ResourceStatus.ACTIVE,
      },
      select: { code: true },
    });
    return new Set(assets.map((a) => a.code));
  }

  private async loadPaymentsByIds(
    paymentIds: Set<string>,
  ): Promise<Map<string, { id: string; userId: string; classification: PaymentClassification }>> {
    if (paymentIds.size === 0) return new Map();
    const payments = await this.prisma.payment.findMany({
      where: { id: { in: [...paymentIds] } },
      select: { id: true, userId: true, classification: true },
    });
    return new Map(payments.map((p) => [p.id, p]));
  }

  private async loadExistingCredentialHashes(
    hashes: Set<string>,
  ): Promise<Set<string>> {
    if (hashes.size === 0) return new Set();
    const proofs = await this.prisma.proof.findMany({
      where: { credentialHash: { in: [...hashes] } },
      select: { credentialHash: true },
    });
    return new Set(proofs.map((p) => p.credentialHash));
  }

  private async evaluateQuotaSummary(
    organizationId: string | null,
    requested: number,
    now: Date,
  ): Promise<ProofBatchQuotaSummary> {
    const dailyWindow = windowStart("proof_requests", now);
    const limit = this.quotaService
      ? this.quotaService.limitFor("proof_requests")
      : 1_000;
    const resetsAt = new Date(
      dailyWindow.getTime() + QUOTA_WINDOWS.proof_requests.ms,
    ).toISOString();

    if (!organizationId) {
      return {
        source: "default",
        window: "daily",
        usage: 0,
        limit,
        remaining: limit,
        requested,
        projectedRemaining: Math.max(0, limit - requested),
        resetsAt,
      };
    }

    const usageRow = await this.prisma.organizationQuotaUsage.findUnique({
      where: {
        organizationId_quota_windowStart: {
          organizationId,
          quota: "proof_requests",
          windowStart: dailyWindow,
        },
      },
    });

    const usage = usageRow?.count ?? 0;
    const remaining = Math.max(0, limit - usage);

    return {
      source: "organization",
      window: "daily",
      usage,
      limit,
      remaining,
      requested,
      projectedRemaining: Math.max(0, remaining - requested),
      resetsAt,
    };
  }

  private async evaluateContractPolicy(
    now: Date,
    addFinding: (finding: ProofBatchFinding) => void,
  ): Promise<void> {
    if (!this.pauseService) return;

    const pauseState = await this.pauseService.getPauseState(
      this.network,
      this.contractId,
    );
    const freshnessMs =
      now.getTime() - new Date(pauseState.lastCheckedAt).getTime();
    const isStale = freshnessMs > CONTRACT_STALE_MS || !pauseState.isFresh;

    if (pauseState.isPaused) {
      addFinding({
        category: "policy",
        code: "POLICY_CONTRACT_PAUSED",
        severity: "error",
        message: "Anchoring contract is currently paused; proof batch imports are blocked.",
      });
    } else if (isStale) {
      addFinding({
        category: "policy",
        code: "POLICY_CONTRACT_STATE_STALE",
        severity: "error",
        message: "Anchoring contract state is stale; proof batch imports are blocked until fresh state is observed.",
      });
    }
  }

  private validateRowSchemaAndAmounts(
    row: ParsedBatchRow,
    addFinding: (finding: ProofBatchFinding) => void,
  ): void {
    const raw = row.raw;
    if (!raw) return;

    // Unknown fields check
    for (const key of Object.keys(raw)) {
      if (!ALLOWED_ROW_FIELDS.has(key)) {
        addFinding({
          category: "schema",
          code: "SCHEMA_UNKNOWN_FIELD",
          severity: "error",
          message: `Unknown field "${key}" is not allowed in ${PROOF_BATCH_IMPORT_CONTRACT_VERSION}.`,
          field: key,
          rowRef: row.ref,
        });
      }
    }

    // Optional clientRowId format check
    if (raw.clientRowId !== undefined && !sanitizeClientRowId(raw.clientRowId)) {
      addFinding({
        category: "schema",
        code: "SCHEMA_INVALID_CLIENT_ROW_ID",
        severity: "error",
        message:
          "clientRowId must be 1..64 ASCII characters matching [A-Za-z0-9._:-].",
        field: "clientRowId",
        rowRef: row.ref,
      });
    }

    // proofType
    let proofType: ProofType | null = null;
    if (raw.proofType === undefined || raw.proofType === null || raw.proofType === "") {
      addFinding({
        category: "schema",
        code: "SCHEMA_MISSING_FIELD",
        severity: "error",
        message: "proofType is required.",
        field: "proofType",
        rowRef: row.ref,
      });
    } else if (typeof raw.proofType !== "string" || !PROOF_TYPE_SET.has(raw.proofType)) {
      addFinding({
        category: "schema",
        code: "SCHEMA_INVALID_PROOF_TYPE",
        severity: "error",
        message: "proofType is not a recognized proof type.",
        field: "proofType",
        rowRef: row.ref,
      });
    } else {
      proofType = raw.proofType as ProofType;
    }

    // assetCode
    if (raw.assetCode === undefined || raw.assetCode === null || raw.assetCode === "") {
      addFinding({
        category: "schema",
        code: "SCHEMA_MISSING_FIELD",
        severity: "error",
        message: "assetCode is required.",
        field: "assetCode",
        rowRef: row.ref,
      });
    } else if (
      typeof raw.assetCode !== "string" ||
      !ASSET_CODE_PATTERN.test(raw.assetCode.trim())
    ) {
      addFinding({
        category: "schema",
        code: "SCHEMA_INVALID_ASSET_CODE",
        severity: "error",
        message: "assetCode must be 1..12 alphanumeric ASCII characters.",
        field: "assetCode",
        rowRef: row.ref,
      });
    }

    // expiresInDays
    if (raw.expiresInDays !== undefined) {
      if (
        typeof raw.expiresInDays !== "number" ||
        !Number.isInteger(raw.expiresInDays)
      ) {
        addFinding({
          category: "schema",
          code: "SCHEMA_INVALID_EXPIRY",
          severity: "error",
          message: "expiresInDays must be an integer.",
          field: "expiresInDays",
          rowRef: row.ref,
        });
      } else if (
        raw.expiresInDays < PROOF_BATCH_IMPORT_LIMITS.minExpiresInDays ||
        raw.expiresInDays > PROOF_BATCH_IMPORT_LIMITS.maxExpiresInDays
      ) {
        addFinding({
          category: "policy",
          code: "POLICY_EXPIRY_OUT_OF_BOUNDS",
          severity: "error",
          message: `expiresInDays must be between ${PROOF_BATCH_IMPORT_LIMITS.minExpiresInDays} and ${PROOF_BATCH_IMPORT_LIMITS.maxExpiresInDays} days.`,
          field: "expiresInDays",
          rowRef: row.ref,
        });
      }
    }

    // periodStart / periodEnd
    let parsedStart: Date | null = null;
    let parsedEnd: Date | null = null;
    if (raw.periodStart !== undefined) {
      if (typeof raw.periodStart !== "string" || Number.isNaN(Date.parse(raw.periodStart))) {
        addFinding({
          category: "schema",
          code: "SCHEMA_INVALID_DATE",
          severity: "error",
          message: "periodStart must be a valid ISO-8601 date string.",
          field: "periodStart",
          rowRef: row.ref,
        });
      } else {
        parsedStart = new Date(raw.periodStart);
      }
    }

    if (raw.periodEnd !== undefined) {
      if (typeof raw.periodEnd !== "string" || Number.isNaN(Date.parse(raw.periodEnd))) {
        addFinding({
          category: "schema",
          code: "SCHEMA_INVALID_DATE",
          severity: "error",
          message: "periodEnd must be a valid ISO-8601 date string.",
          field: "periodEnd",
          rowRef: row.ref,
        });
      } else {
        parsedEnd = new Date(raw.periodEnd);
      }
    }

    if (parsedStart && parsedEnd) {
      if (parsedStart.getTime() >= parsedEnd.getTime()) {
        addFinding({
          category: "schema",
          code: "SCHEMA_INVALID_DATE_RANGE",
          severity: "error",
          message: "periodStart must be strictly earlier than periodEnd.",
          field: "periodEnd",
          rowRef: row.ref,
        });
      } else {
        const spanDays =
          (parsedEnd.getTime() - parsedStart.getTime()) / (24 * 60 * 60 * 1000);
        if (spanDays > PROOF_BATCH_IMPORT_LIMITS.maxPeriodSpanDays) {
          addFinding({
            category: "policy",
            code: "POLICY_PERIOD_WINDOW_EXCEEDED",
            severity: "error",
            message: `Reporting period cannot exceed ${PROOF_BATCH_IMPORT_LIMITS.maxPeriodSpanDays} days.`,
            field: "periodEnd",
            rowRef: row.ref,
          });
        }
      }
    }

    // paymentIds shape & bound
    if (raw.paymentIds !== undefined) {
      if (
        !Array.isArray(raw.paymentIds) ||
        raw.paymentIds.some((id) => typeof id !== "string" || id.trim().length === 0)
      ) {
        addFinding({
          category: "schema",
          code: "SCHEMA_INVALID_FIELD_TYPE",
          severity: "error",
          message: "paymentIds must be an array of non-empty strings.",
          field: "paymentIds",
          rowRef: row.ref,
        });
      } else if (
        raw.paymentIds.length > PROOF_BATCH_IMPORT_LIMITS.maxPaymentIdsPerRow
      ) {
        addFinding({
          category: "schema",
          code: "SCHEMA_TOO_MANY_PAYMENT_IDS",
          severity: "error",
          message: `paymentIds exceeds maximum of ${PROOF_BATCH_IMPORT_LIMITS.maxPaymentIdsPerRow} per row.`,
          field: "paymentIds",
          rowRef: row.ref,
        });
      }
    }

    // ProofType-specific required fields & amount validation
    if (
      proofType === ProofType.MINIMUM_INCOME ||
      proofType === ProofType.RECURRING_INCOME
    ) {
      if (raw.minimumAmount === undefined) {
        addFinding({
          category: "schema",
          code: "SCHEMA_MISSING_FIELD",
          severity: "error",
          message: "minimumAmount is required for this proofType.",
          field: "minimumAmount",
          rowRef: row.ref,
        });
      }
      if (proofType === ProofType.RECURRING_INCOME) {
        if (
          raw.minOccurrences === undefined ||
          typeof raw.minOccurrences !== "number" ||
          !Number.isInteger(raw.minOccurrences) ||
          raw.minOccurrences < 1
        ) {
          addFinding({
            category: "schema",
            code: "SCHEMA_INVALID_FIELD_TYPE",
            severity: "error",
            message: "minOccurrences must be a positive integer for RECURRING_INCOME.",
            field: "minOccurrences",
            rowRef: row.ref,
          });
        }
      }
    }

    if (proofType === ProofType.INCOME_RANGE) {
      if (raw.minAmount === undefined) {
        addFinding({
          category: "schema",
          code: "SCHEMA_MISSING_FIELD",
          severity: "error",
          message: "minAmount is required for INCOME_RANGE.",
          field: "minAmount",
          rowRef: row.ref,
        });
      }
      if (raw.maxAmount === undefined) {
        addFinding({
          category: "schema",
          code: "SCHEMA_MISSING_FIELD",
          severity: "error",
          message: "maxAmount is required for INCOME_RANGE.",
          field: "maxAmount",
          rowRef: row.ref,
        });
      }
    }

    if (
      (proofType === ProofType.PAYMENT_RECEIPT ||
        proofType === ProofType.INVOICE_SETTLEMENT) &&
      (!Array.isArray(raw.paymentIds) || raw.paymentIds.length === 0)
    ) {
      addFinding({
        category: "schema",
        code: "SCHEMA_MISSING_FIELD",
        severity: "error",
        message: "At least one paymentId is required for this proofType.",
        field: "paymentIds",
        rowRef: row.ref,
      });
    }

    // Amount validations (canonical Stellar amounts, never echoing raw values)
    if (raw.minimumAmount !== undefined) {
      const res = validateBatchAmountField("minimumAmount", raw.minimumAmount, {
        requirePositive: true,
      });
      if (res.issue) {
        addFinding({
          category: "amount",
          code: res.issue.code,
          severity: "error",
          message: res.issue.message,
          field: res.issue.field,
          rowRef: row.ref,
        });
      }
    }

    let minStroops: bigint | null = null;
    let maxStroops: bigint | null = null;
    if (raw.minAmount !== undefined) {
      const res = validateBatchAmountField("minAmount", raw.minAmount, {
        requirePositive: false,
      });
      minStroops = res.stroops;
      if (res.issue) {
        addFinding({
          category: "amount",
          code: res.issue.code,
          severity: "error",
          message: res.issue.message,
          field: res.issue.field,
          rowRef: row.ref,
        });
      }
    }
    if (raw.maxAmount !== undefined) {
      const res = validateBatchAmountField("maxAmount", raw.maxAmount, {
        requirePositive: true,
      });
      maxStroops = res.stroops;
      if (res.issue) {
        addFinding({
          category: "amount",
          code: res.issue.code,
          severity: "error",
          message: res.issue.message,
          field: res.issue.field,
          rowRef: row.ref,
        });
      }
    }
    if (minStroops !== null && maxStroops !== null && minStroops > maxStroops) {
      addFinding({
        category: "amount",
        code: "AMOUNT_RANGE_INVERTED",
        severity: "error",
        message: "minAmount must be less than or equal to maxAmount.",
        field: "maxAmount",
        rowRef: row.ref,
      });
    }
  }

  private validateRowDuplicates(
    row: ParsedBatchRow,
    seenClientRowIds: Map<string, string>,
    seenIdempotencyKeys: Map<string, string>,
    seenPayloadFingerprints: Map<string, string>,
    existingCredentialHashes: Set<string>,
    addFinding: (finding: ProofBatchFinding) => void,
  ): void {
    const raw = row.raw;
    if (!raw) return;

    if (row.ref.clientRowId) {
      const priorRef = seenClientRowIds.get(row.ref.clientRowId);
      if (priorRef) {
        addFinding({
          category: "duplicate",
          code: "DUPLICATE_CLIENT_ROW_ID",
          severity: "error",
          message: `Duplicate clientRowId already seen at ${priorRef}.`,
          field: "clientRowId",
          rowRef: row.ref,
        });
      } else {
        seenClientRowIds.set(row.ref.clientRowId, row.ref.rowRef);
      }
    }

    if (typeof raw.idempotencyKey === "string" && raw.idempotencyKey.trim().length > 0) {
      const key = raw.idempotencyKey.trim();
      const priorRef = seenIdempotencyKeys.get(key);
      if (priorRef) {
        addFinding({
          category: "duplicate",
          code: "DUPLICATE_IDEMPOTENCY_KEY",
          severity: "error",
          message: `Duplicate idempotencyKey already seen at ${priorRef}.`,
          field: "idempotencyKey",
          rowRef: row.ref,
        });
      } else {
        seenIdempotencyKeys.set(key, row.ref.rowRef);
      }
    }

    // Semantic payload duplicate detection (ignores clientRowId so copy-pasted rows are caught)
    const { clientRowId: _ignoredClientRowId, ...semanticPayload } = raw;
    void _ignoredClientRowId;
    let payloadDigest: string | null = null;
    try {
      payloadDigest = sha256(canonicalize(semanticPayload));
    } catch {
      payloadDigest = null;
    }

    if (payloadDigest) {
      const priorRef = seenPayloadFingerprints.get(payloadDigest);
      if (priorRef) {
        addFinding({
          category: "duplicate",
          code: "DUPLICATE_ROW_PAYLOAD",
          severity: "error",
          message: `Duplicate row payload matches earlier row ${priorRef}.`,
          rowRef: row.ref,
        });
      } else {
        seenPayloadFingerprints.set(payloadDigest, row.ref.rowRef);
      }
    }

    if (
      typeof raw.credentialHash === "string" &&
      existingCredentialHashes.has(raw.credentialHash.trim())
    ) {
      addFinding({
        category: "duplicate",
        code: "DUPLICATE_EXISTING_CREDENTIAL_HASH",
        severity: "error",
        message: "A proof with this credentialHash already exists.",
        field: "credentialHash",
        rowRef: row.ref,
      });
    }
  }

  private validateRowAuthorizationAndPayments(
    row: ParsedBatchRow,
    user: AuthenticatedUser,
    tenant: ResolvedTenantContext,
    existingPayments: Map<
      string,
      { id: string; userId: string; classification: PaymentClassification }
    >,
    addFinding: (finding: ProofBatchFinding) => void,
  ): void {
    const raw = row.raw;
    if (!raw) return;

    // Cross-tenant organization mismatch on row
    if (
      typeof raw.organizationId === "string" &&
      raw.organizationId.trim().length > 0 &&
      tenant.organizationId !== null &&
      raw.organizationId.trim() !== tenant.organizationId
    ) {
      addFinding({
        category: "authorization",
        code: "AUTHZ_TENANT_MISMATCH",
        severity: "error",
        message: "Row organizationId does not match the authorized batch tenant scope.",
        field: "organizationId",
        rowRef: row.ref,
      });
    }

    // Cross-subject authorization check
    const isAdminCaller =
      user.role === "ADMIN" ||
      (tenant.memberRole !== null && ADMIN_ORG_ROLES.has(tenant.memberRole));
    const expectedSubjectUserId =
      typeof raw.subjectUserId === "string" && raw.subjectUserId.trim().length > 0
        ? raw.subjectUserId.trim()
        : user.id;

    if (expectedSubjectUserId !== user.id && !isAdminCaller) {
      addFinding({
        category: "authorization",
        code: "AUTHZ_CROSS_TENANT_SUBJECT",
        severity: "error",
        message: "Caller is not authorized to import proofs for another subject user.",
        field: "subjectUserId",
        rowRef: row.ref,
      });
    }

    // Payment ownership check
    if (Array.isArray(raw.paymentIds)) {
      const hasUnauthorizedPayment = raw.paymentIds.some((pid) => {
        if (typeof pid !== "string") return false;
        const payment = existingPayments.get(pid.trim());
        return !payment || payment.userId !== expectedSubjectUserId;
      });

      if (hasUnauthorizedPayment) {
        addFinding({
          category: "authorization",
          code: "AUTHZ_PAYMENT_NOT_OWNED",
          severity: "error",
          message: "One or more referenced payments do not exist or are not owned by the subject user.",
          field: "paymentIds",
          rowRef: row.ref,
        });
      }
    }
  }

  private validateRowPolicy(
    row: ParsedBatchRow,
    activeAssets: Set<string>,
    existingPayments: Map<
      string,
      { id: string; userId: string; classification: PaymentClassification }
    >,
    addFinding: (finding: ProofBatchFinding) => void,
  ): void {
    const raw = row.raw;
    if (!raw) return;

    if (
      typeof raw.assetCode === "string" &&
      ASSET_CODE_PATTERN.test(raw.assetCode.trim()) &&
      !activeAssets.has(raw.assetCode.trim())
    ) {
      addFinding({
        category: "policy",
        code: "POLICY_ASSET_UNSUPPORTED",
        severity: "error",
        message: "Requested assetCode is not an active supported asset.",
        field: "assetCode",
        rowRef: row.ref,
      });
    }

    if (Array.isArray(raw.paymentIds)) {
      const hasExcluded = raw.paymentIds.some((pid) => {
        if (typeof pid !== "string") return false;
        const payment = existingPayments.get(pid.trim());
        return payment?.classification === PaymentClassification.EXCLUDED;
      });
      if (hasExcluded) {
        addFinding({
          category: "policy",
          code: "POLICY_PAYMENT_EXCLUDED",
          severity: "error",
          message: "One or more referenced payments are classified as EXCLUDED and cannot back a proof.",
          field: "paymentIds",
          rowRef: row.ref,
        });
      }
    }
  }

  private evaluateQuotaFindings(
    rows: ParsedBatchRow[],
    quota: ProofBatchQuotaSummary,
    addFinding: (finding: ProofBatchFinding) => void,
  ): void {
    if (rows.length === 0) return;

    if (quota.remaining <= 0) {
      addFinding({
        category: "quota",
        code: "QUOTA_EXHAUSTED",
        severity: "error",
        message: `Daily proof request quota of ${quota.limit} is exhausted; resets at ${quota.resetsAt}.`,
      });
      for (const row of rows) {
        addFinding({
          category: "quota",
          code: "QUOTA_EXHAUSTED",
          severity: "error",
          message: "Row cannot be imported because organization daily proof quota is exhausted.",
          rowRef: row.ref,
        });
      }
      return;
    }

    if (rows.length > quota.remaining) {
      addFinding({
        category: "quota",
        code: "QUOTA_BATCH_EXCEEDS_REMAINING",
        severity: "error",
        message: `Batch size (${rows.length}) exceeds remaining daily proof quota (${quota.remaining} of ${quota.limit}).`,
      });
      for (let i = quota.remaining; i < rows.length; i += 1) {
        addFinding({
          category: "quota",
          code: "QUOTA_BATCH_EXCEEDS_REMAINING",
          severity: "error",
          message: `Row exceeds remaining daily proof quota (${quota.remaining}).`,
          rowRef: rows[i].ref,
        });
      }
    }
  }

  private buildValidationSummary(
    rows: ProofBatchRowSummary[],
    findings: ProofBatchFinding[],
  ): ProofBatchValidationSummary {
    const findingsByCategory: Record<ProofBatchFindingCategory, number> = {
      parse: 0,
      schema: 0,
      duplicate: 0,
      authorization: 0,
      amount: 0,
      policy: 0,
      quota: 0,
      state: 0,
    };

    let errorCount = 0;
    let warningCount = 0;

    for (const finding of findings) {
      findingsByCategory[finding.category] += 1;
      if (finding.severity === "error") {
        errorCount += 1;
      } else {
        warningCount += 1;
      }
    }

    const validRows = rows.filter((r) => r.status === "valid").length;
    const invalidRows = rows.length - validRows;

    return {
      totalRows: rows.length,
      validRows,
      invalidRows,
      errorCount,
      warningCount,
      findingsByCategory,
    };
  }

  private computeBatchHash(params: {
    contractVersion: ProofBatchContractVersion;
    organizationId: string | null;
    format: ProofBatchInputFormat;
    rows: ParsedBatchRow[];
  }): string {
    const payload = {
      contractVersion: params.contractVersion,
      organizationId: params.organizationId,
      format: params.format,
      rows: params.rows.map((r) => ({
        rowIndex: r.ref.rowIndex,
        rowRef: r.ref.rowRef,
        rowFingerprint: r.ref.rowFingerprint,
      })),
    };
    return sha256(canonicalize(payload));
  }

  private storePlan(plan: DryRunPlanRecord): void {
    // Evict oldest entry when bounded capacity is reached
    if (this.dryRunPlans.size >= PROOF_BATCH_IMPORT_LIMITS.maxStoredPlans) {
      const oldestKey = this.dryRunPlans.keys().next().value;
      if (oldestKey) {
        this.dryRunPlans.delete(oldestKey);
      }
    }
    this.dryRunPlans.set(plan.planId, plan);
  }

  private recordCommittedBatchKey(key: string, timestampMs: number): void {
    if (
      this.committedBatchKeys.size >= PROOF_BATCH_IMPORT_LIMITS.maxStoredPlans
    ) {
      const oldestKey = this.committedBatchKeys.keys().next().value;
      if (oldestKey) {
        this.committedBatchKeys.delete(oldestKey);
      }
    }
    this.committedBatchKeys.set(key, timestampMs);
  }
}
