import {
  BadRequestException,
  ConflictException,
  UnprocessableEntityException,
} from "@nestjs/common";
import { ConfigService } from "@nestjs/config";
import {
  OrganizationMemberRole,
  PaymentClassification,
  ProofType,
  ResourceStatus,
} from "@prisma/client";
import {
  PROOF_BATCH_IMPORT_CONTRACT_VERSION,
  PROOF_BATCH_IMPORT_LIMITS,
} from "../common/validation/batch-import.validator";
import { StructuredLogger } from "../common/logger";
import { ProofBatchImportService } from "./proof-batch-import.service";
import {
  buildSyntheticValidBatch,
  SYNTHETIC_OTHER_USER,
  SYNTHETIC_USER,
  SYNTHETIC_VALID_CSV_PAYLOAD,
  SYNTHETIC_VALID_INCOME_RANGE_ROW,
  SYNTHETIC_VALID_MINIMUM_INCOME_ROW,
  SYNTHETIC_VALID_NDJSON_PAYLOAD,
  SYNTHETIC_VALID_PAYMENT_RECEIPT_ROW,
} from "../../test/fixtures/proof-batch-import.fixtures";

function createMocks(overrides?: {
  orgStatus?: ResourceStatus;
  orgArchivedAt?: Date | null;
  orgRevision?: number;
  memberRole?: OrganizationMemberRole;
  memberMissing?: boolean;
  quotaUsed?: number;
  quotaLimit?: number;
  activeAssets?: string[];
  payments?: Array<{
    id: string;
    userId: string;
    classification: PaymentClassification;
  }>;
  existingCredentialHashes?: string[];
  isPaused?: boolean;
  isFresh?: boolean;
}) {
  const opts = {
    orgStatus: ResourceStatus.ACTIVE,
    orgArchivedAt: null,
    orgRevision: 4,
    memberRole: OrganizationMemberRole.ADMIN,
    memberMissing: false,
    quotaUsed: 10,
    quotaLimit: 1_000,
    activeAssets: ["USDC", "XLM"],
    payments: [
      {
        id: "pay_synthetic_001",
        userId: SYNTHETIC_USER.id,
        classification: PaymentClassification.INCOME,
      },
    ],
    existingCredentialHashes: [] as string[],
    isPaused: false,
    isFresh: true,
    ...overrides,
  };

  let currentOrgRevision = opts.orgRevision;

  const txAuditCreate = jest.fn().mockResolvedValue({ id: "aud_1" });
  const txMock = {
    auditLog: { create: txAuditCreate },
  };

  const prisma = {
    organizationMember: {
      findUnique: jest.fn().mockImplementation(async () => {
        if (opts.memberMissing) return null;
        return {
          organizationId: SYNTHETIC_USER.organizationId,
          userId: SYNTHETIC_USER.id,
          role: opts.memberRole,
          status: ResourceStatus.ACTIVE,
          organization: {
            id: SYNTHETIC_USER.organizationId,
            status: opts.orgStatus,
            revision: currentOrgRevision,
            archivedAt: opts.orgArchivedAt,
            deletedAt: null,
          },
        };
      }),
    },
    organization: {
      findFirst: jest.fn().mockResolvedValue(null),
    },
    organizationQuotaUsage: {
      findUnique: jest.fn().mockResolvedValue({ count: opts.quotaUsed }),
    },
    supportedAsset: {
      findMany: jest.fn().mockImplementation(async ({ where }) => {
        const requested: string[] = where?.code?.in ?? [];
        return requested
          .filter((code) => opts.activeAssets.includes(code))
          .map((code) => ({ code }));
      }),
    },
    payment: {
      findMany: jest.fn().mockImplementation(async ({ where }) => {
        const requested: string[] = where?.id?.in ?? [];
        return opts.payments.filter((p) => requested.includes(p.id));
      }),
    },
    proof: {
      findMany: jest.fn().mockImplementation(async ({ where }) => {
        const requested: string[] = where?.credentialHash?.in ?? [];
        return opts.existingCredentialHashes
          .filter((h) => requested.includes(h))
          .map((credentialHash) => ({ credentialHash }));
      }),
      create: jest.fn(),
      createMany: jest.fn(),
      update: jest.fn(),
      delete: jest.fn(),
    },
    auditLog: {
      create: jest.fn(),
    },
    $transaction: jest.fn().mockImplementation(async (fn: (tx: unknown) => Promise<unknown>) => {
      return fn(txMock);
    }),
  };

  const configService = {
    get: jest.fn().mockReturnValue(undefined),
  } as unknown as ConfigService;

  const quotaService = {
    limitFor: jest.fn().mockReturnValue(opts.quotaLimit),
    consume: jest.fn().mockResolvedValue(undefined),
  };

  const pauseService = {
    getPauseState: jest.fn().mockResolvedValue({
      isPaused: opts.isPaused,
      isFresh: opts.isFresh,
      lastCheckedAt: new Date("2026-12-19T00:00:00.000Z").toISOString(),
      observedLedger: 1000,
      scopes: [],
    }),
  };

  const service = new ProofBatchImportService(
    prisma as never,
    configService,
    quotaService as never,
    pauseService as never,
  );

  return {
    service,
    prisma,
    quotaService,
    pauseService,
    txAuditCreate,
    setOrgRevision(rev: number) {
      currentOrgRevision = rev;
    },
  };
}

describe("ProofBatchImportService", () => {
  const fixedNow = new Date("2026-12-19T00:01:00.000Z");

  afterEach(() => {
    jest.restoreAllMocks();
  });

  describe("positive cases & zero-mutation dry-run", () => {
    it("validates a valid JSON batch without mutating DB or logging raw private rows", async () => {
      const logSpy = jest.spyOn(StructuredLogger.prototype, "log").mockImplementation(() => {});
      const { service, prisma, quotaService } = createMocks();

      const result = await service.dryRun(
        SYNTHETIC_USER,
        {
          contractVersion: PROOF_BATCH_IMPORT_CONTRACT_VERSION,
          organizationId: SYNTHETIC_USER.organizationId,
          format: "json",
          rows: [
            SYNTHETIC_VALID_MINIMUM_INCOME_ROW,
            SYNTHETIC_VALID_INCOME_RANGE_ROW,
            SYNTHETIC_VALID_PAYMENT_RECEIPT_ROW,
          ],
        },
        fixedNow,
      );

      expect(result.contractVersion).toBe(PROOF_BATCH_IMPORT_CONTRACT_VERSION);
      expect(result.dryRun).toBe(true);
      expect(result.mutated).toBe(false);
      expect(result.valid).toBe(true);
      expect(result.executable).toBe(true);
      expect(result.findings).toEqual([]);
      expect(result.summary.totalRows).toBe(3);
      expect(result.summary.validRows).toBe(3);
      expect(result.summary.invalidRows).toBe(0);
      expect(result.rows.map((r) => r.rowRef)).toEqual([
        "row:1:row-min-001",
        "row:2:row-rng-002",
        "row:3:row-rcp-003",
      ]);

      // Zero mutations during dry-run
      expect(prisma.$transaction).not.toHaveBeenCalled();
      expect(prisma.proof.create).not.toHaveBeenCalled();
      expect(prisma.proof.createMany).not.toHaveBeenCalled();
      expect(prisma.auditLog.create).not.toHaveBeenCalled();
      expect(quotaService.consume).not.toHaveBeenCalled();

      // Raw private row data must never appear in logs
      const serializedLogs = JSON.stringify(logSpy.mock.calls);
      expect(serializedLogs).not.toContain("1500.0000000");
      expect(serializedLogs).not.toContain("pay_synthetic_001");
      expect(serializedLogs).not.toContain("5000.0000000");
    });

    it("validates CSV and NDJSON payloads cleanly", async () => {
      const { service } = createMocks();

      const csvResult = await service.dryRun(
        SYNTHETIC_USER,
        {
          organizationId: SYNTHETIC_USER.organizationId,
          format: "csv",
          rawPayload: SYNTHETIC_VALID_CSV_PAYLOAD,
        },
        fixedNow,
      );
      expect(csvResult.valid).toBe(true);
      expect(csvResult.rows.map((r) => r.rowRef)).toEqual([
        "row:1:csv-001",
        "row:2:csv-002",
      ]);

      const ndjsonResult = await service.dryRun(
        SYNTHETIC_USER,
        {
          organizationId: SYNTHETIC_USER.organizationId,
          format: "ndjson",
          rawPayload: SYNTHETIC_VALID_NDJSON_PAYLOAD,
        },
        fixedNow,
      );
      expect(ndjsonResult.valid).toBe(true);
      expect(ndjsonResult.summary.validRows).toBe(2);
    });

    it("commits a valid batch atomically after dry-run", async () => {
      const { service, prisma, quotaService, txAuditCreate } = createMocks();
      const dto = {
        contractVersion: PROOF_BATCH_IMPORT_CONTRACT_VERSION,
        organizationId: SYNTHETIC_USER.organizationId,
        format: "json" as const,
        rows: [SYNTHETIC_VALID_MINIMUM_INCOME_ROW, SYNTHETIC_VALID_INCOME_RANGE_ROW],
      };

      const dryRun = await service.dryRun(SYNTHETIC_USER, dto, fixedNow);
      expect(dryRun.valid).toBe(true);

      const committed = await service.executeBatch(
        SYNTHETIC_USER,
        {
          ...dto,
          planId: dryRun.planId,
          reviewedBatchHash: dryRun.batchHash,
        },
        fixedNow,
      );

      expect(committed.dryRun).toBe(false);
      expect(committed.mutated).toBe(true);
      expect(committed.status).toBe("committed");
      expect(committed.committedRows).toBe(2);
      expect(prisma.$transaction).toHaveBeenCalledTimes(1);
      expect(quotaService.consume).toHaveBeenCalledTimes(2);
      expect(txAuditCreate).toHaveBeenCalledTimes(1);
    });
  });

  describe("schema, duplicate, amount, policy, and quota findings", () => {
    it("reports deterministic schema, amount, and policy findings with stable rowRefs", async () => {
      const { service } = createMocks({
        payments: [
          {
            id: "pay_excluded_001",
            userId: SYNTHETIC_USER.id,
            classification: PaymentClassification.EXCLUDED,
          },
        ],
      });

      const result = await service.dryRun(
        SYNTHETIC_USER,
        {
          organizationId: SYNTHETIC_USER.organizationId,
          format: "json",
          rows: [
            {
              clientRowId: "bad-schema",
              proofType: "UNKNOWN_TYPE",
              assetCode: "INVALID_ASSET",
              extraUnexpectedField: true,
              expiresInDays: 999,
            },
            {
              clientRowId: "bad-amount",
              proofType: ProofType.INCOME_RANGE,
              assetCode: "USDC",
              minAmount: "500.0000000",
              maxAmount: "100.0000000",
              periodStart: "2026-06-01T00:00:00.000Z",
              periodEnd: "2026-01-01T00:00:00.000Z",
            },
            {
              clientRowId: "bad-policy",
              proofType: ProofType.PAYMENT_RECEIPT,
              assetCode: "NOPE",
              paymentIds: ["pay_excluded_001"],
            },
          ],
        },
        fixedNow,
      );

      expect(result.valid).toBe(false);
      const codes = result.findings.map((f) => `${f.rowRef?.rowRef}:${f.code}`);
      expect(codes).toEqual(
        expect.arrayContaining([
          "row:1:bad-schema:SCHEMA_UNKNOWN_FIELD",
          "row:1:bad-schema:SCHEMA_INVALID_PROOF_TYPE",
          "row:1:bad-schema:SCHEMA_INVALID_ASSET_CODE",
          "row:1:bad-schema:POLICY_EXPIRY_OUT_OF_BOUNDS",
          "row:2:bad-amount:AMOUNT_RANGE_INVERTED",
          "row:2:bad-amount:SCHEMA_INVALID_DATE_RANGE",
          "row:3:bad-policy:POLICY_ASSET_UNSUPPORTED",
          "row:3:bad-policy:POLICY_PAYMENT_EXCLUDED",
        ]),
      );
    });

    it("detects duplicate clientRowId, idempotencyKey, payload, and existing credentialHash", async () => {
      const existingHash = "c".repeat(64);
      const { service } = createMocks({
        existingCredentialHashes: [existingHash],
      });

      const result = await service.dryRun(
        SYNTHETIC_USER,
        {
          organizationId: SYNTHETIC_USER.organizationId,
          format: "json",
          rows: [
            { ...SYNTHETIC_VALID_MINIMUM_INCOME_ROW, credentialHash: existingHash },
            { ...SYNTHETIC_VALID_MINIMUM_INCOME_ROW },
          ],
        },
        fixedNow,
      );

      expect(result.valid).toBe(false);
      const codes = result.findings.map((f) => f.code);
      expect(codes).toEqual(
        expect.arrayContaining([
          "DUPLICATE_EXISTING_CREDENTIAL_HASH",
          "DUPLICATE_CLIENT_ROW_ID",
          "DUPLICATE_IDEMPOTENCY_KEY",
        ]),
      );
    });

    it("flags exact quota boundary and attributes overflow rows with stable rowRefs", async () => {
      // Exact boundary: 3 remaining, 3 rows -> valid
      const exactMocks = createMocks({ quotaUsed: 97, quotaLimit: 100 });
      const exactRes = await exactMocks.service.dryRun(
        SYNTHETIC_USER,
        buildSyntheticValidBatch(3),
        fixedNow,
      );
      expect(exactRes.valid).toBe(true);
      expect(exactRes.quota.remaining).toBe(3);
      expect(exactRes.quota.projectedRemaining).toBe(0);

      // Overflow by 2: 3 remaining, 5 rows -> rows 4 and 5 flagged
      const overMocks = createMocks({ quotaUsed: 97, quotaLimit: 100 });
      const overRes = await overMocks.service.dryRun(
        SYNTHETIC_USER,
        buildSyntheticValidBatch(5),
        fixedNow,
      );
      expect(overRes.valid).toBe(false);
      const quotaRowRefs = overRes.findings
        .filter((f) => f.code === "QUOTA_BATCH_EXCEEDS_REMAINING" && f.rowRef)
        .map((f) => f.rowRef?.rowRef);
      expect(quotaRowRefs).toEqual(["row:4:batch-row-4", "row:5:batch-row-5"]);
    });

    it("blocks dry-run when contract is paused or state is stale", async () => {
      const paused = createMocks({ isPaused: true });
      const pausedRes = await paused.service.dryRun(
        SYNTHETIC_USER,
        buildSyntheticValidBatch(1),
        fixedNow,
      );
      expect(pausedRes.valid).toBe(false);
      expect(pausedRes.findings.some((f) => f.code === "POLICY_CONTRACT_PAUSED")).toBe(true);

      const stale = createMocks({ isFresh: false });
      const staleRes = await stale.service.dryRun(
        SYNTHETIC_USER,
        buildSyntheticValidBatch(1),
        fixedNow,
      );
      expect(staleRes.valid).toBe(false);
      expect(staleRes.findings.some((f) => f.code === "POLICY_CONTRACT_STATE_STALE")).toBe(true);
    });

    it("enforces exact maxRows boundary (100 accepted, 101 rejected)", async () => {
      const { service } = createMocks({ quotaUsed: 0, quotaLimit: 500 });
      const atBound = await service.dryRun(
        SYNTHETIC_USER,
        buildSyntheticValidBatch(PROOF_BATCH_IMPORT_LIMITS.maxRows),
        fixedNow,
      );
      expect(atBound.valid).toBe(true);
      expect(atBound.summary.totalRows).toBe(PROOF_BATCH_IMPORT_LIMITS.maxRows);

      const overBound = await service.dryRun(
        SYNTHETIC_USER,
        buildSyntheticValidBatch(PROOF_BATCH_IMPORT_LIMITS.maxRows + 1),
        fixedNow,
      );
      expect(overBound.valid).toBe(false);
      expect(overBound.findings[0]?.code).toBe("PARSE_ROW_LIMIT_EXCEEDED");
    });
  });

  describe("authorization and tenant isolation", () => {
    it("rejects non-member, viewer role, archived org, cross-tenant row, and unowned payments", async () => {
      const nonMember = createMocks({ memberMissing: true });
      const r1 = await nonMember.service.dryRun(
        SYNTHETIC_USER,
        buildSyntheticValidBatch(1),
        fixedNow,
      );
      expect(r1.findings.some((f) => f.code === "AUTHZ_ORGANIZATION_UNAUTHORIZED")).toBe(true);

      const viewer = createMocks({ memberRole: OrganizationMemberRole.VIEWER });
      const r2 = await viewer.service.dryRun(
        SYNTHETIC_USER,
        buildSyntheticValidBatch(1),
        fixedNow,
      );
      expect(r2.findings.some((f) => f.code === "AUTHZ_ROLE_INSUFFICIENT")).toBe(true);

      const archived = createMocks({ orgArchivedAt: new Date("2026-01-01T00:00:00.000Z") });
      const r3 = await archived.service.dryRun(
        SYNTHETIC_USER,
        buildSyntheticValidBatch(1),
        fixedNow,
      );
      expect(r3.findings.some((f) => f.code === "AUTHZ_ORGANIZATION_ARCHIVED")).toBe(true);

      const memberCrossTenant = createMocks({ memberRole: OrganizationMemberRole.MEMBER });
      const r4 = await memberCrossTenant.service.dryRun(
        SYNTHETIC_USER,
        {
          organizationId: SYNTHETIC_USER.organizationId,
          format: "json",
          rows: [
            {
              ...SYNTHETIC_VALID_PAYMENT_RECEIPT_ROW,
              organizationId: "org_other_tenant",
              subjectUserId: SYNTHETIC_OTHER_USER.id,
              paymentIds: ["pay_owned_by_someone_else"],
            },
          ],
        },
        fixedNow,
      );
      const authzCodes = r4.findings.map((f) => f.code);
      expect(authzCodes).toEqual(
        expect.arrayContaining([
          "AUTHZ_TENANT_MISMATCH",
          "AUTHZ_CROSS_TENANT_SUBJECT",
          "AUTHZ_PAYMENT_NOT_OWNED",
        ]),
      );
    });
  });

  describe("no partial execution, stale-state, replay, concurrency, and versioning", () => {
    it("rejects unsupported contractVersion with 400", async () => {
      const { service } = createMocks();
      await expect(
        service.dryRun(
          SYNTHETIC_USER,
          {
            contractVersion: "proof-batch-import.v999",
            rows: [SYNTHETIC_VALID_MINIMUM_INCOME_ROW],
          },
          fixedNow,
        ),
      ).rejects.toThrow(BadRequestException);
    });

    it("refuses invalid batch at executeBatch without partial execution (0 transactions)", async () => {
      const { service, prisma, quotaService } = createMocks();
      const mixedDto = {
        organizationId: SYNTHETIC_USER.organizationId,
        format: "json" as const,
        rows: [
          SYNTHETIC_VALID_MINIMUM_INCOME_ROW,
          {
            clientRowId: "row-bad",
            proofType: ProofType.MINIMUM_INCOME,
            assetCode: "USDC",
            minimumAmount: "-10",
          },
        ],
      };

      const dryRun = await service.dryRun(SYNTHETIC_USER, mixedDto, fixedNow);
      expect(dryRun.valid).toBe(false);

      await expect(
        service.executeBatch(
          SYNTHETIC_USER,
          {
            ...mixedDto,
            planId: dryRun.planId,
            reviewedBatchHash: dryRun.batchHash,
          },
          fixedNow,
        ),
      ).rejects.toThrow(UnprocessableEntityException);

      expect(prisma.$transaction).not.toHaveBeenCalled();
      expect(quotaService.consume).not.toHaveBeenCalled();
    });

    it("rejects hash mismatch, expired plan, stale org revision, and cross-user planId with 409", async () => {
      const { service, setOrgRevision } = createMocks({ orgRevision: 4 });
      const dto = buildSyntheticValidBatch(1);
      const dryRun = await service.dryRun(SYNTHETIC_USER, dto, fixedNow);

      // 1. Cross-user planId
      await expect(
        service.executeBatch(
          SYNTHETIC_OTHER_USER,
          { ...dto, planId: dryRun.planId, reviewedBatchHash: dryRun.batchHash },
          fixedNow,
        ),
      ).rejects.toThrow(ConflictException);

      // 2. Hash mismatch (payload modified after dry-run)
      await expect(
        service.executeBatch(
          SYNTHETIC_USER,
          {
            ...dto,
            rows: [{ ...dto.rows[0], minimumAmount: "999.0000000" }],
            planId: dryRun.planId,
            reviewedBatchHash: dryRun.batchHash,
          },
          fixedNow,
        ),
      ).rejects.toThrow(ConflictException);

      // 3. Expired plan
      const afterTtl = new Date(
        fixedNow.getTime() + PROOF_BATCH_IMPORT_LIMITS.planTtlMs + 1_000,
      );
      await expect(
        service.executeBatch(
          SYNTHETIC_USER,
          { ...dto, planId: dryRun.planId, reviewedBatchHash: dryRun.batchHash },
          afterTtl,
        ),
      ).rejects.toThrow(ConflictException);

      // 4. Stale organization revision
      setOrgRevision(5);
      await expect(
        service.executeBatch(
          SYNTHETIC_USER,
          { ...dto, planId: dryRun.planId, reviewedBatchHash: dryRun.batchHash },
          fixedNow,
        ),
      ).rejects.toThrow(ConflictException);
    });

    it("rejects replay of an already-committed batch with 409", async () => {
      const { service } = createMocks();
      const dto = buildSyntheticValidBatch(1);
      const dryRun = await service.dryRun(SYNTHETIC_USER, dto, fixedNow);

      await service.executeBatch(
        SYNTHETIC_USER,
        { ...dto, planId: dryRun.planId, reviewedBatchHash: dryRun.batchHash },
        fixedNow,
      );

      await expect(
        service.executeBatch(
          SYNTHETIC_USER,
          { ...dto, planId: dryRun.planId, reviewedBatchHash: dryRun.batchHash },
          fixedNow,
        ),
      ).rejects.toThrow(ConflictException);
    });

    it("rejects concurrent execution of the same batch deterministically with 409", async () => {
      const { service, prisma } = createMocks();
      const dto = buildSyntheticValidBatch(1);
      const dryRun = await service.dryRun(SYNTHETIC_USER, dto, fixedNow);

      let releaseTx!: () => void;
      const txBlocker = new Promise<void>((resolve) => {
        releaseTx = resolve;
      });

      prisma.$transaction.mockImplementationOnce(async () => {
        await txBlocker;
      });

      const first = service.executeBatch(
        SYNTHETIC_USER,
        { ...dto, planId: dryRun.planId, reviewedBatchHash: dryRun.batchHash },
        fixedNow,
      );

      // Yield microtask so first call enters the in-flight lock
      await new Promise((resolve) => setImmediate(resolve));

      await expect(
        service.executeBatch(
          SYNTHETIC_USER,
          { ...dto, planId: dryRun.planId, reviewedBatchHash: dryRun.batchHash },
          fixedNow,
        ),
      ).rejects.toThrow(ConflictException);

      releaseTx();
      const result = await first;
      expect(result.status).toBe("committed");
    });
  });
});
