import { ApiProperty, ApiPropertyOptional } from "@nestjs/swagger";
import {
  ArrayMaxSize,
  IsArray,
  IsIn,
  IsInt,
  IsOptional,
  IsString,
  Matches,
  Max,
  MaxLength,
  Min,
} from "class-validator";
import {
  PROOF_BATCH_IMPORT_CONTRACT_VERSION,
  PROOF_BATCH_IMPORT_LIMITS,
  SUPPORTED_PROOF_BATCH_CONTRACT_VERSIONS,
  type ProofBatchInputFormat,
} from "../../common/validation/batch-import.validator";
import type {
  ProofBatchFindingCategory,
  ProofBatchFindingCode,
  ProofBatchFindingSeverity,
} from "../proof-batch-import.types";

const SHA256_HEX_PATTERN = /^[a-f0-9]{64}$/;

export class ProofBatchImportDryRunRequestDto {
  @ApiPropertyOptional({
    description: "Explicit contract version for proof batch import validation.",
    enum: [...SUPPORTED_PROOF_BATCH_CONTRACT_VERSIONS],
    default: PROOF_BATCH_IMPORT_CONTRACT_VERSION,
    example: PROOF_BATCH_IMPORT_CONTRACT_VERSION,
  })
  @IsOptional()
  @IsString()
  @MaxLength(64)
  contractVersion?: string;

  @ApiPropertyOptional({
    description:
      "Target organization ID scoping tenant authorization, quota, and optimistic revision checks.",
    example: "org_synthetic_001",
    maxLength: 64,
  })
  @IsOptional()
  @IsString()
  @MaxLength(64)
  organizationId?: string;

  @ApiPropertyOptional({
    description: "Input format for the submitted batch.",
    enum: ["json", "ndjson", "csv"],
    default: "json",
    example: "json",
  })
  @IsOptional()
  @IsIn(["json", "ndjson", "csv"])
  format?: ProofBatchInputFormat;

  @ApiPropertyOptional({
    description: `Structured batch rows when format is "json" (at most ${PROOF_BATCH_IMPORT_LIMITS.maxRows} rows).`,
    type: [Object],
    maxItems: PROOF_BATCH_IMPORT_LIMITS.maxRows + 1,
  })
  @IsOptional()
  @IsArray()
  @ArrayMaxSize(PROOF_BATCH_IMPORT_LIMITS.maxRows + 1)
  rows?: unknown[];

  @ApiPropertyOptional({
    description: `Raw NDJSON or CSV payload when format is "ndjson" or "csv" (at most ${PROOF_BATCH_IMPORT_LIMITS.maxPayloadBytes} bytes).`,
    maxLength: PROOF_BATCH_IMPORT_LIMITS.maxPayloadBytes,
  })
  @IsOptional()
  @IsString()
  @MaxLength(PROOF_BATCH_IMPORT_LIMITS.maxPayloadBytes)
  rawPayload?: string;

  @ApiPropertyOptional({
    description: "Optional expected organization revision for stale-state detection.",
    minimum: 0,
    maximum: 2_147_483_647,
    example: 3,
  })
  @IsOptional()
  @IsInt()
  @Min(0)
  @Max(2_147_483_647)
  expectedStateRevision?: number;
}

export class ProofBatchImportExecuteRequestDto extends ProofBatchImportDryRunRequestDto {
  @ApiProperty({
    description:
      "Canonical SHA-256 batchHash returned by the dry-run endpoint. Pins execution to the exact reviewed batch.",
    example: "a".repeat(64),
  })
  @IsString()
  @Matches(SHA256_HEX_PATTERN, {
    message: "reviewedBatchHash must be a lowercase 64-character SHA-256 hex digest",
  })
  reviewedBatchHash!: string;

  @ApiPropertyOptional({
    description:
      "Optional dry-run planId returned by dry-run. When supplied, expiration, ownership, revision, and replay checks are enforced against that plan.",
    example: "pbi_plan_01",
    maxLength: 64,
  })
  @IsOptional()
  @IsString()
  @MaxLength(64)
  planId?: string;
}

export class StableRowReferenceDto {
  @ApiProperty({ example: 0 })
  rowIndex!: number;

  @ApiProperty({ example: 1 })
  rowNumber!: number;

  @ApiProperty({ example: "row:1:inv-001" })
  rowRef!: string;

  @ApiPropertyOptional({ example: "inv-001" })
  clientRowId?: string;

  @ApiProperty({ example: "b".repeat(64) })
  rowFingerprint!: string;
}

export class ProofBatchFindingDto {
  @ApiProperty({
    enum: [
      "parse",
      "schema",
      "duplicate",
      "authorization",
      "amount",
      "policy",
      "quota",
      "state",
    ],
  })
  category!: ProofBatchFindingCategory;

  @ApiProperty({ example: "AMOUNT_EXCESS_PRECISION" })
  code!: ProofBatchFindingCode;

  @ApiProperty({ enum: ["error", "warning"] })
  severity!: ProofBatchFindingSeverity;

  @ApiProperty({ example: "minimumAmount exceeds the maximum 7 fractional digits for Stellar amounts." })
  message!: string;

  @ApiPropertyOptional({ example: "minimumAmount" })
  field?: string;

  @ApiPropertyOptional({ type: StableRowReferenceDto })
  rowRef?: StableRowReferenceDto;
}

export class ProofBatchRowSummaryDto {
  @ApiProperty({ example: 0 })
  rowIndex!: number;

  @ApiProperty({ example: 1 })
  rowNumber!: number;

  @ApiProperty({ example: "row:1:inv-001" })
  rowRef!: string;

  @ApiPropertyOptional({ example: "inv-001" })
  clientRowId?: string;

  @ApiProperty({ example: "b".repeat(64) })
  rowFingerprint!: string;

  @ApiProperty({ enum: ["valid", "invalid"] })
  status!: "valid" | "invalid";

  @ApiProperty({ example: 0 })
  findingCount!: number;
}

export class ProofBatchQuotaSummaryDto {
  @ApiProperty({ enum: ["organization", "default"] })
  source!: "organization" | "default";

  @ApiProperty({ enum: ["daily"] })
  window!: "daily";

  @ApiProperty({ example: 10 })
  usage!: number;

  @ApiProperty({ example: 1000 })
  limit!: number;

  @ApiProperty({ example: 990 })
  remaining!: number;

  @ApiProperty({ example: 5 })
  requested!: number;

  @ApiProperty({ example: 985 })
  projectedRemaining!: number;

  @ApiProperty({ example: "2026-12-20T00:00:00.000Z" })
  resetsAt!: string;
}

export class ProofBatchValidationSummaryDto {
  @ApiProperty({ example: 5 })
  totalRows!: number;

  @ApiProperty({ example: 5 })
  validRows!: number;

  @ApiProperty({ example: 0 })
  invalidRows!: number;

  @ApiProperty({ example: 0 })
  errorCount!: number;

  @ApiProperty({ example: 0 })
  warningCount!: number;

  @ApiProperty({
    type: Object,
    example: {
      parse: 0,
      schema: 0,
      duplicate: 0,
      authorization: 0,
      amount: 0,
      policy: 0,
      quota: 0,
      state: 0,
    },
  })
  findingsByCategory!: Record<ProofBatchFindingCategory, number>;
}

export class ProofBatchDryRunResponseDto {
  @ApiProperty({ example: PROOF_BATCH_IMPORT_CONTRACT_VERSION })
  contractVersion!: string;

  @ApiProperty({ example: true })
  dryRun!: true;

  @ApiProperty({ example: false })
  mutated!: false;

  @ApiProperty({ example: true })
  valid!: boolean;

  @ApiProperty({ example: true })
  executable!: boolean;

  @ApiProperty({ example: "pbi_plan_1234567890abcdef" })
  planId!: string;

  @ApiProperty({ example: "a".repeat(64) })
  batchHash!: string;

  @ApiPropertyOptional({ example: "org_synthetic_001", nullable: true })
  organizationId!: string | null;

  @ApiPropertyOptional({ example: 3, nullable: true })
  organizationRevision!: number | null;

  @ApiProperty({ type: ProofBatchValidationSummaryDto })
  summary!: ProofBatchValidationSummaryDto;

  @ApiProperty({ type: ProofBatchQuotaSummaryDto })
  quota!: ProofBatchQuotaSummaryDto;

  @ApiProperty({ type: [ProofBatchRowSummaryDto] })
  rows!: ProofBatchRowSummaryDto[];

  @ApiProperty({ type: [ProofBatchFindingDto] })
  findings!: ProofBatchFindingDto[];

  @ApiProperty({ example: false })
  findingsTruncated!: boolean;

  @ApiProperty({ example: "2026-12-19T00:00:00.000Z" })
  evaluatedAt!: string;

  @ApiProperty({ example: "2026-12-19T00:15:00.000Z" })
  planExpiresAt!: string;
}

export class ProofBatchExecuteResponseDto {
  @ApiProperty({ example: PROOF_BATCH_IMPORT_CONTRACT_VERSION })
  contractVersion!: string;

  @ApiProperty({ example: false })
  dryRun!: false;

  @ApiProperty({ example: true })
  mutated!: true;

  @ApiProperty({ example: "committed" })
  status!: "committed";

  @ApiProperty({ example: "pbi_exec_1234567890abcdef" })
  executionId!: string;

  @ApiPropertyOptional({ example: "pbi_plan_1234567890abcdef", nullable: true })
  planId!: string | null;

  @ApiProperty({ example: "a".repeat(64) })
  batchHash!: string;

  @ApiPropertyOptional({ example: "org_synthetic_001", nullable: true })
  organizationId!: string | null;

  @ApiProperty({ example: 5 })
  committedRows!: number;

  @ApiProperty({ type: [ProofBatchRowSummaryDto] })
  rows!: ProofBatchRowSummaryDto[];

  @ApiProperty({ type: ProofBatchQuotaSummaryDto })
  quota!: ProofBatchQuotaSummaryDto;

  @ApiProperty({ example: "2026-12-19T00:01:00.000Z" })
  committedAt!: string;
}
