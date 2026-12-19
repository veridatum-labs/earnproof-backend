import { ProofType } from "@prisma/client";
import {
  PROOF_BATCH_IMPORT_CONTRACT_VERSION,
  type ProofBatchContractVersion,
  type ProofBatchInputFormat,
  type StableRowReference,
} from "../common/validation/batch-import.validator";

export { PROOF_BATCH_IMPORT_CONTRACT_VERSION };
export type { ProofBatchContractVersion, ProofBatchInputFormat, StableRowReference };

/**
 * Supported proof types for batch import validation.
 * Kept explicit so policy changes are versioned and deterministic.
 */
export const BATCH_IMPORTABLE_PROOF_TYPES: readonly ProofType[] = [
  ProofType.MINIMUM_INCOME,
  ProofType.RECURRING_INCOME,
  ProofType.PAYMENT_RECEIPT,
  ProofType.INCOME_RANGE,
  ProofType.EMPLOYER_PAYMENT,
  ProofType.EMPLOYMENT_CONTINUITY,
  ProofType.INVOICE_SETTLEMENT,
  ProofType.AGGREGATE_EARNINGS,
] as const;

export type ProofBatchFindingCategory =
  | "parse"
  | "schema"
  | "duplicate"
  | "authorization"
  | "amount"
  | "policy"
  | "quota"
  | "state";

export type ProofBatchFindingSeverity = "error" | "warning";

export type ProofBatchFindingCode =
  // Parse
  | "PARSE_EMPTY_BATCH"
  | "PARSE_PAYLOAD_TOO_LARGE"
  | "PARSE_ROW_LIMIT_EXCEEDED"
  | "PARSE_MALFORMED_JSON"
  | "PARSE_MALFORMED_CSV"
  | "PARSE_ROW_NOT_OBJECT"
  | "PARSE_ROW_TOO_DEEP"
  | "PARSE_DISALLOWED_KEY"
  | "PARSE_UNSUPPORTED_FORMAT"
  // Schema
  | "SCHEMA_MISSING_FIELD"
  | "SCHEMA_INVALID_PROOF_TYPE"
  | "SCHEMA_INVALID_FIELD_TYPE"
  | "SCHEMA_UNKNOWN_FIELD"
  | "SCHEMA_INVALID_DATE"
  | "SCHEMA_INVALID_DATE_RANGE"
  | "SCHEMA_INVALID_EXPIRY"
  | "SCHEMA_INVALID_ASSET_CODE"
  | "SCHEMA_TOO_MANY_PAYMENT_IDS"
  | "SCHEMA_INVALID_CLIENT_ROW_ID"
  // Duplicate
  | "DUPLICATE_CLIENT_ROW_ID"
  | "DUPLICATE_IDEMPOTENCY_KEY"
  | "DUPLICATE_ROW_PAYLOAD"
  | "DUPLICATE_EXISTING_CREDENTIAL_HASH"
  // Authorization
  | "AUTHZ_ORGANIZATION_UNAUTHORIZED"
  | "AUTHZ_ORGANIZATION_INACTIVE"
  | "AUTHZ_ORGANIZATION_ARCHIVED"
  | "AUTHZ_ROLE_INSUFFICIENT"
  | "AUTHZ_TENANT_MISMATCH"
  | "AUTHZ_CROSS_TENANT_SUBJECT"
  | "AUTHZ_PAYMENT_NOT_OWNED"
  // Amount
  | "AMOUNT_MALFORMED"
  | "AMOUNT_EXCESS_PRECISION"
  | "AMOUNT_OUT_OF_RANGE"
  | "AMOUNT_NON_POSITIVE"
  | "AMOUNT_RANGE_INVERTED"
  // Policy
  | "POLICY_ASSET_UNSUPPORTED"
  | "POLICY_PROOF_TYPE_DISALLOWED"
  | "POLICY_CONTRACT_PAUSED"
  | "POLICY_CONTRACT_STATE_STALE"
  | "POLICY_EXPIRY_OUT_OF_BOUNDS"
  | "POLICY_PERIOD_WINDOW_EXCEEDED"
  | "POLICY_PAYMENT_EXCLUDED"
  // Quota
  | "QUOTA_EXHAUSTED"
  | "QUOTA_BATCH_EXCEEDS_REMAINING"
  // Execution / Stale State / Replay / Concurrency
  | "BATCH_INVALID_CANNOT_EXECUTE"
  | "PLAN_NOT_FOUND"
  | "PLAN_EXPIRED"
  | "PLAN_HASH_MISMATCH"
  | "PLAN_STALE_STATE"
  | "PLAN_ALREADY_EXECUTED"
  | "BATCH_CONCURRENT_EXECUTION";

export interface ProofBatchFinding {
  readonly category: ProofBatchFindingCategory;
  readonly code: ProofBatchFindingCode;
  readonly severity: ProofBatchFindingSeverity;
  readonly message: string;
  readonly field?: string;
  readonly rowRef?: StableRowReference;
}

export interface NormalizedProofBatchRow {
  readonly ref: StableRowReference;
  readonly proofType: ProofType;
  readonly assetCode: string;
  readonly assetIssuer?: string;
  readonly organizationId?: string;
  readonly subjectUserId?: string;
  readonly minimumAmount?: string;
  readonly minAmount?: string;
  readonly maxAmount?: string;
  readonly paymentIds?: string[];
  readonly periodStart?: string;
  readonly periodEnd?: string;
  readonly expiresInDays: number;
  readonly minOccurrences?: number;
  readonly idempotencyKey?: string;
  readonly credentialHash?: string;
}

export interface DryRunPlanRecord {
  readonly planId: string;
  readonly contractVersion: ProofBatchContractVersion;
  readonly batchHash: string;
  readonly userId: string;
  readonly organizationId: string | null;
  readonly organizationRevision: number | null;
  readonly valid: boolean;
  readonly rowCount: number;
  readonly createdAtMs: number;
  readonly expiresAtMs: number;
  executedAtMs: number | null;
}

export interface ProofBatchRowSummary {
  readonly rowIndex: number;
  readonly rowNumber: number;
  readonly rowRef: string;
  readonly clientRowId?: string;
  readonly rowFingerprint: string;
  readonly status: "valid" | "invalid";
  readonly findingCount: number;
}

export interface ProofBatchQuotaSummary {
  readonly source: "organization" | "default";
  readonly window: "daily";
  readonly usage: number;
  readonly limit: number;
  readonly remaining: number;
  readonly requested: number;
  readonly projectedRemaining: number;
  readonly resetsAt: string;
}

export interface ProofBatchValidationSummary {
  readonly totalRows: number;
  readonly validRows: number;
  readonly invalidRows: number;
  readonly errorCount: number;
  readonly warningCount: number;
  readonly findingsByCategory: Record<ProofBatchFindingCategory, number>;
}
