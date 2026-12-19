import { ProofType } from "@prisma/client";
import type { AuthenticatedUser } from "../../src/auth/auth.types";
import { PROOF_BATCH_IMPORT_CONTRACT_VERSION } from "../../src/common/validation/batch-import.validator";

/**
 * Synthetic fixtures for proof batch import validation tests.
 * Contains strictly synthetic IDs and values — zero secrets, wallet material,
 * real user data, or production credentials.
 */
export const SYNTHETIC_USER: AuthenticatedUser = {
  id: "usr_synthetic_001",
  walletAddress: "GSYNTHETICADDRESS000000000000000000000000000000000000001",
  walletHash: "0".repeat(64),
  role: "USER",
  organizationId: "org_synthetic_001",
};

export const SYNTHETIC_OTHER_USER: AuthenticatedUser = {
  id: "usr_synthetic_002",
  walletAddress: "GSYNTHETICADDRESS000000000000000000000000000000000000002",
  walletHash: "1".repeat(64),
  role: "USER",
  organizationId: "org_synthetic_002",
};

export const SYNTHETIC_VALID_MINIMUM_INCOME_ROW = {
  clientRowId: "row-min-001",
  proofType: ProofType.MINIMUM_INCOME,
  assetCode: "USDC",
  minimumAmount: "1500.0000000",
  periodStart: "2026-01-01T00:00:00.000Z",
  periodEnd: "2026-03-31T23:59:59.000Z",
  expiresInDays: 30,
  idempotencyKey: "idem-min-001",
};

export const SYNTHETIC_VALID_INCOME_RANGE_ROW = {
  clientRowId: "row-rng-002",
  proofType: ProofType.INCOME_RANGE,
  assetCode: "USDC",
  minAmount: "1000.0000000",
  maxAmount: "5000.0000000",
  periodStart: "2026-01-01T00:00:00.000Z",
  periodEnd: "2026-06-30T23:59:59.000Z",
  expiresInDays: 60,
  idempotencyKey: "idem-rng-002",
};

export const SYNTHETIC_VALID_PAYMENT_RECEIPT_ROW = {
  clientRowId: "row-rcp-003",
  proofType: ProofType.PAYMENT_RECEIPT,
  assetCode: "USDC",
  paymentIds: ["pay_synthetic_001"],
  expiresInDays: 90,
  idempotencyKey: "idem-rcp-003",
};

export function buildSyntheticValidBatch(count: number) {
  return {
    contractVersion: PROOF_BATCH_IMPORT_CONTRACT_VERSION,
    organizationId: SYNTHETIC_USER.organizationId,
    format: "json" as const,
    rows: Array.from({ length: count }, (_, idx) => ({
      clientRowId: `batch-row-${idx + 1}`,
      proofType: ProofType.MINIMUM_INCOME,
      assetCode: "USDC",
      minimumAmount: `${100 + idx}.0000000`,
      expiresInDays: 30,
      idempotencyKey: `idem-batch-${idx + 1}`,
    })),
  };
}

export const SYNTHETIC_VALID_CSV_PAYLOAD = [
  "clientRowId,proofType,assetCode,minimumAmount,expiresInDays,idempotencyKey",
  "csv-001,MINIMUM_INCOME,USDC,500.0000000,30,idem-csv-001",
  "csv-002,MINIMUM_INCOME,USDC,750.5000000,45,idem-csv-002",
].join("\n");

export const SYNTHETIC_VALID_NDJSON_PAYLOAD = [
  JSON.stringify(SYNTHETIC_VALID_MINIMUM_INCOME_ROW),
  JSON.stringify(SYNTHETIC_VALID_INCOME_RANGE_ROW),
].join("\n");
