/**
 * Proofs-domain bridge for versioned proof batch import validation.
 *
 * Re-exports the bounded validation constants, types, and service contract from
 * `src/imports` and `src/common/validation` so callers within `src/proofs` share
 * one canonical contract without circular module dependencies.
 */
export {
  PROOF_BATCH_IMPORT_CONTRACT_VERSION,
  PROOF_BATCH_IMPORT_LIMITS,
  SUPPORTED_PROOF_BATCH_CONTRACT_VERSIONS,
  buildSafeImportLogSummary,
  buildStableRowReference,
  parseProofBatchInput,
  validateBatchAmountField,
  type BatchParseFinding,
  type BatchParseResult,
  type ParsedBatchRow,
  type ProofBatchContractVersion,
  type ProofBatchInputFormat,
  type StableRowReference,
} from "../common/validation/batch-import.validator";

export {
  BATCH_IMPORTABLE_PROOF_TYPES,
  type ProofBatchFinding,
  type ProofBatchFindingCategory,
  type ProofBatchFindingCode,
  type ProofBatchFindingSeverity,
  type ProofBatchQuotaSummary,
  type ProofBatchRowSummary,
  type ProofBatchValidationSummary,
} from "../imports/proof-batch-import.types";

export { ProofBatchImportService } from "../imports/proof-batch-import.service";
