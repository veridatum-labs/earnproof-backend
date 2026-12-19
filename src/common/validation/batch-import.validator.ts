import { canonicalize } from "../crypto/canonicalize";
import { sha256 } from "../crypto/hash";
import { findPayloadShapeViolation } from "../limits/payload-shape";
import {
  parseStellarAmount,
  StellarAmountError,
} from "./stellar-amount";

/**
 * Versioned contract identifier for proof batch import validation and execution.
 *
 * Breaking changes to row schema, finding taxonomy, or execution gates require
 * bumping this version string so callers can opt in explicitly.
 */
export const PROOF_BATCH_IMPORT_CONTRACT_VERSION = "proof-batch-import.v1" as const;

export const SUPPORTED_PROOF_BATCH_CONTRACT_VERSIONS = [
  PROOF_BATCH_IMPORT_CONTRACT_VERSION,
] as const;

export type ProofBatchContractVersion =
  (typeof SUPPORTED_PROOF_BATCH_CONTRACT_VERSIONS)[number];

/**
 * Operational bounds for proof batch imports.
 *
 * Single source of truth shared by DTO validation, parsing, service evaluation,
 * documentation, and boundary tests.
 */
export const PROOF_BATCH_IMPORT_LIMITS = {
  /** Maximum number of rows accepted in a single batch dry-run or execution. */
  maxRows: 100,
  /** Maximum raw payload bytes accepted for NDJSON/CSV string imports. */
  maxPayloadBytes: 64 * 1024,
  /** Maximum findings emitted per individual row before capping. */
  maxFindingsPerRow: 16,
  /** Maximum total findings emitted across the entire batch before truncation. */
  maxTotalFindings: 500,
  /** Maximum JSON nesting depth permitted inside any row. */
  maxRowDepth: 6,
  /** Maximum payment IDs referenced by a single row. */
  maxPaymentIdsPerRow: 50,
  /** Minimum expiry window in days. */
  minExpiresInDays: 1,
  /** Maximum expiry window in days. */
  maxExpiresInDays: 365,
  /** Maximum reporting period span in days (inclusive of leap year). */
  maxPeriodSpanDays: 366,
  /** Maximum length of a client-supplied row identifier. */
  maxClientRowIdLength: 64,
  /** Maximum length of an idempotency key. */
  maxIdempotencyKeyLength: 128,
  /** Maximum length of an asset code. */
  maxAssetCodeLength: 12,
  /** Maximum length of a single CSV/NDJSON line in bytes. */
  maxLineBytes: 8 * 1024,
  /** Dry-run plan TTL in milliseconds (15 minutes). */
  planTtlMs: 15 * 60 * 1000,
  /** Maximum number of dry-run plans retained in bounded memory. */
  maxStoredPlans: 500,
} as const;

export type ProofBatchInputFormat = "json" | "ndjson" | "csv";

export type StableRowReference = {
  /** Zero-based position in the submitted batch. */
  readonly rowIndex: number;
  /** One-based human-friendly row number. */
  readonly rowNumber: number;
  /**
   * Stable deterministic reference for this row:
   * `row:<rowNumber>` or `row:<rowNumber>:<sanitizedClientRowId>`.
   */
  readonly rowRef: string;
  /** Optional sanitized client-supplied row identifier. */
  readonly clientRowId?: string;
  /** SHA-256 fingerprint of the canonicalized row; safe to log, never contains raw data. */
  readonly rowFingerprint: string;
};

export type ParseFindingCode =
  | "PARSE_EMPTY_BATCH"
  | "PARSE_PAYLOAD_TOO_LARGE"
  | "PARSE_ROW_LIMIT_EXCEEDED"
  | "PARSE_MALFORMED_JSON"
  | "PARSE_MALFORMED_CSV"
  | "PARSE_ROW_NOT_OBJECT"
  | "PARSE_ROW_TOO_DEEP"
  | "PARSE_DISALLOWED_KEY"
  | "PARSE_UNSUPPORTED_FORMAT";

export type BatchParseFinding = {
  readonly code: ParseFindingCode;
  readonly message: string;
  readonly rowRef?: StableRowReference;
  readonly field?: string;
};

export type ParsedBatchRow = {
  readonly ref: StableRowReference;
  readonly raw: Record<string, unknown> | null;
  readonly parseErrors: BatchParseFinding[];
};

export type BatchParseResult = {
  readonly format: ProofBatchInputFormat;
  readonly totalRows: number;
  readonly rows: ParsedBatchRow[];
  readonly batchFindings: BatchParseFinding[];
};

const DISALLOWED_OBJECT_KEYS = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

const SAFE_CLIENT_ROW_ID_PATTERN = /^[A-Za-z0-9._:-]{1,64}$/;

/**
 * Sanitizes a client-supplied row identifier for use in stable row references.
 * Returns undefined when missing or invalid so hostile input is never echoed.
 */
export function sanitizeClientRowId(value: unknown): string | undefined {
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  if (!SAFE_CLIENT_ROW_ID_PATTERN.test(trimmed)) return undefined;
  return trimmed;
}

/**
 * Computes a deterministic, privacy-safe SHA-256 fingerprint for a row without
 * leaking raw private row content in logs or diagnostics.
 */
export function computeRowFingerprint(rowIndex: number, value: unknown): string {
  try {
    return sha256(canonicalize({ rowIndex, value }));
  } catch {
    // Fallback when a row contains non-finite numbers or unserializable values.
    return sha256(`unserializable-row:${rowIndex}`);
  }
}

/**
 * Builds a stable row reference for a row at `rowIndex`.
 */
export function buildStableRowReference(
  rowIndex: number,
  rawRow: unknown,
  explicitClientRowId?: unknown,
): StableRowReference {
  const rowNumber = rowIndex + 1;
  const candidateId =
    explicitClientRowId ??
    (rawRow !== null && typeof rawRow === "object" && !Array.isArray(rawRow)
      ? (rawRow as Record<string, unknown>).clientRowId
      : undefined);
  const clientRowId = sanitizeClientRowId(candidateId);
  const rowRef = clientRowId
    ? `row:${rowNumber}:${clientRowId}`
    : `row:${rowNumber}`;

  return {
    rowIndex,
    rowNumber,
    rowRef,
    ...(clientRowId ? { clientRowId } : {}),
    rowFingerprint: computeRowFingerprint(rowIndex, rawRow),
  };
}

/**
 * Detects prototype-pollution keys anywhere inside a parsed object tree
 * iteratively (no recursion, bounded node walk).
 */
export function findDisallowedKey(value: unknown): string | null {
  const stack: unknown[] = [value];
  let visited = 0;
  const maxNodes = 2_000;

  while (stack.length > 0 && visited < maxNodes) {
    const current = stack.pop();
    visited += 1;

    if (Array.isArray(current)) {
      for (const item of current) {
        stack.push(item);
      }
      continue;
    }

    if (current !== null && typeof current === "object") {
      const record = current as Record<string, unknown>;
      for (const key of Object.keys(record)) {
        if (DISALLOWED_OBJECT_KEYS.has(key)) {
          return key;
        }
        stack.push(record[key]);
      }
    }
  }

  return null;
}

/**
 * Checks whether a single row object respects depth and disallowed-key bounds.
 */
function inspectRowObject(
  rowIndex: number,
  candidate: unknown,
): ParsedBatchRow {
  const ref = buildStableRowReference(rowIndex, candidate);

  if (candidate === null || typeof candidate !== "object" || Array.isArray(candidate)) {
    return {
      ref,
      raw: null,
      parseErrors: [
        {
          code: "PARSE_ROW_NOT_OBJECT",
          message: "Batch row must be a JSON object.",
          rowRef: ref,
        },
      ],
    };
  }

  const disallowedKey = findDisallowedKey(candidate);
  if (disallowedKey) {
    return {
      ref,
      raw: null,
      parseErrors: [
        {
          code: "PARSE_DISALLOWED_KEY",
          message: "Batch row contains a disallowed property name.",
          rowRef: ref,
          field: disallowedKey,
        },
      ],
    };
  }

  const shapeViolation = findPayloadShapeViolation(candidate, {
    maxDepth: PROOF_BATCH_IMPORT_LIMITS.maxRowDepth,
    maxArrayItems: PROOF_BATCH_IMPORT_LIMITS.maxPaymentIdsPerRow * 2,
    maxStringLength: PROOF_BATCH_IMPORT_LIMITS.maxLineBytes,
    maxNodes: 1_000,
  });

  if (shapeViolation?.limit === "depth") {
    return {
      ref,
      raw: null,
      parseErrors: [
        {
          code: "PARSE_ROW_TOO_DEEP",
          message: `Batch row exceeds maximum nesting depth of ${PROOF_BATCH_IMPORT_LIMITS.maxRowDepth}.`,
          rowRef: ref,
        },
      ],
    };
  }

  return {
    ref,
    raw: candidate as Record<string, unknown>,
    parseErrors: [],
  };
}

/**
 * Safe, linear-time CSV line splitter supporting RFC-4180 double-quoted fields.
 * Never uses backtracking regexes.
 */
function parseCsvLine(line: string): string[] | null {
  const fields: string[] = [];
  let current = "";
  let inQuotes = false;

  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];

    if (inQuotes) {
      if (ch === '"') {
        if (i + 1 < line.length && line[i + 1] === '"') {
          current += '"';
          i += 1;
        } else {
          inQuotes = false;
        }
      } else {
        current += ch;
      }
      continue;
    }

    if (ch === '"') {
      if (current.length > 0) {
        return null; // Unescaped quote mid-field
      }
      inQuotes = true;
    } else if (ch === ",") {
      fields.push(current);
      current = "";
    } else {
      current += ch;
    }
  }

  if (inQuotes) {
    return null; // Unterminated quote
  }

  fields.push(current);
  return fields;
}

/**
 * Parses a proof batch import payload in `json`, `ndjson`, or `csv` format
 * under strict operational bounds. Never echoes raw row values in findings.
 */
export function parseProofBatchInput(input: {
  format?: ProofBatchInputFormat;
  rows?: unknown[];
  rawPayload?: string;
}): BatchParseResult {
  const format = input.format ?? "json";

  if (format !== "json" && format !== "ndjson" && format !== "csv") {
    return {
      format: "json",
      totalRows: 0,
      rows: [],
      batchFindings: [
        {
          code: "PARSE_UNSUPPORTED_FORMAT",
          message: "Unsupported batch import format. Expected json, ndjson, or csv.",
        },
      ],
    };
  }

  if (format === "json") {
    if (!Array.isArray(input.rows) || input.rows.length === 0) {
      return {
        format,
        totalRows: 0,
        rows: [],
        batchFindings: [
          {
            code: "PARSE_EMPTY_BATCH",
            message: "Batch import must contain at least one row.",
          },
        ],
      };
    }

    const serializedBytes = Buffer.byteLength(JSON.stringify(input.rows) ?? "", "utf8");
    if (serializedBytes > PROOF_BATCH_IMPORT_LIMITS.maxPayloadBytes) {
      return {
        format,
        totalRows: input.rows.length,
        rows: [],
        batchFindings: [
          {
            code: "PARSE_PAYLOAD_TOO_LARGE",
            message: `Batch payload exceeds maximum size of ${PROOF_BATCH_IMPORT_LIMITS.maxPayloadBytes} bytes.`,
          },
        ],
      };
    }

    if (input.rows.length > PROOF_BATCH_IMPORT_LIMITS.maxRows) {
      return {
        format,
        totalRows: input.rows.length,
        rows: [],
        batchFindings: [
          {
            code: "PARSE_ROW_LIMIT_EXCEEDED",
            message: `Batch exceeds maximum row limit of ${PROOF_BATCH_IMPORT_LIMITS.maxRows} (received ${input.rows.length}).`,
          },
        ],
      };
    }

    const rows = input.rows.map((candidate, index) => inspectRowObject(index, candidate));
    return { format, totalRows: rows.length, rows, batchFindings: [] };
  }

  // String-based formats: ndjson or csv
  const rawPayload = input.rawPayload;
  if (typeof rawPayload !== "string" || rawPayload.trim().length === 0) {
    return {
      format,
      totalRows: 0,
      rows: [],
      batchFindings: [
        {
          code: "PARSE_EMPTY_BATCH",
          message: "Batch import rawPayload must be a non-empty string.",
        },
      ],
    };
  }

  const payloadBytes = Buffer.byteLength(rawPayload, "utf8");
  if (payloadBytes > PROOF_BATCH_IMPORT_LIMITS.maxPayloadBytes) {
    return {
      format,
      totalRows: 0,
      rows: [],
      batchFindings: [
        {
          code: "PARSE_PAYLOAD_TOO_LARGE",
          message: `Batch payload exceeds maximum size of ${PROOF_BATCH_IMPORT_LIMITS.maxPayloadBytes} bytes.`,
        },
      ],
    };
  }

  const lines = rawPayload
    .replace(/\r\n/g, "\n")
    .replace(/\r/g, "\n")
    .split("\n")
    .filter((line) => line.trim().length > 0);

  if (format === "ndjson") {
    if (lines.length === 0) {
      return {
        format,
        totalRows: 0,
        rows: [],
        batchFindings: [
          {
            code: "PARSE_EMPTY_BATCH",
            message: "Batch import must contain at least one NDJSON row.",
          },
        ],
      };
    }

    if (lines.length > PROOF_BATCH_IMPORT_LIMITS.maxRows) {
      return {
        format,
        totalRows: lines.length,
        rows: [],
        batchFindings: [
          {
            code: "PARSE_ROW_LIMIT_EXCEEDED",
            message: `Batch exceeds maximum row limit of ${PROOF_BATCH_IMPORT_LIMITS.maxRows} (received ${lines.length}).`,
          },
        ],
      };
    }

    const rows: ParsedBatchRow[] = lines.map((line, index) => {
      if (Buffer.byteLength(line, "utf8") > PROOF_BATCH_IMPORT_LIMITS.maxLineBytes) {
        const ref = buildStableRowReference(index, { oversizedLine: true });
        return {
          ref,
          raw: null,
          parseErrors: [
            {
              code: "PARSE_PAYLOAD_TOO_LARGE",
              message: `NDJSON row exceeds maximum line length of ${PROOF_BATCH_IMPORT_LIMITS.maxLineBytes} bytes.`,
              rowRef: ref,
            },
          ],
        };
      }

      try {
        const parsed: unknown = JSON.parse(line);
        return inspectRowObject(index, parsed);
      } catch {
        const ref = buildStableRowReference(index, { malformedJsonLine: index });
        return {
          ref,
          raw: null,
          parseErrors: [
            {
              code: "PARSE_MALFORMED_JSON",
              message: "NDJSON row could not be parsed as valid JSON.",
              rowRef: ref,
            },
          ],
        };
      }
    });

    return { format, totalRows: rows.length, rows, batchFindings: [] };
  }

  // CSV format: first non-empty line is header, subsequent lines are rows
  if (lines.length < 2) {
    return {
      format,
      totalRows: 0,
      rows: [],
      batchFindings: [
        {
          code: "PARSE_EMPTY_BATCH",
          message: "CSV batch import must include a header line and at least one data row.",
        },
      ],
    };
  }

  const headerFields = parseCsvLine(lines[0]);
  if (!headerFields || headerFields.some((h) => h.trim().length === 0)) {
    return {
      format,
      totalRows: 0,
      rows: [],
      batchFindings: [
        {
          code: "PARSE_MALFORMED_CSV",
          message: "CSV header row is malformed or contains empty column names.",
        },
      ],
    };
  }

  const headers = headerFields.map((h) => h.trim());
  for (const header of headers) {
    if (DISALLOWED_OBJECT_KEYS.has(header)) {
      return {
        format,
        totalRows: 0,
        rows: [],
        batchFindings: [
          {
            code: "PARSE_DISALLOWED_KEY",
            message: "CSV header contains a disallowed column name.",
            field: header,
          },
        ],
      };
    }
  }

  const dataLines = lines.slice(1);
  if (dataLines.length > PROOF_BATCH_IMPORT_LIMITS.maxRows) {
    return {
      format,
      totalRows: dataLines.length,
      rows: [],
      batchFindings: [
        {
          code: "PARSE_ROW_LIMIT_EXCEEDED",
          message: `Batch exceeds maximum row limit of ${PROOF_BATCH_IMPORT_LIMITS.maxRows} (received ${dataLines.length}).`,
        },
      ],
    };
  }

  const rows: ParsedBatchRow[] = dataLines.map((line, index) => {
    const cells = parseCsvLine(line);
    if (!cells || cells.length !== headers.length) {
      const ref = buildStableRowReference(index, { malformedCsvRow: index });
      return {
        ref,
        raw: null,
        parseErrors: [
          {
            code: "PARSE_MALFORMED_CSV",
            message: "CSV row is malformed or does not match header column count.",
            rowRef: ref,
          },
        ],
      };
    }

    const record: Record<string, unknown> = {};
    for (let col = 0; col < headers.length; col += 1) {
      const key = headers[col];
      const cell = cells[col].trim();
      if (cell === "") continue;

      if (key === "paymentIds") {
        record[key] = cell
          .split("|")
          .map((item) => item.trim())
          .filter((item) => item.length > 0);
      } else if (key === "expiresInDays" || key === "minOccurrences") {
        const numeric = Number(cell);
        record[key] = Number.isNaN(numeric) ? cell : numeric;
      } else {
        record[key] = cell;
      }
    }

    return inspectRowObject(index, record);
  });

  return { format, totalRows: rows.length, rows, batchFindings: [] };
}

export type AmountValidationIssue = {
  readonly code:
    | "AMOUNT_MALFORMED"
    | "AMOUNT_EXCESS_PRECISION"
    | "AMOUNT_OUT_OF_RANGE"
    | "AMOUNT_NON_POSITIVE"
    | "AMOUNT_RANGE_INVERTED";
  readonly field: string;
  readonly message: string;
};

/**
 * Validates a canonical Stellar decimal amount field for a batch row.
 * Never echoes the raw amount value in messages.
 */
export function validateBatchAmountField(
  field: string,
  value: unknown,
  options: { requirePositive?: boolean } = {},
): { stroops: bigint | null; issue: AmountValidationIssue | null } {
  try {
    const stroops = parseStellarAmount(value);
    if (options.requirePositive && stroops <= BigInt(0)) {
      return {
        stroops: null,
        issue: {
          code: "AMOUNT_NON_POSITIVE",
          field,
          message: `${field} must be strictly greater than zero.`,
        },
      };
    }
    return { stroops, issue: null };
  } catch (error) {
    if (error instanceof StellarAmountError) {
      if (error.code === "excess_precision") {
        return {
          stroops: null,
          issue: {
            code: "AMOUNT_EXCESS_PRECISION",
            field,
            message: `${field} exceeds the maximum 7 fractional digits for Stellar amounts.`,
          },
        };
      }
      if (error.code === "out_of_range") {
        return {
          stroops: null,
          issue: {
            code: "AMOUNT_OUT_OF_RANGE",
            field,
            message: `${field} exceeds the representable Stellar int64 stroop range.`,
          },
        };
      }
    }
    return {
      stroops: null,
      issue: {
        code: "AMOUNT_MALFORMED",
        field,
        message: `${field} must be a canonical unsigned decimal string.`,
      },
    };
  }
}

/**
 * Builds a privacy-safe structured log payload for proof batch import operations.
 * Raw rows, amounts, payment IDs, wallet addresses, and memos are strictly excluded.
 */
export function buildSafeImportLogSummary(params: {
  workflow: "proof_batch_import_dry_run" | "proof_batch_import_execute";
  outcome: string;
  userId: string;
  organizationId: string | null;
  format: ProofBatchInputFormat;
  totalRows: number;
  validRows: number;
  invalidRows: number;
  findingCount: number;
  findingCategories: Record<string, number>;
  batchHash: string;
  planId?: string;
}): Record<string, unknown> {
  return {
    workflow: params.workflow,
    outcome: params.outcome,
    userId: params.userId,
    organizationId: params.organizationId,
    format: params.format,
    totalRows: params.totalRows,
    validRows: params.validRows,
    invalidRows: params.invalidRows,
    findingCount: params.findingCount,
    findingCategories: params.findingCategories,
    batchHashPrefix: params.batchHash.slice(0, 16),
    ...(params.planId ? { planId: params.planId } : {}),
  };
}
