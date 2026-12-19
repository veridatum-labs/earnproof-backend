import {
  buildSafeImportLogSummary,
  buildStableRowReference,
  parseProofBatchInput,
  PROOF_BATCH_IMPORT_LIMITS,
  sanitizeClientRowId,
  validateBatchAmountField,
} from "./batch-import.validator";

describe("batch-import.validator", () => {
  describe("sanitizeClientRowId & buildStableRowReference", () => {
    it("produces deterministic rowRef with valid clientRowId and privacy-safe fingerprint", () => {
      const ref1 = buildStableRowReference(0, {
        clientRowId: "inv_001-a:b.c",
        minimumAmount: "9999.1234567",
      });
      const ref2 = buildStableRowReference(0, {
        minimumAmount: "9999.1234567",
        clientRowId: "inv_001-a:b.c",
      });

      expect(ref1.rowIndex).toBe(0);
      expect(ref1.rowNumber).toBe(1);
      expect(ref1.rowRef).toBe("row:1:inv_001-a:b.c");
      expect(ref1.rowFingerprint).toBe(ref2.rowFingerprint);
      expect(ref1.rowFingerprint).toMatch(/^[a-f0-9]{64}$/);
      expect(ref1.rowFingerprint).not.toContain("9999.1234567");
    });

    it("omits unsafe clientRowId characters from rowRef", () => {
      expect(sanitizeClientRowId("bad id with spaces")).toBeUndefined();
      expect(sanitizeClientRowId("<script>alert(1)</script>")).toBeUndefined();
      const ref = buildStableRowReference(2, { clientRowId: "bad/id" });
      expect(ref.rowRef).toBe("row:3");
      expect(ref.clientRowId).toBeUndefined();
    });
  });

  describe("parseProofBatchInput", () => {
    it("accepts exact maxRows boundary and rejects maxRows + 1", () => {
      const exact = Array.from({ length: PROOF_BATCH_IMPORT_LIMITS.maxRows }, (_, i) => ({
        clientRowId: `r-${i + 1}`,
        proofType: "MINIMUM_INCOME",
      }));
      const ok = parseProofBatchInput({ format: "json", rows: exact });
      expect(ok.batchFindings).toEqual([]);
      expect(ok.rows).toHaveLength(PROOF_BATCH_IMPORT_LIMITS.maxRows);

      const over = [...exact, { clientRowId: "r-overflow", proofType: "MINIMUM_INCOME" }];
      const rejected = parseProofBatchInput({ format: "json", rows: over });
      expect(rejected.rows).toEqual([]);
      expect(rejected.batchFindings[0]?.code).toBe("PARSE_ROW_LIMIT_EXCEEDED");
    });

    it("rejects empty batches deterministically across formats", () => {
      expect(parseProofBatchInput({ format: "json", rows: [] }).batchFindings[0]?.code).toBe(
        "PARSE_EMPTY_BATCH",
      );
      expect(
        parseProofBatchInput({ format: "ndjson", rawPayload: "   " }).batchFindings[0]?.code,
      ).toBe("PARSE_EMPTY_BATCH");
      expect(
        parseProofBatchInput({ format: "csv", rawPayload: "proofType,assetCode" }).batchFindings[0]
          ?.code,
      ).toBe("PARSE_EMPTY_BATCH");
    });

    it("rejects payloads exceeding maxPayloadBytes", () => {
      const oversized = "a".repeat(PROOF_BATCH_IMPORT_LIMITS.maxPayloadBytes + 10);
      const res = parseProofBatchInput({ format: "ndjson", rawPayload: oversized });
      expect(res.batchFindings[0]?.code).toBe("PARSE_PAYLOAD_TOO_LARGE");
    });

    it("flags prototype-pollution keys and excessive row nesting", () => {
      const polluted = JSON.parse('{"__proto__":{"admin":true},"proofType":"MINIMUM_INCOME"}');
      const deep = { a: { b: { c: { d: { e: { f: { g: "too-deep" } } } } } } };

      const res = parseProofBatchInput({
        format: "json",
        rows: [polluted, deep, "not-an-object"],
      });

      expect(res.rows[0].parseErrors[0]?.code).toBe("PARSE_DISALLOWED_KEY");
      expect(res.rows[1].parseErrors[0]?.code).toBe("PARSE_ROW_TOO_DEEP");
      expect(res.rows[2].parseErrors[0]?.code).toBe("PARSE_ROW_NOT_OBJECT");
    });

    it("parses NDJSON and isolates malformed lines with stable rowRef", () => {
      const payload = [
        JSON.stringify({ clientRowId: "ok-1", proofType: "MINIMUM_INCOME" }),
        "{broken json",
        JSON.stringify({ clientRowId: "ok-3", proofType: "MINIMUM_INCOME" }),
      ].join("\n");

      const res = parseProofBatchInput({ format: "ndjson", rawPayload: payload });
      expect(res.rows).toHaveLength(3);
      expect(res.rows[0].parseErrors).toEqual([]);
      expect(res.rows[1].parseErrors[0]?.code).toBe("PARSE_MALFORMED_JSON");
      expect(res.rows[1].ref.rowRef).toBe("row:2");
      expect(res.rows[2].parseErrors).toEqual([]);
    });

    it("parses CSV with quoted values, pipe-delimited paymentIds, and flags mismatched columns", () => {
      const csv = [
        "clientRowId,proofType,assetCode,paymentIds,expiresInDays",
        'c-1,PAYMENT_RECEIPT,USDC,"pay_1|pay_2",30',
        "c-2,PAYMENT_RECEIPT,USDC",
      ].join("\n");

      const res = parseProofBatchInput({ format: "csv", rawPayload: csv });
      expect(res.rows).toHaveLength(2);
      expect(res.rows[0].raw).toEqual({
        clientRowId: "c-1",
        proofType: "PAYMENT_RECEIPT",
        assetCode: "USDC",
        paymentIds: ["pay_1", "pay_2"],
        expiresInDays: 30,
      });
      expect(res.rows[1].parseErrors[0]?.code).toBe("PARSE_MALFORMED_CSV");
    });
  });

  describe("validateBatchAmountField", () => {
    it("accepts canonical Stellar amounts and rejects malformed/excess-precision/non-positive without echoing input", () => {
      expect(validateBatchAmountField("minimumAmount", "123.4567890", { requirePositive: true }).issue).toBeNull();

      const nonPos = validateBatchAmountField("minimumAmount", "0", { requirePositive: true });
      expect(nonPos.issue?.code).toBe("AMOUNT_NON_POSITIVE");

      const excess = validateBatchAmountField("minimumAmount", "1.12345678");
      expect(excess.issue?.code).toBe("AMOUNT_EXCESS_PRECISION");
      expect(excess.issue?.message).not.toContain("1.12345678");

      const malformed = validateBatchAmountField("minimumAmount", "-42.50");
      expect(malformed.issue?.code).toBe("AMOUNT_MALFORMED");
      expect(malformed.issue?.message).not.toContain("-42.50");

      const huge = validateBatchAmountField("minimumAmount", "9999999999999999999");
      expect(huge.issue?.code).toBe("AMOUNT_OUT_OF_RANGE");
    });
  });

  describe("buildSafeImportLogSummary", () => {
    it("truncates batchHash to prefix and includes only safe operational metadata", () => {
      const summary = buildSafeImportLogSummary({
        workflow: "proof_batch_import_dry_run",
        outcome: "valid",
        userId: "usr_1",
        organizationId: "org_1",
        format: "json",
        totalRows: 2,
        validRows: 2,
        invalidRows: 0,
        findingCount: 0,
        findingCategories: { parse: 0 },
        batchHash: "a".repeat(64),
        planId: "pbi_plan_123",
      });

      expect(summary.batchHashPrefix).toBe("a".repeat(16));
      expect(summary).not.toHaveProperty("rows");
      expect(summary).not.toHaveProperty("rawPayload");
    });
  });
});
