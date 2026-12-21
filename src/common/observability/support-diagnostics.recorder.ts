import { Injectable } from "@nestjs/common";
import { createHash } from "crypto";
import { SUPPORT_BUNDLE_LIMITS } from "../../config/support-bundle.config";
import { redact, redactError } from "./redaction";

export type SupportFailureCategory =
  | "AUTH"
  | "VALIDATION"
  | "DEPENDENCY"
  | "RATE_LIMIT"
  | "TIMEOUT"
  | "CONFLICT"
  | "INTERNAL"
  | "OTHER";

export interface RecordedFailure {
  id: string;
  occurredAt: string;
  category: SupportFailureCategory;
  code: string;
  requestId: string | null;
  message: string;
  httpStatus: number | null;
}

export interface RecordedRequestIdentifier {
  requestId: string;
  observedAt: string;
}

export interface TenantDiagnosticsSnapshot {
  revision: number;
  requestIdentifiers: RecordedRequestIdentifier[];
  failures: RecordedFailure[];
}

const GLOBAL_TENANT_KEY = "__global__";
const SAFE_REQUEST_ID_PATTERN = /^[A-Za-z0-9._:-]{1,64}$/;
const SAFE_CODE_PATTERN = /^[A-Z0-9_:-]{1,64}$/;

/**
 * Additional privacy scrub applied on top of `redact()` so support bundles
 * never carry bearer tokens, API keys, claim values, EVM addresses, or emails.
 */
export function scrubSupportMessage(input: string): string {
  const base = redact(input);
  const scrubbed = base
    // Bearer / Basic auth headers
    .replace(/\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+/gi, "[REDACTED_TOKEN]")
    // Common prefixed API keys / tokens
    .replace(/\b(?:ep|sk|pk|tok|key|ghp|gho|xoxb|xoxp)_[A-Za-z0-9_-]{8,}\b/gi, "[REDACTED_TOKEN]")
    // EVM-style hex wallet addresses
    .replace(/\b0x[a-fA-F0-9]{40}\b/g, "[REDACTED_ADDRESS]")
    // Email addresses
    .replace(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, "[REDACTED_EMAIL]")
    // Claim / income / salary / balance key-value pairs
    .replace(
      /\b(?:claim|income|salary|payout|balance|amount|secret|token|password|passwd|pwd|wallet|seed|mnemonic|api[_-]?key)\s*[:=]\s*[^\s,;)}\]]+/gi,
      "[REDACTED_FIELD]",
    )
    // Currency-prefixed amounts (e.g. $1,250.00)
    .replace(/[$€£¥]\s?\d[\d,]*(?:\.\d+)?/g, "[REDACTED_AMOUNT]")
    .replace(/\s+/g, " ")
    .trim();

  if (scrubbed.length > SUPPORT_BUNDLE_LIMITS.MAX_FAILURE_MESSAGE_LENGTH) {
    return `${scrubbed.slice(0, SUPPORT_BUNDLE_LIMITS.MAX_FAILURE_MESSAGE_LENGTH)}…[truncated]`;
  }
  return scrubbed;
}

export function sanitizeRequestId(raw: string | undefined | null): string | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!SAFE_REQUEST_ID_PATTERN.test(trimmed)) {
    return null;
  }
  // Reject strings that look like Stellar keys/seeds even if they match the char class
  if (/^[SGCM][A-Z2-7]{55}$/.test(trimmed)) {
    return null;
  }
  return trimmed;
}

export function sanitizeErrorCode(raw: string | undefined | null): string {
  if (!raw) return "UNKNOWN_ERROR";
  const normalized = raw.trim().toUpperCase().replace(/[^A-Z0-9_:-]/g, "_").slice(0, 64);
  return SAFE_CODE_PATTERN.test(normalized) ? normalized : "UNKNOWN_ERROR";
}

interface TenantBucket {
  revision: number;
  requestIdentifiers: RecordedRequestIdentifier[];
  failures: RecordedFailure[];
}

/**
 * Bounded, tenant-isolated in-memory diagnostics recorder for support bundles.
 *
 * Stores only opaque request identifiers and already-redacted failure summaries.
 * Never stores raw payloads, headers, tokens, wallet addresses, or stack traces.
 */
@Injectable()
export class SupportDiagnosticsRecorder {
  private readonly buckets = new Map<string, TenantBucket>();

  private resolveKey(organizationId: string | null | undefined): string {
    return organizationId && organizationId.trim().length > 0
      ? organizationId.trim()
      : GLOBAL_TENANT_KEY;
  }

  private getOrCreateBucket(organizationId: string | null | undefined): TenantBucket {
    const key = this.resolveKey(organizationId);
    let bucket = this.buckets.get(key);
    if (!bucket) {
      if (this.buckets.size >= SUPPORT_BUNDLE_LIMITS.RING_BUFFER_MAX_TENANTS) {
        const oldestKey = this.buckets.keys().next().value;
        if (oldestKey !== undefined) {
          this.buckets.delete(oldestKey);
        }
      }
      bucket = { revision: 0, requestIdentifiers: [], failures: [] };
      this.buckets.set(key, bucket);
    }
    return bucket;
  }

  recordRequestId(params: {
    organizationId?: string | null;
    requestId: string;
    observedAt?: Date;
  }): boolean {
    const safeId = sanitizeRequestId(params.requestId);
    if (!safeId) return false;

    const bucket = this.getOrCreateBucket(params.organizationId);
    const observedAt = (params.observedAt ?? new Date()).toISOString();

    // Deduplicate by requestId, keeping the latest observation timestamp
    const existingIdx = bucket.requestIdentifiers.findIndex((r) => r.requestId === safeId);
    if (existingIdx !== -1) {
      bucket.requestIdentifiers.splice(existingIdx, 1);
    }

    bucket.requestIdentifiers.push({ requestId: safeId, observedAt });
    if (
      bucket.requestIdentifiers.length >
      SUPPORT_BUNDLE_LIMITS.RING_BUFFER_MAX_REQUEST_IDS_PER_TENANT
    ) {
      bucket.requestIdentifiers.splice(
        0,
        bucket.requestIdentifiers.length -
          SUPPORT_BUNDLE_LIMITS.RING_BUFFER_MAX_REQUEST_IDS_PER_TENANT,
      );
    }

    bucket.revision += 1;
    return true;
  }

  recordFailure(params: {
    organizationId?: string | null;
    category: SupportFailureCategory;
    code: string;
    error: unknown;
    requestId?: string | null;
    httpStatus?: number | null;
    occurredAt?: Date;
  }): RecordedFailure {
    const bucket = this.getOrCreateBucket(params.organizationId);
    const occurredAt = (params.occurredAt ?? new Date()).toISOString();
    const safeRequestId = sanitizeRequestId(params.requestId);
    const safeCode = sanitizeErrorCode(params.code);
    const rawMessage =
      typeof params.error === "string" ? params.error : redactError(params.error);
    const message = scrubSupportMessage(rawMessage);
    const httpStatus =
      typeof params.httpStatus === "number" &&
      Number.isInteger(params.httpStatus) &&
      params.httpStatus >= 400 &&
      params.httpStatus <= 599
        ? params.httpStatus
        : null;

    const id = `fail_${createHash("sha256")
      .update(`${occurredAt}:${safeCode}:${safeRequestId ?? ""}:${bucket.revision + 1}`)
      .digest("hex")
      .slice(0, 16)}`;

    const entry: RecordedFailure = {
      id,
      occurredAt,
      category: params.category,
      code: safeCode,
      requestId: safeRequestId,
      message,
      httpStatus,
    };

    bucket.failures.push(entry);
    if (bucket.failures.length > SUPPORT_BUNDLE_LIMITS.RING_BUFFER_MAX_FAILURES_PER_TENANT) {
      bucket.failures.splice(
        0,
        bucket.failures.length - SUPPORT_BUNDLE_LIMITS.RING_BUFFER_MAX_FAILURES_PER_TENANT,
      );
    }

    if (safeRequestId) {
      this.recordRequestId({
        organizationId: params.organizationId,
        requestId: safeRequestId,
        observedAt: new Date(occurredAt),
      });
    } else {
      bucket.revision += 1;
    }

    return entry;
  }

  getSnapshot(organizationId: string | null | undefined): TenantDiagnosticsSnapshot {
    const key = this.resolveKey(organizationId);
    const bucket = this.buckets.get(key);
    if (!bucket) {
      return {
        revision: 0,
        requestIdentifiers: [],
        failures: [],
      };
    }

    return {
      revision: bucket.revision,
      requestIdentifiers: [...bucket.requestIdentifiers],
      failures: [...bucket.failures],
    };
  }

  clearTenant(organizationId: string | null | undefined): void {
    this.buckets.delete(this.resolveKey(organizationId));
  }

  clearAll(): void {
    this.buckets.clear();
  }
}
