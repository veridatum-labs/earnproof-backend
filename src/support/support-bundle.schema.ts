import { z } from "zod";
import { canonicalize } from "../common/crypto/canonicalize";
import { sha256 } from "../common/crypto/hash";
import {
  SUPPORT_BUNDLE_API_VERSION,
  SUPPORT_BUNDLE_LIMITS,
  SUPPORT_BUNDLE_SCHEMA,
  SUPPORT_BUNDLE_SCHEMA_VERSION,
} from "../config/support-bundle.config";

/**
 * Explicit versioned schema for privacy-safe support bundles (#486).
 *
 * Every field is strictly typed and allowlisted via `z.strictObject` so
 * unexpected or arbitrary fields (such as raw environment variables, tokens,
 * wallet data, claim values, or full URLs) cannot slip into a bundle.
 */

const safeIdentifier = z.string().regex(/^[A-Za-z0-9._:-]{1,64}$/);
const safeCode = z.string().regex(/^[A-Z0-9_:-]{1,64}$/);
const isoTimestamp = z.string().datetime({ offset: true });

export const supportBundleFailureSchema = z.strictObject({
  id: safeIdentifier,
  occurredAt: isoTimestamp,
  category: z.enum([
    "AUTH",
    "VALIDATION",
    "DEPENDENCY",
    "RATE_LIMIT",
    "TIMEOUT",
    "CONFLICT",
    "INTERNAL",
    "OTHER",
  ]),
  code: safeCode,
  requestId: safeIdentifier.nullable(),
  message: z.string().max(SUPPORT_BUNDLE_LIMITS.MAX_FAILURE_MESSAGE_LENGTH + 16),
  httpStatus: z.number().int().min(400).max(599).nullable(),
});

export const supportBundleContentSchema = z.strictObject({
  schema: z.literal(SUPPORT_BUNDLE_SCHEMA),
  schemaVersion: z.literal(SUPPORT_BUNDLE_SCHEMA_VERSION),
  bundleId: safeIdentifier,
  generatedAt: isoTimestamp,
  tenantScope: z.strictObject({
    scope: z.enum(["organization", "global"]),
    organizationId: safeIdentifier.nullable(),
  }),
  versions: z.strictObject({
    serviceVersion: z.string().regex(/^[A-Za-z0-9._+-]{1,64}$/),
    nodeVersion: z.string().regex(/^v?\d+\.\d+\.\d+[A-Za-z0-9._+-]*$/),
    environment: z.enum(["development", "test", "staging", "production"]),
    apiSchemaVersion: z.literal(SUPPORT_BUNDLE_API_VERSION),
    deploymentVersion: z
      .string()
      .regex(/^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$/)
      .nullable(),
    stellarNetwork: z.enum(["testnet", "mainnet", "futurenet", "local"]),
  }),
  featureState: z.strictObject({
    hostValidationEnabled: z.boolean(),
    webhooksEnabled: z.boolean(),
    capabilityBitmapEnabled: z.boolean(),
    maintenanceMode: z.boolean(),
  }),
  requestIdentifiers: z.strictObject({
    items: z.array(safeIdentifier).max(SUPPORT_BUNDLE_LIMITS.MAX_REQUEST_IDS),
    totalObserved: z.number().int().min(0),
    truncated: z.boolean(),
  }),
  redactedFailures: z.strictObject({
    items: z.array(supportBundleFailureSchema).max(SUPPORT_BUNDLE_LIMITS.MAX_FAILURES),
    totalObserved: z.number().int().min(0),
    truncated: z.boolean(),
  }),
  bounds: z.strictObject({
    maxFailures: z.number().int().min(0).max(SUPPORT_BUNDLE_LIMITS.MAX_FAILURES),
    maxRequestIds: z.number().int().min(0).max(SUPPORT_BUNDLE_LIMITS.MAX_REQUEST_IDS),
    maxBytes: z
      .number()
      .int()
      .min(SUPPORT_BUNDLE_LIMITS.MIN_BYTES)
      .max(SUPPORT_BUNDLE_LIMITS.MAX_BYTES),
    actualBytes: z.number().int().min(0),
    truncated: z.boolean(),
  }),
  replay: z.strictObject({
    idempotencyKey: safeIdentifier.nullable(),
    replayed: z.boolean(),
    snapshotRevision: z.number().int().min(0),
  }),
});

export const supportBundleDocumentSchema = supportBundleContentSchema.extend({
  integrity: z.strictObject({
    canonicalization: z.literal("json-sorted-keys"),
    digestAlgorithm: z.literal("sha256"),
    contentHash: z.string().regex(/^[a-f0-9]{64}$/),
  }),
});

export type SupportBundleContent = z.infer<typeof supportBundleContentSchema>;
export type SupportBundleDocument = z.infer<typeof supportBundleDocumentSchema>;

/**
 * Forbidden patterns that must NEVER appear anywhere in a serialized support bundle.
 * Checked as defense-in-depth before any bundle is returned to a caller.
 */
const FORBIDDEN_VALUE_PATTERNS: ReadonlyArray<{ label: string; pattern: RegExp }> = [
  { label: "stellar_secret_seed", pattern: /\bS[A-Z2-7]{55}\b/ },
  { label: "stellar_public_address", pattern: /\bG[A-Z2-7]{55}\b/ },
  { label: "stellar_muxed_address", pattern: /\bM[A-Z2-7]{68}\b/ },
  { label: "soroban_contract_id", pattern: /\bC[A-Z2-7]{55}\b/ },
  { label: "evm_wallet_address", pattern: /\b0x[a-fA-F0-9]{40}\b/ },
  { label: "jwt_token", pattern: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/ },
  { label: "pem_private_material", pattern: /-----BEGIN [A-Z ]+-----/ },
  { label: "full_url", pattern: /\b[a-z][a-z0-9+.-]*:\/\/\S+/i },
  { label: "env_var_assignment", pattern: /\b[A-Z][A-Z0-9_]{2,}=\S+/ },
  { label: "bearer_token", pattern: /\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}/i },
  { label: "prefixed_api_token", pattern: /\b(?:ep|sk|pk|ghp|gho|xoxb|xoxp)_[A-Za-z0-9_-]{8,}\b/i },
];

const FORBIDDEN_KEY_NAMES = new Set([
  "token",
  "tokens",
  "secret",
  "secrets",
  "password",
  "passwd",
  "pwd",
  "wallet",
  "walletaddress",
  "wallethash",
  "claimvalue",
  "claimvalues",
  "env",
  "environmentvariables",
  "databaseurl",
  "redisurl",
  "horizonurl",
  "authorization",
  "cookie",
  "apikey",
]);

export interface PrivacyViolation {
  reason: string;
  path?: string;
}

/**
 * Scans a candidate support bundle for forbidden keys and sensitive value patterns.
 * Returns an empty array when the bundle is privacy-safe.
 */
export function findBundlePrivacyViolations(bundle: unknown): PrivacyViolation[] {
  const violations: PrivacyViolation[] = [];

  const visit = (node: unknown, path: string): void => {
    if (node === null || node === undefined) return;

    if (typeof node === "string") {
      // Skip the integrity contentHash field itself (64-char sha256 hex)
      if (path === "integrity.contentHash") return;
      for (const { label, pattern } of FORBIDDEN_VALUE_PATTERNS) {
        if (pattern.test(node)) {
          violations.push({ reason: label, path });
        }
      }
      return;
    }

    if (Array.isArray(node)) {
      node.forEach((item, index) => visit(item, `${path}[${index}]`));
      return;
    }

    if (typeof node === "object") {
      for (const [key, value] of Object.entries(node as Record<string, unknown>)) {
        const normalizedKey = key.toLowerCase().replace(/[^a-z0-9]/g, "");
        const nextPath = path ? `${path}.${key}` : key;
        if (FORBIDDEN_KEY_NAMES.has(normalizedKey)) {
          violations.push({ reason: "forbidden_key", path: nextPath });
        }
        visit(value, nextPath);
      }
    }
  };

  visit(bundle, "");
  return violations;
}

/**
 * Computes the deterministic SHA-256 content hash over canonicalized bundle content.
 */
export function computeSupportBundleHash(content: SupportBundleContent): string {
  return sha256(canonicalize(content));
}

/**
 * Attaches integrity metadata and validates both the explicit schema and
 * defense-in-depth privacy invariants. Throws a safe error code on violation.
 */
export function finalizeSupportBundle(content: SupportBundleContent): SupportBundleDocument {
  const contentHash = computeSupportBundleHash(content);
  const document: SupportBundleDocument = {
    ...content,
    integrity: {
      canonicalization: "json-sorted-keys",
      digestAlgorithm: "sha256",
      contentHash,
    },
  };

  const parsed = supportBundleDocumentSchema.safeParse(document);
  if (!parsed.success) {
    throw new Error("SUPPORT_BUNDLE_SCHEMA_VIOLATION");
  }

  const violations = findBundlePrivacyViolations(parsed.data);
  if (violations.length > 0) {
    throw new Error(`SUPPORT_BUNDLE_PRIVACY_VIOLATION:${violations[0].reason}`);
  }

  return parsed.data;
}
