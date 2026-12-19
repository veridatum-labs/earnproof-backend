import { createHmac } from "crypto";
import { canonicalize } from "./canonicalize";
import { sha256 } from "./hash";
import { safeEqual } from "./timing-safe";

/**
 * Versioned contract identifier for resumable saved-query bookmarks.
 */
export const SAVED_QUERY_BOOKMARK_CONTRACT_VERSION =
  "saved-query-bookmark.v1" as const;

export const SUPPORTED_BOOKMARK_CONTRACT_VERSIONS = [
  SAVED_QUERY_BOOKMARK_CONTRACT_VERSION,
] as const;

export type SavedQueryBookmarkContractVersion =
  (typeof SUPPORTED_BOOKMARK_CONTRACT_VERSIONS)[number];

/** Domain separation prefix preventing cross-protocol MAC substitution. */
const BOOKMARK_MAC_DOMAIN = "earnproof:saved-query-bookmark:v1:";

/**
 * Property names that indicate embedded query result data rather than query
 * parameters. Bookmarks must never carry result data.
 */
const FORBIDDEN_RESULT_DATA_KEYS = new Set<string>([
  "items",
  "results",
  "rows",
  "records",
  "data",
  "proofs",
  "payments",
  "credentials",
  "attestations",
  "edges",
  "nodes",
  "payload",
]);

const DISALLOWED_OBJECT_KEYS = new Set<string>([
  "__proto__",
  "constructor",
  "prototype",
]);

/**
 * Computes a domain-separated HMAC-SHA256 integrity tag over a canonicalized
 * bookmark payload.
 */
export function computeBookmarkMac(
  secret: string,
  payload: Record<string, unknown>,
): string {
  const canonical = canonicalize(payload);
  return createHmac("sha256", secret)
    .update(`${BOOKMARK_MAC_DOMAIN}${canonical}`, "utf8")
    .digest("hex");
}

/**
 * Verifies a bookmark HMAC-SHA256 tag in constant time.
 */
export function verifyBookmarkMac(
  secret: string,
  payload: Record<string, unknown>,
  expectedHexSignature: string,
): boolean {
  if (
    typeof expectedHexSignature !== "string" ||
    !/^[a-f0-9]{64}$/.test(expectedHexSignature)
  ) {
    return false;
  }
  const computed = computeBookmarkMac(secret, payload);
  return safeEqual(computed, expectedHexSignature);
}

/**
 * Computes a deterministic SHA-256 digest of the normalized query state
 * (filter, sort, cursor, tenant, network, resource, resourceVersion).
 * Safe to log and index without exposing raw filter values.
 */
export function computeQueryStateDigest(state: Record<string, unknown>): string {
  return sha256(canonicalize(state));
}

/**
 * Iteratively checks an arbitrary object graph for forbidden result-data keys
 * or prototype-pollution keys. Returns the offending key name or `null` if clean.
 */
export function findForbiddenBookmarkKey(value: unknown): {
  key: string;
  reason: "result_data" | "disallowed_key";
} | null {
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
          return { key, reason: "disallowed_key" };
        }
        if (FORBIDDEN_RESULT_DATA_KEYS.has(key.toLowerCase())) {
          return { key, reason: "result_data" };
        }
        stack.push(record[key]);
      }
    }
  }

  return null;
}
