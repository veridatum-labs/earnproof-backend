export type PolicyDimension =
  | "authorization"
  | "disclosure"
  | "expiry"
  | "revocation"
  | "contract"
  | "verification";

export interface NormalizedProofPolicy {
  readonly version: string;
  readonly authorization: Record<string, unknown>;
  readonly disclosure: Record<string, unknown>;
  readonly expiry: Record<string, unknown>;
  readonly revocation: Record<string, unknown>;
  readonly contract: Record<string, unknown>;
  readonly verification: Record<string, unknown>;
  readonly [key: string]: unknown;
}

export interface PolicyDiffChange {
  readonly dimension: string;
  readonly breaking: boolean;
  readonly summary: string;
}

export interface PolicyDiffResult {
  readonly fromVersion: string;
  readonly toVersion: string;
  readonly breaking: boolean;
  readonly changes: readonly PolicyDiffChange[];
}

const KNOWN_DIMENSIONS: readonly PolicyDimension[] = [
  "authorization",
  "disclosure",
  "expiry",
  "revocation",
  "contract",
  "verification",
];

export class ProofPolicyDiffService {
  diff(
    previous: NormalizedProofPolicy,
    next: NormalizedProofPolicy,
  ): PolicyDiffResult {
    const changes: PolicyDiffChange[] = [];

    for (const dimension of KNOWN_DIMENSIONS) {
      const prevJson = JSON.stringify(previous[dimension] ?? {});
      const nextJson = JSON.stringify(next[dimension] ?? {});
      if (prevJson !== nextJson) {
        changes.push({
          dimension,
          breaking:
            dimension === "authorization" ||
            dimension === "contract" ||
            dimension === "verification",
          summary: `${dimension} policy updated`,
        });
      }
    }

    const knownKeys = new Set<string>(["version", ...KNOWN_DIMENSIONS]);
    for (const key of new Set([...Object.keys(previous), ...Object.keys(next)])) {
      if (!knownKeys.has(key)) {
        changes.push({
          dimension: key,
          breaking: true,
          summary: `unknown policy field "${key}" changed`,
        });
      }
    }

    return {
      fromVersion: previous.version,
      toVersion: next.version,
      breaking: changes.some((c) => c.breaking),
      changes,
    };
  }
}
