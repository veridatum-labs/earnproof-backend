export type ReadinessDomain =
  | "identity"
  | "keys"
  | "schemas"
  | "policies"
  | "contracts"
  | "funding"
  | "operations";

export interface ReadinessEvidence {
  readonly domain: ReadinessDomain;
  readonly verified: boolean;
  readonly verifiedAtMs?: number;
  readonly maxAgeMs: number;
}

export interface ReadinessEvaluationResult {
  readonly ready: boolean;
  readonly blockingDomains: readonly ReadinessDomain[];
  readonly evaluatedAtMs: number;
}

const REQUIRED_DOMAINS: readonly ReadinessDomain[] = [
  "identity",
  "keys",
  "schemas",
  "policies",
  "contracts",
  "funding",
  "operations",
];

export class IssuerOnboardingReadinessService {
  evaluate(
    evidenceList: readonly ReadinessEvidence[],
    nowMs = Date.now(),
  ): ReadinessEvaluationResult {
    const byDomain = new Map(evidenceList.map((e) => [e.domain, e]));
    const blockingDomains: ReadinessDomain[] = [];

    for (const domain of REQUIRED_DOMAINS) {
      const evidence = byDomain.get(domain);
      if (
        !evidence ||
        !evidence.verified ||
        evidence.verifiedAtMs === undefined ||
        nowMs - evidence.verifiedAtMs > evidence.maxAgeMs
      ) {
        blockingDomains.push(domain);
      }
    }

    return {
      ready: blockingDomains.length === 0,
      blockingDomains,
      evaluatedAtMs: nowMs,
    };
  }
}
