import {
  IssuerOnboardingReadinessService,
  type ReadinessDomain,
} from "./issuer-onboarding-readiness.service";

const ALL_DOMAINS: readonly ReadinessDomain[] = [
  "identity",
  "keys",
  "schemas",
  "policies",
  "contracts",
  "funding",
  "operations",
];

describe("IssuerOnboardingReadinessService", () => {
  const service = new IssuerOnboardingReadinessService();
  const now = 1_700_000_000_000;

  it("returns ready when all domains have fresh verified evidence", () => {
    const result = service.evaluate(
      ALL_DOMAINS.map((domain) => ({
        domain,
        verified: true,
        verifiedAtMs: now - 1000,
        maxAgeMs: 60_000,
      })),
      now,
    );
    expect(result.ready).toBe(true);
    expect(result.blockingDomains).toEqual([]);
  });

  it("blocks when any domain is missing or stale", () => {
    const result = service.evaluate(
      ALL_DOMAINS.filter((d) => d !== "funding").map((domain) => ({
        domain,
        verified: true,
        verifiedAtMs: domain === "keys" ? now - 120_000 : now - 1000,
        maxAgeMs: 60_000,
      })),
      now,
    );
    expect(result.ready).toBe(false);
    expect(result.blockingDomains).toEqual(["keys", "funding"]);
  });
});
