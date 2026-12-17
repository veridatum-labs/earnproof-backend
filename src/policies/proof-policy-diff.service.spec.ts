import {
  ProofPolicyDiffService,
  type NormalizedProofPolicy,
} from "./proof-policy-diff.service";

describe("ProofPolicyDiffService", () => {
  const service = new ProofPolicyDiffService();
  const base: NormalizedProofPolicy = {
    version: "1.0.0",
    authorization: { roles: ["issuer"] },
    disclosure: { fields: ["income"] },
    expiry: { ttlSeconds: 3600 },
    revocation: { enabled: true },
    contract: { network: "testnet" },
    verification: { strict: true },
  };

  it("detects non-breaking disclosure changes", () => {
    const next: NormalizedProofPolicy = {
      ...base,
      version: "1.1.0",
      disclosure: { fields: ["income", "tenure"] },
    };
    const result = service.diff(base, next);
    expect(result.breaking).toBe(false);
    expect(result.changes).toHaveLength(1);
    expect(result.changes[0]?.dimension).toBe("disclosure");
  });

  it("treats unknown fields as breaking by default", () => {
    const next: NormalizedProofPolicy = {
      ...base,
      version: "2.0.0",
      customExtension: { enabled: true },
    };
    const result = service.diff(base, next);
    expect(result.breaking).toBe(true);
    expect(result.changes[0]?.dimension).toBe("customExtension");
  });
});
