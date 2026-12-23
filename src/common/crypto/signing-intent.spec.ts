import { Keypair } from "@stellar/stellar-base";
import {
  buildWalletSigningIntentMessage,
  computeSigningIntentBindingDigest,
  computeSigningPayloadDigest,
  isSupportedSigningIntentVersion,
  normalizeSigningRoute,
  resolveSigningNetwork,
  validatePayloadDigest,
  validateSigningContract,
  validateSigningOperation,
  verifySigningIntentBindingDigest,
  WALLET_SIGNING_INTENT_VERSION,
  type WalletSigningIntentBindingFields,
} from "./signing-intent";
import { STELLAR_NETWORK_PASSPHRASES } from "../../stellar/stellar-network";

const SAMPLE_CONTRACT =
  "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4";

function makeSampleFields(
  overrides: Partial<WalletSigningIntentBindingFields> = {},
): WalletSigningIntentBindingFields {
  return {
    version: WALLET_SIGNING_INTENT_VERSION,
    intentId: "00000000-0000-4000-8000-000000000001",
    sessionId: "sess_1",
    userId: "user_1",
    tenantId: "org_1",
    walletAddress: Keypair.random().publicKey(),
    origin: "https://app.earnproof.example",
    route: "/v1/stellar/transactions/submit",
    network: "testnet",
    networkPassphrase: STELLAR_NETWORK_PASSPHRASES.testnet,
    contract: SAMPLE_CONTRACT,
    operation: "submit_income_proof",
    payloadDigest: computeSigningPayloadDigest({ a: 1, b: "two" }),
    nonce: "abcdefghijklmnop12345678",
    issuedAt: "2026-12-21T12:00:00.000Z",
    expiresAt: "2026-12-21T12:05:00.000Z",
    ...overrides,
  };
}

describe("signing-intent crypto primitives", () => {
  it("recognizes only supported schema versions", () => {
    expect(isSupportedSigningIntentVersion("v1")).toBe(true);
    expect(isSupportedSigningIntentVersion("v0")).toBe(false);
    expect(isSupportedSigningIntentVersion("v2")).toBe(false);
    expect(isSupportedSigningIntentVersion("")).toBe(false);
    expect(isSupportedSigningIntentVersion(undefined)).toBe(false);
  });

  it("normalizes valid routes and rejects traversal, query strings, fragments, and seeds", () => {
    expect(normalizeSigningRoute("/v1/stellar/submit/")).toBe(
      "/v1/stellar/submit",
    );
    expect(normalizeSigningRoute("/v1/stellar/submit")).toBe(
      "/v1/stellar/submit",
    );

    expect(() => normalizeSigningRoute("v1/no-leading-slash")).toThrow();
    expect(() => normalizeSigningRoute("/v1/submit?foo=bar")).toThrow();
    expect(() => normalizeSigningRoute("/v1/submit#frag")).toThrow();
    expect(() => normalizeSigningRoute("/v1/../admin")).toThrow();
    expect(() => normalizeSigningRoute("/v1//double")).toThrow();

    const syntheticSeed = Keypair.random().secret();
    expect(() => normalizeSigningRoute(`/v1/${syntheticSeed}`)).toThrow();
  });

  it("validates operations and contracts strictly", () => {
    expect(validateSigningOperation("submit_income_proof")).toBe(
      "submit_income_proof",
    );
    expect(() => validateSigningOperation("")).toThrow();
    expect(() => validateSigningOperation("bad op with spaces")).toThrow();
    expect(() => validateSigningOperation("a".repeat(129))).toThrow();

    expect(validateSigningContract(SAMPLE_CONTRACT)).toBe(SAMPLE_CONTRACT);
    expect(() => validateSigningContract("GABC123")).toThrow();
    expect(() => validateSigningContract(Keypair.random().secret())).toThrow();
  });

  it("resolves Stellar networks and rejects mismatched passphrases", () => {
    expect(resolveSigningNetwork("testnet")).toEqual({
      network: "testnet",
      networkPassphrase: STELLAR_NETWORK_PASSPHRASES.testnet,
    });
    expect(
      resolveSigningNetwork("mainnet", STELLAR_NETWORK_PASSPHRASES.mainnet),
    ).toEqual({
      network: "mainnet",
      networkPassphrase: STELLAR_NETWORK_PASSPHRASES.mainnet,
    });
    expect(() =>
      resolveSigningNetwork("testnet", STELLAR_NETWORK_PASSPHRASES.mainnet),
    ).toThrow();
    expect(() => resolveSigningNetwork("unknown-net")).toThrow();
  });

  it("computes canonical order-independent payload digests and rejects secret seeds", () => {
    const d1 = computeSigningPayloadDigest({ b: 2, a: { y: 1, x: 0 } });
    const d2 = computeSigningPayloadDigest({ a: { x: 0, y: 1 }, b: 2 });
    expect(d1).toBe(d2);
    expect(validatePayloadDigest(d1)).toBe(d1);

    expect(() => computeSigningPayloadDigest(undefined)).toThrow();
    expect(() =>
      computeSigningPayloadDigest({ secret: Keypair.random().secret() }),
    ).toThrow();
    expect(() => validatePayloadDigest("sha256:not-a-valid-hex")).toThrow();
  });

  it("computes and verifies deterministic binding digests sensitive to every field", () => {
    const fields = makeSampleFields();
    const digest = computeSigningIntentBindingDigest(fields);
    expect(verifySigningIntentBindingDigest(fields, digest)).toBe(true);

    // Mutating any single bound field changes the digest
    const mutations: Partial<WalletSigningIntentBindingFields>[] = [
      { origin: "https://other.earnproof.example" },
      { sessionId: "sess_2" },
      { tenantId: "org_2" },
      { route: "/v1/other" },
      { network: "mainnet", networkPassphrase: STELLAR_NETWORK_PASSPHRASES.mainnet },
      { operation: "other_op" },
      { payloadDigest: computeSigningPayloadDigest({ changed: true }) },
      { nonce: "differentnonce1234567890" },
    ];

    for (const mutation of mutations) {
      const mutated = { ...fields, ...mutation };
      expect(verifySigningIntentBindingDigest(mutated, digest)).toBe(false);
    }
  });

  it("builds a deterministic SEP-53 signing message containing all bound fields", () => {
    const fields = makeSampleFields();
    const digest = computeSigningIntentBindingDigest(fields);
    const message = buildWalletSigningIntentMessage(fields, digest);

    expect(message).toContain("EarnProof wallet signing intent");
    expect(message).toContain(`Version: ${fields.version}`);
    expect(message).toContain(`Origin: ${fields.origin}`);
    expect(message).toContain(`Route: ${fields.route}`);
    expect(message).toContain(`Network: ${fields.network}`);
    expect(message).toContain(`Contract: ${fields.contract}`);
    expect(message).toContain(`Operation: ${fields.operation}`);
    expect(message).toContain(`Payload Digest: ${fields.payloadDigest}`);
    expect(message).toContain(`Nonce: ${fields.nonce}`);
    expect(message).toContain(`Binding Digest: ${digest}`);
  });
});
