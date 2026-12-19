import {
  computeBookmarkMac,
  computeQueryStateDigest,
  findForbiddenBookmarkKey,
  verifyBookmarkMac,
} from "./bookmark-integrity";

describe("bookmark-integrity", () => {
  const testSecret = "synthetic-test-hmac-key-for-unit-tests-only";

  it("computes deterministic HMACs regardless of key order and verifies in constant time", () => {
    const a = { z: 1, a: { y: "two", x: "one" } };
    const b = { a: { x: "one", y: "two" }, z: 1 };

    const sigA = computeBookmarkMac(testSecret, a);
    const sigB = computeBookmarkMac(testSecret, b);

    expect(sigA).toBe(sigB);
    expect(sigA).toMatch(/^[a-f0-9]{64}$/);
    expect(verifyBookmarkMac(testSecret, b, sigA)).toBe(true);
    expect(verifyBookmarkMac("wrong-key", b, sigA)).toBe(false);
    expect(verifyBookmarkMac(testSecret, { ...b, z: 2 }, sigA)).toBe(false);
    expect(verifyBookmarkMac(testSecret, b, "not-hex")).toBe(false);
  });

  it("produces deterministic query state digests", () => {
    const d1 = computeQueryStateDigest({ filter: { b: 2, a: 1 }, network: "testnet" });
    const d2 = computeQueryStateDigest({ network: "testnet", filter: { a: 1, b: 2 } });
    expect(d1).toBe(d2);
    expect(d1).toMatch(/^[a-f0-9]{64}$/);
  });

  it("rejects embedded result-data keys and prototype-pollution keys at any depth", () => {
    expect(findForbiddenBookmarkKey({ status: "ACTIVE", assetCode: "USDC" })).toBeNull();
    expect(findForbiddenBookmarkKey({ status: "ACTIVE", items: [{ id: "1" }] })).toEqual({
      key: "items",
      reason: "result_data",
    });
    expect(findForbiddenBookmarkKey({ nested: { proofs: [] } })).toEqual({
      key: "proofs",
      reason: "result_data",
    });
    const polluted = JSON.parse('{"__proto__":{"polluted":true}}');
    expect(findForbiddenBookmarkKey(polluted)).toEqual({
      key: "__proto__",
      reason: "disallowed_key",
    });
  });
});
