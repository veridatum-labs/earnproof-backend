import {
  ApiVersionNegotiator,
  UnsupportedApiVersionError,
} from "./api-version-negotiator";

describe("ApiVersionNegotiator", () => {
  const negotiator = new ApiVersionNegotiator(
    [
      {
        version: "2025-01",
        deprecatedAt: "2026-01-01T00:00:00Z",
        sunsetAt: "Wed, 01 Jul 2026 00:00:00 GMT",
      },
      { version: "2026-01" },
    ],
    "2026-01",
  );

  it("negotiates the default version when none is requested", () => {
    const result = negotiator.negotiate();
    expect(result.version).toBe("2026-01");
    expect(result.headers["X-API-Version"]).toBe("2026-01");
    expect(result.headers["Sunset"]).toBeUndefined();
  });

  it("emits Deprecation and Sunset headers for deprecated versions", () => {
    const result = negotiator.negotiate("2025-01");
    expect(result.version).toBe("2025-01");
    expect(result.headers["Deprecation"]).toBe("2026-01-01T00:00:00Z");
    expect(result.headers["Sunset"]).toBe("Wed, 01 Jul 2026 00:00:00 GMT");
  });

  it("throws UnsupportedApiVersionError for unknown versions", () => {
    expect(() => negotiator.negotiate("1999-01")).toThrow(
      UnsupportedApiVersionError,
    );
  });
});
