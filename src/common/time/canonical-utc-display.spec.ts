import {
  buildCanonicalUtcDisplayMetadata,
  DISPLAY_METADATA_CONTRACT_VERSION,
  UTC_DISPLAY_LIMITS,
  UtcDisplayMetadataError,
} from "./canonical-utc-display";
import {
  SYNTHETIC_DISPLAY_TIMESTAMP_ISO,
  SYNTHETIC_DISPLAY_TIMESTAMP_OFFSET,
} from "../../../test/fixtures/display-metadata.fixtures";

describe("canonical-utc-display", () => {
  it("normalizes Date, ISO-UTC, ISO-with-offset, and epochMs identically without relying on server locale", () => {
    const fromUtc = buildCanonicalUtcDisplayMetadata({
      timestamp: SYNTHETIC_DISPLAY_TIMESTAMP_ISO,
      localeHint: "en-US",
    });
    const fromOffset = buildCanonicalUtcDisplayMetadata({
      timestamp: SYNTHETIC_DISPLAY_TIMESTAMP_OFFSET,
      localeHint: "en-US",
    });
    const fromDate = buildCanonicalUtcDisplayMetadata({
      timestamp: new Date(SYNTHETIC_DISPLAY_TIMESTAMP_ISO),
      localeHint: "en-US",
    });
    const fromEpoch = buildCanonicalUtcDisplayMetadata({
      timestamp: Date.parse(SYNTHETIC_DISPLAY_TIMESTAMP_ISO),
      localeHint: "en-US",
    });

    expect(fromUtc.contractVersion).toBe(DISPLAY_METADATA_CONTRACT_VERSION);
    expect(fromUtc.canonicalIsoUtc).toBe(SYNTHETIC_DISPLAY_TIMESTAMP_ISO);
    expect(fromUtc.timezone).toBe("UTC");
    expect(fromUtc.nonAuthoritative).toBe(true);
    expect(fromUtc.mutatesSignedValue).toBe(false);
    expect(fromUtc.serverLocaleIndependent).toBe(true);
    expect(fromUtc.localizedDisplayHints.clientRenderOnly).toBe(true);
    expect(fromUtc.localizedDisplayHints.localeHint).toBe("en-US");

    expect(fromOffset).toEqual(fromUtc);
    expect(fromDate).toEqual(fromUtc);
    expect(fromEpoch).toEqual(fromUtc);
  });

  it("enforces exact epochMs boundaries [0, 9999-12-31T23:59:59.999Z]", () => {
    const min = buildCanonicalUtcDisplayMetadata({
      timestamp: UTC_DISPLAY_LIMITS.minEpochMs,
    });
    expect(min.canonicalIsoUtc).toBe("1970-01-01T00:00:00.000Z");

    const max = buildCanonicalUtcDisplayMetadata({
      timestamp: UTC_DISPLAY_LIMITS.maxEpochMs,
    });
    expect(max.canonicalIsoUtc).toBe("9999-12-31T23:59:59.999Z");

    expect(() =>
      buildCanonicalUtcDisplayMetadata({ timestamp: UTC_DISPLAY_LIMITS.minEpochMs - 1 }),
    ).toThrow(UtcDisplayMetadataError);

    expect(() =>
      buildCanonicalUtcDisplayMetadata({ timestamp: UTC_DISPLAY_LIMITS.maxEpochMs + 1 }),
    ).toThrow(UtcDisplayMetadataError);
  });

  it("rejects naive timestamps without timezone, invalid locale hints, and unsupported versions", () => {
    expect(() =>
      buildCanonicalUtcDisplayMetadata({ timestamp: "2026-12-19T14:30:45" }),
    ).toThrow(UtcDisplayMetadataError);

    expect(() =>
      buildCanonicalUtcDisplayMetadata({
        timestamp: SYNTHETIC_DISPLAY_TIMESTAMP_ISO,
        localeHint: "en_US;DROP TABLE",
      }),
    ).toThrow(UtcDisplayMetadataError);

    expect(() =>
      buildCanonicalUtcDisplayMetadata({
        timestamp: SYNTHETIC_DISPLAY_TIMESTAMP_ISO,
        contractVersion: "display-metadata.v99",
      }),
    ).toThrow(UtcDisplayMetadataError);
  });
});
