import {
  BadRequestException,
  ConflictException,
  ForbiddenException,
  GoneException,
  HttpException,
  NotFoundException,
} from "@nestjs/common";
import { ConfigService } from "@nestjs/config";
import {
  SAVED_QUERY_BOOKMARK_CONTRACT_VERSION,
} from "../crypto/bookmark-integrity";
import { SavedQueryBookmarkService } from "./saved-query-bookmark.service";
import { SAVED_QUERY_BOOKMARK_LIMITS } from "./saved-query-bookmark.types";
import { SignedCursorKeyringService } from "./signed-cursor-keyring.service";
import {
  SYNTHETIC_BOOKMARK_OTHER_TENANT_USER,
  SYNTHETIC_BOOKMARK_OTHER_USER,
  SYNTHETIC_BOOKMARK_USER,
  SYNTHETIC_VALID_BOOKMARK_REQUEST,
} from "../../../test/fixtures/saved-query-bookmark.fixtures";

function createKeyring(config: Record<string, unknown>) {
  const configService = {
    get: jest.fn((key: string) => config[key]),
    getOrThrow: jest.fn((key: string) => {
      if (!(key in config)) throw new Error(`Missing ${key}`);
      return config[key];
    }),
  } as unknown as ConfigService;

  return new SignedCursorKeyringService(configService);
}

describe("SavedQueryBookmarkService", () => {
  const fixedNow = new Date("2026-12-19T00:00:00.000Z");

  function createService(keyringConfig?: Record<string, unknown>) {
    const keyring = createKeyring(
      keyringConfig ?? {
        "cursorSigningKeyVersions.0": "synthetic-bookmark-secret-v0-0000000000000",
        cursorSigningKeyVersion: 0,
      },
    );
    return new SavedQueryBookmarkService(keyring);
  }

  describe("positive issuance, normalization, and resumption", () => {
    it("issues a normalized, integrity-protected bookmark with no result data and resumes it", async () => {
      const service = createService();

      const issued = service.issueBookmark(
        SYNTHETIC_BOOKMARK_USER,
        SYNTHETIC_VALID_BOOKMARK_REQUEST,
        fixedNow,
      );

      expect(issued.contractVersion).toBe(SAVED_QUERY_BOOKMARK_CONTRACT_VERSION);
      expect(issued.bookmarkId).toMatch(/^sqb_[a-f0-9]{16}$/);
      expect(issued.keyVersion).toBe(0);
      expect(issued.normalizedFilter).toEqual({
        assetCode: "USDC",
        period: { from: "2026-01-01", to: "2026-12-31" },
        status: "ACTIVE",
      });
      expect(issued.normalizedSort).toEqual([
        { field: "createdAt", direction: "desc" },
        { field: "id", direction: "asc" },
      ]);
      expect(issued.expiresAt).toBe("2026-12-19T01:00:00.000Z");

      // Exact expiry boundary (now === expiresAt) is allowed
      const exactExpiry = new Date("2026-12-19T01:00:00.000Z");
      const resumed = await service.resumeBookmark(
        SYNTHETIC_BOOKMARK_USER,
        {
          token: issued.token,
          expectedResource: "proofs",
          expectedResourceVersion: "v1",
          expectedNetwork: "testnet",
          expectedTenantId: "org_bm_synthetic_001",
        },
        exactExpiry,
      );

      expect(resumed.resumed).toBe(true);
      expect(resumed.bookmarkId).toBe(issued.bookmarkId);
      expect(resumed.queryDigest).toBe(issued.queryDigest);
      expect(resumed.normalizedFilter).toEqual(issued.normalizedFilter);
      expect(resumed.cursor).toBe(SYNTHETIC_VALID_BOOKMARK_REQUEST.cursor);
    });

    it("verifies bookmarks signed with a previous verify-only key after key rotation", async () => {
      const serviceV0 = createService({
        "cursorSigningKeyVersions.0": "synthetic-bookmark-secret-v0-0000000000000",
        cursorSigningKeyVersion: 0,
      });

      const issued = serviceV0.issueBookmark(
        SYNTHETIC_BOOKMARK_USER,
        SYNTHETIC_VALID_BOOKMARK_REQUEST,
        fixedNow,
      );

      const serviceV1 = createService({
        "cursorSigningKeyVersions.0": "synthetic-bookmark-secret-v0-0000000000000",
        "cursorSigningKeyVersions.1": "synthetic-bookmark-secret-v1-1111111111111",
        cursorSigningKeyVersion: 1,
      });

      const resumed = await serviceV1.resumeBookmark(
        SYNTHETIC_BOOKMARK_USER,
        {
          token: issued.token,
          expectedResource: "proofs",
          expectedResourceVersion: "v1",
          expectedNetwork: "testnet",
          expectedTenantId: "org_bm_synthetic_001",
        },
        fixedNow,
      );

      expect(resumed.resumed).toBe(true);
      expect(resumed.bookmarkId).toBe(issued.bookmarkId);
    });
  });

  describe("integrity, tampering, and forbidden result data", () => {
    it("rejects embedded result data keys on issuance", () => {
      const service = createService();
      expect(() =>
        service.issueBookmark(
          SYNTHETIC_BOOKMARK_USER,
          {
            ...SYNTHETIC_VALID_BOOKMARK_REQUEST,
            filter: { status: "ACTIVE", results: [{ id: "leaked" }] },
          },
          fixedNow,
        ),
      ).toThrow(BadRequestException);
    });

    it("rejects tampered bookmark tokens and malformed tokens", async () => {
      const service = createService();
      const issued = service.issueBookmark(
        SYNTHETIC_BOOKMARK_USER,
        SYNTHETIC_VALID_BOOKMARK_REQUEST,
        fixedNow,
      );

      // Tamper with filter inside token without valid signature
      const decoded = JSON.parse(
        Buffer.from(issued.token, "base64url").toString("utf8"),
      );
      decoded.filter.status = "REVOKED";
      const tampered = Buffer.from(JSON.stringify(decoded), "utf8").toString(
        "base64url",
      );

      await expect(
        service.resumeBookmark(
          SYNTHETIC_BOOKMARK_USER,
          {
            token: tampered,
            expectedResource: "proofs",
            expectedResourceVersion: "v1",
            expectedNetwork: "testnet",
            expectedTenantId: "org_bm_synthetic_001",
          },
          fixedNow,
        ),
      ).rejects.toThrow(BadRequestException);

      await expect(
        service.resumeBookmark(
          SYNTHETIC_BOOKMARK_USER,
          {
            token: "not-valid-base64-json-token",
            expectedResource: "proofs",
            expectedResourceVersion: "v1",
            expectedNetwork: "testnet",
          },
          fixedNow,
        ),
      ).rejects.toThrow(BadRequestException);
    });
  });

  describe("authorization and cross-user / cross-tenant isolation", () => {
    it("prevents issuing a bookmark for another tenant", () => {
      const service = createService();
      expect(() =>
        service.issueBookmark(
          SYNTHETIC_BOOKMARK_USER,
          {
            ...SYNTHETIC_VALID_BOOKMARK_REQUEST,
            tenantId: "org_other_tenant",
          },
          fixedNow,
        ),
      ).toThrow(ForbiddenException);
    });

    it("blocks cross-user and cross-tenant resume attempts with 403", async () => {
      const service = createService();
      const issued = service.issueBookmark(
        SYNTHETIC_BOOKMARK_USER,
        SYNTHETIC_VALID_BOOKMARK_REQUEST,
        fixedNow,
      );

      // Different user in same tenant
      await expect(
        service.resumeBookmark(
          SYNTHETIC_BOOKMARK_OTHER_USER,
          {
            token: issued.token,
            expectedResource: "proofs",
            expectedResourceVersion: "v1",
            expectedNetwork: "testnet",
            expectedTenantId: "org_bm_synthetic_001",
          },
          fixedNow,
        ),
      ).rejects.toThrow(ForbiddenException);

      // Same user in different tenant
      await expect(
        service.resumeBookmark(
          SYNTHETIC_BOOKMARK_OTHER_TENANT_USER,
          {
            token: issued.token,
            expectedResource: "proofs",
            expectedResourceVersion: "v1",
            expectedNetwork: "testnet",
            expectedTenantId: "org_bm_synthetic_999",
          },
          fixedNow,
        ),
      ).rejects.toThrow(ForbiddenException);
    });

    it("hides non-owned bookmarks on revoke with 404", () => {
      const service = createService();
      const issued = service.issueBookmark(
        SYNTHETIC_BOOKMARK_USER,
        SYNTHETIC_VALID_BOOKMARK_REQUEST,
        fixedNow,
      );

      expect(() =>
        service.revokeBookmark(SYNTHETIC_BOOKMARK_OTHER_USER, issued.bookmarkId),
      ).toThrow(NotFoundException);
    });
  });

  describe("expiry, stale-state, revocation, replay, concurrency, and exact boundaries", () => {
    it("enforces exact TTL boundaries [60, 604800] and expiry (now > expiresAt -> 410)", async () => {
      const service = createService();

      expect(() =>
        service.issueBookmark(
          SYNTHETIC_BOOKMARK_USER,
          {
            ...SYNTHETIC_VALID_BOOKMARK_REQUEST,
            ttlSeconds: SAVED_QUERY_BOOKMARK_LIMITS.minTtlSeconds - 1,
          },
          fixedNow,
        ),
      ).toThrow(BadRequestException);

      expect(() =>
        service.issueBookmark(
          SYNTHETIC_BOOKMARK_USER,
          {
            ...SYNTHETIC_VALID_BOOKMARK_REQUEST,
            ttlSeconds: SAVED_QUERY_BOOKMARK_LIMITS.maxTtlSeconds + 1,
          },
          fixedNow,
        ),
      ).toThrow(BadRequestException);

      const minIssued = service.issueBookmark(
        SYNTHETIC_BOOKMARK_USER,
        {
          ...SYNTHETIC_VALID_BOOKMARK_REQUEST,
          ttlSeconds: SAVED_QUERY_BOOKMARK_LIMITS.minTtlSeconds,
        },
        fixedNow,
      );

      // 1ms past expiry -> 410 Gone
      const pastExpiry = new Date(
        fixedNow.getTime() + SAVED_QUERY_BOOKMARK_LIMITS.minTtlSeconds * 1000 + 1,
      );
      await expect(
        service.resumeBookmark(
          SYNTHETIC_BOOKMARK_USER,
          {
            token: minIssued.token,
            expectedResource: "proofs",
            expectedResourceVersion: "v1",
            expectedNetwork: "testnet",
            expectedTenantId: "org_bm_synthetic_001",
          },
          pastExpiry,
        ),
      ).rejects.toThrow(GoneException);
    });

    it("rejects stale resourceVersion, network mismatch, and resource mismatch with 409", async () => {
      const service = createService();
      const issued = service.issueBookmark(
        SYNTHETIC_BOOKMARK_USER,
        SYNTHETIC_VALID_BOOKMARK_REQUEST,
        fixedNow,
      );

      await expect(
        service.resumeBookmark(
          SYNTHETIC_BOOKMARK_USER,
          {
            token: issued.token,
            expectedResource: "proofs",
            expectedResourceVersion: "v2",
            expectedNetwork: "testnet",
            expectedTenantId: "org_bm_synthetic_001",
          },
          fixedNow,
        ),
      ).rejects.toThrow(ConflictException);

      await expect(
        service.resumeBookmark(
          SYNTHETIC_BOOKMARK_USER,
          {
            token: issued.token,
            expectedResource: "proofs",
            expectedResourceVersion: "v1",
            expectedNetwork: "mainnet",
            expectedTenantId: "org_bm_synthetic_001",
          },
          fixedNow,
        ),
      ).rejects.toThrow(ConflictException);

      await expect(
        service.resumeBookmark(
          SYNTHETIC_BOOKMARK_USER,
          {
            token: issued.token,
            expectedResource: "payments",
            expectedResourceVersion: "v1",
            expectedNetwork: "testnet",
            expectedTenantId: "org_bm_synthetic_001",
          },
          fixedNow,
        ),
      ).rejects.toThrow(ConflictException);
    });

    it("rejects revoked bookmarks, one-time replays, and concurrent resumes with 409", async () => {
      const service = createService();
      const reusable = service.issueBookmark(
        SYNTHETIC_BOOKMARK_USER,
        SYNTHETIC_VALID_BOOKMARK_REQUEST,
        fixedNow,
      );
      const revoked = service.revokeBookmark(
        SYNTHETIC_BOOKMARK_USER,
        reusable.bookmarkId,
        fixedNow,
      );
      expect(revoked.revoked).toBe(true);

      await expect(
        service.resumeBookmark(
          SYNTHETIC_BOOKMARK_USER,
          {
            token: reusable.token,
            expectedResource: "proofs",
            expectedResourceVersion: "v1",
            expectedNetwork: "testnet",
            expectedTenantId: "org_bm_synthetic_001",
          },
          fixedNow,
        ),
      ).rejects.toThrow(ConflictException);

      // One-time bookmark: first succeeds, concurrent & replay fail with 409
      const oneTime = service.issueBookmark(
        SYNTHETIC_BOOKMARK_USER,
        { ...SYNTHETIC_VALID_BOOKMARK_REQUEST, oneTimeUse: true },
        fixedNow,
      );

      const [first, second] = await Promise.allSettled([
        service.resumeBookmark(
          SYNTHETIC_BOOKMARK_USER,
          {
            token: oneTime.token,
            expectedResource: "proofs",
            expectedResourceVersion: "v1",
            expectedNetwork: "testnet",
            expectedTenantId: "org_bm_synthetic_001",
          },
          fixedNow,
        ),
        service.resumeBookmark(
          SYNTHETIC_BOOKMARK_USER,
          {
            token: oneTime.token,
            expectedResource: "proofs",
            expectedResourceVersion: "v1",
            expectedNetwork: "testnet",
            expectedTenantId: "org_bm_synthetic_001",
          },
          fixedNow,
        ),
      ]);

      expect(first.status).toBe("fulfilled");
      expect(second.status).toBe("rejected");
      if (second.status === "rejected") {
        expect(second.reason).toBeInstanceOf(ConflictException);
      }

      // Subsequent replay fails with 409
      await expect(
        service.resumeBookmark(
          SYNTHETIC_BOOKMARK_USER,
          {
            token: oneTime.token,
            expectedResource: "proofs",
            expectedResourceVersion: "v1",
            expectedNetwork: "testnet",
            expectedTenantId: "org_bm_synthetic_001",
          },
          fixedNow,
        ),
      ).rejects.toThrow(ConflictException);
    });

    it("enforces exact per-user active bookmark quota (50 allowed, 51st rejected with 429)", () => {
      const service = createService();

      for (let i = 0; i < SAVED_QUERY_BOOKMARK_LIMITS.maxActiveBookmarksPerUser; i += 1) {
        service.issueBookmark(
          SYNTHETIC_BOOKMARK_USER,
          {
            ...SYNTHETIC_VALID_BOOKMARK_REQUEST,
            filter: { idx: i },
          },
          fixedNow,
        );
      }

      expect(() =>
        service.issueBookmark(
          SYNTHETIC_BOOKMARK_USER,
          {
            ...SYNTHETIC_VALID_BOOKMARK_REQUEST,
            filter: { idx: 999 },
          },
          fixedNow,
        ),
      ).toThrow(HttpException);
    });
  });
});
