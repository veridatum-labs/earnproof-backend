import { BadRequestException, ForbiddenException } from "@nestjs/common";
import { ExportManifestService } from "./export-manifest.service";

describe("ExportManifestService", () => {
  let service: ExportManifestService;
  const secret = "test-signing-secret-v1";

  beforeEach(() => {
    service = new ExportManifestService();
  });

  it("signs and verifies a valid export manifest without including plaintext", () => {
    const now = new Date("2026-12-17T09:00:00.000Z");
    const files = [
      { path: "proofs.json", sha256: service.hashContent('{"ok":true}'), byteSize: 11 },
    ];

    const manifest = service.signManifest({
      manifestId: "exp-1",
      tenantId: "tenant-a",
      schemaVersion: "2026-01",
      keyId: "key-1",
      signingSecret: secret,
      files,
      createdAt: now,
      ttlSeconds: 600,
    });

    expect(JSON.stringify(manifest)).not.toContain('{"ok":true}');
    expect(
      service.verifyManifest({
        manifest,
        expectedTenantId: "tenant-a",
        signingSecret: secret,
        actualFiles: files,
        now: new Date(now.getTime() + 599_000),
      }),
    ).toEqual({ valid: true, manifestId: "exp-1" });
  });

  it("rejects cross-tenant reuse, altered file sets, and expired manifests", () => {
    const now = new Date("2026-12-17T09:00:00.000Z");
    const files = [{ path: "a.csv", sha256: service.hashContent("a"), byteSize: 1 }];
    const manifest = service.signManifest({
      manifestId: "exp-2",
      tenantId: "tenant-a",
      schemaVersion: "2026-01",
      keyId: "key-1",
      signingSecret: secret,
      files,
      createdAt: now,
      ttlSeconds: 60,
    });

    expect(() =>
      service.verifyManifest({
        manifest,
        expectedTenantId: "tenant-b",
        signingSecret: secret,
        actualFiles: files,
        now,
      }),
    ).toThrow(ForbiddenException);

    expect(() =>
      service.verifyManifest({
        manifest,
        expectedTenantId: "tenant-a",
        signingSecret: secret,
        actualFiles: [{ path: "a.csv", sha256: service.hashContent("tampered"), byteSize: 8 }],
        now,
      }),
    ).toThrow(ForbiddenException);

    expect(() =>
      service.verifyManifest({
        manifest,
        expectedTenantId: "tenant-a",
        signingSecret: secret,
        actualFiles: files,
        now: new Date(now.getTime() + 60_000),
      }),
    ).toThrow(ForbiddenException);
  });

  it("rejects empty file lists", () => {
    expect(() =>
      service.signManifest({
        manifestId: "exp-3",
        tenantId: "tenant-a",
        schemaVersion: "2026-01",
        keyId: "key-1",
        signingSecret: secret,
        files: [],
      }),
    ).toThrow(BadRequestException);
  });
});
