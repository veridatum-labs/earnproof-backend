import { BadRequestException, ConflictException, ForbiddenException } from "@nestjs/common";
import { DataResidencyPolicyService } from "./data-residency-policy.service";

describe("DataResidencyPolicyService", () => {
  let service: DataResidencyPolicyService;

  beforeEach(() => {
    service = new DataResidencyPolicyService();
  });

  it("routes allowed workload to permitted region", () => {
    service.upsertPolicy({
      organizationId: "org-1",
      primaryRegion: "eu-west-1",
      allowedRegions: ["eu-west-1", "eu-central-1"],
      actorId: "admin-1",
    });

    const decision = service.evaluateRoute({
      organizationId: "org-1",
      workload: "storage",
      targetRegion: "eu-central-1",
    });

    expect(decision).toEqual({
      allowed: true,
      organizationId: "org-1",
      workload: "storage",
      resolvedRegion: "eu-central-1",
      policyVersion: 1,
    });
  });

  it("fails closed when organization has no policy or unknown region", () => {
    expect(() =>
      service.evaluateRoute({
        organizationId: "org-missing",
        workload: "exports",
        targetRegion: "eu-west-1",
      }),
    ).toThrow(ForbiddenException);

    service.upsertPolicy({
      organizationId: "org-1",
      primaryRegion: "eu-west-1",
      allowedRegions: ["eu-west-1"],
      actorId: "admin-1",
    });

    expect(() =>
      service.evaluateRoute({
        organizationId: "org-1",
        workload: "jobs",
        targetRegion: "unknown-region-9",
      }),
    ).toThrow(ForbiddenException);
  });

  it("enforces exact-boundary exception expiry and rejects expired exceptions", () => {
    const expiry = new Date("2026-12-17T10:00:00.000Z");
    service.upsertPolicy({
      organizationId: "org-1",
      primaryRegion: "eu-west-1",
      allowedRegions: ["eu-west-1"],
      exceptions: [
        {
          id: "exc-1",
          workload: "provider",
          targetRegion: "us-east-1",
          reason: "Temporary failover",
          approvedBy: "sec-1",
          expiresAt: expiry,
        },
      ],
      actorId: "admin-1",
    });

    const beforeExpiry = service.evaluateRoute({
      organizationId: "org-1",
      workload: "provider",
      targetRegion: "us-east-1",
      now: new Date(expiry.getTime() - 1),
    });
    expect(beforeExpiry.matchedExceptionId).toBe("exc-1");

    expect(() =>
      service.evaluateRoute({
        organizationId: "org-1",
        workload: "provider",
        targetRegion: "us-east-1",
        now: expiry,
      }),
    ).toThrow(ForbiddenException);
  });

  it("rejects stale policy version updates and evaluations", () => {
    service.upsertPolicy({
      organizationId: "org-1",
      primaryRegion: "eu-west-1",
      allowedRegions: ["eu-west-1"],
      actorId: "admin-1",
    });

    expect(() =>
      service.upsertPolicy({
        organizationId: "org-1",
        primaryRegion: "eu-west-1",
        allowedRegions: ["eu-west-1", "eu-central-1"],
        expectedVersion: 0,
        actorId: "admin-1",
      }),
    ).toThrow(ConflictException);

    expect(() =>
      service.evaluateRoute({
        organizationId: "org-1",
        workload: "storage",
        targetRegion: "eu-west-1",
        expectedVersion: 99,
      }),
    ).toThrow(ConflictException);
  });

  it("rejects invalid primaryRegion not in allowedRegions", () => {
    expect(() =>
      service.upsertPolicy({
        organizationId: "org-1",
        primaryRegion: "us-east-1",
        allowedRegions: ["eu-west-1"],
        actorId: "admin-1",
      }),
    ).toThrow(BadRequestException);
  });
});
