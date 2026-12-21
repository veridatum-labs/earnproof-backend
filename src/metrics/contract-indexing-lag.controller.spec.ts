jest.mock("@prisma/client", () => {
  const actual = jest.requireActual("@prisma/client");
  return {
    ...actual,
    ResourceStatus: actual.ResourceStatus ?? {
      ACTIVE: "ACTIVE",
      SUSPENDED: "SUSPENDED",
      REVOKED: "REVOKED",
      DELETED: "DELETED",
    },
    UserRole: actual.UserRole ?? {
      ADMIN: "ADMIN",
      ISSUER: "ISSUER",
      DEVELOPER: "DEVELOPER",
      USER: "USER",
    },
  };
});

import { BadRequestException } from "@nestjs/common";
import { GUARDS_METADATA } from "@nestjs/common/constants";
import { AuthGuard } from "../common/guards/auth.guard";
import { RoleGuard } from "../common/guards/role.guard";
import {
  CONTRACT_INDEXING_LAG_SLO_VERSION,
  ContractIndexingLagSloSnapshot,
  DEFAULT_FRESHNESS_OBJECTIVE,
} from "../contracts/indexing-lag-slo.types";
import { ContractEventIndexingLagService } from "./contract-event-indexing-lag.service";
import { ContractIndexingLagController } from "./contract-indexing-lag.controller";

describe("ContractIndexingLagController", () => {
  const sampleSnapshot: ContractIndexingLagSloSnapshot = {
    schemaVersion: CONTRACT_INDEXING_LAG_SLO_VERSION,
    measuredAt: "2026-01-01T00:00:00.000Z",
    overallStatus: "healthy",
    freshnessObjective: DEFAULT_FRESHNESS_OBJECTIVE,
    affectedCapabilities: [],
    summary: {
      totalStreams: 1,
      healthyStreams: 1,
      degradedStreams: 0,
      breachedStreams: 0,
      staleStreams: 0,
      unknownStreams: 0,
      maxLedgerLag: 2,
      oldestGapAgeMs: null,
      totalOpenGaps: 0,
      totalIrrecoverableGaps: 0,
      truncated: false,
    },
    streams: [],
  };

  it("requires ADMIN role and AuthGuard + RoleGuard", () => {
    const guards = Reflect.getMetadata(
      GUARDS_METADATA,
      ContractIndexingLagController,
    );
    expect(guards).toEqual([AuthGuard, RoleGuard]);

    const role = Reflect.getMetadata(
      "requiredRole",
      ContractIndexingLagController,
    );
    expect(role).toBe("ADMIN");
  });

  it("returns the versioned SLO snapshot from the service", async () => {
    const measure = jest.fn().mockResolvedValue(sampleSnapshot);
    const service = { measure } as unknown as ContractEventIndexingLagService;
    const controller = new ContractIndexingLagController(service);

    const result = await controller.getIndexingLag({
      streamKey: "testnet:CONTRACT_SYNTHETIC_001",
    });

    expect(measure).toHaveBeenCalledWith({
      streamKey: "testnet:CONTRACT_SYNTHETIC_001",
    });
    expect(result).toEqual(sampleSnapshot);
  });

  it("maps RangeError on invalid streamKey to BadRequestException", async () => {
    const service = {
      measure: jest.fn().mockRejectedValue(new RangeError("Invalid streamKey")),
    } as unknown as ContractEventIndexingLagService;
    const controller = new ContractIndexingLagController(service);

    await expect(
      controller.getIndexingLag({ streamKey: "bad" }),
    ).rejects.toThrow(BadRequestException);
  });
});
