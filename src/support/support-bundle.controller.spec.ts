jest.mock("@prisma/client", () => ({
  PrismaClient: class {},
  ResourceStatus: {
    ACTIVE: "ACTIVE",
    SUSPENDED: "SUSPENDED",
    REVOKED: "REVOKED",
    DELETED: "DELETED",
  },
  UserRole: {
    ADMIN: "ADMIN",
    ISSUER: "ISSUER",
    DEVELOPER: "DEVELOPER",
    USER: "USER",
    SUPPORT: "SUPPORT",
  },
}));

import { buildAuthorizationMatrix } from "../common/guards/authorization-policy.registry";
import { SupportBundleController } from "./support-bundle.controller";
import { SupportBundleService } from "./support-bundle.service";

describe("SupportBundleController", () => {
  it("registers explicit authorization policies for all routes", () => {
    const matrix = buildAuthorizationMatrix([SupportBundleController]);
    expect(matrix).toHaveLength(2);
    for (const entry of matrix) {
      expect(entry.policy.access).toBe("authenticated");
      expect(entry.policy.roles).toEqual(["ADMIN", "SUPPORT"]);
    }
  });

  it("delegates schema metadata and bundle generation to SupportBundleService", async () => {
    const mockService = {
      getSchemaMetadata: jest.fn().mockReturnValue({
        schema: "earnproof.support-bundle.v1",
        schemaVersion: 1,
        apiVersion: "v1",
        bounds: {
          minBytes: 1024,
          maxBytes: 65536,
          defaultBytes: 32768,
          maxFailures: 50,
          maxRequestIds: 50,
        },
      }),
      generateBundle: jest.fn().mockResolvedValue({ bundleId: "sb_1234567890abcdef" }),
    } as unknown as SupportBundleService;

    const controller = new SupportBundleController(mockService);
    const meta = controller.getSchemaMetadata();
    expect(meta.schema).toBe("earnproof.support-bundle.v1");

    const user = {
      id: "usr_1",
      walletAddress: "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
      walletHash: "hash",
      role: "ADMIN",
      organizationId: "org_1",
    };
    const result = await controller.generateBundle(user, { organizationId: "org_1" });
    expect(result).toEqual({ bundleId: "sb_1234567890abcdef" });
    expect(mockService.generateBundle).toHaveBeenCalledWith(user, { organizationId: "org_1" });
  });
});
