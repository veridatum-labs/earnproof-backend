import { BadRequestException } from "@nestjs/common";
import { FederatedDependencyIncidentController } from "./federated-dependency-incident.controller";
import { FederatedDependencyIncidentService } from "./federated-dependency-incident.service";
import {
  SYNTHETIC_BASE_TIME_MS,
  SYNTHETIC_TENANT_A,
} from "./federated-dependency-incident.fixtures";

describe("FederatedDependencyIncidentController", () => {
  let service: FederatedDependencyIncidentService;
  let controller: FederatedDependencyIncidentController;

  beforeEach(() => {
    service = new FederatedDependencyIncidentService();
    service.configureForTesting({ nowFn: () => SYNTHETIC_BASE_TIME_MS });
    controller = new FederatedDependencyIncidentController(service);
  });

  it("ingests and lists tenant-scoped dependency incidents and capability summaries", () => {
    const req = {
      organizationId: SYNTHETIC_TENANT_A,
      apiKey: { id: "key-synthetic-1", organizationId: SYNTHETIC_TENANT_A },
    } as any;

    const ingested = controller.ingestSignal(req, {
      eventId: "evt-ctrl-1",
      domain: "contract",
      dependencyId: "soroban-verifier",
      reportedStatus: "OUTAGE",
      reasonCode: "CONTRACT_EXECUTION_FAILURE",
      observedAt: SYNTHETIC_BASE_TIME_MS,
      sequenceNumber: 1,
    });

    expect(ingested.tenantId).toBe(SYNTHETIC_TENANT_A);
    expect(ingested.status).toBe("OUTAGE");

    const listed = controller.listIncidents(req, "contract");
    expect(listed.count).toBe(1);

    const single = controller.getIncident(req, "contract", "soroban-verifier");
    expect(single.id).toBe(ingested.id);

    const capabilities = controller.getCapabilitySummary(req);
    const proofVerification = capabilities.capabilities.find(
      (c) => c.capability === "proof_verification",
    );
    expect(proofVerification?.status).toBe("OUTAGE");
  });

  it("rejects requests without authenticated tenant context", () => {
    expect(() => controller.listIncidents({} as any)).toThrow(
      BadRequestException,
    );
  });
});
