import {
  BadRequestException,
  ConflictException,
  ForbiddenException,
} from "@nestjs/common";
import { IncidentResponseService } from "./incident-response.service";

describe("IncidentResponseService", () => {
  let service: IncidentResponseService;

  beforeEach(() => {
    service = new IncidentResponseService();
  });

  it("orchestrates monotonic incident state transitions and evidence references", () => {
    const created = service.createIncident({
      id: "inc-1",
      tenantId: "tenant-1",
      title: "Suspicious webhook replay",
      severity: "HIGH",
      ownerId: "sec-1",
      actorRole: "SECURITY_OFFICER",
    });
    expect(created.state).toBe("OPEN");

    const triaged = service.transitionState({
      incidentId: "inc-1",
      tenantId: "tenant-1",
      nextState: "TRIAGED",
      expectedVersion: 1,
      actorRole: "SECURITY_OFFICER",
    });
    expect(triaged.state).toBe("TRIAGED");

    const withEvidence = service.attachEvidenceReference({
      incidentId: "inc-1",
      tenantId: "tenant-1",
      referenceId: "ev-1",
      uri: "vault://evidence/inc-1/ev-1",
      sha256: "abc123",
      actorId: "sec-1",
      actorRole: "ADMIN",
    });
    expect(withEvidence.evidenceRefs).toHaveLength(1);

    const closed = service.transitionState({
      incidentId: "inc-1",
      tenantId: "tenant-1",
      nextState: "CLOSED",
      expectedVersion: 3,
      actorRole: "ADMIN",
      closureSummary: "Replay blocked and keys rotated",
    });
    expect(closed.state).toBe("CLOSED");
  });

  it("rejects unauthorized roles, non-monotonic transitions, and stale versions", () => {
    expect(() =>
      service.createIncident({
        id: "inc-2",
        tenantId: "tenant-1",
        title: "Unauthorized",
        severity: "LOW",
        ownerId: "user-1",
        actorRole: "MEMBER",
      }),
    ).toThrow(ForbiddenException);

    service.createIncident({
      id: "inc-2",
      tenantId: "tenant-1",
      title: "Valid",
      severity: "MEDIUM",
      ownerId: "sec-1",
      actorRole: "SECURITY_OFFICER",
    });

    service.transitionState({
      incidentId: "inc-2",
      tenantId: "tenant-1",
      nextState: "CONTAINED",
      expectedVersion: 1,
      actorRole: "SECURITY_OFFICER",
    });

    expect(() =>
      service.transitionState({
        incidentId: "inc-2",
        tenantId: "tenant-1",
        nextState: "TRIAGED",
        expectedVersion: 2,
        actorRole: "SECURITY_OFFICER",
      }),
    ).toThrow(BadRequestException);

    expect(() =>
      service.transitionState({
        incidentId: "inc-2",
        tenantId: "tenant-1",
        nextState: "CLOSED",
        expectedVersion: 1,
        actorRole: "SECURITY_OFFICER",
        closureSummary: "stale",
      }),
    ).toThrow(ConflictException);
  });
});
