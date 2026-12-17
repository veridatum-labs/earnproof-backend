import { ForbiddenException } from "@nestjs/common";
import { AuditCorrelationService } from "./audit-correlation.service";

describe("AuditCorrelationService", () => {
  let service: AuditCorrelationService;

  beforeEach(() => {
    service = new AuditCorrelationService();
  });

  it("traverses tenant-scoped correlation traces and redacts payload summaries", () => {
    service.recordLink({
      id: "evt-1",
      tenantId: "tenant-1",
      correlationId: "corr-1",
      sourceType: "http",
      action: "POST /proofs",
      actorRole: "USER",
      redactedPayloadSummary: "sensitive-raw-income-1000",
    });
    service.recordLink({
      id: "evt-2",
      tenantId: "tenant-1",
      correlationId: "corr-1",
      causationId: "evt-1",
      sourceType: "job",
      action: "anchor.submit",
      actorRole: "SYSTEM",
      redactedPayloadSummary: "secret-tx-payload",
    });
    service.recordLink({
      id: "evt-other",
      tenantId: "tenant-2",
      correlationId: "corr-1",
      sourceType: "webhook",
      action: "webhook.deliver",
      actorRole: "SYSTEM",
      redactedPayloadSummary: "tenant-2-secret",
    });

    const trace = service.queryTrace({
      tenantId: "tenant-1",
      callerRole: "AUDITOR",
      correlationId: "corr-1",
    });

    expect(trace.nodes).toHaveLength(2);
    expect(trace.nodes.map((n) => n.id)).toEqual(["evt-1", "evt-2"]);
    expect(JSON.stringify(trace)).not.toContain("sensitive-raw-income-1000");
    expect(JSON.stringify(trace)).not.toContain("tenant-2-secret");
  });

  it("enforces caller role authorization", () => {
    expect(() =>
      service.queryTrace({
        tenantId: "tenant-1",
        callerRole: "MEMBER",
        correlationId: "corr-1",
      }),
    ).toThrow(ForbiddenException);
  });

  it("bounds traversal by maxNodes", () => {
    for (let i = 1; i <= 5; i++) {
      service.recordLink({
        id: `evt-${i}`,
        tenantId: "tenant-1",
        correlationId: "corr-bound",
        causationId: i > 1 ? `evt-${i - 1}` : undefined,
        sourceType: "contract",
        action: `step-${i}`,
        actorRole: "SYSTEM",
        redactedPayloadSummary: "hidden",
      });
    }

    const trace = service.queryTrace({
      tenantId: "tenant-1",
      callerRole: "ADMIN",
      correlationId: "corr-bound",
      maxNodes: 3,
    });

    expect(trace.nodes).toHaveLength(3);
    expect(trace.truncated).toBe(true);
  });
});
