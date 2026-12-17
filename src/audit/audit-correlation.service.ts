import {
  BadRequestException,
  ForbiddenException,
  Injectable,
} from "@nestjs/common";

export type CorrelationSourceType =
  | "http"
  | "job"
  | "webhook"
  | "contract"
  | "governance";

export interface AuditCorrelationLink {
  id: string;
  tenantId: string;
  correlationId: string;
  causationId?: string;
  sourceType: CorrelationSourceType;
  action: string;
  actorRole: string;
  redactedPayloadSummary: string;
  createdAt: Date;
}

export interface TraceQuery {
  tenantId: string;
  callerRole: string;
  correlationId: string;
  maxDepth?: number;
  maxNodes?: number;
}

const DEFAULT_MAX_DEPTH = 10;
const DEFAULT_MAX_NODES = 100;

@Injectable()
export class AuditCorrelationService {
  private readonly links: AuditCorrelationLink[] = [];

  recordLink(input: Omit<AuditCorrelationLink, "createdAt"> & { createdAt?: Date }): AuditCorrelationLink {
    if (!input.id?.trim() || !input.tenantId?.trim() || !input.correlationId?.trim()) {
      throw new BadRequestException("id, tenantId, and correlationId are required");
    }

    const link: AuditCorrelationLink = {
      ...input,
      createdAt: input.createdAt ?? new Date(),
    };
    this.links.push(link);
    return link;
  }

  queryTrace(query: TraceQuery): {
    correlationId: string;
    nodes: Array<Omit<AuditCorrelationLink, "redactedPayloadSummary"> & { summary: string }>;
    truncated: boolean;
  } {
    if (!query.tenantId?.trim() || !query.correlationId?.trim()) {
      throw new BadRequestException("tenantId and correlationId are required");
    }
    if (query.callerRole !== "ADMIN" && query.callerRole !== "AUDITOR") {
      throw new ForbiddenException("Caller role is not authorized to traverse audit traces");
    }

    const maxDepth = Math.min(Math.max(query.maxDepth ?? DEFAULT_MAX_DEPTH, 1), 25);
    const maxNodes = Math.min(Math.max(query.maxNodes ?? DEFAULT_MAX_NODES, 1), 200);

    const scoped = this.links.filter(
      (l) => l.tenantId === query.tenantId && l.correlationId === query.correlationId,
    );

    const visited = new Set<string>();
    const result: Array<Omit<AuditCorrelationLink, "redactedPayloadSummary"> & { summary: string }> = [];
    let truncated = false;

    const roots = scoped.filter((l) => !l.causationId || !scoped.some((p) => p.id === l.causationId));
    const queue: Array<{ link: AuditCorrelationLink; depth: number }> = roots.map((link) => ({
      link,
      depth: 0,
    }));

    while (queue.length > 0) {
      const current = queue.shift()!;
      if (visited.has(current.link.id)) {
        continue;
      }
      if (current.depth >= maxDepth || result.length >= maxNodes) {
        truncated = true;
        break;
      }

      visited.add(current.link.id);
      const { redactedPayloadSummary, ...rest } = current.link;
      result.push({
        ...rest,
        summary: "[REDACTED]",
      });

      const children = scoped.filter((l) => l.causationId === current.link.id);
      for (const child of children) {
        if (!visited.has(child.id)) {
          queue.push({ link: child, depth: current.depth + 1 });
        }
      }
    }

    return {
      correlationId: query.correlationId,
      nodes: result,
      truncated,
    };
  }
}
