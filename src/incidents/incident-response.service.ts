import {
  BadRequestException,
  ConflictException,
  ForbiddenException,
  Injectable,
  NotFoundException,
} from "@nestjs/common";

export type IncidentSeverity = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export type IncidentState =
  | "OPEN"
  | "TRIAGED"
  | "CONTAINED"
  | "COMMUNICATED"
  | "RECOVERING"
  | "CLOSED";

const STATE_ORDER: Record<IncidentState, number> = {
  OPEN: 0,
  TRIAGED: 1,
  CONTAINED: 2,
  COMMUNICATED: 3,
  RECOVERING: 4,
  CLOSED: 5,
};

const AUTHORIZED_ROLES = new Set(["SECURITY_OFFICER", "ADMIN"]);

export interface EvidenceReference {
  referenceId: string;
  uri: string;
  sha256: string;
  addedBy: string;
  addedAt: Date;
}

export interface SecurityIncident {
  id: string;
  tenantId: string;
  title: string;
  severity: IncidentSeverity;
  ownerId: string;
  state: IncidentState;
  version: number;
  evidenceRefs: EvidenceReference[];
  closureSummary?: string;
  updatedAt: Date;
}

@Injectable()
export class IncidentResponseService {
  private readonly incidents = new Map<string, SecurityIncident>();

  createIncident(input: {
    id: string;
    tenantId: string;
    title: string;
    severity: IncidentSeverity;
    ownerId: string;
    actorRole: string;
  }): SecurityIncident {
    this.assertAuthorized(input.actorRole);
    if (!input.id?.trim() || !input.tenantId?.trim() || !input.title?.trim() || !input.ownerId?.trim()) {
      throw new BadRequestException("id, tenantId, title, and ownerId are required");
    }
    if (this.incidents.has(input.id)) {
      throw new ConflictException(`Incident ${input.id} already exists`);
    }

    const incident: SecurityIncident = {
      id: input.id,
      tenantId: input.tenantId,
      title: input.title,
      severity: input.severity,
      ownerId: input.ownerId,
      state: "OPEN",
      version: 1,
      evidenceRefs: [],
      updatedAt: new Date(),
    };
    this.incidents.set(incident.id, incident);
    return incident;
  }

  transitionState(input: {
    incidentId: string;
    tenantId: string;
    nextState: IncidentState;
    expectedVersion: number;
    actorRole: string;
    closureSummary?: string;
  }): SecurityIncident {
    this.assertAuthorized(input.actorRole);
    const incident = this.getScopedIncident(input.incidentId, input.tenantId);

    if (incident.version !== input.expectedVersion) {
      throw new ConflictException(
        `Stale incident version: expected ${input.expectedVersion}, actual ${incident.version}`,
      );
    }

    if (STATE_ORDER[input.nextState] <= STATE_ORDER[incident.state]) {
      throw new BadRequestException(
        `Non-monotonic transition from ${incident.state} to ${input.nextState} is not allowed`,
      );
    }

    if (input.nextState === "CLOSED" && !input.closureSummary?.trim()) {
      throw new BadRequestException("closureSummary is required when closing an incident");
    }

    const updated: SecurityIncident = {
      ...incident,
      state: input.nextState,
      version: incident.version + 1,
      closureSummary: input.closureSummary ?? incident.closureSummary,
      updatedAt: new Date(),
    };
    this.incidents.set(updated.id, updated);
    return updated;
  }

  attachEvidenceReference(input: {
    incidentId: string;
    tenantId: string;
    referenceId: string;
    uri: string;
    sha256: string;
    actorId: string;
    actorRole: string;
  }): SecurityIncident {
    this.assertAuthorized(input.actorRole);
    if (!input.uri?.startsWith("s3://") && !input.uri?.startsWith("vault://")) {
      throw new BadRequestException("Evidence must be an external s3:// or vault:// reference");
    }
    const incident = this.getScopedIncident(input.incidentId, input.tenantId);
    const updated: SecurityIncident = {
      ...incident,
      version: incident.version + 1,
      evidenceRefs: [
        ...incident.evidenceRefs,
        {
          referenceId: input.referenceId,
          uri: input.uri,
          sha256: input.sha256,
          addedBy: input.actorId,
          addedAt: new Date(),
        },
      ],
      updatedAt: new Date(),
    };
    this.incidents.set(updated.id, updated);
    return updated;
  }

  private getScopedIncident(incidentId: string, tenantId: string): SecurityIncident {
    const incident = this.incidents.get(incidentId);
    if (!incident || incident.tenantId !== tenantId) {
      throw new NotFoundException(`Incident ${incidentId} not found`);
    }
    return incident;
  }

  private assertAuthorized(actorRole: string): void {
    if (!AUTHORIZED_ROLES.has(actorRole)) {
      throw new ForbiddenException("Actor role is not authorized to manage security incidents");
    }
  }
}
