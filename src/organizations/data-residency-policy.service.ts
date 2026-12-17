import {
  BadRequestException,
  ConflictException,
  ForbiddenException,
  Injectable,
  NotFoundException,
} from "@nestjs/common";

export type ResidencyWorkload = "storage" | "jobs" | "exports" | "provider";

export interface ResidencyExceptionRule {
  id: string;
  workload: ResidencyWorkload;
  targetRegion: string;
  reason: string;
  approvedBy: string;
  expiresAt: Date;
}

export interface OrganizationResidencyPolicy {
  organizationId: string;
  version: number;
  primaryRegion: string;
  allowedRegions: string[];
  workloadOverrides: Partial<Record<ResidencyWorkload, string[]>>;
  exceptions: ResidencyExceptionRule[];
  updatedAt: Date;
  updatedBy: string;
}

export interface ResidencyRouteRequest {
  organizationId: string;
  workload: ResidencyWorkload;
  targetRegion: string;
  providerId?: string;
  expectedVersion?: number;
  now?: Date;
}

export interface ResidencyRouteDecision {
  allowed: true;
  organizationId: string;
  workload: ResidencyWorkload;
  resolvedRegion: string;
  policyVersion: number;
  matchedExceptionId?: string;
}

const KNOWN_REGIONS = new Set(["us-east-1", "us-west-2", "eu-west-1", "eu-central-1", "ap-southeast-1"]);

@Injectable()
export class DataResidencyPolicyService {
  private readonly policies = new Map<string, OrganizationResidencyPolicy>();

  upsertPolicy(
    input: {
      organizationId: string;
      primaryRegion: string;
      allowedRegions: string[];
      workloadOverrides?: Partial<Record<ResidencyWorkload, string[]>>;
      exceptions?: ResidencyExceptionRule[];
      expectedVersion?: number;
      actorId: string;
    },
  ): OrganizationResidencyPolicy {
    if (!input.organizationId?.trim()) {
      throw new BadRequestException("organizationId is required");
    }
    this.assertKnownRegion(input.primaryRegion);
    for (const region of input.allowedRegions) {
      this.assertKnownRegion(region);
    }
    if (!input.allowedRegions.includes(input.primaryRegion)) {
      throw new BadRequestException("primaryRegion must be included in allowedRegions");
    }

    const existing = this.policies.get(input.organizationId);
    if (input.expectedVersion !== undefined && (existing?.version ?? 0) !== input.expectedVersion) {
      throw new ConflictException(
        `Stale residency policy version: expected ${input.expectedVersion}, actual ${existing?.version ?? 0}`,
      );
    }

    const next: OrganizationResidencyPolicy = {
      organizationId: input.organizationId,
      version: (existing?.version ?? 0) + 1,
      primaryRegion: input.primaryRegion,
      allowedRegions: [...new Set(input.allowedRegions)],
      workloadOverrides: input.workloadOverrides ?? {},
      exceptions: input.exceptions ?? [],
      updatedAt: new Date(),
      updatedBy: input.actorId,
    };
    this.policies.set(input.organizationId, next);
    return next;
  }

  getPolicy(organizationId: string): OrganizationResidencyPolicy {
    const policy = this.policies.get(organizationId);
    if (!policy) {
      throw new NotFoundException(`No residency policy configured for organization ${organizationId}`);
    }
    return policy;
  }

  evaluateRoute(request: ResidencyRouteRequest): ResidencyRouteDecision {
    const policy = this.policies.get(request.organizationId);
    if (!policy) {
      throw new ForbiddenException(
        `Fail-closed: no residency policy configured for organization ${request.organizationId}`,
      );
    }

    if (request.expectedVersion !== undefined && policy.version !== request.expectedVersion) {
      throw new ConflictException(
        `Stale residency policy version: expected ${request.expectedVersion}, actual ${policy.version}`,
      );
    }

    if (!KNOWN_REGIONS.has(request.targetRegion)) {
      throw new ForbiddenException(`Fail-closed: unknown or unavailable region '${request.targetRegion}'`);
    }

    const now = request.now ?? new Date();
    const activeException = policy.exceptions.find(
      (ex) =>
        ex.workload === request.workload &&
        ex.targetRegion === request.targetRegion &&
        ex.expiresAt.getTime() > now.getTime(),
    );
    if (activeException) {
      return {
        allowed: true,
        organizationId: request.organizationId,
        workload: request.workload,
        resolvedRegion: request.targetRegion,
        policyVersion: policy.version,
        matchedExceptionId: activeException.id,
      };
    }

    const workloadRegions = policy.workloadOverrides[request.workload] ?? policy.allowedRegions;
    if (!workloadRegions.includes(request.targetRegion)) {
      throw new ForbiddenException(
        `Fail-closed: region '${request.targetRegion}' is not permitted for workload '${request.workload}'`,
      );
    }

    return {
      allowed: true,
      organizationId: request.organizationId,
      workload: request.workload,
      resolvedRegion: request.targetRegion,
      policyVersion: policy.version,
    };
  }

  private assertKnownRegion(region: string): void {
    if (!KNOWN_REGIONS.has(region)) {
      throw new BadRequestException(`Unknown or unavailable region: ${region}`);
    }
  }
}
