import {
  BadRequestException,
  Body,
  Controller,
  Get,
  HttpCode,
  HttpStatus,
  Param,
  Post,
  Query,
  Req,
  UseGuards,
} from "@nestjs/common";
import {
  ApiBearerAuth,
  ApiOperation,
  ApiParam,
  ApiQuery,
  ApiResponse,
  ApiTags,
} from "@nestjs/swagger";
import { SkipThrottle } from "@nestjs/throttler";
import { ApiKeyScope } from "@prisma/client";
import type { Request } from "express";
import { ApiErrorDto } from "../common/dto/api-error.dto";
import { AuthenticatedRoute } from "../common/decorators/authorization-policy.decorator";
import { RequireScopes } from "../common/decorators/require-scopes.decorator";
import { ApiKeyGuard } from "../common/guards/api-key.guard";
import { ScopesGuard } from "../common/guards/scopes.guard";
import { FederatedDependencyIncidentService } from "./federated-dependency-incident.service";
import {
  AffectedCapability,
  DEPENDENCY_DOMAINS,
  DependencyDomain,
  FederatedCapabilitiesStatusResponse,
  FederatedDependencyIncident,
  FederatedIncidentListResponse,
  IngestDependencyIncidentInput,
} from "./federated-dependency-incident.types";

interface AuthenticatedRequest extends Request {
  organizationId?: string;
  apiKey?: {
    id?: string;
    organizationId?: string;
    scopes?: string[];
  };
}

/**
 * Versioned API for Federated Dependency Incident Status (v1).
 *
 * Exposes tenant-safe, redacted dependency incident status for contract,
 * Stellar, notification, storage, and identity dependencies.
 */
@ApiTags("incidents/dependencies")
@ApiBearerAuth()
@AuthenticatedRoute({ roles: ["ORG_ADMIN"] })
@UseGuards(ApiKeyGuard, ScopesGuard)
@RequireScopes((ApiKeyScope?.ORG_ADMIN ?? "ORG_ADMIN") as ApiKeyScope)
@SkipThrottle({ default: true, strict: true })
@Controller("api/v1/incidents/dependencies")
export class FederatedDependencyIncidentController {
  constructor(
    private readonly federatedIncidentService: FederatedDependencyIncidentService,
  ) {}

  @Get()
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: "List federated dependency incidents",
    description:
      "Returns normalized, redacted incident status for dependencies visible to the caller's tenant.",
  })
  @ApiQuery({ name: "domain", required: false, enum: DEPENDENCY_DOMAINS })
  @ApiQuery({ name: "capability", required: false, type: String })
  @ApiResponse({ status: HttpStatus.OK, description: "Federated incident list." })
  @ApiResponse({ status: HttpStatus.UNAUTHORIZED, type: ApiErrorDto })
  @ApiResponse({ status: HttpStatus.FORBIDDEN, type: ApiErrorDto })
  listIncidents(
    @Req() req: AuthenticatedRequest,
    @Query("domain") domain?: DependencyDomain,
    @Query("capability") capability?: AffectedCapability,
  ): FederatedIncidentListResponse {
    const tenantId = this.resolveTenantId(req);
    return this.federatedIncidentService.listIncidents({
      tenantId,
      actorRole: "ORG_ADMIN",
      domain,
      capability,
    });
  }

  @Get("capabilities")
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: "Get capability-level federated incident summary",
    description:
      "Aggregates normalized dependency incidents by affected capability for the caller's tenant.",
  })
  @ApiResponse({ status: HttpStatus.OK, description: "Capability summary." })
  @ApiResponse({ status: HttpStatus.UNAUTHORIZED, type: ApiErrorDto })
  @ApiResponse({ status: HttpStatus.FORBIDDEN, type: ApiErrorDto })
  getCapabilitySummary(
    @Req() req: AuthenticatedRequest,
  ): FederatedCapabilitiesStatusResponse {
    const tenantId = this.resolveTenantId(req);
    return this.federatedIncidentService.getCapabilitySummary({
      tenantId,
      actorRole: "ORG_ADMIN",
    });
  }

  @Get(":domain/:dependencyId")
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: "Get a single federated dependency incident",
  })
  @ApiParam({ name: "domain", enum: DEPENDENCY_DOMAINS })
  @ApiParam({ name: "dependencyId", type: String })
  @ApiResponse({ status: HttpStatus.OK, description: "Federated incident record." })
  @ApiResponse({ status: HttpStatus.NOT_FOUND, type: ApiErrorDto })
  @ApiResponse({ status: HttpStatus.UNAUTHORIZED, type: ApiErrorDto })
  @ApiResponse({ status: HttpStatus.FORBIDDEN, type: ApiErrorDto })
  getIncident(
    @Req() req: AuthenticatedRequest,
    @Param("domain") domain: DependencyDomain,
    @Param("dependencyId") dependencyId: string,
  ): FederatedDependencyIncident {
    const tenantId = this.resolveTenantId(req);
    return this.federatedIncidentService.getIncident({
      tenantId,
      domain,
      dependencyId,
      actorRole: "ORG_ADMIN",
    });
  }

  @Post("ingest")
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: "Ingest a dependency incident signal",
    description:
      "Normalizes and stores a dependency incident observation with redaction, replay protection, and optimistic concurrency.",
  })
  @ApiResponse({ status: HttpStatus.OK, description: "Normalized incident state." })
  @ApiResponse({ status: HttpStatus.BAD_REQUEST, type: ApiErrorDto })
  @ApiResponse({ status: HttpStatus.CONFLICT, type: ApiErrorDto })
  @ApiResponse({ status: HttpStatus.UNAUTHORIZED, type: ApiErrorDto })
  @ApiResponse({ status: HttpStatus.FORBIDDEN, type: ApiErrorDto })
  ingestSignal(
    @Req() req: AuthenticatedRequest,
    @Body()
    body: Omit<
      IngestDependencyIncidentInput,
      "tenantId" | "actorRole" | "actorId"
    >,
  ): FederatedDependencyIncident {
    const tenantId = this.resolveTenantId(req);
    const actorId = req.apiKey?.id ?? "org-admin-api-key";
    return this.federatedIncidentService.ingestSignal({
      ...body,
      tenantId,
      actorRole: "ORG_ADMIN",
      actorId,
    });
  }

  private resolveTenantId(req: AuthenticatedRequest): string {
    const tenantId = req.organizationId ?? req.apiKey?.organizationId;
    if (!tenantId || tenantId.trim().length === 0) {
      throw new BadRequestException("Authenticated tenant context is required");
    }
    return tenantId;
  }
}
