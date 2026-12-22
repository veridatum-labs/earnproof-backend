import {
  BadRequestException,
  Body,
  Controller,
  Get,
  HttpCode,
  HttpStatus,
  Post,
  Req,
  Res,
  ServiceUnavailableException,
  UseGuards,
} from "@nestjs/common";
import {
  ApiBearerAuth,
  ApiOperation,
  ApiResponse,
  ApiTags,
} from "@nestjs/swagger";
import { SkipThrottle } from "@nestjs/throttler";
import { ApiKeyScope } from "@prisma/client";
import type { Request, Response } from "express";
import { ApiErrorDto } from "../common/dto/api-error.dto";
import {
  AuthenticatedRoute,
  PublicRoute,
} from "../common/decorators/authorization-policy.decorator";
import { RequireScopes } from "../common/decorators/require-scopes.decorator";
import { ApiKeyGuard } from "../common/guards/api-key.guard";
import { ScopesGuard } from "../common/guards/scopes.guard";
import {
  ReleaseProvenanceEnvelopeDto,
  ReleaseProvenanceStatusDto,
  VerifyReleaseProvenanceResponseDto,
} from "./dto/release-provenance.dto";
import { ReleaseProvenanceEnvelope } from "./release-provenance";
import { ReleaseProvenanceService } from "./release-provenance.service";

export const RELEASE_PROVENANCE_CACHE_CONTROL =
  "public, max-age=60, must-revalidate";

function ifNoneMatchSatisfied(
  header: string | string[] | undefined,
  etag: string,
): boolean {
  if (header === undefined) return false;
  const tags = (Array.isArray(header) ? header.join(",") : header)
    .split(",")
    .map((tag) => tag.trim().replace(/^W\//, ""));
  return tags.includes("*") || tags.includes(etag);
}

@ApiTags("releases")
@SkipThrottle({ default: true, strict: true, verification: true })
@Controller("api/v1/releases/provenance")
export class ReleaseProvenanceController {
  constructor(private readonly provenance: ReleaseProvenanceService) {}

  @ApiOperation({
    summary: "Signed release provenance metadata",
    description:
      "Returns the immutable, cryptographically signed release provenance " +
      "envelope containing verified source revision, build workflow, artifact " +
      "digest, signer, SBOM digest, and deployment environment evidence. " +
      "Never exposes build or deployment secrets.",
  })
  @ApiResponse({
    status: HttpStatus.OK,
    description: "Signed release provenance envelope.",
    type: ReleaseProvenanceEnvelopeDto,
  })
  @ApiResponse({
    status: HttpStatus.NOT_MODIFIED,
    description: "Client already holds the current release provenance ETag.",
  })
  @ApiResponse({
    status: HttpStatus.SERVICE_UNAVAILABLE,
    description: "Release provenance metadata is absent or invalid.",
    type: ApiErrorDto,
  })
  @Get()
  @PublicRoute()
  getProvenance(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
  ): ReleaseProvenanceEnvelopeDto | undefined {
    const state = this.provenance.state();

    if (state.status !== "valid") {
      throw new ServiceUnavailableException(
        "Release provenance metadata is unavailable",
      );
    }

    const etag = `"${state.envelope.integrity.digest}"`;
    response.setHeader("ETag", etag);
    response.setHeader("Cache-Control", RELEASE_PROVENANCE_CACHE_CONTROL);

    if (ifNoneMatchSatisfied(request.headers["if-none-match"], etag)) {
      response.status(HttpStatus.NOT_MODIFIED);
      return undefined;
    }

    return state.envelope;
  }

  @ApiBearerAuth()
  @ApiOperation({
    summary: "Release provenance operational status (authorized)",
    description:
      "Returns operational status and stable validation reason codes for " +
      "release provenance metadata. Requires ORG_ADMIN scope.",
  })
  @ApiResponse({
    status: HttpStatus.OK,
    description: "Release provenance operational status.",
    type: ReleaseProvenanceStatusDto,
  })
  @ApiResponse({
    status: HttpStatus.UNAUTHORIZED,
    description: "Missing or invalid API key.",
    type: ApiErrorDto,
  })
  @ApiResponse({
    status: HttpStatus.FORBIDDEN,
    description: "API key lacks ORG_ADMIN scope.",
    type: ApiErrorDto,
  })
  @Get("status")
  @AuthenticatedRoute({ roles: ["ORG_ADMIN"] })
  @HttpCode(HttpStatus.OK)
  @UseGuards(ApiKeyGuard, ScopesGuard)
  @RequireScopes(ApiKeyScope.ORG_ADMIN)
  getProvenanceStatus(): ReleaseProvenanceStatusDto {
    return this.provenance.operationalStatus();
  }

  @ApiBearerAuth()
  @ApiOperation({
    summary: "Verify a signed release provenance envelope (authorized)",
    description:
      "Cryptographically verifies a release provenance envelope against the " +
      "configured verification key and checks for tampering, staleness, and " +
      "per-release immutability conflicts. Requires ORG_ADMIN scope.",
  })
  @ApiResponse({
    status: HttpStatus.OK,
    description: "Verification outcome.",
    type: VerifyReleaseProvenanceResponseDto,
  })
  @ApiResponse({
    status: HttpStatus.BAD_REQUEST,
    description: "Malformed provenance envelope payload.",
    type: ApiErrorDto,
  })
  @ApiResponse({
    status: HttpStatus.UNAUTHORIZED,
    description: "Missing or invalid API key.",
    type: ApiErrorDto,
  })
  @ApiResponse({
    status: HttpStatus.FORBIDDEN,
    description: "API key lacks ORG_ADMIN scope.",
    type: ApiErrorDto,
  })
  @Post("verify")
  @AuthenticatedRoute({ roles: ["ORG_ADMIN"] })
  @HttpCode(HttpStatus.OK)
  @UseGuards(ApiKeyGuard, ScopesGuard)
  @RequireScopes(ApiKeyScope.ORG_ADMIN)
  verifyProvenance(
    @Body() body: unknown,
  ): VerifyReleaseProvenanceResponseDto {
    if (
      !body ||
      typeof body !== "object" ||
      !("provenance" in body) ||
      !("integrity" in body) ||
      typeof (body as Record<string, unknown>).provenance !== "object" ||
      typeof (body as Record<string, unknown>).integrity !== "object"
    ) {
      throw new BadRequestException(
        "Request body must contain provenance and integrity objects",
      );
    }

    return this.provenance.verifyEnvelope(body as ReleaseProvenanceEnvelope);
  }
}
