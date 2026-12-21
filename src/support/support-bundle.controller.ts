import {
  Body,
  Controller,
  Get,
  HttpCode,
  HttpStatus,
  Post,
  UseGuards,
} from "@nestjs/common";
import { ApiBearerAuth, ApiOperation, ApiResponse, ApiTags } from "@nestjs/swagger";
import { AuthenticatedUser } from "../auth/auth.types";
import { AuthenticatedRoute } from "../common/decorators/authorization-policy.decorator";
import { CurrentUser } from "../common/decorators/current-user.decorator";
import { RequiredRole } from "../common/decorators/required-role.decorator";
import { ApiErrorDto } from "../common/dto/api-error.dto";
import { AuthGuard } from "../common/guards/auth.guard";
import { RoleGuard } from "../common/guards/role.guard";
import {
  GenerateSupportBundleDto,
  SupportBundleSchemaMetadataDto,
} from "./dto/support-bundle.dto";
import { SupportBundleDocument } from "./support-bundle.schema";
import { SupportBundleService } from "./support-bundle.service";

/**
 * Versioned privacy-safe support bundle endpoints (#486).
 */
@ApiBearerAuth()
@ApiTags("Support Bundles")
@AuthenticatedRoute({ roles: ["ADMIN", "SUPPORT"] })
@UseGuards(AuthGuard, RoleGuard)
@ApiResponse({ status: HttpStatus.UNAUTHORIZED, type: ApiErrorDto })
@ApiResponse({
  status: HttpStatus.FORBIDDEN,
  description: "ADMIN or SUPPORT role with valid tenant scope required.",
  type: ApiErrorDto,
})
@Controller("api/v1/support/bundles")
export class SupportBundleController {
  constructor(private readonly supportBundleService: SupportBundleService) {}

  @ApiOperation({
    summary: "Get versioned support bundle schema metadata and operational bounds",
  })
  @ApiResponse({ status: HttpStatus.OK, type: SupportBundleSchemaMetadataDto })
  @RequiredRole("ADMIN", "SUPPORT")
  @Get("schema")
  getSchemaMetadata(): SupportBundleSchemaMetadataDto {
    return this.supportBundleService.getSchemaMetadata();
  }

  @ApiOperation({
    summary: "Generate a privacy-safe, bounded support bundle",
    description:
      "Assembles bounded diagnostics from versions, feature state, request identifiers, " +
      "and redacted failures using schema earnproof.support-bundle.v1. Excludes tokens, " +
      "secrets, wallet data, claim values, full URLs, and arbitrary environment variables.",
  })
  @ApiResponse({ status: HttpStatus.OK })
  @ApiResponse({
    status: HttpStatus.BAD_REQUEST,
    description: "Invalid bounds, invalid time window, or minimal bundle exceeds maxBytes.",
    type: ApiErrorDto,
  })
  @ApiResponse({
    status: HttpStatus.CONFLICT,
    description: "Stale diagnostics revision or idempotency key parameter conflict.",
    type: ApiErrorDto,
  })
  @ApiResponse({
    status: HttpStatus.SERVICE_UNAVAILABLE,
    description: "Per-tenant concurrency limit reached.",
    type: ApiErrorDto,
  })
  @RequiredRole("ADMIN", "SUPPORT")
  @HttpCode(HttpStatus.OK)
  @Post()
  generateBundle(
    @CurrentUser() user: AuthenticatedUser,
    @Body() dto: GenerateSupportBundleDto,
  ): Promise<SupportBundleDocument> {
    return this.supportBundleService.generateBundle(user, dto);
  }
}
