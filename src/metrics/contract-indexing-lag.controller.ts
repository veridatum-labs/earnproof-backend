/**
 * ContractIndexingLagController
 *
 * Exposes versioned contract event indexing lag SLO snapshots for operators.
 *
 * Authorization:
 *  - GET /metrics/contracts/indexing-lag -> ADMIN role (session auth, same as
 *    the other operational metrics endpoints).
 *
 * Tenant safety & cardinality bounds:
 *  - Returns only aggregate lag/gap/backfill progress, freshness objectives,
 *    and affected capability names. No secrets, wallet material, private proof
 *    data, or raw provider payloads are ever returned.
 *  - Returned stream list is capped at MAX_RETURNED_INDEXING_STREAMS.
 */

import {
  BadRequestException,
  Controller,
  Get,
  HttpCode,
  HttpStatus,
  Query,
  UseGuards,
} from "@nestjs/common";
import {
  ApiBearerAuth,
  ApiOperation,
  ApiResponse,
  ApiTags,
} from "@nestjs/swagger";
import { AuthenticatedRoute } from "../common/decorators/authorization-policy.decorator";
import { RequiredRole } from "../common/decorators/required-role.decorator";
import { ApiErrorDto } from "../common/dto/api-error.dto";
import { AuthGuard } from "../common/guards/auth.guard";
import { RoleGuard } from "../common/guards/role.guard";
import { ContractIndexingLagSloSnapshot } from "../contracts/indexing-lag-slo.types";
import { ContractEventIndexingLagService } from "./contract-event-indexing-lag.service";
import { QueryContractIndexingLagDto } from "./dto/contract-indexing-lag.dto";

@ApiTags("metrics")
@ApiBearerAuth()
@AuthenticatedRoute({ roles: ["ADMIN"] })
@UseGuards(AuthGuard, RoleGuard)
@RequiredRole("ADMIN")
@ApiResponse({ status: HttpStatus.UNAUTHORIZED, type: ApiErrorDto })
@ApiResponse({
  status: HttpStatus.FORBIDDEN,
  description: "Admin role required.",
  type: ApiErrorDto,
})
@Controller("metrics/contracts/indexing-lag")
export class ContractIndexingLagController {
  constructor(
    private readonly indexingLag: ContractEventIndexingLagService,
  ) {}

  @ApiOperation({
    summary: "Measure contract event indexing lag SLOs (admin only)",
    description:
      "Returns a versioned, fresh SLO snapshot tracking live ledger, " +
      "projected ledger, oldest gap, backfill progress, freshness objective, " +
      "and affected capabilities. Cached success never hides lag.",
  })
  @ApiResponse({
    status: HttpStatus.OK,
    description: "Current contract event indexing lag SLO snapshot.",
  })
  @ApiResponse({
    status: HttpStatus.BAD_REQUEST,
    description: "Invalid streamKey query parameter.",
    type: ApiErrorDto,
  })
  @HttpCode(HttpStatus.OK)
  @Get()
  async getIndexingLag(
    @Query() query: QueryContractIndexingLagDto,
  ): Promise<ContractIndexingLagSloSnapshot> {
    try {
      return await this.indexingLag.measure({
        streamKey: query.streamKey,
      });
    } catch (error) {
      if (error instanceof RangeError) {
        throw new BadRequestException(error.message);
      }
      throw error;
    }
  }
}
