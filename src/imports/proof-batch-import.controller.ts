import {
  Body,
  Controller,
  HttpCode,
  HttpStatus,
  Post,
  UseGuards,
} from "@nestjs/common";
import {
  ApiBearerAuth,
  ApiOperation,
  ApiResponse,
  ApiTags,
} from "@nestjs/swagger";
import { AuthenticatedUser } from "../auth/auth.types";
import { AuthenticatedRoute } from "../common/decorators/authorization-policy.decorator";
import { CurrentUser } from "../common/decorators/current-user.decorator";
import { ApiErrorDto } from "../common/dto/api-error.dto";
import { AuthGuard } from "../common/guards/auth.guard";
import {
  ProofBatchDryRunResponseDto,
  ProofBatchExecuteResponseDto,
  ProofBatchImportDryRunRequestDto,
  ProofBatchImportExecuteRequestDto,
} from "./dto/proof-batch-import.dto";
import { ProofBatchImportService } from "./proof-batch-import.service";

@ApiTags("proof-batch-imports")
@ApiBearerAuth()
@Controller("imports/proof-batches")
@UseGuards(AuthGuard)
export class ProofBatchImportController {
  constructor(
    private readonly proofBatchImportService: ProofBatchImportService,
  ) {}

  @Post("dry-run")
  @HttpCode(HttpStatus.OK)
  @AuthenticatedRoute({ ownership: "organization" })
  @ApiOperation({
    summary: "Validate a proof batch import in dry-run mode without mutation",
    description:
      "Performs bounded parsing, schema, duplicate, authorization, amount, policy, and quota validation with stable row references. Performs zero database mutations and never logs raw private rows.",
  })
  @ApiResponse({
    status: HttpStatus.OK,
    description:
      "Deterministic dry-run validation report with stable row references, findings, and canonical batchHash.",
    type: ProofBatchDryRunResponseDto,
  })
  @ApiResponse({
    status: HttpStatus.BAD_REQUEST,
    description: "Unsupported contractVersion or malformed request envelope.",
    type: ApiErrorDto,
  })
  @ApiResponse({
    status: HttpStatus.UNAUTHORIZED,
    description: "Bearer token is missing, malformed, invalid, or expired.",
    type: ApiErrorDto,
  })
  dryRun(
    @CurrentUser() user: AuthenticatedUser,
    @Body() dto: ProofBatchImportDryRunRequestDto,
  ): Promise<ProofBatchDryRunResponseDto> {
    return this.proofBatchImportService.dryRun(user, dto);
  }

  @Post("execute")
  @HttpCode(HttpStatus.OK)
  @AuthenticatedRoute({ ownership: "organization" })
  @ApiOperation({
    summary: "Execute a validated proof batch import atomically",
    description:
      "Re-validates the submitted batch against the pinned reviewedBatchHash, enforces stale-state, replay, and concurrency protections, and commits atomically only when every row is valid. Invalid batches never partially execute.",
  })
  @ApiResponse({
    status: HttpStatus.OK,
    description: "Validated proof batch committed atomically.",
    type: ProofBatchExecuteResponseDto,
  })
  @ApiResponse({
    status: HttpStatus.BAD_REQUEST,
    description: "Unsupported contractVersion or malformed request envelope.",
    type: ApiErrorDto,
  })
  @ApiResponse({
    status: HttpStatus.UNAUTHORIZED,
    description: "Bearer token is missing, malformed, invalid, or expired.",
    type: ApiErrorDto,
  })
  @ApiResponse({
    status: HttpStatus.CONFLICT,
    description:
      "Stale state, expired plan, batch hash mismatch, replay attempt, or concurrent execution conflict.",
    type: ApiErrorDto,
  })
  @ApiResponse({
    status: HttpStatus.UNPROCESSABLE_ENTITY,
    description:
      "Batch failed live validation and was rejected without partial execution.",
    type: ApiErrorDto,
  })
  execute(
    @CurrentUser() user: AuthenticatedUser,
    @Body() dto: ProofBatchImportExecuteRequestDto,
  ): Promise<ProofBatchExecuteResponseDto> {
    return this.proofBatchImportService.executeBatch(user, dto);
  }
}
