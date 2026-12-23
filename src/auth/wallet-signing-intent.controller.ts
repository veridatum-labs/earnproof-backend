import {
  Body,
  Controller,
  Headers,
  HttpCode,
  HttpStatus,
  Param,
  Post,
  UseGuards,
} from "@nestjs/common";
import {
  ApiBearerAuth,
  ApiOperation,
  ApiResponse,
  ApiTags,
} from "@nestjs/swagger";
import { CurrentUser } from "../common/decorators/current-user.decorator";
import { ApiErrorDto } from "../common/dto/api-error.dto";
import { AuthGuard } from "../common/guards/auth.guard";
import { SESSION_AUTH_SCHEME } from "../common/swagger/security-schemes";
import { type AuthenticatedSession } from "./auth.types";
import {
  IssueWalletSigningIntentDto,
  ValidateWalletSigningIntentDto,
  WalletSigningIntentResponseDto,
  WalletSigningIntentValidationResponseDto,
} from "./dto/wallet-signing-intent.dto";
import { WalletSigningIntentService } from "./wallet-signing-intent.service";

@ApiTags("auth")
@ApiBearerAuth(SESSION_AUTH_SCHEME)
@ApiResponse({
  status: HttpStatus.UNAUTHORIZED,
  description:
    "Session missing or invalid; or signing intent is expired, revoked, missing, or carries an invalid signature.",
  type: ApiErrorDto,
})
@UseGuards(AuthGuard)
@Controller("v1/auth/wallet-signing-intents")
export class WalletSigningIntentController {
  constructor(
    private readonly signingIntentService: WalletSigningIntentService,
  ) {}

  @ApiOperation({
    summary: "Issue a versioned, origin-bound wallet signing intent",
    description:
      "Binds a single-use signing intent to the authenticated session, tenant, " +
      "normalized Origin, API route, Stellar network, Soroban contract, operation, " +
      "canonical payload digest, nonce, and bounded expiry.",
  })
  @ApiResponse({
    status: HttpStatus.CREATED,
    type: WalletSigningIntentResponseDto,
  })
  @ApiResponse({
    status: HttpStatus.BAD_REQUEST,
    description: "Invalid origin, route, network, contract, operation, payload, or TTL.",
    type: ApiErrorDto,
  })
  @Post()
  issue(
    @CurrentUser() session: AuthenticatedSession,
    @Body() body: IssueWalletSigningIntentDto,
    @Headers("origin") origin?: string,
  ): WalletSigningIntentResponseDto {
    return this.signingIntentService.issueIntent(session, body, origin);
  }

  @ApiOperation({
    summary: "Validate and atomically consume a signed wallet intent",
    description:
      "Verifies origin, session, tenant, route, network, contract, operation, " +
      "payload digest, nonce, binding digest, expiry, and Ed25519 wallet signature. " +
      "Consumes the intent atomically to prevent replay.",
  })
  @ApiResponse({
    status: HttpStatus.OK,
    type: WalletSigningIntentValidationResponseDto,
  })
  @ApiResponse({
    status: HttpStatus.FORBIDDEN,
    description:
      "Signing intent does not match the caller's session, tenant, origin, route, network, contract, operation, or payload.",
    type: ApiErrorDto,
  })
  @ApiResponse({
    status: HttpStatus.CONFLICT,
    description: "Signing intent was already consumed (replay attempt).",
    type: ApiErrorDto,
  })
  @HttpCode(HttpStatus.OK)
  @Post(":intentId/validate")
  validate(
    @CurrentUser() session: AuthenticatedSession,
    @Param("intentId") intentId: string,
    @Body() body: ValidateWalletSigningIntentDto,
    @Headers("origin") origin?: string,
  ): WalletSigningIntentValidationResponseDto {
    return this.signingIntentService.validateAndConsumeIntent(
      session,
      { ...body, intentId },
      origin,
    );
  }
}
