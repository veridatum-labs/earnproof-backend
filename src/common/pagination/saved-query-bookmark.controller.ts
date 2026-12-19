import {
  Body,
  Controller,
  Delete,
  HttpCode,
  HttpStatus,
  Param,
  Post,
  UseGuards,
} from "@nestjs/common";
import {
  ApiBearerAuth,
  ApiOperation,
  ApiParam,
  ApiResponse,
  ApiTags,
} from "@nestjs/swagger";
import { AuthenticatedUser } from "../../auth/auth.types";
import { AuthenticatedRoute } from "../decorators/authorization-policy.decorator";
import { CurrentUser } from "../decorators/current-user.decorator";
import { ApiErrorDto } from "../dto/api-error.dto";
import { AuthGuard } from "../guards/auth.guard";
import {
  IssueSavedQueryBookmarkDto,
  ResumeSavedQueryBookmarkDto,
  RevokeSavedQueryBookmarkResponseDto,
  SavedQueryBookmarkIssuedResponseDto,
  SavedQueryBookmarkResumedResponseDto,
} from "./dto/saved-query-bookmark.dto";
import { SavedQueryBookmarkService } from "./saved-query-bookmark.service";

@ApiTags("saved-query-bookmarks")
@ApiBearerAuth()
@Controller("bookmarks/queries")
@UseGuards(AuthGuard)
export class SavedQueryBookmarkController {
  constructor(
    private readonly bookmarkService: SavedQueryBookmarkService,
  ) {}

  @Post()
  @HttpCode(HttpStatus.CREATED)
  @AuthenticatedRoute({ ownership: "user" })
  @ApiOperation({
    summary: "Issue an expiring, integrity-protected saved-query bookmark",
    description:
      "Creates a user- and tenant-bound resumable bookmark over normalized filter, sort, cursor, tenant, network, and resourceVersion. Never embeds query result data.",
  })
  @ApiResponse({
    status: HttpStatus.CREATED,
    description: "Integrity-protected saved-query bookmark issued.",
    type: SavedQueryBookmarkIssuedResponseDto,
  })
  @ApiResponse({
    status: HttpStatus.BAD_REQUEST,
    description: "Invalid contractVersion, bounds violation, or forbidden result data.",
    type: ApiErrorDto,
  })
  @ApiResponse({
    status: HttpStatus.UNAUTHORIZED,
    description: "Bearer token is missing, malformed, invalid, or expired.",
    type: ApiErrorDto,
  })
  @ApiResponse({
    status: HttpStatus.FORBIDDEN,
    description: "Requested tenantId does not match the authenticated session.",
    type: ApiErrorDto,
  })
  @ApiResponse({
    status: HttpStatus.TOO_MANY_REQUESTS,
    description: "Per-user active bookmark limit reached.",
    type: ApiErrorDto,
  })
  issue(
    @CurrentUser() user: AuthenticatedUser,
    @Body() dto: IssueSavedQueryBookmarkDto,
  ): SavedQueryBookmarkIssuedResponseDto {
    return this.bookmarkService.issueBookmark(user, dto);
  }

  @Post("resume")
  @HttpCode(HttpStatus.OK)
  @AuthenticatedRoute({ ownership: "user" })
  @ApiOperation({
    summary: "Validate and resume a saved-query bookmark",
    description:
      "Verifies HMAC integrity, expiration, user/tenant isolation, network/resource/resourceVersion freshness, revocation, and one-time replay protection, returning normalized query parameters without result data.",
  })
  @ApiResponse({
    status: HttpStatus.OK,
    description: "Saved-query bookmark validated and resumed.",
    type: SavedQueryBookmarkResumedResponseDto,
  })
  @ApiResponse({
    status: HttpStatus.BAD_REQUEST,
    description: "Malformed token, unsupported contractVersion, or invalid signature.",
    type: ApiErrorDto,
  })
  @ApiResponse({
    status: HttpStatus.UNAUTHORIZED,
    description: "Bearer token is missing, malformed, invalid, or expired.",
    type: ApiErrorDto,
  })
  @ApiResponse({
    status: HttpStatus.FORBIDDEN,
    description: "Bookmark belongs to another user or tenant.",
    type: ApiErrorDto,
  })
  @ApiResponse({
    status: HttpStatus.CONFLICT,
    description:
      "Stale resourceVersion, network/resource mismatch, revoked bookmark, replay detected, or concurrent modification.",
    type: ApiErrorDto,
  })
  @ApiResponse({
    status: HttpStatus.GONE,
    description: "Saved-query bookmark has expired.",
    type: ApiErrorDto,
  })
  resume(
    @CurrentUser() user: AuthenticatedUser,
    @Body() dto: ResumeSavedQueryBookmarkDto,
  ): Promise<SavedQueryBookmarkResumedResponseDto> {
    return this.bookmarkService.resumeBookmark(user, dto);
  }

  @Delete(":bookmarkId")
  @HttpCode(HttpStatus.OK)
  @AuthenticatedRoute({ ownership: "user" })
  @ApiParam({ name: "bookmarkId", description: "Bookmark ID to revoke." })
  @ApiOperation({
    summary: "Revoke an owned saved-query bookmark",
    description:
      "Revokes a bookmark owned by the authenticated user in the current tenant. Unknown and non-owned IDs return 404.",
  })
  @ApiResponse({
    status: HttpStatus.OK,
    description: "Saved-query bookmark revoked.",
    type: RevokeSavedQueryBookmarkResponseDto,
  })
  @ApiResponse({
    status: HttpStatus.UNAUTHORIZED,
    description: "Bearer token is missing, malformed, invalid, or expired.",
    type: ApiErrorDto,
  })
  @ApiResponse({
    status: HttpStatus.NOT_FOUND,
    description: "Bookmark not found or not accessible to this user.",
    type: ApiErrorDto,
  })
  revoke(
    @CurrentUser() user: AuthenticatedUser,
    @Param("bookmarkId") bookmarkId: string,
  ): RevokeSavedQueryBookmarkResponseDto {
    return this.bookmarkService.revokeBookmark(user, bookmarkId);
  }
}
