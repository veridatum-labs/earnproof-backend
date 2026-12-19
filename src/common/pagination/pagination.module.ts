import { forwardRef, Module } from "@nestjs/common";
import { AuthModule } from "../../auth/auth.module";
import { SignedCursorService } from "./signed-cursor.service";
import { SignedCursorKeyringService } from "./signed-cursor-keyring.service";
import { SavedQueryBookmarkController } from "./saved-query-bookmark.controller";
import { SavedQueryBookmarkService } from "./saved-query-bookmark.service";

/**
 * Pagination module providing signed cursor token and saved-query bookmark services.
 *
 * Exports:
 * - SignedCursorService: Core service for signing and validating cursor tokens
 * - SignedCursorKeyringService: Key rotation and versioning support
 * - SavedQueryBookmarkService: Resumable, integrity-protected saved-query bookmarks
 *
 * Configuration (optional, defaults provided):
 * - CURSOR_SIGNING_SECRET: Legacy signing secret (version 0)
 * - CURSOR_SIGNING_SECRET_V{n}: Versioned signing secrets
 * - CURSOR_SIGNING_KEY_VERSION: Active signing key version (default: 0)
 * - CURSOR_SIGNING_SECRET_V{n}_VERIFY_UNTIL: Expiry deadline for verify-only keys (ISO-8601)
 */
@Module({
  imports: [forwardRef(() => AuthModule)],
  controllers: [SavedQueryBookmarkController],
  providers: [
    SignedCursorKeyringService,
    SignedCursorService,
    SavedQueryBookmarkService,
  ],
  exports: [
    SignedCursorService,
    SignedCursorKeyringService,
    SavedQueryBookmarkService,
  ],
})
export class PaginationModule {}
