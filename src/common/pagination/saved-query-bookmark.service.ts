import {
  BadRequestException,
  ConflictException,
  ForbiddenException,
  GoneException,
  HttpException,
  HttpStatus,
  Injectable,
  NotFoundException,
  Optional,
} from "@nestjs/common";
import { randomUUID } from "crypto";
import { AuthenticatedUser } from "../../auth/auth.types";
import {
  computeBookmarkMac,
  computeQueryStateDigest,
  findForbiddenBookmarkKey,
  SAVED_QUERY_BOOKMARK_CONTRACT_VERSION,
  SUPPORTED_BOOKMARK_CONTRACT_VERSIONS,
  verifyBookmarkMac,
  type SavedQueryBookmarkContractVersion,
} from "../crypto/bookmark-integrity";
import { ApiErrorCode } from "../dto/api-error.dto";
import { findPayloadShapeViolation } from "../limits/payload-shape";
import { StructuredLogger } from "../logger";
import { SignedCursorKeyringService } from "./signed-cursor-keyring.service";
import {
  IssueSavedQueryBookmarkDto,
  ResumeSavedQueryBookmarkDto,
  RevokeSavedQueryBookmarkResponseDto,
  SavedQueryBookmarkIssuedResponseDto,
  SavedQueryBookmarkResumedResponseDto,
} from "./dto/saved-query-bookmark.dto";
import {
  SAVED_QUERY_BOOKMARK_LIMITS,
  type NormalizedBookmarkSort,
  type SavedQueryBookmarkEnvelope,
  type SavedQueryBookmarkRecord,
} from "./saved-query-bookmark.types";

@Injectable()
export class SavedQueryBookmarkService {
  private readonly logger = new StructuredLogger(SavedQueryBookmarkService.name);

  /** Bounded in-memory metadata registry (stores zero result data). */
  private readonly bookmarks = new Map<string, SavedQueryBookmarkRecord>();
  /** Concurrency guard for single-use consumption and revocation transitions. */
  private readonly inFlightTransitions = new Set<string>();

  constructor(
    @Optional()
    private readonly keyring?: SignedCursorKeyringService,
  ) {}

  /**
   * Issues an expiring, integrity-protected, user- and tenant-bound saved-query
   * bookmark containing normalized query state and zero result data.
   */
  issueBookmark(
    user: AuthenticatedUser,
    dto: IssueSavedQueryBookmarkDto,
    now = new Date(),
  ): SavedQueryBookmarkIssuedResponseDto {
    const contractVersion = this.assertSupportedVersion(dto.contractVersion);

    // 1. TTL exact-boundary validation
    const ttlSeconds =
      dto.ttlSeconds ?? SAVED_QUERY_BOOKMARK_LIMITS.defaultTtlSeconds;
    if (
      !Number.isInteger(ttlSeconds) ||
      ttlSeconds < SAVED_QUERY_BOOKMARK_LIMITS.minTtlSeconds ||
      ttlSeconds > SAVED_QUERY_BOOKMARK_LIMITS.maxTtlSeconds
    ) {
      throw new BadRequestException({
        code: ApiErrorCode.INVALID_INPUT,
        reason: "BOOKMARK_TTL_OUT_OF_BOUNDS",
        message: `ttlSeconds must be an integer between ${SAVED_QUERY_BOOKMARK_LIMITS.minTtlSeconds} and ${SAVED_QUERY_BOOKMARK_LIMITS.maxTtlSeconds}.`,
      });
    }

    // 2. Tenant isolation check (cannot issue a bookmark for another tenant)
    const resolvedTenantId = this.resolveAndAuthorizeTenant(user, dto.tenantId);

    // 3. Per-user active bookmark quota (exact boundary)
    this.pruneExpiredRecords(now.getTime());
    const activeForUser = this.countActiveBookmarksForUser(
      user.id,
      now.getTime(),
    );
    if (activeForUser >= SAVED_QUERY_BOOKMARK_LIMITS.maxActiveBookmarksPerUser) {
      throw new HttpException(
        {
          code: ApiErrorCode.QUOTA_EXCEEDED,
          reason: "BOOKMARK_QUOTA_EXCEEDED",
          message: `Active saved-query bookmark limit of ${SAVED_QUERY_BOOKMARK_LIMITS.maxActiveBookmarksPerUser} reached.`,
        },
        HttpStatus.TOO_MANY_REQUESTS,
      );
    }

    // 4. Normalize filter, sort, cursor, resource, network, resourceVersion
    const normalizedFilter = this.normalizeFilter(dto.filter);
    const normalizedSort = this.normalizeSort(dto.sort);
    const cursor = this.normalizeCursor(dto.cursor);
    const resource = dto.resource.trim().toLowerCase();
    const resourceVersion = dto.resourceVersion.trim();
    const network = dto.network.trim().toLowerCase();
    const oneTimeUse = Boolean(dto.oneTimeUse);
    const label = dto.label?.trim() || undefined;

    const queryDigest = computeQueryStateDigest({
      resource,
      resourceVersion,
      network,
      tenantId: resolvedTenantId,
      filter: normalizedFilter,
      sort: normalizedSort,
      cursor,
    });

    const bookmarkId = `sqb_${randomUUID().replace(/-/g, "").slice(0, 16)}`;
    const issuedAtMs = now.getTime();
    const expiresAtMs = issuedAtMs + ttlSeconds * 1000;

    const { keyVersion, secret } = this.resolveActiveSigningKey();

    const unsignedPayload: Omit<SavedQueryBookmarkEnvelope, "signature"> = {
      contractVersion,
      bookmarkId,
      keyVersion,
      userId: user.id,
      tenantId: resolvedTenantId,
      network,
      resource,
      resourceVersion,
      queryDigest,
      filter: normalizedFilter,
      sort: normalizedSort,
      cursor,
      oneTimeUse,
      issuedAtMs,
      expiresAtMs,
    };

    const signature = computeBookmarkMac(
      secret,
      unsignedPayload as unknown as Record<string, unknown>,
    );

    const envelope: SavedQueryBookmarkEnvelope = {
      ...unsignedPayload,
      signature,
    };

    const token = Buffer.from(JSON.stringify(envelope), "utf8").toString(
      "base64url",
    );

    this.bookmarks.set(bookmarkId, {
      bookmarkId,
      contractVersion,
      keyVersion,
      userId: user.id,
      tenantId: resolvedTenantId,
      network,
      resource,
      resourceVersion,
      queryDigest,
      oneTimeUse,
      ...(label ? { label } : {}),
      issuedAtMs,
      expiresAtMs,
      consumedAtMs: null,
      revokedAtMs: null,
    });

    this.logger.log("Saved-query bookmark issued", {
      workflow: "saved_query_bookmark_issue",
      outcome: "issued",
      bookmarkId,
      userId: user.id,
      tenantId: resolvedTenantId,
      resource,
      resourceVersion,
      network,
      keyVersion,
      oneTimeUse,
      queryDigestPrefix: queryDigest.slice(0, 16),
      expiresAt: new Date(expiresAtMs).toISOString(),
    });

    return {
      contractVersion,
      bookmarkId,
      token,
      keyVersion,
      queryDigest,
      userId: user.id,
      tenantId: resolvedTenantId,
      network,
      resource,
      resourceVersion,
      normalizedFilter,
      normalizedSort: [...normalizedSort],
      cursor,
      oneTimeUse,
      ...(label ? { label } : {}),
      expiresAt: new Date(expiresAtMs).toISOString(),
      createdAt: new Date(issuedAtMs).toISOString(),
    };
  }

  /**
   * Validates and resumes a saved-query bookmark token.
   *
   * Enforces integrity (constant-time HMAC), expiration, user/tenant isolation,
   * network/resource/resourceVersion stale-state checks, revocation, one-time
   * replay protection, and concurrent state transition locking.
   */
  async resumeBookmark(
    user: AuthenticatedUser,
    dto: ResumeSavedQueryBookmarkDto,
    now = new Date(),
  ): Promise<SavedQueryBookmarkResumedResponseDto> {
    const requestedVersion = this.assertSupportedVersion(dto.contractVersion);

    // 1. Decode and structurally validate token
    const envelope = this.decodeEnvelope(dto.token);
    if (envelope.contractVersion !== requestedVersion) {
      throw new BadRequestException({
        code: ApiErrorCode.INVALID_INPUT,
        reason: "BOOKMARK_UNSUPPORTED_VERSION",
        message: `Bookmark contractVersion "${envelope.contractVersion}" does not match expected "${requestedVersion}".`,
      });
    }

    // Ensure decoded filter never smuggles result data
    const forbidden = findForbiddenBookmarkKey(envelope.filter);
    if (forbidden) {
      throw new BadRequestException({
        code: ApiErrorCode.INVALID_INPUT,
        reason:
          forbidden.reason === "result_data"
            ? "BOOKMARK_RESULT_DATA_FORBIDDEN"
            : "BOOKMARK_DISALLOWED_KEY",
        message: "Bookmark token contains forbidden data keys.",
      });
    }

    // 2. Verify cryptographic integrity BEFORE trusting any claims
    const { signature, ...unsignedPayload } = envelope;
    if (!this.verifyEnvelopeSignature(unsignedPayload, signature, envelope.keyVersion)) {
      throw new BadRequestException({
        code: ApiErrorCode.INVALID_INPUT,
        reason: "BOOKMARK_INVALID_SIGNATURE",
        message: "Bookmark integrity verification failed.",
      });
    }

    // 3. Concurrency guard on bookmark state transition
    if (this.inFlightTransitions.has(envelope.bookmarkId)) {
      throw new ConflictException({
        code: ApiErrorCode.CONFLICT,
        reason: "BOOKMARK_CONCURRENT_MODIFICATION",
        message: "Bookmark is currently being modified or consumed concurrently.",
      });
    }

    this.inFlightTransitions.add(envelope.bookmarkId);

    try {
      const nowMs = now.getTime();

      // 4. Expiration check (strictly expired when nowMs > expiresAtMs; exact boundary allowed)
      if (nowMs > envelope.expiresAtMs) {
        throw new GoneException({
          code: ApiErrorCode.CONFLICT,
          reason: "BOOKMARK_EXPIRED",
          message: "Saved-query bookmark has expired.",
        });
      }

      // 5. User & tenant binding (cannot cross users or tenants)
      if (envelope.userId !== user.id) {
        throw new ForbiddenException({
          code: ApiErrorCode.FORBIDDEN,
          reason: "BOOKMARK_USER_MISMATCH",
          message: "Saved-query bookmark is bound to a different user.",
        });
      }

      const expectedTenantId =
        dto.expectedTenantId?.trim() || user.organizationId || null;
      if (envelope.tenantId !== expectedTenantId) {
        throw new ForbiddenException({
          code: ApiErrorCode.FORBIDDEN,
          reason: "BOOKMARK_TENANT_MISMATCH",
          message: "Saved-query bookmark is bound to a different tenant.",
        });
      }

      // 6. Network, resource, and resourceVersion stale-state checks
      if (envelope.network !== dto.expectedNetwork.trim().toLowerCase()) {
        throw new ConflictException({
          code: ApiErrorCode.CONFLICT,
          reason: "BOOKMARK_NETWORK_MISMATCH",
          message: "Saved-query bookmark belongs to a different network.",
        });
      }

      if (envelope.resource !== dto.expectedResource.trim().toLowerCase()) {
        throw new ConflictException({
          code: ApiErrorCode.CONFLICT,
          reason: "BOOKMARK_RESOURCE_MISMATCH",
          message: "Saved-query bookmark belongs to a different resource.",
        });
      }

      if (envelope.resourceVersion !== dto.expectedResourceVersion.trim()) {
        throw new ConflictException({
          code: ApiErrorCode.CONFLICT,
          reason: "BOOKMARK_RESOURCE_VERSION_STALE",
          message: `Saved-query bookmark targets stale resourceVersion "${envelope.resourceVersion}" (current "${dto.expectedResourceVersion.trim()}").`,
        });
      }

      // 7. Server-side revocation & one-time replay check
      const record = this.bookmarks.get(envelope.bookmarkId);
      if (record) {
        if (record.revokedAtMs !== null) {
          throw new ConflictException({
            code: ApiErrorCode.CONFLICT,
            reason: "BOOKMARK_REVOKED",
            message: "Saved-query bookmark has been revoked.",
          });
        }
        if (record.oneTimeUse && record.consumedAtMs !== null) {
          throw new ConflictException({
            code: ApiErrorCode.CONFLICT,
            reason: "BOOKMARK_REPLAY_DETECTED",
            message: "One-time saved-query bookmark has already been resumed.",
          });
        }
      }

      // Allow async boundary hooks/tests to observe concurrent execution lock
      await Promise.resolve();

      let consumedAtIso: string | null = null;
      if (envelope.oneTimeUse) {
        if (!record) {
          throw new ConflictException({
            code: ApiErrorCode.CONFLICT,
            reason: "BOOKMARK_NOT_FOUND",
            message: "One-time saved-query bookmark state is unavailable.",
          });
        }
        record.consumedAtMs = nowMs;
        consumedAtIso = new Date(nowMs).toISOString();
      }

      this.logger.log("Saved-query bookmark resumed", {
        workflow: "saved_query_bookmark_resume",
        outcome: "resumed",
        bookmarkId: envelope.bookmarkId,
        userId: user.id,
        tenantId: envelope.tenantId,
        resource: envelope.resource,
        resourceVersion: envelope.resourceVersion,
        oneTimeUse: envelope.oneTimeUse,
        queryDigestPrefix: envelope.queryDigest.slice(0, 16),
      });

      return {
        contractVersion: envelope.contractVersion,
        bookmarkId: envelope.bookmarkId,
        resumed: true,
        queryDigest: envelope.queryDigest,
        userId: envelope.userId,
        tenantId: envelope.tenantId,
        network: envelope.network,
        resource: envelope.resource,
        resourceVersion: envelope.resourceVersion,
        normalizedFilter: envelope.filter,
        normalizedSort: [...envelope.sort],
        cursor: envelope.cursor,
        oneTimeUse: envelope.oneTimeUse,
        consumedAt: consumedAtIso,
        expiresAt: new Date(envelope.expiresAtMs).toISOString(),
      };
    } finally {
      this.inFlightTransitions.delete(envelope.bookmarkId);
    }
  }

  /**
   * Revokes a user's owned bookmark. Unknown or non-owned IDs return 404 to
   * prevent cross-user enumeration.
   */
  revokeBookmark(
    user: AuthenticatedUser,
    bookmarkId: string,
    now = new Date(),
  ): RevokeSavedQueryBookmarkResponseDto {
    const record = this.bookmarks.get(bookmarkId);
    const callerTenant = user.organizationId ?? null;

    if (
      !record ||
      record.userId !== user.id ||
      record.tenantId !== callerTenant
    ) {
      throw new NotFoundException({
        code: ApiErrorCode.NOT_FOUND,
        reason: "BOOKMARK_NOT_FOUND",
        message: "Saved-query bookmark not found.",
      });
    }

    if (record.revokedAtMs === null) {
      record.revokedAtMs = now.getTime();
    }

    return {
      contractVersion: record.contractVersion,
      bookmarkId: record.bookmarkId,
      revoked: true,
      revokedAt: new Date(record.revokedAtMs).toISOString(),
    };
  }

  private assertSupportedVersion(
    version?: string,
  ): SavedQueryBookmarkContractVersion {
    const resolved = version ?? SAVED_QUERY_BOOKMARK_CONTRACT_VERSION;
    if (
      !(SUPPORTED_BOOKMARK_CONTRACT_VERSIONS as readonly string[]).includes(
        resolved,
      )
    ) {
      throw new BadRequestException({
        code: ApiErrorCode.INVALID_INPUT,
        reason: "BOOKMARK_UNSUPPORTED_VERSION",
        message: `Unsupported bookmark contractVersion "${resolved}".`,
      });
    }
    return resolved as SavedQueryBookmarkContractVersion;
  }

  private resolveAndAuthorizeTenant(
    user: AuthenticatedUser,
    requestedTenantId?: string,
  ): string | null {
    const trimmed = requestedTenantId?.trim();
    const userOrg = user.organizationId ?? null;

    if (trimmed) {
      if (userOrg !== null && trimmed !== userOrg) {
        throw new ForbiddenException({
          code: ApiErrorCode.FORBIDDEN,
          reason: "BOOKMARK_TENANT_MISMATCH",
          message: "Cannot issue a bookmark for a different tenant than the authenticated session.",
        });
      }
      if (userOrg === null && user.role !== "ADMIN") {
        throw new ForbiddenException({
          code: ApiErrorCode.FORBIDDEN,
          reason: "BOOKMARK_TENANT_MISMATCH",
          message: "Authenticated session is not scoped to the requested tenant.",
        });
      }
      return trimmed;
    }

    return userOrg;
  }

  private normalizeFilter(
    rawFilter: Record<string, unknown>,
  ): Record<string, unknown> {
    if (!rawFilter || typeof rawFilter !== "object" || Array.isArray(rawFilter)) {
      throw new BadRequestException({
        code: ApiErrorCode.INVALID_INPUT,
        message: "filter must be a JSON object.",
      });
    }

    const forbidden = findForbiddenBookmarkKey(rawFilter);
    if (forbidden) {
      throw new BadRequestException({
        code: ApiErrorCode.INVALID_INPUT,
        reason:
          forbidden.reason === "result_data"
            ? "BOOKMARK_RESULT_DATA_FORBIDDEN"
            : "BOOKMARK_DISALLOWED_KEY",
        message:
          forbidden.reason === "result_data"
            ? `Bookmark filter must not contain result data key "${forbidden.key}".`
            : `Bookmark filter contains disallowed key "${forbidden.key}".`,
      });
    }

    const keys = Object.keys(rawFilter);
    if (keys.length > SAVED_QUERY_BOOKMARK_LIMITS.maxFilterKeys) {
      throw new BadRequestException({
        code: ApiErrorCode.INVALID_INPUT,
        reason: "BOOKMARK_TOO_MANY_FILTER_KEYS",
        message: `Bookmark filter exceeds maximum of ${SAVED_QUERY_BOOKMARK_LIMITS.maxFilterKeys} keys.`,
      });
    }

    const shapeViolation = findPayloadShapeViolation(rawFilter, {
      maxDepth: SAVED_QUERY_BOOKMARK_LIMITS.maxFilterDepth,
      maxArrayItems: 100,
      maxStringLength: 512,
      maxNodes: 500,
    });
    if (shapeViolation?.limit === "depth") {
      throw new BadRequestException({
        code: ApiErrorCode.INVALID_INPUT,
        reason: "BOOKMARK_FILTER_TOO_DEEP",
        message: `Bookmark filter exceeds maximum depth of ${SAVED_QUERY_BOOKMARK_LIMITS.maxFilterDepth}.`,
      });
    }

    const normalized = this.canonicalizeValue(rawFilter) as Record<
      string,
      unknown
    >;
    const bytes = Buffer.byteLength(JSON.stringify(normalized), "utf8");
    if (bytes > SAVED_QUERY_BOOKMARK_LIMITS.maxFilterBytes) {
      throw new BadRequestException({
        code: ApiErrorCode.INVALID_INPUT,
        reason: "BOOKMARK_FILTER_TOO_LARGE",
        message: `Normalized filter exceeds maximum size of ${SAVED_QUERY_BOOKMARK_LIMITS.maxFilterBytes} bytes.`,
      });
    }

    return normalized;
  }

  private canonicalizeValue(value: unknown): unknown {
    if (typeof value === "string") {
      return value.trim();
    }
    if (Array.isArray(value)) {
      return value
        .filter((item) => item !== undefined)
        .map((item) => this.canonicalizeValue(item));
    }
    if (value !== null && typeof value === "object") {
      const record = value as Record<string, unknown>;
      const sorted: Record<string, unknown> = {};
      for (const key of Object.keys(record).sort()) {
        if (record[key] === undefined) continue;
        sorted[key] = this.canonicalizeValue(record[key]);
      }
      return sorted;
    }
    return value;
  }

  private normalizeSort(
    sort?: ReadonlyArray<{ field: string; direction: "asc" | "desc" }>,
  ): NormalizedBookmarkSort[] {
    if (!sort || sort.length === 0) return [];
    if (sort.length > SAVED_QUERY_BOOKMARK_LIMITS.maxSortFields) {
      throw new BadRequestException({
        code: ApiErrorCode.INVALID_INPUT,
        reason: "BOOKMARK_TOO_MANY_SORT_FIELDS",
        message: `Sort exceeds maximum of ${SAVED_QUERY_BOOKMARK_LIMITS.maxSortFields} fields.`,
      });
    }

    const seen = new Set<string>();
    const normalized: NormalizedBookmarkSort[] = [];
    for (const item of sort) {
      const field = item.field.trim();
      if (!field || (item.direction !== "asc" && item.direction !== "desc")) {
        throw new BadRequestException({
          code: ApiErrorCode.INVALID_INPUT,
          reason: "BOOKMARK_INVALID_SORT",
          message: "Sort directive must include a non-empty field and direction asc|desc.",
        });
      }
      if (seen.has(field)) continue;
      seen.add(field);
      normalized.push({ field, direction: item.direction });
    }
    return normalized;
  }

  private normalizeCursor(cursor?: string): string | null {
    if (cursor === undefined || cursor === null) return null;
    const trimmed = cursor.trim();
    if (trimmed.length === 0) return null;
    if (trimmed.length > SAVED_QUERY_BOOKMARK_LIMITS.maxCursorLength) {
      throw new BadRequestException({
        code: ApiErrorCode.INVALID_INPUT,
        message: `cursor exceeds maximum length of ${SAVED_QUERY_BOOKMARK_LIMITS.maxCursorLength}.`,
      });
    }
    return trimmed;
  }

  private decodeEnvelope(token: string): SavedQueryBookmarkEnvelope {
    if (
      typeof token !== "string" ||
      token.length > SAVED_QUERY_BOOKMARK_LIMITS.maxTokenLength
    ) {
      throw new BadRequestException({
        code: ApiErrorCode.INVALID_INPUT,
        reason: "BOOKMARK_MALFORMED_TOKEN",
        message: "Bookmark token is malformed or exceeds maximum length.",
      });
    }

    let parsed: unknown;
    try {
      const json = Buffer.from(token, "base64url").toString("utf8");
      parsed = JSON.parse(json);
    } catch {
      throw new BadRequestException({
        code: ApiErrorCode.INVALID_INPUT,
        reason: "BOOKMARK_MALFORMED_TOKEN",
        message: "Bookmark token could not be decoded.",
      });
    }

    const env = parsed as Partial<SavedQueryBookmarkEnvelope> | null;
    if (
      !env ||
      typeof env !== "object" ||
      typeof env.contractVersion !== "string" ||
      typeof env.bookmarkId !== "string" ||
      typeof env.keyVersion !== "number" ||
      typeof env.userId !== "string" ||
      (env.tenantId !== null && typeof env.tenantId !== "string") ||
      typeof env.network !== "string" ||
      typeof env.resource !== "string" ||
      typeof env.resourceVersion !== "string" ||
      typeof env.queryDigest !== "string" ||
      !env.filter ||
      typeof env.filter !== "object" ||
      Array.isArray(env.filter) ||
      !Array.isArray(env.sort) ||
      (env.cursor !== null && typeof env.cursor !== "string") ||
      typeof env.oneTimeUse !== "boolean" ||
      typeof env.issuedAtMs !== "number" ||
      typeof env.expiresAtMs !== "number" ||
      typeof env.signature !== "string"
    ) {
      throw new BadRequestException({
        code: ApiErrorCode.INVALID_INPUT,
        reason: "BOOKMARK_MALFORMED_TOKEN",
        message: "Bookmark token is missing required fields.",
      });
    }

    return env as SavedQueryBookmarkEnvelope;
  }

  private resolveActiveSigningKey(): { keyVersion: number; secret: string } {
    if (this.keyring) {
      return {
        keyVersion: this.keyring.activeWriteVersion,
        secret: this.keyring.activeSecret,
      };
    }
    throw new Error("SignedCursorKeyringService is required to sign saved-query bookmarks");
  }

  private verifyEnvelopeSignature(
    unsignedPayload: Omit<SavedQueryBookmarkEnvelope, "signature">,
    signature: string,
    keyVersion: number,
  ): boolean {
    if (!this.keyring) return false;
    if (!this.keyring.isUsableForVerification(keyVersion)) return false;
    const secret = this.keyring.secretFor(keyVersion);
    if (!secret) return false;
    return verifyBookmarkMac(
      secret,
      unsignedPayload as unknown as Record<string, unknown>,
      signature,
    );
  }

  private countActiveBookmarksForUser(userId: string, nowMs: number): number {
    let count = 0;
    for (const record of this.bookmarks.values()) {
      if (
        record.userId === userId &&
        record.revokedAtMs === null &&
        record.expiresAtMs >= nowMs &&
        !(record.oneTimeUse && record.consumedAtMs !== null)
      ) {
        count += 1;
      }
    }
    return count;
  }

  private pruneExpiredRecords(nowMs: number): void {
    for (const [id, record] of this.bookmarks.entries()) {
      if (record.expiresAtMs < nowMs) {
        this.bookmarks.delete(id);
      }
    }
  }
}
