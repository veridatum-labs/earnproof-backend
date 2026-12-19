import { ApiProperty, ApiPropertyOptional } from "@nestjs/swagger";
import { Type } from "class-transformer";
import {
  ArrayMaxSize,
  IsArray,
  IsBoolean,
  IsIn,
  IsInt,
  IsObject,
  IsOptional,
  IsString,
  Matches,
  MaxLength,
  MinLength,
  ValidateNested,
} from "class-validator";
import {
  SAVED_QUERY_BOOKMARK_CONTRACT_VERSION,
  SUPPORTED_BOOKMARK_CONTRACT_VERSIONS,
} from "../../crypto/bookmark-integrity";
import {
  SAVED_QUERY_BOOKMARK_LIMITS,
  type SortDirection,
} from "../saved-query-bookmark.types";

const IDENTIFIER_PATTERN = /^[A-Za-z0-9._:-]+$/;

export class BookmarkSortDirectiveDto {
  @ApiProperty({ example: "createdAt" })
  @IsString()
  @MinLength(1)
  @MaxLength(64)
  @Matches(IDENTIFIER_PATTERN, {
    message: "sort field must contain only [A-Za-z0-9._:-]",
  })
  field!: string;

  @ApiProperty({ enum: ["asc", "desc"], example: "desc" })
  @IsIn(["asc", "desc"])
  direction!: SortDirection;
}

export class IssueSavedQueryBookmarkDto {
  @ApiPropertyOptional({
    description: "Explicit contract version for saved-query bookmarks.",
    enum: [...SUPPORTED_BOOKMARK_CONTRACT_VERSIONS],
    default: SAVED_QUERY_BOOKMARK_CONTRACT_VERSION,
    example: SAVED_QUERY_BOOKMARK_CONTRACT_VERSION,
  })
  @IsOptional()
  @IsString()
  @MaxLength(64)
  contractVersion?: string;

  @ApiProperty({
    description: "Logical resource being queried (e.g., proofs, payments, audit-logs).",
    example: "proofs",
    maxLength: SAVED_QUERY_BOOKMARK_LIMITS.maxResourceNameLength,
  })
  @IsString()
  @MinLength(1)
  @MaxLength(SAVED_QUERY_BOOKMARK_LIMITS.maxResourceNameLength)
  @Matches(IDENTIFIER_PATTERN)
  resource!: string;

  @ApiProperty({
    description: "Resource schema/projection version bound to the bookmark for stale-state detection.",
    example: "v1",
    maxLength: SAVED_QUERY_BOOKMARK_LIMITS.maxResourceVersionLength,
  })
  @IsString()
  @MinLength(1)
  @MaxLength(SAVED_QUERY_BOOKMARK_LIMITS.maxResourceVersionLength)
  @Matches(IDENTIFIER_PATTERN)
  resourceVersion!: string;

  @ApiProperty({
    description: "Stellar network identifier bound to the query (e.g., testnet, mainnet).",
    example: "testnet",
    maxLength: SAVED_QUERY_BOOKMARK_LIMITS.maxNetworkLength,
  })
  @IsString()
  @MinLength(1)
  @MaxLength(SAVED_QUERY_BOOKMARK_LIMITS.maxNetworkLength)
  @Matches(IDENTIFIER_PATTERN)
  network!: string;

  @ApiPropertyOptional({
    description: "Optional tenant/organization scope. Must match the authenticated user's authorized tenant.",
    example: "org_synthetic_001",
    maxLength: 64,
  })
  @IsOptional()
  @IsString()
  @MaxLength(64)
  tenantId?: string;

  @ApiProperty({
    description: "Query filter parameters only. Embedded result data keys are forbidden.",
    type: Object,
    example: { status: "ACTIVE", assetCode: "USDC" },
  })
  @IsObject()
  filter!: Record<string, unknown>;

  @ApiPropertyOptional({
    description: `Normalized sort directives (at most ${SAVED_QUERY_BOOKMARK_LIMITS.maxSortFields}).`,
    type: [BookmarkSortDirectiveDto],
    maxItems: SAVED_QUERY_BOOKMARK_LIMITS.maxSortFields,
  })
  @IsOptional()
  @IsArray()
  @ArrayMaxSize(SAVED_QUERY_BOOKMARK_LIMITS.maxSortFields)
  @ValidateNested({ each: true })
  @Type(() => BookmarkSortDirectiveDto)
  sort?: BookmarkSortDirectiveDto[];

  @ApiPropertyOptional({
    description: "Optional opaque pagination cursor to resume from.",
    example: "eyJ2IjoxLCJrIjoiMjAyNi0xMi0wMVQwMDowMDowMC4wMDBaIiwiaWQiOiJwXzEifQ",
    maxLength: SAVED_QUERY_BOOKMARK_LIMITS.maxCursorLength,
  })
  @IsOptional()
  @IsString()
  @MaxLength(SAVED_QUERY_BOOKMARK_LIMITS.maxCursorLength)
  cursor?: string;

  @ApiPropertyOptional({
    description: `Bookmark lifetime in seconds (${SAVED_QUERY_BOOKMARK_LIMITS.minTtlSeconds}..${SAVED_QUERY_BOOKMARK_LIMITS.maxTtlSeconds}).`,
    default: SAVED_QUERY_BOOKMARK_LIMITS.defaultTtlSeconds,
    example: 3600,
  })
  @IsOptional()
  @IsInt()
  ttlSeconds?: number;

  @ApiPropertyOptional({
    description: "Optional short user-facing label for the bookmark.",
    example: "Active USDC proofs",
    maxLength: SAVED_QUERY_BOOKMARK_LIMITS.maxLabelLength,
  })
  @IsOptional()
  @IsString()
  @MaxLength(SAVED_QUERY_BOOKMARK_LIMITS.maxLabelLength)
  label?: string;

  @ApiPropertyOptional({
    description: "When true, the bookmark can be resumed at most once; subsequent resumes are rejected as replays.",
    default: false,
    example: false,
  })
  @IsOptional()
  @IsBoolean()
  oneTimeUse?: boolean;
}

export class ResumeSavedQueryBookmarkDto {
  @ApiPropertyOptional({
    description: "Explicit contract version expected by the caller.",
    enum: [...SUPPORTED_BOOKMARK_CONTRACT_VERSIONS],
    default: SAVED_QUERY_BOOKMARK_CONTRACT_VERSION,
  })
  @IsOptional()
  @IsString()
  @MaxLength(64)
  contractVersion?: string;

  @ApiProperty({
    description: "Integrity-protected saved-query bookmark token.",
    maxLength: SAVED_QUERY_BOOKMARK_LIMITS.maxTokenLength,
  })
  @IsString()
  @MinLength(16)
  @MaxLength(SAVED_QUERY_BOOKMARK_LIMITS.maxTokenLength)
  token!: string;

  @ApiProperty({
    description: "Expected resource name for the resumed query.",
    example: "proofs",
  })
  @IsString()
  @MinLength(1)
  @MaxLength(SAVED_QUERY_BOOKMARK_LIMITS.maxResourceNameLength)
  expectedResource!: string;

  @ApiProperty({
    description: "Current live resource version; mismatches are rejected as stale state.",
    example: "v1",
  })
  @IsString()
  @MinLength(1)
  @MaxLength(SAVED_QUERY_BOOKMARK_LIMITS.maxResourceVersionLength)
  expectedResourceVersion!: string;

  @ApiProperty({
    description: "Expected Stellar network identifier.",
    example: "testnet",
  })
  @IsString()
  @MinLength(1)
  @MaxLength(SAVED_QUERY_BOOKMARK_LIMITS.maxNetworkLength)
  expectedNetwork!: string;

  @ApiPropertyOptional({
    description: "Expected tenant/organization ID for cross-tenant verification.",
    example: "org_synthetic_001",
  })
  @IsOptional()
  @IsString()
  @MaxLength(64)
  expectedTenantId?: string;
}

export class SavedQueryBookmarkIssuedResponseDto {
  @ApiProperty({ example: SAVED_QUERY_BOOKMARK_CONTRACT_VERSION })
  contractVersion!: string;

  @ApiProperty({ example: "sqb_1234567890abcdef" })
  bookmarkId!: string;

  @ApiProperty({ description: "Integrity-protected base64url bookmark token." })
  token!: string;

  @ApiProperty({ example: 0 })
  keyVersion!: number;

  @ApiProperty({ example: "a".repeat(64) })
  queryDigest!: string;

  @ApiProperty({ example: "usr_synthetic_001" })
  userId!: string;

  @ApiPropertyOptional({ example: "org_synthetic_001", nullable: true })
  tenantId!: string | null;

  @ApiProperty({ example: "testnet" })
  network!: string;

  @ApiProperty({ example: "proofs" })
  resource!: string;

  @ApiProperty({ example: "v1" })
  resourceVersion!: string;

  @ApiProperty({ type: Object })
  normalizedFilter!: Record<string, unknown>;

  @ApiProperty({ type: [BookmarkSortDirectiveDto] })
  normalizedSort!: BookmarkSortDirectiveDto[];

  @ApiPropertyOptional({ nullable: true })
  cursor!: string | null;

  @ApiProperty({ example: false })
  oneTimeUse!: boolean;

  @ApiPropertyOptional({ example: "Active USDC proofs" })
  label?: string;

  @ApiProperty({ example: "2026-12-19T01:00:00.000Z" })
  expiresAt!: string;

  @ApiProperty({ example: "2026-12-19T00:00:00.000Z" })
  createdAt!: string;
}

export class SavedQueryBookmarkResumedResponseDto {
  @ApiProperty({ example: SAVED_QUERY_BOOKMARK_CONTRACT_VERSION })
  contractVersion!: string;

  @ApiProperty({ example: "sqb_1234567890abcdef" })
  bookmarkId!: string;

  @ApiProperty({ example: true })
  resumed!: true;

  @ApiProperty({ example: "a".repeat(64) })
  queryDigest!: string;

  @ApiProperty({ example: "usr_synthetic_001" })
  userId!: string;

  @ApiPropertyOptional({ example: "org_synthetic_001", nullable: true })
  tenantId!: string | null;

  @ApiProperty({ example: "testnet" })
  network!: string;

  @ApiProperty({ example: "proofs" })
  resource!: string;

  @ApiProperty({ example: "v1" })
  resourceVersion!: string;

  @ApiProperty({ type: Object })
  normalizedFilter!: Record<string, unknown>;

  @ApiProperty({ type: [BookmarkSortDirectiveDto] })
  normalizedSort!: BookmarkSortDirectiveDto[];

  @ApiPropertyOptional({ nullable: true })
  cursor!: string | null;

  @ApiProperty({ example: false })
  oneTimeUse!: boolean;

  @ApiPropertyOptional({ nullable: true })
  consumedAt!: string | null;

  @ApiProperty({ example: "2026-12-19T01:00:00.000Z" })
  expiresAt!: string;
}

export class RevokeSavedQueryBookmarkResponseDto {
  @ApiProperty({ example: SAVED_QUERY_BOOKMARK_CONTRACT_VERSION })
  contractVersion!: string;

  @ApiProperty({ example: "sqb_1234567890abcdef" })
  bookmarkId!: string;

  @ApiProperty({ example: true })
  revoked!: true;

  @ApiProperty({ example: "2026-12-19T00:05:00.000Z" })
  revokedAt!: string;
}
