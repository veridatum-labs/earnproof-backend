import { ApiProperty, ApiPropertyOptional } from "@nestjs/swagger";
import { Type } from "class-transformer";
import {
  IsInt,
  IsISO8601,
  IsOptional,
  IsString,
  Matches,
  Max,
  Min,
} from "class-validator";
import { SUPPORT_BUNDLE_LIMITS } from "../../config/support-bundle.config";

export class GenerateSupportBundleDto {
  @ApiPropertyOptional({
    description:
      "Target organization ID. Required for tenant-scoped support users; global admins may omit for global scope.",
    example: "org_demo_001",
  })
  @IsOptional()
  @IsString()
  @Matches(/^[A-Za-z0-9._:-]{1,64}$/)
  organizationId?: string;

  @ApiPropertyOptional({
    description: "Optional idempotency key for deterministic replay of a generated bundle.",
    example: "ticket-486-attempt-1",
  })
  @IsOptional()
  @IsString()
  @Matches(/^[A-Za-z0-9._:-]{1,64}$/)
  idempotencyKey?: string;

  @ApiPropertyOptional({
    description:
      "Optional expected diagnostics revision for stale-state detection. Returns 409 Conflict if mismatched.",
    example: 3,
  })
  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(0)
  expectedRevision?: number;

  @ApiPropertyOptional({
    description: "Maximum number of redacted failure entries to include.",
    minimum: 0,
    maximum: SUPPORT_BUNDLE_LIMITS.MAX_FAILURES,
    default: SUPPORT_BUNDLE_LIMITS.DEFAULT_FAILURES,
  })
  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(0)
  @Max(SUPPORT_BUNDLE_LIMITS.MAX_FAILURES)
  maxFailures?: number;

  @ApiPropertyOptional({
    description: "Maximum number of request identifiers to include.",
    minimum: 0,
    maximum: SUPPORT_BUNDLE_LIMITS.MAX_REQUEST_IDS,
    default: SUPPORT_BUNDLE_LIMITS.DEFAULT_REQUEST_IDS,
  })
  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(0)
  @Max(SUPPORT_BUNDLE_LIMITS.MAX_REQUEST_IDS)
  maxRequestIds?: number;

  @ApiPropertyOptional({
    description: "Maximum serialized bundle size in UTF-8 bytes.",
    minimum: SUPPORT_BUNDLE_LIMITS.MIN_BYTES,
    maximum: SUPPORT_BUNDLE_LIMITS.MAX_BYTES,
    default: SUPPORT_BUNDLE_LIMITS.DEFAULT_BYTES,
  })
  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(SUPPORT_BUNDLE_LIMITS.MIN_BYTES)
  @Max(SUPPORT_BUNDLE_LIMITS.MAX_BYTES)
  maxBytes?: number;

  @ApiPropertyOptional({
    description: "Inclusive ISO-8601 lower bound for diagnostics timestamps.",
    example: "2026-01-01T00:00:00.000Z",
  })
  @IsOptional()
  @IsISO8601()
  since?: string;

  @ApiPropertyOptional({
    description: "Inclusive ISO-8601 upper bound for diagnostics timestamps.",
    example: "2026-01-02T00:00:00.000Z",
  })
  @IsOptional()
  @IsISO8601()
  until?: string;
}

export class SupportBundleSchemaMetadataDto {
  @ApiProperty({ example: "earnproof.support-bundle.v1" })
  schema!: string;

  @ApiProperty({ example: 1 })
  schemaVersion!: number;

  @ApiProperty({ example: "v1" })
  apiVersion!: string;

  @ApiProperty({
    example: {
      minBytes: 1024,
      maxBytes: 65536,
      defaultBytes: 32768,
      maxFailures: 50,
      maxRequestIds: 50,
    },
  })
  bounds!: {
    minBytes: number;
    maxBytes: number;
    defaultBytes: number;
    maxFailures: number;
    maxRequestIds: number;
  };
}
