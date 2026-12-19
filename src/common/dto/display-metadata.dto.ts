import { ApiProperty, ApiPropertyOptional } from "@nestjs/swagger";
import {
  DISPLAY_METADATA_CONTRACT_VERSION,
  SUPPORTED_DISPLAY_METADATA_VERSIONS,
} from "../time/canonical-utc-display";
import {
  DECIMAL_ROUNDING_MODES,
  type DecimalRoundingMode,
} from "../../stellar/canonical-decimal-display";
import {
  STELLAR_NETWORK_NAMES,
  type StellarNetworkName,
} from "../../stellar/stellar-network";

export class LocalizedTimestampDisplayHintsDto {
  @ApiProperty({ example: true })
  clientRenderOnly!: true;

  @ApiProperty({ enum: ["short", "medium", "long"], example: "medium" })
  recommendedDateStyle!: "short" | "medium" | "long";

  @ApiProperty({ enum: ["short", "medium", "long"], example: "medium" })
  recommendedTimeStyle!: "short" | "medium" | "long";

  @ApiProperty({ enum: ["UTC"], example: "UTC" })
  preferredTimezone!: "UTC";

  @ApiProperty({ enum: ["latn"], example: "latn" })
  numberingSystem!: "latn";

  @ApiPropertyOptional({ example: "en-US" })
  localeHint?: string;
}

export class CanonicalUtcDisplayMetadataDto {
  @ApiProperty({
    enum: [...SUPPORTED_DISPLAY_METADATA_VERSIONS],
    example: DISPLAY_METADATA_CONTRACT_VERSION,
  })
  contractVersion!: string;

  @ApiProperty({ example: "2026-12-19T00:00:00.000Z" })
  canonicalIsoUtc!: string;

  @ApiProperty({ example: 1797638400000 })
  epochMs!: number;

  @ApiProperty({ enum: ["UTC"], example: "UTC" })
  timezone!: "UTC";

  @ApiProperty({ enum: ["iso8601"], example: "iso8601" })
  calendar!: "iso8601";

  @ApiProperty({ enum: ["millisecond"], example: "millisecond" })
  precision!: "millisecond";

  @ApiProperty({ example: true })
  nonAuthoritative!: true;

  @ApiProperty({ example: false })
  mutatesSignedValue!: false;

  @ApiProperty({ example: true })
  serverLocaleIndependent!: true;

  @ApiProperty({ type: LocalizedTimestampDisplayHintsDto })
  localizedDisplayHints!: LocalizedTimestampDisplayHintsDto;
}

export class DisplayAssetMetadataDto {
  @ApiProperty({ example: "USDC" })
  code!: string;

  @ApiPropertyOptional({ nullable: true, example: "G" + "A".repeat(55) })
  issuer!: string | null;

  @ApiProperty({ example: false })
  isNative!: boolean;
}

export class DisplayNetworkMetadataDto {
  @ApiProperty({ enum: [...STELLAR_NETWORK_NAMES], example: "testnet" })
  name!: StellarNetworkName;

  @ApiProperty({ example: "Test SDF Network ; September 2015" })
  passphrase!: string;
}

export class DecimalRoundingMetadataDto {
  @ApiProperty({ enum: [...DECIMAL_ROUNDING_MODES], example: "HALF_EVEN" })
  mode!: DecimalRoundingMode;

  @ApiProperty({ example: 2, minimum: 0, maximum: 7 })
  displayScale!: number;

  @ApiProperty({ example: "1234.57" })
  displayDecimal!: string;

  @ApiProperty({ example: false })
  lossless!: boolean;
}

export class LocalizedDecimalDisplayHintsDto {
  @ApiProperty({ example: true })
  clientRenderOnly!: true;

  @ApiProperty({ example: true })
  groupingRecommended!: boolean;

  @ApiProperty({ example: 2 })
  minFractionDigits!: number;

  @ApiProperty({ example: 2 })
  maxFractionDigits!: number;

  @ApiProperty({ example: false })
  trimTrailingZeros!: boolean;

  @ApiProperty({ enum: ["latn"], example: "latn" })
  numberingSystem!: "latn";

  @ApiPropertyOptional({ example: "en-US" })
  localeHint?: string;
}

export class CanonicalDecimalDisplayMetadataDto {
  @ApiProperty({
    enum: [...SUPPORTED_DISPLAY_METADATA_VERSIONS],
    example: DISPLAY_METADATA_CONTRACT_VERSION,
  })
  contractVersion!: string;

  @ApiProperty({ example: "1234.5678901" })
  canonicalDecimal!: string;

  @ApiProperty({ example: "12345678901" })
  stroops!: string;

  @ApiProperty({ example: 7 })
  scale!: 7;

  @ApiProperty({ type: DisplayAssetMetadataDto })
  asset!: DisplayAssetMetadataDto;

  @ApiProperty({ type: DisplayNetworkMetadataDto })
  network!: DisplayNetworkMetadataDto;

  @ApiProperty({ type: DecimalRoundingMetadataDto })
  rounding!: DecimalRoundingMetadataDto;

  @ApiProperty({ example: true })
  nonAuthoritative!: true;

  @ApiProperty({ example: false })
  mutatesSignedValue!: false;

  @ApiProperty({ example: true })
  serverLocaleIndependent!: true;

  @ApiProperty({ example: "a".repeat(64) })
  signedValueDigest!: string;

  @ApiProperty({ type: LocalizedDecimalDisplayHintsDto })
  localizedDisplayHints!: LocalizedDecimalDisplayHintsDto;

  @ApiPropertyOptional({ example: "org_synthetic_001" })
  tenantId?: string;
}

export class HighRiskDisplayMetadataDto {
  @ApiProperty({
    enum: [...SUPPORTED_DISPLAY_METADATA_VERSIONS],
    example: DISPLAY_METADATA_CONTRACT_VERSION,
  })
  contractVersion!: string;

  @ApiProperty({ example: true })
  nonAuthoritative!: true;

  @ApiProperty({ example: false })
  mutatesSignedValue!: false;

  @ApiProperty({ example: true })
  serverLocaleIndependent!: true;

  @ApiProperty({ type: CanonicalUtcDisplayMetadataDto })
  timestamp!: CanonicalUtcDisplayMetadataDto;

  @ApiProperty({ type: CanonicalDecimalDisplayMetadataDto })
  amount!: CanonicalDecimalDisplayMetadataDto;

  @ApiPropertyOptional({ example: "org_synthetic_001" })
  tenantId?: string;
}
