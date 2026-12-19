import { ApiProperty, ApiPropertyOptional } from "@nestjs/swagger";
import { IsIn, IsOptional, IsString, MaxLength, MinLength } from "class-validator";
import {
  CRYPTO_FINGERPRINT_ALGORITHMS,
  CRYPTO_FINGERPRINT_CONTRACT_VERSION,
  CRYPTO_FINGERPRINT_KINDS,
  CRYPTO_FINGERPRINT_LIMITS,
  SUPPORTED_CRYPTO_FINGERPRINT_VERSIONS,
  type CryptoFingerprintAlgorithm,
  type CryptoFingerprintKind,
  type FingerprintInputEncoding,
} from "../crypto/cryptographic-fingerprint";

export class CanonicalFingerprintGroupingDto {
  @ApiProperty({ enum: ["hex4-colon"], example: "hex4-colon" })
  scheme!: "hex4-colon";

  @ApiProperty({ example: 4 })
  groupSize!: 4;

  @ApiProperty({ example: 16 })
  groupCount!: number;

  @ApiProperty({ enum: [":"], example: ":" })
  separator!: ":";

  @ApiProperty({ enum: ["lower"], example: "lower" })
  case!: "lower";
}

export class CanonicalFingerprintComparisonDto {
  @ApiProperty({ enum: ["constant-time-bytes"], example: "constant-time-bytes" })
  mode!: "constant-time-bytes";

  @ApiProperty({ example: "crypto-fingerprint.v1:hash:sha256" })
  comparableKey!: string;

  @ApiProperty({ example: true })
  strictAlgorithmMatch!: true;

  @ApiProperty({ example: true })
  strictKindMatch!: true;

  @ApiProperty({ example: 32 })
  byteLength!: number;
}

export class CanonicalFingerprintDto {
  @ApiProperty({
    enum: [...SUPPORTED_CRYPTO_FINGERPRINT_VERSIONS],
    example: CRYPTO_FINGERPRINT_CONTRACT_VERSION,
  })
  contractVersion!: string;

  @ApiProperty({
    enum: [...CRYPTO_FINGERPRINT_KINDS],
    example: "hash",
  })
  kind!: CryptoFingerprintKind;

  @ApiProperty({
    enum: [...CRYPTO_FINGERPRINT_ALGORITHMS],
    example: "sha256",
  })
  algorithm!: CryptoFingerprintAlgorithm;

  @ApiProperty({ example: 32 })
  byteLength!: number;

  @ApiProperty({
    description: "Lossless lowercase hex encoding of the exact underlying bytes.",
    example: "0123456789abcdef".repeat(4),
  })
  rawHex!: string;

  @ApiProperty({
    description: "Canonical lowercase 4-hex-character colon-separated display form.",
    example: "0123:4567:89ab:cdef:0123:4567:89ab:cdef:0123:4567:89ab:cdef:0123:4567:89ab:cdef",
  })
  grouped!: string;

  @ApiProperty({
    description: "Algorithm-prefixed machine-readable canonical representation.",
    example: `sha256:${"0123456789abcdef".repeat(4)}`,
  })
  prefixed!: string;

  @ApiProperty({
    description: "Compact 4-group display prefix safe for audit logs and operator verification.",
    example: "0123:4567:89ab:cdef",
  })
  shortDisplay!: string;

  @ApiProperty({
    description: "SHA-256 digest of the canonicalized fingerprint metadata.",
    example: "a".repeat(64),
  })
  comparisonDigest!: string;

  @ApiProperty({ type: CanonicalFingerprintGroupingDto })
  grouping!: CanonicalFingerprintGroupingDto;

  @ApiProperty({ type: CanonicalFingerprintComparisonDto })
  comparison!: CanonicalFingerprintComparisonDto;

  @ApiPropertyOptional({ example: "org_synthetic_001" })
  tenantId?: string;
}

export class FormatFingerprintRequestDto {
  @ApiPropertyOptional({
    enum: [...SUPPORTED_CRYPTO_FINGERPRINT_VERSIONS],
    default: CRYPTO_FINGERPRINT_CONTRACT_VERSION,
  })
  @IsOptional()
  @IsString()
  @MaxLength(64)
  contractVersion?: string;

  @ApiProperty({ enum: [...CRYPTO_FINGERPRINT_KINDS], example: "hash" })
  @IsIn([...CRYPTO_FINGERPRINT_KINDS])
  kind!: CryptoFingerprintKind;

  @ApiProperty({ enum: [...CRYPTO_FINGERPRINT_ALGORITHMS], example: "sha256" })
  @IsString()
  @MinLength(1)
  @MaxLength(32)
  algorithm!: string;

  @ApiProperty({
    description: "Encoded cryptographic bytes to format.",
    maxLength: CRYPTO_FINGERPRINT_LIMITS.maxInputChars,
  })
  @IsString()
  @MinLength(1)
  @MaxLength(CRYPTO_FINGERPRINT_LIMITS.maxInputChars)
  input!: string;

  @ApiPropertyOptional({
    enum: ["hex", "grouped-hex", "base64", "base64url", "strkey"],
    default: "hex",
  })
  @IsOptional()
  @IsIn(["hex", "grouped-hex", "base64", "base64url", "strkey"])
  encoding?: Exclude<FingerprintInputEncoding, "raw">;

  @ApiPropertyOptional({ example: "org_synthetic_001" })
  @IsOptional()
  @IsString()
  @MaxLength(64)
  tenantId?: string;
}
