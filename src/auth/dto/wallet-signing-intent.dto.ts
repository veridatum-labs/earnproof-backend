import { ApiProperty, ApiPropertyOptional } from "@nestjs/swagger";
import {
  IsIn,
  IsInt,
  IsNotEmpty,
  IsOptional,
  IsString,
  Max,
  Min,
} from "class-validator";
import {
  STELLAR_NETWORK_NAMES,
  type StellarNetworkName,
} from "../../stellar/stellar-network";
import {
  SUPPORTED_WALLET_SIGNING_INTENT_VERSIONS,
  type WalletSigningIntentVersion,
} from "../../common/crypto/signing-intent";

export class IssueWalletSigningIntentDto {
  @ApiPropertyOptional({
    description: "Signing intent schema version.",
    enum: SUPPORTED_WALLET_SIGNING_INTENT_VERSIONS,
    default: "v1",
  })
  @IsOptional()
  @IsString()
  version?: string;

  @ApiProperty({
    description: "Canonical API route bound to this signing intent.",
    example: "/v1/stellar/transactions/submit",
  })
  @IsString()
  @IsNotEmpty()
  route!: string;

  @ApiProperty({
    description: "Target Stellar network name.",
    enum: STELLAR_NETWORK_NAMES,
    example: "testnet",
  })
  @IsString()
  @IsIn(STELLAR_NETWORK_NAMES)
  network!: StellarNetworkName;

  @ApiPropertyOptional({
    description:
      "Optional Stellar network passphrase; if provided, must match the network.",
    example: "Test SDF Network ; September 2015",
  })
  @IsOptional()
  @IsString()
  networkPassphrase?: string;

  @ApiProperty({
    description: "Target Soroban contract address (strkey C...).",
    example: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4",
  })
  @IsString()
  @IsNotEmpty()
  contract!: string;

  @ApiProperty({
    description: "Contract or protocol operation name.",
    example: "submit_income_proof",
  })
  @IsString()
  @IsNotEmpty()
  operation!: string;

  @ApiPropertyOptional({
    description:
      "Structured payload to canonicalize and digest. Mutually exclusive with payloadDigest.",
  })
  @IsOptional()
  payload?: unknown;

  @ApiPropertyOptional({
    description:
      "Pre-computed SHA-256 payload digest in the form sha256:<64-hex>.",
    example:
      "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  })
  @IsOptional()
  @IsString()
  payloadDigest?: string;

  @ApiPropertyOptional({
    description:
      "Optional TTL in milliseconds (bounded between 10000 and 900000 ms).",
    example: 300000,
  })
  @IsOptional()
  @IsInt()
  @Min(10_000)
  @Max(900_000)
  ttlMs?: number;
}

export class ValidateWalletSigningIntentDto {
  @ApiPropertyOptional({
    description: "Signing intent schema version.",
    enum: SUPPORTED_WALLET_SIGNING_INTENT_VERSIONS,
    default: "v1",
  })
  @IsOptional()
  @IsString()
  version?: string;

  @ApiProperty({
    description: "Canonical API route being executed.",
    example: "/v1/stellar/transactions/submit",
  })
  @IsString()
  @IsNotEmpty()
  route!: string;

  @ApiProperty({
    description: "Target Stellar network name.",
    enum: STELLAR_NETWORK_NAMES,
    example: "testnet",
  })
  @IsString()
  @IsIn(STELLAR_NETWORK_NAMES)
  network!: StellarNetworkName;

  @ApiPropertyOptional({
    description:
      "Optional Stellar network passphrase; if provided, must match the network.",
  })
  @IsOptional()
  @IsString()
  networkPassphrase?: string;

  @ApiProperty({
    description: "Target Soroban contract address (strkey C...).",
  })
  @IsString()
  @IsNotEmpty()
  contract!: string;

  @ApiProperty({
    description: "Contract or protocol operation name.",
  })
  @IsString()
  @IsNotEmpty()
  operation!: string;

  @ApiPropertyOptional({
    description:
      "Structured payload to canonicalize and digest. Mutually exclusive with payloadDigest.",
  })
  @IsOptional()
  payload?: unknown;

  @ApiPropertyOptional({
    description:
      "Pre-computed SHA-256 payload digest in the form sha256:<64-hex>.",
  })
  @IsOptional()
  @IsString()
  payloadDigest?: string;

  @ApiProperty({
    description: "Single-use nonce returned when the intent was issued.",
  })
  @IsString()
  @IsNotEmpty()
  nonce!: string;

  @ApiPropertyOptional({
    description: "Optional binding digest returned when the intent was issued.",
  })
  @IsOptional()
  @IsString()
  bindingDigest?: string;

  @ApiProperty({
    description:
      "Ed25519 SEP-53 wallet signature (hex or base64) over the issued signing intent message.",
  })
  @IsString()
  @IsNotEmpty()
  signature!: string;
}

export class WalletSigningIntentResponseDto {
  @ApiProperty({ enum: SUPPORTED_WALLET_SIGNING_INTENT_VERSIONS })
  version!: WalletSigningIntentVersion;

  @ApiProperty()
  intentId!: string;

  @ApiProperty()
  origin!: string;

  @ApiProperty()
  route!: string;

  @ApiProperty({ enum: STELLAR_NETWORK_NAMES })
  network!: StellarNetworkName;

  @ApiProperty()
  networkPassphrase!: string;

  @ApiProperty()
  contract!: string;

  @ApiProperty()
  operation!: string;

  @ApiProperty()
  payloadDigest!: string;

  @ApiProperty()
  nonce!: string;

  @ApiProperty()
  bindingDigest!: string;

  @ApiProperty()
  message!: string;

  @ApiProperty()
  issuedAt!: string;

  @ApiProperty()
  expiresAt!: string;
}

export class WalletSigningIntentValidationResponseDto {
  @ApiProperty({ enum: SUPPORTED_WALLET_SIGNING_INTENT_VERSIONS })
  version!: WalletSigningIntentVersion;

  @ApiProperty()
  intentId!: string;

  @ApiProperty()
  verified!: true;

  @ApiProperty()
  bindingDigest!: string;

  @ApiProperty()
  consumedAt!: string;
}
