import { ApiProperty, ApiPropertyOptional } from "@nestjs/swagger";

export class ReleaseSourceRevisionDto {
  @ApiProperty({ example: "veridatum-labs/earnproof-backend" })
  repository!: string;

  @ApiProperty({ example: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" })
  commitSha!: string;

  @ApiPropertyOptional({ example: "develop" })
  branch?: string;

  @ApiPropertyOptional({ example: "v1.4.0" })
  tag?: string;
}

export class ReleaseBuildWorkflowDto {
  @ApiProperty({
    enum: ["github-actions", "gitlab-ci", "circleci", "buildkite", "custom"],
    example: "github-actions",
  })
  provider!: string;

  @ApiProperty({ example: "release-build" })
  workflowName!: string;

  @ApiProperty({
    example:
      "veridatum-labs/earnproof-backend/.github/workflows/release.yml@refs/tags/v1.4.0",
  })
  workflowRef!: string;

  @ApiProperty({ example: "9876543210" })
  runId!: string;

  @ApiProperty({ example: 1 })
  runAttempt!: number;

  @ApiProperty({ example: "2026-12-22T10:00:00.000Z" })
  builtAt!: string;
}

export class ReleaseArtifactDto {
  @ApiProperty({ example: "earnproof-backend-1.4.0.tar.gz" })
  name!: string;

  @ApiProperty({
    example:
      "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  })
  digest!: string;

  @ApiPropertyOptional({
    example: "application/vnd.oci.image.manifest.v1+json",
  })
  mediaType?: string;
}

export class ReleaseSignerDto {
  @ApiProperty({
    example:
      "https://github.com/veridatum-labs/earnproof-backend/.github/workflows/release.yml@refs/tags/v1.4.0",
  })
  identity!: string;

  @ApiProperty({ example: "https://token.actions.githubusercontent.com" })
  issuer!: string;

  @ApiProperty({ example: "release-signer-v1" })
  keyId!: string;

  @ApiProperty({ enum: ["ed25519", "hmac-sha256"], example: "ed25519" })
  algorithm!: string;
}

export class ReleaseSbomDto {
  @ApiProperty({ enum: ["spdx-json", "cyclonedx-json"], example: "cyclonedx-json" })
  format!: string;

  @ApiProperty({
    example:
      "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
  })
  digest!: string;

  @ApiProperty({ example: "1.5" })
  specVersion!: string;
}

export class ReleaseDeploymentEnvironmentDto {
  @ApiProperty({
    enum: ["development", "staging", "production", "test"],
    example: "production",
  })
  environment!: string;

  @ApiProperty({
    enum: ["testnet", "mainnet", "futurenet", "standalone"],
    example: "mainnet",
  })
  network!: string;

  @ApiPropertyOptional({ example: "us-east-1" })
  region?: string;

  @ApiProperty({ example: "2026-12-22T10:05:00.000Z" })
  deployedAt!: string;
}

export class ReleaseProvenanceDocumentDto {
  @ApiProperty({ example: "earnproof.release-provenance" })
  schema!: string;

  @ApiProperty({ example: 1 })
  schemaVersion!: number;

  @ApiProperty({ example: "1.4.0+build.42" })
  releaseVersion!: string;

  @ApiProperty({ type: ReleaseSourceRevisionDto })
  sourceRevision!: ReleaseSourceRevisionDto;

  @ApiProperty({ type: ReleaseBuildWorkflowDto })
  buildWorkflow!: ReleaseBuildWorkflowDto;

  @ApiProperty({ type: ReleaseArtifactDto })
  artifact!: ReleaseArtifactDto;

  @ApiProperty({ type: ReleaseSignerDto })
  signer!: ReleaseSignerDto;

  @ApiProperty({ type: ReleaseSbomDto })
  sbom!: ReleaseSbomDto;

  @ApiProperty({ type: ReleaseDeploymentEnvironmentDto })
  deploymentEnvironment!: ReleaseDeploymentEnvironmentDto;
}

export class ReleaseProvenanceIntegrityDto {
  @ApiProperty({ example: "json-sorted-keys" })
  canonicalization!: string;

  @ApiProperty({ example: "sha256" })
  digestAlgorithm!: string;

  @ApiProperty({
    example:
      "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
  })
  digest!: string;

  @ApiProperty({ enum: ["ed25519", "hmac-sha256"], example: "ed25519" })
  signatureAlgorithm!: string;

  @ApiProperty({ example: "release-signer-v1" })
  keyId!: string;

  @ApiProperty({ example: "base64-encoded-signature==" })
  signature!: string;

  @ApiProperty({ example: "2026-12-22T10:05:01.000Z" })
  signedAt!: string;
}

export class ReleaseProvenanceEnvelopeDto {
  @ApiProperty({ type: ReleaseProvenanceDocumentDto })
  provenance!: ReleaseProvenanceDocumentDto;

  @ApiProperty({ type: ReleaseProvenanceIntegrityDto })
  integrity!: ReleaseProvenanceIntegrityDto;
}

export class ReleaseProvenanceStatusDto {
  @ApiProperty({ example: true })
  configured!: boolean;

  @ApiProperty({ enum: ["absent", "invalid", "valid"], example: "valid" })
  status!: "absent" | "invalid" | "valid";

  @ApiProperty({ type: [String], example: [] })
  reasons!: string[];

  @ApiPropertyOptional({ example: "1.4.0+build.42" })
  releaseVersion?: string;

  @ApiPropertyOptional({
    example:
      "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
  })
  digest?: string;

  @ApiPropertyOptional({ example: "release-signer-v1" })
  keyId?: string;

  @ApiPropertyOptional({ enum: ["ed25519", "hmac-sha256"], example: "ed25519" })
  signatureAlgorithm?: string;
}

export class VerifyReleaseProvenanceResponseDto {
  @ApiProperty({ example: true })
  valid!: boolean;

  @ApiPropertyOptional({
    example:
      "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
  })
  digest?: string;

  @ApiPropertyOptional({ example: "digest_mismatch" })
  reason?: string;
}
