import { ApiPropertyOptional } from "@nestjs/swagger";
import { IsOptional, IsString, Matches } from "class-validator";
import { STREAM_KEY_PATTERN } from "../../contracts/indexing-lag-slo.types";

/**
 * Validated query parameters for GET /metrics/contracts/indexing-lag.
 */
export class QueryContractIndexingLagDto {
  @ApiPropertyOptional({
    description:
      "Optional streamKey filter in '<network>:<contractId>' format.",
    example: "testnet:CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
  })
  @IsOptional()
  @IsString()
  @Matches(STREAM_KEY_PATTERN, {
    message:
      "streamKey must match '<network>:<contractId>' with bounded ASCII characters",
  })
  streamKey?: string;
}
