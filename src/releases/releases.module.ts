import { Module } from "@nestjs/common";
import { ApiKeysModule } from "../api-keys/api-keys.module";
import { ReleaseProvenanceController } from "./release-provenance.controller";
import { ReleaseProvenanceService } from "./release-provenance.service";

@Module({
  imports: [ApiKeysModule],
  controllers: [ReleaseProvenanceController],
  providers: [ReleaseProvenanceService],
  exports: [ReleaseProvenanceService],
})
export class ReleasesModule {}
