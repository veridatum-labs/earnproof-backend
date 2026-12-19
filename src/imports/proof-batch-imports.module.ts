import { Module } from "@nestjs/common";
import { AuthModule } from "../auth/auth.module";
import { HealthModule } from "../health/health.module";
import { QuotasModule } from "../quotas/quotas.module";
import { ProofBatchImportController } from "./proof-batch-import.controller";
import { ProofBatchImportService } from "./proof-batch-import.service";

@Module({
  imports: [AuthModule, QuotasModule, HealthModule],
  controllers: [ProofBatchImportController],
  providers: [ProofBatchImportService],
  exports: [ProofBatchImportService],
})
export class ProofBatchImportsModule {}
