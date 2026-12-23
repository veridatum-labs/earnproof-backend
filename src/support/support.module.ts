import { Module } from "@nestjs/common";
import { AuthModule } from "../auth/auth.module";
import { SupportBundleController } from "./support-bundle.controller";
import { SupportBundleService } from "./support-bundle.service";

@Module({
  imports: [AuthModule],
  controllers: [SupportBundleController],
  providers: [SupportBundleService],
  exports: [SupportBundleService],
})
export class SupportModule {}
