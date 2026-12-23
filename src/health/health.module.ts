import { Module } from "@nestjs/common";
import { ApiKeysModule } from "../api-keys/api-keys.module";
import { DatabaseModule } from "../database/database.module";
import { ContractsModule } from "../contracts/contracts.module";
import { ReleasesModule } from "../releases/releases.module";
import { Clock, SystemClock } from "../common/time/clock";
import { ClockSkewMonitorService } from "./clock-skew-monitor.service";
import { SorobanRpcClient } from "../proofs/soroban/soroban-rpc.client";
import { ContractIdentityService } from "./contract-identity.service";
import { DeploymentMetadataService } from "./deployment-metadata.service";
import { HealthController } from "./health.controller";
import { IncidentsController } from "./incidents.controller";
import { HealthService } from "./health.service";
import { DatabasePoolMonitorService } from "./database-pool-monitor.service";
import { DatabaseMaintenanceMonitorService } from "./database-maintenance-monitor.service";
import { ProtocolPauseController } from "./protocol-pause.controller";
import { ProtocolPauseService } from "./protocol-pause.service";
import { CapabilitiesController } from "./capabilities.controller";

@Module({
  imports: [ApiKeysModule, DatabaseModule, ContractsModule, ReleasesModule],
  controllers: [HealthController, ProtocolPauseController, CapabilitiesController],
  providers: [
    HealthService,
    DatabasePoolMonitorService,
    DatabaseMaintenanceMonitorService,
    DeploymentMetadataService,
    ProtocolPauseService,
    PauseAcknowledgementService,
    ClockSkewMonitorService,
    ProcessPressureMonitorService,
    SorobanRpcClient,
    ContractIdentityService,
    { provide: Clock, useClass: SystemClock },
  ],
  exports: [
    HealthService,
    ProtocolPauseService,
    PauseAcknowledgementService,
    ClockSkewMonitorService,
    ProcessPressureMonitorService,
    ContractIdentityService,
    DatabaseMaintenanceMonitorService,
  ],
})
export class HealthModule {}
