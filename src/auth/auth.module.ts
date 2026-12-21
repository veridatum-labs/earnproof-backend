import { Module } from "@nestjs/common";
import { AuthController } from "./auth.controller";
import { AuthService } from "./auth.service";
import { AuthTokenService } from "./auth-token.service";
import { SessionService } from "./session.service";
import { AuthGuard } from "../common/guards/auth.guard";
import { CleanupJob } from "./cleanup.job";
import { AuthAuditService } from "./auth-audit.service";
import { AuthRateLimiterService } from "./auth-rate-limiter.service";
import { Clock, SystemClock } from "../common/time/clock";
import { WalletRotationController } from "./wallet-rotation.controller";
import { WalletRotationService } from "./wallet-rotation.service";
import { RecentAuthService } from "./recent-auth.service";
import { RecentAuthGuard } from "../common/guards/recent-auth.guard";
import { VersionedHashService } from "../common/crypto/versioned-hash.service";
import { SessionRiskService } from "./session-risk.service";
import { WalletSigningIntentController } from "./wallet-signing-intent.controller";
import { WalletSigningIntentService } from "./wallet-signing-intent.service";

@Module({
  controllers: [
    AuthController,
    WalletRotationController,
    WalletSigningIntentController,
  ],
  providers: [
    AuthService,
    AuthTokenService,
    SessionService,
    AuthAuditService,
    AuthRateLimiterService,
    AuthGuard,
    CleanupJob,
    WalletRotationService,
    WalletSigningIntentService,
    { provide: Clock, useClass: SystemClock },
    RecentAuthService,
    RecentAuthGuard,
    VersionedHashService,
    SessionRiskService,
  ],
  exports: [
    SessionService,
    AuthTokenService,
    AuthGuard,
    AuthAuditService,
    RecentAuthService,
    RecentAuthGuard,
    VersionedHashService,
    SessionRiskService,
    WalletSigningIntentService,
  ],
})
export class AuthModule {}