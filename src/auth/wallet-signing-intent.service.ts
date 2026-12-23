import {
  BadRequestException,
  ConflictException,
  ForbiddenException,
  HttpException,
  HttpStatus,
  Injectable,
  Logger,
  Optional,
  UnauthorizedException,
} from "@nestjs/common";
import { ConfigService } from "@nestjs/config";
import { randomBytes, randomUUID } from "crypto";
import { Clock, SystemClock } from "../common/time/clock";
import {
  buildWalletSigningIntentMessage,
  computeSigningIntentBindingDigest,
  computeSigningPayloadDigest,
  isSupportedSigningIntentVersion,
  NONCE_PATTERN,
  normalizeSigningRoute,
  resolveSigningNetwork,
  validatePayloadDigest,
  validateSigningContract,
  validateSigningOperation,
  verifySigningIntentBindingDigest,
  WALLET_SIGNING_INTENT_VERSION,
  type WalletSigningIntentBindingFields,
  type WalletSigningIntentVersion,
} from "../common/crypto/signing-intent";
import { safeEqual } from "../common/crypto/timing-safe";
import { type StellarNetworkName } from "../stellar/stellar-network";
import { type AuthenticatedSession } from "./auth.types";
import { normalizeOrigin, OriginValidationError } from "./originNormalizer";
import {
  isValidWalletAddress,
  verifyWalletSignature,
} from "./wallet-signature";

export const DEFAULT_SIGNING_INTENT_TTL_MS = 5 * 60 * 1000;
export const MIN_SIGNING_INTENT_TTL_MS = 10 * 1000;
export const MAX_SIGNING_INTENT_TTL_MS = 15 * 60 * 1000;
export const MAX_ACTIVE_SIGNING_INTENTS = 10_000;
export const MAX_ACTIVE_INTENTS_PER_SESSION = 32;

export enum SigningIntentErrorCode {
  UNSUPPORTED_VERSION = "SIGNING_INTENT_UNSUPPORTED_VERSION",
  INVALID_ORIGIN = "SIGNING_INTENT_INVALID_ORIGIN",
  INVALID_ROUTE = "SIGNING_INTENT_INVALID_ROUTE",
  INVALID_NETWORK = "SIGNING_INTENT_INVALID_NETWORK",
  INVALID_CONTRACT = "SIGNING_INTENT_INVALID_CONTRACT",
  INVALID_OPERATION = "SIGNING_INTENT_INVALID_OPERATION",
  INVALID_PAYLOAD = "SIGNING_INTENT_INVALID_PAYLOAD",
  INVALID_NONCE = "SIGNING_INTENT_INVALID_NONCE",
  INVALID_WALLET = "SIGNING_INTENT_INVALID_WALLET",
  INVALID_TTL = "SIGNING_INTENT_INVALID_TTL",
  CAPACITY_EXCEEDED = "SIGNING_INTENT_CAPACITY_EXCEEDED",
  INTENT_NOT_FOUND = "SIGNING_INTENT_NOT_FOUND",
  INTENT_EXPIRED = "SIGNING_INTENT_EXPIRED",
  INTENT_REPLAYED = "SIGNING_INTENT_REPLAYED",
  INTENT_REVOKED = "SIGNING_INTENT_REVOKED",
  SESSION_MISMATCH = "SIGNING_INTENT_SESSION_MISMATCH",
  TENANT_MISMATCH = "SIGNING_INTENT_TENANT_MISMATCH",
  ORIGIN_MISMATCH = "SIGNING_INTENT_ORIGIN_MISMATCH",
  ROUTE_MISMATCH = "SIGNING_INTENT_ROUTE_MISMATCH",
  NETWORK_MISMATCH = "SIGNING_INTENT_NETWORK_MISMATCH",
  CONTRACT_MISMATCH = "SIGNING_INTENT_CONTRACT_MISMATCH",
  OPERATION_MISMATCH = "SIGNING_INTENT_OPERATION_MISMATCH",
  PAYLOAD_DIGEST_MISMATCH = "SIGNING_INTENT_PAYLOAD_DIGEST_MISMATCH",
  NONCE_MISMATCH = "SIGNING_INTENT_NONCE_MISMATCH",
  BINDING_DIGEST_MISMATCH = "SIGNING_INTENT_BINDING_DIGEST_MISMATCH",
  INVALID_SIGNATURE = "SIGNING_INTENT_INVALID_SIGNATURE",
}

export type IssueSigningIntentInput = {
  version?: string;
  route: string;
  network: StellarNetworkName | string;
  networkPassphrase?: string;
  contract: string;
  operation: string;
  payload?: unknown;
  payloadDigest?: string;
  ttlMs?: number;
};

export type ValidateSigningIntentInput = {
  intentId: string;
  version?: string;
  route: string;
  network: StellarNetworkName | string;
  networkPassphrase?: string;
  contract: string;
  operation: string;
  payload?: unknown;
  payloadDigest?: string;
  nonce: string;
  bindingDigest?: string;
  signature: string;
};

export type IssuedSigningIntent = {
  version: WalletSigningIntentVersion;
  intentId: string;
  origin: string;
  route: string;
  network: StellarNetworkName;
  networkPassphrase: string;
  contract: string;
  operation: string;
  payloadDigest: string;
  nonce: string;
  bindingDigest: string;
  message: string;
  issuedAt: string;
  expiresAt: string;
};

export type ValidatedSigningIntent = {
  version: WalletSigningIntentVersion;
  intentId: string;
  verified: true;
  bindingDigest: string;
  consumedAt: string;
};

export type SigningIntentStoreOptions = {
  maxActiveIntents?: number;
  maxActiveIntentsPerSession?: number;
  defaultTtlMs?: number;
  appUrl?: string;
};

type StoredSigningIntent = {
  fields: WalletSigningIntentBindingFields;
  bindingDigest: string;
  message: string;
  expiresAtMs: number;
  consumedAt: Date | null;
  revokedAt: Date | null;
};

@Injectable()
export class WalletSigningIntentService {
  private readonly logger = new Logger(WalletSigningIntentService.name);
  private readonly intents = new Map<string, StoredSigningIntent>();
  private readonly clock: Clock;
  private readonly appUrl: string | undefined;
  private readonly maxActiveIntents: number;
  private readonly maxActiveIntentsPerSession: number;
  private readonly defaultTtlMs: number;

  constructor(
    @Optional() clock?: Clock,
    @Optional() configService?: ConfigService,
    @Optional() options?: SigningIntentStoreOptions,
  ) {
    this.clock = clock ?? new SystemClock();
    this.appUrl = options?.appUrl ?? configService?.get<string>("appUrl");
    this.maxActiveIntents =
      options?.maxActiveIntents ?? MAX_ACTIVE_SIGNING_INTENTS;
    this.maxActiveIntentsPerSession =
      options?.maxActiveIntentsPerSession ?? MAX_ACTIVE_INTENTS_PER_SESSION;
    this.defaultTtlMs = options?.defaultTtlMs ?? DEFAULT_SIGNING_INTENT_TTL_MS;
  }

  /**
   * Issues a new wallet signing intent bound to the authenticated session,
   * normalized origin, route, Stellar network, Soroban contract, operation,
   * payload digest, single-use nonce, and bounded expiry.
   */
  issueIntent(
    session: AuthenticatedSession,
    input: IssueSigningIntentInput,
    requestOrigin?: string,
  ): IssuedSigningIntent {
    const version = this.resolveVersion(input.version);

    if (!isValidWalletAddress(session.walletAddress)) {
      throw new BadRequestException({
        code: SigningIntentErrorCode.INVALID_WALLET,
        message: "Authenticated session wallet address is invalid",
      });
    }

    const normalizedOrigin = this.resolveOrigin(requestOrigin);
    const normalizedRoute = this.resolveRoute(input.route);
    const { network, networkPassphrase } = this.resolveNetwork(
      input.network,
      input.networkPassphrase,
    );
    const contract = this.resolveContract(input.contract);
    const operation = this.resolveOperation(input.operation);
    const payloadDigest = this.resolvePayloadDigest(
      input.payload,
      input.payloadDigest,
    );
    const ttlMs = this.resolveTtlMs(input.ttlMs);

    const now = this.clock.now();
    this.pruneExpired(now.getTime());

    this.assertCapacity(session.sessionId);

    const intentId = randomUUID();
    const nonce = randomBytes(24).toString("base64url");
    const expiresAtMs = now.getTime() + ttlMs;
    const issuedAt = now.toISOString();
    const expiresAt = new Date(expiresAtMs).toISOString();

    const fields: WalletSigningIntentBindingFields = {
      version,
      intentId,
      sessionId: session.sessionId,
      userId: session.id,
      tenantId: session.organizationId ?? null,
      walletAddress: session.walletAddress,
      origin: normalizedOrigin,
      route: normalizedRoute,
      network,
      networkPassphrase,
      contract,
      operation,
      payloadDigest,
      nonce,
      issuedAt,
      expiresAt,
    };

    const bindingDigest = computeSigningIntentBindingDigest(fields);
    const message = buildWalletSigningIntentMessage(fields, bindingDigest);

    this.intents.set(intentId, {
      fields,
      bindingDigest,
      message,
      expiresAtMs,
      consumedAt: null,
      revokedAt: null,
    });

    return {
      version,
      intentId,
      origin: normalizedOrigin,
      route: normalizedRoute,
      network,
      networkPassphrase,
      contract,
      operation,
      payloadDigest,
      nonce,
      bindingDigest,
      message,
      issuedAt,
      expiresAt,
    };
  }

  /**
   * Validates and atomically consumes a wallet signing intent.
   *
   * Guarantees:
   * - Rejects unknown/unsupported schema versions.
   * - Enforces exact-boundary expiry (`now >= expiresAt` is expired).
   * - Enforces single-use consumption (prevents replay and concurrent races).
   * - Enforces session, user, wallet, and tenant isolation.
   * - Enforces exact binding for origin, route, network, contract, operation,
   *   payload digest, nonce, and binding digest.
   * - Marks the intent consumed before Ed25519 signature verification so a
   *   failed signature cannot be retried as a signature oracle.
   */
  validateAndConsumeIntent(
    session: AuthenticatedSession,
    input: ValidateSigningIntentInput,
    requestOrigin?: string,
  ): ValidatedSigningIntent {
    const version = this.resolveVersion(input.version);
    const normalizedOrigin = this.resolveOrigin(requestOrigin);
    const normalizedRoute = this.resolveRoute(input.route);
    const { network, networkPassphrase } = this.resolveNetwork(
      input.network,
      input.networkPassphrase,
    );
    const contract = this.resolveContract(input.contract);
    const operation = this.resolveOperation(input.operation);
    const payloadDigest = this.resolvePayloadDigest(
      input.payload,
      input.payloadDigest,
    );

    if (typeof input.nonce !== "string" || !NONCE_PATTERN.test(input.nonce)) {
      throw new BadRequestException({
        code: SigningIntentErrorCode.INVALID_NONCE,
        message: "Signing intent nonce is malformed",
      });
    }

    const record = this.intents.get(input.intentId);
    if (!record) {
      throw new UnauthorizedException({
        code: SigningIntentErrorCode.INTENT_NOT_FOUND,
        message: "Signing intent not found or unavailable",
      });
    }

    if (record.revokedAt !== null) {
      throw new UnauthorizedException({
        code: SigningIntentErrorCode.INTENT_REVOKED,
        message: "Signing intent has been revoked",
      });
    }

    const now = this.clock.now();
    if (now.getTime() >= record.expiresAtMs) {
      throw new UnauthorizedException({
        code: SigningIntentErrorCode.INTENT_EXPIRED,
        message: "Signing intent has expired",
      });
    }

    if (record.consumedAt !== null) {
      throw new ConflictException({
        code: SigningIntentErrorCode.INTENT_REPLAYED,
        message: "Signing intent has already been consumed",
      });
    }

    const { fields } = record;

    // Authorization & tenant isolation checks
    const callerTenantId = session.organizationId ?? null;
    if (
      !safeEqual(fields.tenantId ?? "", callerTenantId ?? "") ||
      (fields.tenantId === null) !== (callerTenantId === null)
    ) {
      throw new ForbiddenException({
        code: SigningIntentErrorCode.TENANT_MISMATCH,
        message: "Signing intent is bound to a different tenant",
      });
    }

    if (
      !safeEqual(fields.sessionId, session.sessionId) ||
      !safeEqual(fields.userId, session.id) ||
      !safeEqual(fields.walletAddress, session.walletAddress)
    ) {
      throw new ForbiddenException({
        code: SigningIntentErrorCode.SESSION_MISMATCH,
        message: "Signing intent is bound to a different authenticated session",
      });
    }

    if (!safeEqual(fields.version, version)) {
      throw new BadRequestException({
        code: SigningIntentErrorCode.UNSUPPORTED_VERSION,
        message: "Signing intent version mismatch",
      });
    }

    // Origin, route, network, contract, operation, payload, nonce binding checks
    if (!safeEqual(fields.origin, normalizedOrigin)) {
      this.logger.warn(
        "[WalletSigningIntent] Origin mismatch rejected for intent",
        { intentId: input.intentId },
      );
      throw new ForbiddenException({
        code: SigningIntentErrorCode.ORIGIN_MISMATCH,
        message: "Signing intent origin does not match request origin",
      });
    }

    if (!safeEqual(fields.route, normalizedRoute)) {
      throw new ForbiddenException({
        code: SigningIntentErrorCode.ROUTE_MISMATCH,
        message: "Signing intent route does not match request route",
      });
    }

    if (
      !safeEqual(fields.network, network) ||
      !safeEqual(fields.networkPassphrase, networkPassphrase)
    ) {
      throw new ForbiddenException({
        code: SigningIntentErrorCode.NETWORK_MISMATCH,
        message: "Signing intent network does not match request network",
      });
    }

    if (!safeEqual(fields.contract, contract)) {
      throw new ForbiddenException({
        code: SigningIntentErrorCode.CONTRACT_MISMATCH,
        message: "Signing intent contract does not match request contract",
      });
    }

    if (!safeEqual(fields.operation, operation)) {
      throw new ForbiddenException({
        code: SigningIntentErrorCode.OPERATION_MISMATCH,
        message: "Signing intent operation does not match request operation",
      });
    }

    if (!safeEqual(fields.payloadDigest, payloadDigest)) {
      throw new ForbiddenException({
        code: SigningIntentErrorCode.PAYLOAD_DIGEST_MISMATCH,
        message: "Signing intent payload digest does not match request payload",
      });
    }

    if (!safeEqual(fields.nonce, input.nonce)) {
      throw new UnauthorizedException({
        code: SigningIntentErrorCode.NONCE_MISMATCH,
        message: "Signing intent nonce mismatch",
      });
    }

    if (
      !verifySigningIntentBindingDigest(fields, record.bindingDigest) ||
      (input.bindingDigest !== undefined &&
        !safeEqual(input.bindingDigest, record.bindingDigest))
    ) {
      throw new UnauthorizedException({
        code: SigningIntentErrorCode.BINDING_DIGEST_MISMATCH,
        message: "Signing intent binding digest mismatch",
      });
    }

    // Atomically mark consumed before signature verification so a failed
    // signature cannot be retried as a signature oracle.
    record.consumedAt = now;

    const isValidSignature = verifyWalletSignature(
      fields.walletAddress,
      record.message,
      input.signature,
    );

    if (!isValidSignature) {
      throw new UnauthorizedException({
        code: SigningIntentErrorCode.INVALID_SIGNATURE,
        message: "Wallet signature verification failed for signing intent",
      });
    }

    return {
      version: fields.version,
      intentId: fields.intentId,
      verified: true,
      bindingDigest: record.bindingDigest,
      consumedAt: now.toISOString(),
    };
  }

  /**
   * Revokes all unconsumed intents belonging to a session (e.g. on logout
   * or session revocation) to prevent stale-state execution.
   */
  revokeSessionIntents(sessionId: string): number {
    const now = this.clock.now();
    let revokedCount = 0;
    for (const record of this.intents.values()) {
      if (
        record.fields.sessionId === sessionId &&
        record.consumedAt === null &&
        record.revokedAt === null
      ) {
        record.revokedAt = now;
        revokedCount += 1;
      }
    }
    return revokedCount;
  }

  /**
   * Removes expired entries from the bounded store and returns the number pruned.
   */
  pruneExpired(nowMs: number = this.clock.nowMs()): number {
    let pruned = 0;
    for (const [id, record] of this.intents.entries()) {
      if (nowMs >= record.expiresAtMs) {
        this.intents.delete(id);
        pruned += 1;
      }
    }
    return pruned;
  }

  /**
   * Returns current operational metrics for monitoring and evidence.
   */
  getOperationalMetrics(): {
    totalTrackedIntents: number;
    activePendingIntents: number;
    maxActiveIntents: number;
    maxActiveIntentsPerSession: number;
  } {
    const nowMs = this.clock.nowMs();
    let activePendingIntents = 0;
    for (const record of this.intents.values()) {
      if (
        record.consumedAt === null &&
        record.revokedAt === null &&
        nowMs < record.expiresAtMs
      ) {
        activePendingIntents += 1;
      }
    }
    return {
      totalTrackedIntents: this.intents.size,
      activePendingIntents,
      maxActiveIntents: this.maxActiveIntents,
      maxActiveIntentsPerSession: this.maxActiveIntentsPerSession,
    };
  }

  private resolveVersion(rawVersion?: string): WalletSigningIntentVersion {
    const candidate = rawVersion ?? WALLET_SIGNING_INTENT_VERSION;
    if (!isSupportedSigningIntentVersion(candidate)) {
      throw new BadRequestException({
        code: SigningIntentErrorCode.UNSUPPORTED_VERSION,
        message: `Unsupported signing intent version "${candidate}"`,
      });
    }
    return candidate;
  }

  private resolveOrigin(requestOrigin?: string): string {
    const originToValidate = requestOrigin ?? this.appUrl ?? "";
    try {
      return normalizeOrigin(originToValidate);
    } catch (error) {
      if (error instanceof OriginValidationError) {
        throw new BadRequestException({
          code: SigningIntentErrorCode.INVALID_ORIGIN,
          message: `Invalid signing request origin: ${error.reason}`,
        });
      }
      throw new BadRequestException({
        code: SigningIntentErrorCode.INVALID_ORIGIN,
        message: "Invalid signing request origin",
      });
    }
  }

  private resolveRoute(rawRoute: string): string {
    try {
      return normalizeSigningRoute(rawRoute);
    } catch {
      throw new BadRequestException({
        code: SigningIntentErrorCode.INVALID_ROUTE,
        message: "Invalid signing intent route",
      });
    }
  }

  private resolveNetwork(
    network: string,
    networkPassphrase?: string,
  ): { network: StellarNetworkName; networkPassphrase: string } {
    try {
      return resolveSigningNetwork(network, networkPassphrase);
    } catch {
      throw new BadRequestException({
        code: SigningIntentErrorCode.INVALID_NETWORK,
        message: "Invalid Stellar network or mismatched network passphrase",
      });
    }
  }

  private resolveContract(rawContract: string): string {
    try {
      return validateSigningContract(rawContract);
    } catch {
      throw new BadRequestException({
        code: SigningIntentErrorCode.INVALID_CONTRACT,
        message: "Invalid Stellar Soroban contract address",
      });
    }
  }

  private resolveOperation(rawOperation: string): string {
    try {
      return validateSigningOperation(rawOperation);
    } catch {
      throw new BadRequestException({
        code: SigningIntentErrorCode.INVALID_OPERATION,
        message: "Invalid signing intent operation",
      });
    }
  }

  private resolvePayloadDigest(
    payload: unknown,
    payloadDigest?: string,
  ): string {
    const hasPayload = payload !== undefined;
    const hasDigest = payloadDigest !== undefined;
    if (hasPayload === hasDigest) {
      throw new BadRequestException({
        code: SigningIntentErrorCode.INVALID_PAYLOAD,
        message: "Provide exactly one of payload or payloadDigest",
      });
    }
    try {
      if (hasDigest) {
        return validatePayloadDigest(payloadDigest);
      }
      return computeSigningPayloadDigest(payload);
    } catch {
      throw new BadRequestException({
        code: SigningIntentErrorCode.INVALID_PAYLOAD,
        message: "Invalid signing payload or payloadDigest",
      });
    }
  }

  private resolveTtlMs(ttlMs?: number): number {
    const resolved = ttlMs ?? this.defaultTtlMs;
    if (
      !Number.isInteger(resolved) ||
      resolved < MIN_SIGNING_INTENT_TTL_MS ||
      resolved > MAX_SIGNING_INTENT_TTL_MS
    ) {
      throw new BadRequestException({
        code: SigningIntentErrorCode.INVALID_TTL,
        message: `Signing intent TTL must be an integer between ${MIN_SIGNING_INTENT_TTL_MS} and ${MAX_SIGNING_INTENT_TTL_MS} ms`,
      });
    }
    return resolved;
  }

  private assertCapacity(sessionId: string): void {
    if (this.intents.size >= this.maxActiveIntents) {
      throw new HttpException(
        {
          code: SigningIntentErrorCode.CAPACITY_EXCEEDED,
          message: "Signing intent store capacity exceeded",
        },
        HttpStatus.TOO_MANY_REQUESTS,
      );
    }

    let sessionActiveCount = 0;
    for (const record of this.intents.values()) {
      if (
        record.fields.sessionId === sessionId &&
        record.consumedAt === null &&
        record.revokedAt === null
      ) {
        sessionActiveCount += 1;
      }
    }

    if (sessionActiveCount >= this.maxActiveIntentsPerSession) {
      throw new HttpException(
        {
          code: SigningIntentErrorCode.CAPACITY_EXCEEDED,
          message: "Maximum active signing intents per session exceeded",
        },
        HttpStatus.TOO_MANY_REQUESTS,
      );
    }
  }
}
