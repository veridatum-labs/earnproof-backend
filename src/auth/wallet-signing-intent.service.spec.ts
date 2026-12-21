import { HttpException } from "@nestjs/common";
import { Clock } from "../common/time/clock";
import { computeSigningPayloadDigest } from "../common/crypto/signing-intent";
import { STELLAR_NETWORK_PASSPHRASES } from "../stellar/stellar-network";
import {
  SigningIntentErrorCode,
  WalletSigningIntentService,
} from "./wallet-signing-intent.service";
import {
  createSyntheticWalletSession,
  SYNTHETIC_CONTRACT_ALT,
  SYNTHETIC_CONTRACT_PRIMARY,
  SYNTHETIC_OPERATION_ALT,
  SYNTHETIC_OPERATION_PRIMARY,
  SYNTHETIC_ORIGIN_ALT,
  SYNTHETIC_ORIGIN_LOCALHOST,
  SYNTHETIC_ORIGIN_PRIMARY,
  SYNTHETIC_PAYLOAD_PRIMARY,
  SYNTHETIC_PAYLOAD_TAMPERED,
  SYNTHETIC_ROUTE_ALT,
  SYNTHETIC_ROUTE_PRIMARY,
} from "./__fixtures__/wallet-signing-intent.fixtures";

class TestClock extends Clock {
  private currentMs: number;

  constructor(initialIso = "2026-12-21T12:00:00.000Z") {
    super();
    this.currentMs = Date.parse(initialIso);
  }

  now(): Date {
    return new Date(this.currentMs);
  }

  advanceMs(deltaMs: number): void {
    this.currentMs += deltaMs;
  }
}

function getErrorCode(fn: () => unknown): string | undefined {
  try {
    fn();
    return undefined;
  } catch (error) {
    if (error instanceof HttpException) {
      const response = error.getResponse() as { code?: string };
      return response.code;
    }
    throw error;
  }
}

describe("WalletSigningIntentService", () => {
  let clock: TestClock;
  let service: WalletSigningIntentService;

  beforeEach(() => {
    clock = new TestClock("2026-12-21T12:00:00.000Z");
    service = new WalletSigningIntentService(clock, undefined, {
      appUrl: SYNTHETIC_ORIGIN_PRIMARY,
      maxActiveIntents: 10,
      maxActiveIntentsPerSession: 4,
    });
  });

  describe("positive flows", () => {
    it("issues and validates a signing intent bound to session, tenant, origin, route, network, contract, operation, payload, nonce, and expiry", () => {
      const wallet = createSyntheticWalletSession({
        organizationId: "tenant_alpha",
      });

      const issued = service.issueIntent(
        wallet.session,
        {
          route: SYNTHETIC_ROUTE_PRIMARY,
          network: "testnet",
          contract: SYNTHETIC_CONTRACT_PRIMARY,
          operation: SYNTHETIC_OPERATION_PRIMARY,
          payload: SYNTHETIC_PAYLOAD_PRIMARY,
        },
        `${SYNTHETIC_ORIGIN_PRIMARY}/some/path`,
      );

      expect(issued.version).toBe("v1");
      expect(issued.origin).toBe(SYNTHETIC_ORIGIN_PRIMARY);
      expect(issued.networkPassphrase).toBe(STELLAR_NETWORK_PASSPHRASES.testnet);

      const signature = wallet.signMessage(issued.message);
      const result = service.validateAndConsumeIntent(
        wallet.session,
        {
          intentId: issued.intentId,
          route: SYNTHETIC_ROUTE_PRIMARY,
          network: "testnet",
          networkPassphrase: STELLAR_NETWORK_PASSPHRASES.testnet,
          contract: SYNTHETIC_CONTRACT_PRIMARY,
          operation: SYNTHETIC_OPERATION_PRIMARY,
          payload: SYNTHETIC_PAYLOAD_PRIMARY,
          nonce: issued.nonce,
          bindingDigest: issued.bindingDigest,
          signature,
        },
        SYNTHETIC_ORIGIN_PRIMARY,
      );

      expect(result.verified).toBe(true);
      expect(result.intentId).toBe(issued.intentId);
      expect(result.bindingDigest).toBe(issued.bindingDigest);
    });

    it("supports pre-computed payloadDigest and http://localhost origins", () => {
      const wallet = createSyntheticWalletSession();
      const digest = computeSigningPayloadDigest(SYNTHETIC_PAYLOAD_PRIMARY);

      const issued = service.issueIntent(
        wallet.session,
        {
          route: SYNTHETIC_ROUTE_PRIMARY,
          network: "mainnet",
          contract: SYNTHETIC_CONTRACT_PRIMARY,
          operation: SYNTHETIC_OPERATION_PRIMARY,
          payloadDigest: digest,
          ttlMs: 60_000,
        },
        SYNTHETIC_ORIGIN_LOCALHOST,
      );

      const signature = wallet.signMessage(issued.message);
      const result = service.validateAndConsumeIntent(
        wallet.session,
        {
          intentId: issued.intentId,
          route: SYNTHETIC_ROUTE_PRIMARY,
          network: "mainnet",
          contract: SYNTHETIC_CONTRACT_PRIMARY,
          operation: SYNTHETIC_OPERATION_PRIMARY,
          payloadDigest: digest,
          nonce: issued.nonce,
          signature,
        },
        SYNTHETIC_ORIGIN_LOCALHOST,
      );

      expect(result.verified).toBe(true);
    });
  });

  describe("cross-origin, cross-session, cross-tenant, cross-network, and payload replay protection", () => {
    it("rejects replay from another origin", () => {
      const wallet = createSyntheticWalletSession();
      const issued = service.issueIntent(
        wallet.session,
        {
          route: SYNTHETIC_ROUTE_PRIMARY,
          network: "testnet",
          contract: SYNTHETIC_CONTRACT_PRIMARY,
          operation: SYNTHETIC_OPERATION_PRIMARY,
          payload: SYNTHETIC_PAYLOAD_PRIMARY,
        },
        SYNTHETIC_ORIGIN_PRIMARY,
      );
      const signature = wallet.signMessage(issued.message);

      const code = getErrorCode(() =>
        service.validateAndConsumeIntent(
          wallet.session,
          {
            intentId: issued.intentId,
            route: SYNTHETIC_ROUTE_PRIMARY,
            network: "testnet",
            contract: SYNTHETIC_CONTRACT_PRIMARY,
            operation: SYNTHETIC_OPERATION_PRIMARY,
            payload: SYNTHETIC_PAYLOAD_PRIMARY,
            nonce: issued.nonce,
            signature,
          },
          SYNTHETIC_ORIGIN_ALT,
        ),
      );
      expect(code).toBe(SigningIntentErrorCode.ORIGIN_MISMATCH);
    });

    it("rejects replay from another authenticated session", () => {
      const walletA = createSyntheticWalletSession({
        sessionId: "sess_a",
        organizationId: "tenant_1",
      });
      const walletB = createSyntheticWalletSession({
        sessionId: "sess_b",
        organizationId: "tenant_1",
      });
      const issued = service.issueIntent(
        walletA.session,
        {
          route: SYNTHETIC_ROUTE_PRIMARY,
          network: "testnet",
          contract: SYNTHETIC_CONTRACT_PRIMARY,
          operation: SYNTHETIC_OPERATION_PRIMARY,
          payload: SYNTHETIC_PAYLOAD_PRIMARY,
        },
        SYNTHETIC_ORIGIN_PRIMARY,
      );

      const code = getErrorCode(() =>
        service.validateAndConsumeIntent(
          walletB.session,
          {
            intentId: issued.intentId,
            route: SYNTHETIC_ROUTE_PRIMARY,
            network: "testnet",
            contract: SYNTHETIC_CONTRACT_PRIMARY,
            operation: SYNTHETIC_OPERATION_PRIMARY,
            payload: SYNTHETIC_PAYLOAD_PRIMARY,
            nonce: issued.nonce,
            signature: walletA.signMessage(issued.message),
          },
          SYNTHETIC_ORIGIN_PRIMARY,
        ),
      );
      expect(code).toBe(SigningIntentErrorCode.SESSION_MISMATCH);
    });

    it("rejects replay from another tenant", () => {
      const walletA = createSyntheticWalletSession({
        sessionId: "sess_a",
        organizationId: "tenant_alpha",
      });
      const crossTenantSession = {
        ...walletA.session,
        organizationId: "tenant_beta",
      };
      const issued = service.issueIntent(
        walletA.session,
        {
          route: SYNTHETIC_ROUTE_PRIMARY,
          network: "testnet",
          contract: SYNTHETIC_CONTRACT_PRIMARY,
          operation: SYNTHETIC_OPERATION_PRIMARY,
          payload: SYNTHETIC_PAYLOAD_PRIMARY,
        },
        SYNTHETIC_ORIGIN_PRIMARY,
      );

      const code = getErrorCode(() =>
        service.validateAndConsumeIntent(
          crossTenantSession,
          {
            intentId: issued.intentId,
            route: SYNTHETIC_ROUTE_PRIMARY,
            network: "testnet",
            contract: SYNTHETIC_CONTRACT_PRIMARY,
            operation: SYNTHETIC_OPERATION_PRIMARY,
            payload: SYNTHETIC_PAYLOAD_PRIMARY,
            nonce: issued.nonce,
            signature: walletA.signMessage(issued.message),
          },
          SYNTHETIC_ORIGIN_PRIMARY,
        ),
      );
      expect(code).toBe(SigningIntentErrorCode.TENANT_MISMATCH);
    });

    it("rejects replay on another network, route, contract, operation, or tampered payload", () => {
      const wallet = createSyntheticWalletSession();
      const issued = service.issueIntent(
        wallet.session,
        {
          route: SYNTHETIC_ROUTE_PRIMARY,
          network: "testnet",
          contract: SYNTHETIC_CONTRACT_PRIMARY,
          operation: SYNTHETIC_OPERATION_PRIMARY,
          payload: SYNTHETIC_PAYLOAD_PRIMARY,
        },
        SYNTHETIC_ORIGIN_PRIMARY,
      );
      const signature = wallet.signMessage(issued.message);
      const baseInput = {
        intentId: issued.intentId,
        route: SYNTHETIC_ROUTE_PRIMARY,
        network: "testnet" as const,
        contract: SYNTHETIC_CONTRACT_PRIMARY,
        operation: SYNTHETIC_OPERATION_PRIMARY,
        payload: SYNTHETIC_PAYLOAD_PRIMARY,
        nonce: issued.nonce,
        signature,
      };

      expect(
        getErrorCode(() =>
          service.validateAndConsumeIntent(
            wallet.session,
            { ...baseInput, network: "mainnet" },
            SYNTHETIC_ORIGIN_PRIMARY,
          ),
        ),
      ).toBe(SigningIntentErrorCode.NETWORK_MISMATCH);

      expect(
        getErrorCode(() =>
          service.validateAndConsumeIntent(
            wallet.session,
            { ...baseInput, route: SYNTHETIC_ROUTE_ALT },
            SYNTHETIC_ORIGIN_PRIMARY,
          ),
        ),
      ).toBe(SigningIntentErrorCode.ROUTE_MISMATCH);

      expect(
        getErrorCode(() =>
          service.validateAndConsumeIntent(
            wallet.session,
            { ...baseInput, contract: SYNTHETIC_CONTRACT_ALT },
            SYNTHETIC_ORIGIN_PRIMARY,
          ),
        ),
      ).toBe(SigningIntentErrorCode.CONTRACT_MISMATCH);

      expect(
        getErrorCode(() =>
          service.validateAndConsumeIntent(
            wallet.session,
            { ...baseInput, operation: SYNTHETIC_OPERATION_ALT },
            SYNTHETIC_ORIGIN_PRIMARY,
          ),
        ),
      ).toBe(SigningIntentErrorCode.OPERATION_MISMATCH);

      expect(
        getErrorCode(() =>
          service.validateAndConsumeIntent(
            wallet.session,
            { ...baseInput, payload: SYNTHETIC_PAYLOAD_TAMPERED },
            SYNTHETIC_ORIGIN_PRIMARY,
          ),
        ),
      ).toBe(SigningIntentErrorCode.PAYLOAD_DIGEST_MISMATCH);
    });
  });

  describe("exact-boundary expiry, replay, concurrency, stale-state, and signature oracle protection", () => {
    it("allows validation at expiresAt - 1ms and rejects at exact expiresAt", () => {
      const wallet = createSyntheticWalletSession();
      const issuedA = service.issueIntent(
        wallet.session,
        {
          route: SYNTHETIC_ROUTE_PRIMARY,
          network: "testnet",
          contract: SYNTHETIC_CONTRACT_PRIMARY,
          operation: SYNTHETIC_OPERATION_PRIMARY,
          payload: SYNTHETIC_PAYLOAD_PRIMARY,
          ttlMs: 30_000,
        },
        SYNTHETIC_ORIGIN_PRIMARY,
      );
      const issuedB = service.issueIntent(
        wallet.session,
        {
          route: SYNTHETIC_ROUTE_PRIMARY,
          network: "testnet",
          contract: SYNTHETIC_CONTRACT_PRIMARY,
          operation: SYNTHETIC_OPERATION_PRIMARY,
          payload: SYNTHETIC_PAYLOAD_PRIMARY,
          ttlMs: 30_000,
        },
        SYNTHETIC_ORIGIN_PRIMARY,
      );

      // Advance to 1ms before expiry -> valid
      clock.advanceMs(29_999);
      const ok = service.validateAndConsumeIntent(
        wallet.session,
        {
          intentId: issuedA.intentId,
          route: SYNTHETIC_ROUTE_PRIMARY,
          network: "testnet",
          contract: SYNTHETIC_CONTRACT_PRIMARY,
          operation: SYNTHETIC_OPERATION_PRIMARY,
          payload: SYNTHETIC_PAYLOAD_PRIMARY,
          nonce: issuedA.nonce,
          signature: wallet.signMessage(issuedA.message),
        },
        SYNTHETIC_ORIGIN_PRIMARY,
      );
      expect(ok.verified).toBe(true);

      // Advance 1ms to exact expiresAt -> expired
      clock.advanceMs(1);
      const code = getErrorCode(() =>
        service.validateAndConsumeIntent(
          wallet.session,
          {
            intentId: issuedB.intentId,
            route: SYNTHETIC_ROUTE_PRIMARY,
            network: "testnet",
            contract: SYNTHETIC_CONTRACT_PRIMARY,
            operation: SYNTHETIC_OPERATION_PRIMARY,
            payload: SYNTHETIC_PAYLOAD_PRIMARY,
            nonce: issuedB.nonce,
            signature: wallet.signMessage(issuedB.message),
          },
          SYNTHETIC_ORIGIN_PRIMARY,
        ),
      );
      expect(code).toBe(SigningIntentErrorCode.INTENT_EXPIRED);
    });

    it("allows exactly one winner under concurrent validation attempts and rejects replays", async () => {
      const wallet = createSyntheticWalletSession();
      const issued = service.issueIntent(
        wallet.session,
        {
          route: SYNTHETIC_ROUTE_PRIMARY,
          network: "testnet",
          contract: SYNTHETIC_CONTRACT_PRIMARY,
          operation: SYNTHETIC_OPERATION_PRIMARY,
          payload: SYNTHETIC_PAYLOAD_PRIMARY,
        },
        SYNTHETIC_ORIGIN_PRIMARY,
      );
      const signature = wallet.signMessage(issued.message);

      const attempts = Array.from({ length: 5 }, () =>
        Promise.resolve().then(() =>
          service.validateAndConsumeIntent(
            wallet.session,
            {
              intentId: issued.intentId,
              route: SYNTHETIC_ROUTE_PRIMARY,
              network: "testnet",
              contract: SYNTHETIC_CONTRACT_PRIMARY,
              operation: SYNTHETIC_OPERATION_PRIMARY,
              payload: SYNTHETIC_PAYLOAD_PRIMARY,
              nonce: issued.nonce,
              signature,
            },
            SYNTHETIC_ORIGIN_PRIMARY,
          ),
        ),
      );

      const settled = await Promise.allSettled(attempts);
      const fulfilled = settled.filter((r) => r.status === "fulfilled");
      const rejected = settled.filter((r) => r.status === "rejected");

      expect(fulfilled).toHaveLength(1);
      expect(rejected).toHaveLength(4);
      for (const item of rejected) {
        const err = item.reason as HttpException;
        expect((err.getResponse() as { code: string }).code).toBe(
          SigningIntentErrorCode.INTENT_REPLAYED,
        );
      }
    });

    it("consumes the intent on invalid signature so it cannot be retried as a signature oracle", () => {
      const wallet = createSyntheticWalletSession();
      const issued = service.issueIntent(
        wallet.session,
        {
          route: SYNTHETIC_ROUTE_PRIMARY,
          network: "testnet",
          contract: SYNTHETIC_CONTRACT_PRIMARY,
          operation: SYNTHETIC_OPERATION_PRIMARY,
          payload: SYNTHETIC_PAYLOAD_PRIMARY,
        },
        SYNTHETIC_ORIGIN_PRIMARY,
      );

      const firstCode = getErrorCode(() =>
        service.validateAndConsumeIntent(
          wallet.session,
          {
            intentId: issued.intentId,
            route: SYNTHETIC_ROUTE_PRIMARY,
            network: "testnet",
            contract: SYNTHETIC_CONTRACT_PRIMARY,
            operation: SYNTHETIC_OPERATION_PRIMARY,
            payload: SYNTHETIC_PAYLOAD_PRIMARY,
            nonce: issued.nonce,
            signature: "invalid-signature-bytes",
          },
          SYNTHETIC_ORIGIN_PRIMARY,
        ),
      );
      expect(firstCode).toBe(SigningIntentErrorCode.INVALID_SIGNATURE);

      // Even with a valid signature afterwards, the consumed intent cannot be replayed
      const secondCode = getErrorCode(() =>
        service.validateAndConsumeIntent(
          wallet.session,
          {
            intentId: issued.intentId,
            route: SYNTHETIC_ROUTE_PRIMARY,
            network: "testnet",
            contract: SYNTHETIC_CONTRACT_PRIMARY,
            operation: SYNTHETIC_OPERATION_PRIMARY,
            payload: SYNTHETIC_PAYLOAD_PRIMARY,
            nonce: issued.nonce,
            signature: wallet.signMessage(issued.message),
          },
          SYNTHETIC_ORIGIN_PRIMARY,
        ),
      );
      expect(secondCode).toBe(SigningIntentErrorCode.INTENT_REPLAYED);
    });

    it("invalidates pending intents when a session is revoked (stale-state protection)", () => {
      const wallet = createSyntheticWalletSession();
      const issued = service.issueIntent(
        wallet.session,
        {
          route: SYNTHETIC_ROUTE_PRIMARY,
          network: "testnet",
          contract: SYNTHETIC_CONTRACT_PRIMARY,
          operation: SYNTHETIC_OPERATION_PRIMARY,
          payload: SYNTHETIC_PAYLOAD_PRIMARY,
        },
        SYNTHETIC_ORIGIN_PRIMARY,
      );

      const revoked = service.revokeSessionIntents(wallet.session.sessionId);
      expect(revoked).toBe(1);

      const code = getErrorCode(() =>
        service.validateAndConsumeIntent(
          wallet.session,
          {
            intentId: issued.intentId,
            route: SYNTHETIC_ROUTE_PRIMARY,
            network: "testnet",
            contract: SYNTHETIC_CONTRACT_PRIMARY,
            operation: SYNTHETIC_OPERATION_PRIMARY,
            payload: SYNTHETIC_PAYLOAD_PRIMARY,
            nonce: issued.nonce,
            signature: wallet.signMessage(issued.message),
          },
          SYNTHETIC_ORIGIN_PRIMARY,
        ),
      );
      expect(code).toBe(SigningIntentErrorCode.INTENT_REVOKED);
    });
  });

  describe("input validation and operational bounds", () => {
    it("rejects invalid origins, unsupported versions, and out-of-bounds TTLs", () => {
      const wallet = createSyntheticWalletSession();
      const base = {
        route: SYNTHETIC_ROUTE_PRIMARY,
        network: "testnet" as const,
        contract: SYNTHETIC_CONTRACT_PRIMARY,
        operation: SYNTHETIC_OPERATION_PRIMARY,
        payload: SYNTHETIC_PAYLOAD_PRIMARY,
      };

      expect(
        getErrorCode(() => service.issueIntent(wallet.session, base, "null")),
      ).toBe(SigningIntentErrorCode.INVALID_ORIGIN);

      expect(
        getErrorCode(() => service.issueIntent(wallet.session, base, "*")),
      ).toBe(SigningIntentErrorCode.INVALID_ORIGIN);

      expect(
        getErrorCode(() =>
          service.issueIntent(wallet.session, base, "http://evil.example"),
        ),
      ).toBe(SigningIntentErrorCode.INVALID_ORIGIN);

      expect(
        getErrorCode(() =>
          service.issueIntent(
            wallet.session,
            { ...base, version: "v2" },
            SYNTHETIC_ORIGIN_PRIMARY,
          ),
        ),
      ).toBe(SigningIntentErrorCode.UNSUPPORTED_VERSION);

      expect(
        getErrorCode(() =>
          service.issueIntent(
            wallet.session,
            { ...base, ttlMs: 1_000 },
            SYNTHETIC_ORIGIN_PRIMARY,
          ),
        ),
      ).toBe(SigningIntentErrorCode.INVALID_TTL);
    });

    it("enforces per-session capacity and prunes expired intents", () => {
      const wallet = createSyntheticWalletSession();
      const base = {
        route: SYNTHETIC_ROUTE_PRIMARY,
        network: "testnet" as const,
        contract: SYNTHETIC_CONTRACT_PRIMARY,
        operation: SYNTHETIC_OPERATION_PRIMARY,
        payload: SYNTHETIC_PAYLOAD_PRIMARY,
        ttlMs: 10_000,
      };

      for (let i = 0; i < 4; i += 1) {
        service.issueIntent(wallet.session, base, SYNTHETIC_ORIGIN_PRIMARY);
      }

      expect(
        getErrorCode(() =>
          service.issueIntent(wallet.session, base, SYNTHETIC_ORIGIN_PRIMARY),
        ),
      ).toBe(SigningIntentErrorCode.CAPACITY_EXCEEDED);

      // Advance past expiry -> next issue prunes expired entries and succeeds
      clock.advanceMs(10_000);
      const fresh = service.issueIntent(
        wallet.session,
        base,
        SYNTHETIC_ORIGIN_PRIMARY,
      );
      expect(fresh.intentId).toBeDefined();
      expect(service.getOperationalMetrics().activePendingIntents).toBe(1);
    });
  });
});
