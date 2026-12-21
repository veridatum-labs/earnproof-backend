jest.mock("../common/guards/auth.guard", () => ({
  AuthGuard: class MockAuthGuard {},
}));

import { WalletSigningIntentController } from "./wallet-signing-intent.controller";
import { WalletSigningIntentService } from "./wallet-signing-intent.service";
import {
  createSyntheticWalletSession,
  SYNTHETIC_CONTRACT_PRIMARY,
  SYNTHETIC_OPERATION_PRIMARY,
  SYNTHETIC_ORIGIN_PRIMARY,
  SYNTHETIC_PAYLOAD_PRIMARY,
  SYNTHETIC_ROUTE_PRIMARY,
} from "./__fixtures__/wallet-signing-intent.fixtures";

describe("WalletSigningIntentController", () => {
  let service: WalletSigningIntentService;
  let controller: WalletSigningIntentController;

  beforeEach(() => {
    service = new WalletSigningIntentService(undefined, undefined, {
      appUrl: SYNTHETIC_ORIGIN_PRIMARY,
    });
    controller = new WalletSigningIntentController(service);
  });

  it("issues and validates a wallet signing intent through the versioned controller", () => {
    const wallet = createSyntheticWalletSession({
      organizationId: "tenant_ctrl",
    });

    const issued = controller.issue(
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

    expect(issued.version).toBe("v1");
    expect(issued.origin).toBe(SYNTHETIC_ORIGIN_PRIMARY);

    const validated = controller.validate(
      wallet.session,
      issued.intentId,
      {
        route: SYNTHETIC_ROUTE_PRIMARY,
        network: "testnet",
        contract: SYNTHETIC_CONTRACT_PRIMARY,
        operation: SYNTHETIC_OPERATION_PRIMARY,
        payload: SYNTHETIC_PAYLOAD_PRIMARY,
        nonce: issued.nonce,
        bindingDigest: issued.bindingDigest,
        signature: wallet.signMessage(issued.message),
      },
      SYNTHETIC_ORIGIN_PRIMARY,
    );

    expect(validated.verified).toBe(true);
    expect(validated.intentId).toBe(issued.intentId);
    expect(validated.bindingDigest).toBe(issued.bindingDigest);
  });
});
