import { Keypair } from "@stellar/stellar-base";
import { sha256 } from "../../common/crypto/hash";
import { type AuthenticatedSession } from "../auth.types";
import { sep53MessageHash } from "../wallet-signature";

/**
 * Synthetic, ephemeral test fixtures for wallet signing intent origin binding.
 * All keypairs are generated dynamically per test run — no real secrets,
 * wallet material, or production credentials are stored.
 */

export const SYNTHETIC_ORIGIN_PRIMARY = "https://app.earnproof.example";
export const SYNTHETIC_ORIGIN_ALT = "https://evil.earnproof.example";
export const SYNTHETIC_ORIGIN_LOCALHOST = "http://localhost:3000";

export const SYNTHETIC_CONTRACT_PRIMARY =
  "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4";
export const SYNTHETIC_CONTRACT_ALT =
  "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";

export const SYNTHETIC_ROUTE_PRIMARY = "/v1/stellar/transactions/submit";
export const SYNTHETIC_ROUTE_ALT = "/v1/stellar/transactions/revoke";

export const SYNTHETIC_OPERATION_PRIMARY = "submit_income_proof";
export const SYNTHETIC_OPERATION_ALT = "revoke_income_proof";

export const SYNTHETIC_PAYLOAD_PRIMARY = {
  amountStroops: "150000000",
  asset: "USDC",
  period: "2026-Q1",
  proofId: "proof_synthetic_001",
};

export const SYNTHETIC_PAYLOAD_TAMPERED = {
  amountStroops: "999999999",
  asset: "USDC",
  period: "2026-Q1",
  proofId: "proof_synthetic_001",
};

export type SyntheticWalletSession = {
  keypair: Keypair;
  session: AuthenticatedSession;
  signMessage: (message: string) => string;
};

export function createSyntheticWalletSession(overrides?: {
  sessionId?: string;
  userId?: string;
  organizationId?: string;
  role?: string;
}): SyntheticWalletSession {
  const keypair = Keypair.random();
  const walletAddress = keypair.publicKey();
  const session: AuthenticatedSession = {
    id: overrides?.userId ?? "user_synthetic_1",
    sessionId: overrides?.sessionId ?? "sess_synthetic_1",
    walletAddress,
    walletHash: `sha256:${sha256(walletAddress)}`,
    role: overrides?.role ?? "USER",
    organizationId: overrides?.organizationId,
  };

  return {
    keypair,
    session,
    signMessage: (message: string) =>
      keypair.sign(sep53MessageHash(message)).toString("base64"),
  };
}
