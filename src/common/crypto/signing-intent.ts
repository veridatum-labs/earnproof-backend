import { canonicalize } from "./canonicalize";
import { sha256 } from "./hash";
import { safeEqual } from "./timing-safe";
import {
  passphraseMatchesNetwork,
  STELLAR_CONTRACT_ADDRESS_PATTERN,
  STELLAR_NETWORK_NAMES,
  STELLAR_NETWORK_PASSPHRASES,
  STELLAR_SECRET_SEED_PATTERN,
  type StellarNetworkName,
} from "../../stellar/stellar-network";

/**
 * Current version of the wallet signing intent binding schema.
 * Incrementing this value requires explicit migration handling so legacy
 * or unknown versions are rejected deterministically.
 */
export const WALLET_SIGNING_INTENT_VERSION = "v1" as const;

export const SUPPORTED_WALLET_SIGNING_INTENT_VERSIONS = [
  WALLET_SIGNING_INTENT_VERSION,
] as const;

export type WalletSigningIntentVersion =
  (typeof SUPPORTED_WALLET_SIGNING_INTENT_VERSIONS)[number];

export const SIGNING_INTENT_DOMAIN_SEPARATOR =
  "earnproof.wallet.signing-intent.v1" as const;

export const PAYLOAD_DIGEST_PATTERN = /^sha256:[a-f0-9]{64}$/;
export const OPERATION_NAME_PATTERN = /^[a-zA-Z0-9_.:-]{1,128}$/;
export const ROUTE_PATH_PATTERN = /^\/[a-zA-Z0-9/_.:-]{1,255}$/;
export const NONCE_PATTERN = /^[A-Za-z0-9_-]{16,128}$/;

export type WalletSigningIntentBindingFields = {
  version: WalletSigningIntentVersion;
  intentId: string;
  sessionId: string;
  userId: string;
  tenantId: string | null;
  walletAddress: string;
  origin: string;
  route: string;
  network: StellarNetworkName;
  networkPassphrase: string;
  contract: string;
  operation: string;
  payloadDigest: string;
  nonce: string;
  issuedAt: string;
  expiresAt: string;
};

export function isSupportedSigningIntentVersion(
  version: unknown,
): version is WalletSigningIntentVersion {
  return (
    typeof version === "string" &&
    (SUPPORTED_WALLET_SIGNING_INTENT_VERSIONS as readonly string[]).includes(
      version,
    )
  );
}

/**
 * Normalizes and validates an API route path for signing intent binding.
 * Rejects query strings, fragments, whitespace, path traversal, and secret seeds.
 */
export function normalizeSigningRoute(rawRoute: string): string {
  if (typeof rawRoute !== "string") {
    throw new Error("Route must be a non-empty string");
  }
  const trimmed = rawRoute.trim();
  if (
    !trimmed ||
    trimmed.includes("?") ||
    trimmed.includes("#") ||
    trimmed.includes("..") ||
    trimmed.includes("//") ||
    STELLAR_SECRET_SEED_PATTERN.test(trimmed) ||
    !ROUTE_PATH_PATTERN.test(trimmed)
  ) {
    throw new Error("Invalid signing intent route");
  }
  return trimmed.length > 1 && trimmed.endsWith("/")
    ? trimmed.slice(0, -1)
    : trimmed;
}

/**
 * Validates a canonical operation name for signing intent binding.
 */
export function validateSigningOperation(rawOperation: string): string {
  if (typeof rawOperation !== "string") {
    throw new Error("Operation must be a non-empty string");
  }
  const trimmed = rawOperation.trim();
  if (
    !trimmed ||
    STELLAR_SECRET_SEED_PATTERN.test(trimmed) ||
    !OPERATION_NAME_PATTERN.test(trimmed)
  ) {
    throw new Error("Invalid signing intent operation");
  }
  return trimmed;
}

/**
 * Validates a Stellar Soroban contract address (strkey "C" version byte).
 */
export function validateSigningContract(rawContract: string): string {
  if (typeof rawContract !== "string") {
    throw new Error("Contract must be a valid Stellar contract address");
  }
  const trimmed = rawContract.trim();
  if (
    !STELLAR_CONTRACT_ADDRESS_PATTERN.test(trimmed) ||
    STELLAR_SECRET_SEED_PATTERN.test(trimmed)
  ) {
    throw new Error("Invalid Stellar contract address");
  }
  return trimmed;
}

/**
 * Validates a Stellar network name and optional passphrase, returning both
 * canonical values. Rejects mismatched name/passphrase pairs.
 */
export function resolveSigningNetwork(
  network: string,
  networkPassphrase?: string,
): { network: StellarNetworkName; networkPassphrase: string } {
  if (
    typeof network !== "string" ||
    !(STELLAR_NETWORK_NAMES as readonly string[]).includes(network)
  ) {
    throw new Error("Unsupported Stellar network");
  }
  const typedNetwork = network as StellarNetworkName;
  const canonicalPassphrase = STELLAR_NETWORK_PASSPHRASES[typedNetwork];
  if (
    networkPassphrase !== undefined &&
    !passphraseMatchesNetwork(typedNetwork, networkPassphrase)
  ) {
    throw new Error("Network passphrase does not match network");
  }
  return {
    network: typedNetwork,
    networkPassphrase: canonicalPassphrase,
  };
}

/**
 * Computes a deterministic, version-prefixed SHA-256 digest over a canonicalized
 * signing payload. Rejects undefined values and Stellar secret seeds.
 */
export function computeSigningPayloadDigest(payload: unknown): string {
  if (payload === undefined) {
    throw new Error("Signing payload must be defined");
  }
  const canonical = canonicalize(payload);
  if (STELLAR_SECRET_SEED_PATTERN.test(canonical)) {
    throw new Error("Signing payload must not contain a Stellar secret seed");
  }
  return `sha256:${sha256(canonical)}`;
}

/**
 * Validates a pre-computed payload digest string (`sha256:<64-lowercase-hex>`).
 */
export function validatePayloadDigest(digest: string): string {
  if (typeof digest !== "string" || !PAYLOAD_DIGEST_PATTERN.test(digest)) {
    throw new Error("Invalid payload digest format");
  }
  return digest;
}

/**
 * Computes a domain-separated SHA-256 binding digest over every bound field
 * of a wallet signing intent.
 */
export function computeSigningIntentBindingDigest(
  fields: WalletSigningIntentBindingFields,
): string {
  const canonical = canonicalize({
    domain: SIGNING_INTENT_DOMAIN_SEPARATOR,
    version: fields.version,
    intentId: fields.intentId,
    sessionId: fields.sessionId,
    userId: fields.userId,
    tenantId: fields.tenantId,
    walletAddress: fields.walletAddress,
    origin: fields.origin,
    route: fields.route,
    network: fields.network,
    networkPassphrase: fields.networkPassphrase,
    contract: fields.contract,
    operation: fields.operation,
    payloadDigest: fields.payloadDigest,
    nonce: fields.nonce,
    issuedAt: fields.issuedAt,
    expiresAt: fields.expiresAt,
  });
  return `sha256:${sha256(canonical)}`;
}

/**
 * Builds the deterministic human-readable SEP-53 signing message that binds
 * every security-critical attribute of the wallet signing request.
 */
export function buildWalletSigningIntentMessage(
  fields: WalletSigningIntentBindingFields,
  bindingDigest: string,
): string {
  return [
    "EarnProof wallet signing intent",
    `Version: ${fields.version}`,
    `Intent ID: ${fields.intentId}`,
    `Session: ${fields.sessionId}`,
    `User: ${fields.userId}`,
    `Tenant: ${fields.tenantId ?? "none"}`,
    `Wallet: ${fields.walletAddress}`,
    `Origin: ${fields.origin}`,
    `Route: ${fields.route}`,
    `Network: ${fields.network}`,
    `Network Passphrase: ${fields.networkPassphrase}`,
    `Contract: ${fields.contract}`,
    `Operation: ${fields.operation}`,
    `Payload Digest: ${fields.payloadDigest}`,
    `Nonce: ${fields.nonce}`,
    `Issued At: ${fields.issuedAt}`,
    `Expires At: ${fields.expiresAt}`,
    `Binding Digest: ${bindingDigest}`,
  ].join("\n");
}

/**
 * Constant-time equality check for two signing intent binding digests.
 */
export function verifySigningIntentBindingDigest(
  fields: WalletSigningIntentBindingFields,
  expectedDigest: string,
): boolean {
  const actualDigest = computeSigningIntentBindingDigest(fields);
  return safeEqual(actualDigest, expectedDigest);
}
