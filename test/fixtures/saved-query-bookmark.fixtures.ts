import type { AuthenticatedUser } from "../../src/auth/auth.types";
import { SAVED_QUERY_BOOKMARK_CONTRACT_VERSION } from "../../src/common/crypto/bookmark-integrity";

/**
 * Synthetic fixtures for saved-query bookmark tests.
 * Zero secrets, wallet material, private proof data, or production credentials.
 */
export const SYNTHETIC_BOOKMARK_USER: AuthenticatedUser = {
  id: "usr_bm_synthetic_001",
  walletAddress: "GSYNTHETICBOOKMARKUSER00000000000000000000000000000000001",
  walletHash: "a".repeat(64),
  role: "USER",
  organizationId: "org_bm_synthetic_001",
};

export const SYNTHETIC_BOOKMARK_OTHER_USER: AuthenticatedUser = {
  id: "usr_bm_synthetic_002",
  walletAddress: "GSYNTHETICBOOKMARKUSER00000000000000000000000000000000002",
  walletHash: "b".repeat(64),
  role: "USER",
  organizationId: "org_bm_synthetic_001",
};

export const SYNTHETIC_BOOKMARK_OTHER_TENANT_USER: AuthenticatedUser = {
  id: "usr_bm_synthetic_001",
  walletAddress: "GSYNTHETICBOOKMARKUSER00000000000000000000000000000000001",
  walletHash: "a".repeat(64),
  role: "USER",
  organizationId: "org_bm_synthetic_999",
};

export const SYNTHETIC_VALID_BOOKMARK_REQUEST = {
  contractVersion: SAVED_QUERY_BOOKMARK_CONTRACT_VERSION,
  resource: "proofs",
  resourceVersion: "v1",
  network: "testnet",
  tenantId: "org_bm_synthetic_001",
  filter: {
    assetCode: " USDC ",
    status: "ACTIVE",
    period: { from: "2026-01-01", to: "2026-12-31" },
  },
  sort: [
    { field: "createdAt", direction: "desc" as const },
    { field: "id", direction: "asc" as const },
  ],
  cursor: "eyJ2IjoxLCJrIjoiMjAyNi0xMi0wMVQwMDowMDowMC4wMDBaIiwiaWQiOiJwXzEifQ",
  ttlSeconds: 3600,
  label: "Active USDC proofs",
  oneTimeUse: false,
};
