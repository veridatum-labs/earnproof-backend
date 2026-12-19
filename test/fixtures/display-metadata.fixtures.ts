import { STELLAR_NETWORK_PASSPHRASES } from "../../src/stellar/stellar-network";

/**
 * Synthetic fixtures for Issue #506 display metadata tests.
 * Zero secrets, wallet material, private proof data, or production credentials.
 */
export const SYNTHETIC_DISPLAY_TIMESTAMP_ISO = "2026-12-19T14:30:45.123Z";
export const SYNTHETIC_DISPLAY_TIMESTAMP_OFFSET = "2026-12-19T15:30:45.123+01:00";
export const SYNTHETIC_DISPLAY_ISSUER = `G${"A".repeat(55)}`;
export const SYNTHETIC_DISPLAY_TENANT_A = "org_disp_synthetic_001";
export const SYNTHETIC_DISPLAY_TENANT_B = "org_disp_synthetic_002";
export const SYNTHETIC_TESTNET_PASSPHRASE = STELLAR_NETWORK_PASSPHRASES.testnet;
export const SYNTHETIC_MAINNET_PASSPHRASE = STELLAR_NETWORK_PASSPHRASES.mainnet;
