/**
 * Synthetic cryptographic byte fixtures for Issue #505 tests.
 * Strictly synthetic repeating/sequential byte patterns — zero real keys,
 * wallet material, secrets, or production credentials.
 */
export const SYNTHETIC_32_BYTE_HEX =
  "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

export const SYNTHETIC_32_BYTE_UPPER_HEX = SYNTHETIC_32_BYTE_HEX.toUpperCase();

export const SYNTHETIC_32_BYTE_ALT_HEX =
  "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100";

export const SYNTHETIC_48_BYTE_HEX =
  "0123456789abcdef".repeat(6);

export const SYNTHETIC_64_BYTE_HEX =
  "0123456789abcdef".repeat(8);

/**
 * Synthetic 56-character C-prefixed base32 contract identifier (decodes to 35 bytes:
 * 1 version byte + 32 synthetic payload bytes + 2 checksum bytes).
 */
export const SYNTHETIC_CONTRACT_STRKEY = `C${"A".repeat(55)}`;

export const SYNTHETIC_TENANT_A = "org_fp_synthetic_001";
export const SYNTHETIC_TENANT_B = "org_fp_synthetic_002";
