import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import { canonicalize } from '../common/crypto/canonicalize';

export const AUDIT_EXPORT_MANIFEST_VERSION = '1.0';
export const DEFAULT_EXPORT_CHUNK_SIZE = 100;

export interface AuditExportQueryScope {
  organizationId?: string;
  from?: string;
  to?: string;
  action?: string;
}

export interface AuditExportSigningMetadata {
  keyId: string;
  algorithm: 'hmac-sha256';
  signature: string;
}

export interface AuditExportManifest {
  version: typeof AUDIT_EXPORT_MANIFEST_VERSION;
  exportedAt: string;
  recordCount: number;
  chunkSize: number;
  chunkCommitments: string[];
  queryScope: AuditExportQueryScope;
  signing?: AuditExportSigningMetadata;
}

export interface GenerateManifestOptions {
  queryScope: AuditExportQueryScope;
  chunkSize?: number;
  exportedAt?: string;
  signingKey?: { keyId: string; secret: string };
}

function hashChunk(records: readonly unknown[]): string {
  const payload = canonicalize(records);
  return createHash('sha256').update(payload).digest('hex');
}

function signManifestPayload(
  manifestWithoutSig: Omit<AuditExportManifest, 'signing'>,
  secret: string,
): string {
  return createHmac('sha256', secret)
    .update(canonicalize(manifestWithoutSig))
    .digest('hex');
}

/**
 * Generates a versioned integrity manifest for an audit log export by
 * computing ordered SHA-256 commitments over bounded chunks of records.
 */
export function generateAuditExportManifest(
  records: readonly unknown[],
  options: GenerateManifestOptions,
): AuditExportManifest {
  const chunkSize = Math.max(
    1,
    Math.floor(options.chunkSize ?? DEFAULT_EXPORT_CHUNK_SIZE),
  );
  const chunkCommitments: string[] = [];

  for (let i = 0; i < records.length; i += chunkSize) {
    const chunk = records.slice(i, i + chunkSize);
    chunkCommitments.push(hashChunk(chunk));
  }

  const base: Omit<AuditExportManifest, 'signing'> = {
    version: AUDIT_EXPORT_MANIFEST_VERSION,
    exportedAt: options.exportedAt ?? new Date().toISOString(),
    recordCount: records.length,
    chunkSize,
    chunkCommitments,
    queryScope: options.queryScope,
  };

  if (!options.signingKey) {
    return base;
  }

  return {
    ...base,
    signing: {
      keyId: options.signingKey.keyId,
      algorithm: 'hmac-sha256',
      signature: signManifestPayload(base, options.signingKey.secret),
    },
  };
}

export interface ManifestVerificationResult {
  valid: boolean;
  reason?: string;
}

/**
 * Verifies exported audit records against an integrity manifest, detecting
 * truncation, reordering, modification, and optional signature mismatches.
 */
export function verifyAuditExportManifest(
  records: readonly unknown[],
  manifest: AuditExportManifest,
  signingSecret?: string,
): ManifestVerificationResult {
  if (manifest.version !== AUDIT_EXPORT_MANIFEST_VERSION) {
    return { valid: false, reason: 'Unsupported manifest version' };
  }

  if (records.length !== manifest.recordCount) {
    return { valid: false, reason: 'Record count mismatch' };
  }

  const expectedChunks: string[] = [];
  for (let i = 0; i < records.length; i += manifest.chunkSize) {
    expectedChunks.push(hashChunk(records.slice(i, i + manifest.chunkSize)));
  }

  if (expectedChunks.length !== manifest.chunkCommitments.length) {
    return { valid: false, reason: 'Chunk count mismatch' };
  }

  for (let i = 0; i < expectedChunks.length; i++) {
    if (expectedChunks[i] !== manifest.chunkCommitments[i]) {
      return { valid: false, reason: `Chunk commitment mismatch at index ${i}` };
    }
  }

  if (manifest.signing) {
    if (!signingSecret) {
      return { valid: false, reason: 'Signing secret required for verification' };
    }
    const { signing, ...base } = manifest;
    const expectedSig = signManifestPayload(base, signingSecret);
    const actualBuf = Buffer.from(signing.signature, 'hex');
    const expectedBuf = Buffer.from(expectedSig, 'hex');
    if (
      actualBuf.length !== expectedBuf.length ||
      !timingSafeEqual(actualBuf, expectedBuf)
    ) {
      return { valid: false, reason: 'Invalid manifest signature' };
    }
  }

  return { valid: true };
}
