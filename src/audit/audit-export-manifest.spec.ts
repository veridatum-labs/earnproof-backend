import {
  AUDIT_EXPORT_MANIFEST_VERSION,
  generateAuditExportManifest,
  verifyAuditExportManifest,
} from './audit-export-manifest';

describe('audit-export-manifest', () => {
  const sampleRecords = [
    { id: '1', action: 'LOGIN', timestamp: '2026-01-01T00:00:00Z' },
    { id: '2', action: 'EXPORT', timestamp: '2026-01-01T00:01:00Z' },
    { id: '3', action: 'LOGOUT', timestamp: '2026-01-01T00:02:00Z' },
  ];

  it('generates and verifies a valid multi-chunk signed manifest without exposing the secret', () => {
    const secret = 'test-signing-secret-do-not-expose';
    const manifest = generateAuditExportManifest(sampleRecords, {
      queryScope: { organizationId: 'org-1' },
      chunkSize: 2,
      exportedAt: '2026-01-01T00:05:00Z',
      signingKey: { keyId: 'key-v1', secret },
    });

    expect(manifest.version).toBe(AUDIT_EXPORT_MANIFEST_VERSION);
    expect(manifest.recordCount).toBe(3);
    expect(manifest.chunkCommitments).toHaveLength(2);
    expect(manifest.signing?.keyId).toBe('key-v1');
    expect(JSON.stringify(manifest)).not.toContain(secret);

    expect(verifyAuditExportManifest(sampleRecords, manifest, secret)).toEqual({
      valid: true,
    });
  });

  it('detects modified, removed, and reordered records', () => {
    const manifest = generateAuditExportManifest(sampleRecords, {
      queryScope: { organizationId: 'org-1' },
      chunkSize: 2,
    });

    const modified = [{ ...sampleRecords[0], action: 'TAMPERED' }, ...sampleRecords.slice(1)];
    expect(verifyAuditExportManifest(modified, manifest).valid).toBe(false);

    const truncated = sampleRecords.slice(0, 2);
    expect(verifyAuditExportManifest(truncated, manifest).valid).toBe(false);

    const reordered = [sampleRecords[1], sampleRecords[0], sampleRecords[2]];
    expect(verifyAuditExportManifest(reordered, manifest).valid).toBe(false);
  });

  it('handles empty exports', () => {
    const manifest = generateAuditExportManifest([], {
      queryScope: {},
    });
    expect(manifest.recordCount).toBe(0);
    expect(manifest.chunkCommitments).toEqual([]);
    expect(verifyAuditExportManifest([], manifest)).toEqual({ valid: true });
  });
});
