import { DelegatedAccessService } from './delegated-access.service';

describe('DelegatedAccessService', () => {
  const start = new Date('2026-01-01T00:00:00Z');
  const end = new Date('2026-01-02T00:00:00Z');

  it('enforces tenant isolation, scope bounds, and exact-boundary expiry', () => {
    const service = new DelegatedAccessService();
    service.createDelegation({
      id: 'del-1',
      tenantId: 'tenant-a',
      issuerId: 'user-1',
      granteeId: 'user-2',
      issuerPermissions: ['audit:read', 'export:run'],
      scopes: ['audit:read'],
      startsAt: start,
      expiresAt: end,
    });

    expect(service.isAuthorized('del-1', 'tenant-a', 'user-2', 'audit:read', start)).toBe(true);
    expect(service.isAuthorized('del-1', 'tenant-b', 'user-2', 'audit:read', start)).toBe(false);
    expect(service.isAuthorized('del-1', 'tenant-a', 'user-2', 'export:run', start)).toBe(false);
    expect(service.isAuthorized('del-1', 'tenant-a', 'user-2', 'audit:read', end)).toBe(false);

    expect(service.revokeExpired(end)).toEqual(['del-1']);
    expect(service.revokeExpired(end)).toEqual([]);
  });

  it('rejects self-delegation and scopes exceeding issuer permissions', () => {
    const service = new DelegatedAccessService();
    expect(() =>
      service.createDelegation({
        id: 'del-self',
        tenantId: 'tenant-a',
        issuerId: 'user-1',
        granteeId: 'user-1',
        issuerPermissions: ['audit:read'],
        scopes: ['audit:read'],
        startsAt: start,
        expiresAt: end,
      }),
    ).toThrow('Self-delegation is not permitted');

    expect(() =>
      service.createDelegation({
        id: 'del-esc',
        tenantId: 'tenant-a',
        issuerId: 'user-1',
        granteeId: 'user-2',
        issuerPermissions: ['audit:read'],
        scopes: ['admin:write'],
        startsAt: start,
        expiresAt: end,
      }),
    ).toThrow('exceeds issuer permissions');
  });
});
