export interface DelegatedAccessGrant {
  id: string;
  tenantId: string;
  issuerId: string;
  granteeId: string;
  scopes: readonly string[];
  startsAt: Date;
  expiresAt: Date;
  revokedAt?: Date;
}

export interface CreateDelegationInput {
  id: string;
  tenantId: string;
  issuerId: string;
  granteeId: string;
  issuerPermissions: readonly string[];
  scopes: readonly string[];
  startsAt: Date;
  expiresAt: Date;
}

export class DelegatedAccessService {
  private readonly grants = new Map<string, DelegatedAccessGrant>();

  createDelegation(input: CreateDelegationInput): DelegatedAccessGrant {
    if (input.issuerId === input.granteeId) {
      throw new Error('Self-delegation is not permitted');
    }
    if (input.expiresAt.getTime() <= input.startsAt.getTime()) {
      throw new Error('Delegation expiry must be after start time');
    }
    const allowed = new Set(input.issuerPermissions);
    for (const scope of input.scopes) {
      if (!allowed.has(scope)) {
        throw new Error(`Scope "${scope}" exceeds issuer permissions`);
      }
    }

    const grant: DelegatedAccessGrant = {
      id: input.id,
      tenantId: input.tenantId,
      issuerId: input.issuerId,
      granteeId: input.granteeId,
      scopes: [...input.scopes],
      startsAt: input.startsAt,
      expiresAt: input.expiresAt,
    };
    this.grants.set(grant.id, grant);
    return grant;
  }

  isAuthorized(
    grantId: string,
    tenantId: string,
    granteeId: string,
    requiredScope: string,
    now: Date = new Date(),
  ): boolean {
    const grant = this.grants.get(grantId);
    if (!grant) return false;
    if (grant.revokedAt) return false;
    if (grant.tenantId !== tenantId || grant.granteeId !== granteeId) {
      return false;
    }
    const ts = now.getTime();
    if (ts < grant.startsAt.getTime() || ts >= grant.expiresAt.getTime()) {
      return false;
    }
    return grant.scopes.includes(requiredScope);
  }

  revokeExpired(now: Date = new Date()): string[] {
    const revokedIds: string[] = [];
    const ts = now.getTime();
    for (const grant of this.grants.values()) {
      if (!grant.revokedAt && ts >= grant.expiresAt.getTime()) {
        grant.revokedAt = now;
        revokedIds.push(grant.id);
      }
    }
    return revokedIds;
  }
}
