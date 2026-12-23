import { createHash, randomBytes, timingSafeEqual } from 'crypto';
import {
  BadRequestException,
  ConflictException,
  ForbiddenException,
  Injectable,
  NotFoundException,
} from '@nestjs/common';
import { Clock } from '../../common/time/clock';

/** Versioned contract identifier for challenge records and audit events. */
export const SSO_DOMAIN_VERIFICATION_VERSION = 'v1';
export const SSO_CHALLENGE_TTL_MS = 24 * 60 * 60 * 1000;
export const SSO_EVIDENCE_MAX_AGE_MS = 5 * 60 * 1000;
export const SSO_REVALIDATION_INTERVAL_MS = 30 * 24 * 60 * 60 * 1000;
export const SSO_MAX_PENDING_PER_ORG = 10;
export const SSO_CHALLENGE_RECORD_PREFIX = 'earnproof-sso-verification=';

export type SsoDomainStatus = 'PENDING' | 'VERIFIED' | 'RELEASED' | 'EXPIRED';
export type SsoActorRole = 'OWNER' | 'ADMIN' | 'MEMBER';

export interface SsoActor {
  userId: string;
  organizationId: string;
  role: SsoActorRole;
}

/** Evidence returned by a DNS port. Only authoritative, undelegated, fresh data counts. */
export interface DnsTxtEvidence {
  records: string[];
  authoritative: boolean;
  /** True when the name is a CNAME or the zone is delegated away from the queried name. */
  delegated: boolean;
  observedAt: Date;
}

export abstract class SsoDnsResolver {
  abstract resolveTxt(name: string): Promise<DnsTxtEvidence>;
}

export interface SsoAuditEvent {
  action:
    | 'sso.domain.challenge_issued'
    | 'sso.domain.verified'
    | 'sso.domain.verification_failed'
    | 'sso.domain.released'
    | 'sso.domain.revalidated'
    | 'sso.domain.revalidation_failed';
  organizationId: string;
  actorId: string;
  domain: string;
  reason?: string;
  version: string;
  at: Date;
}

export abstract class SsoAuditSink {
  abstract record(event: SsoAuditEvent): void;
}

export interface SsoDomainClaim {
  id: string;
  organizationId: string;
  domain: string;
  status: SsoDomainStatus;
  tokenHash: string;
  expiresAt: Date;
  createdAt: Date;
  verifiedAt?: Date;
  nextRevalidationAt?: Date;
  releasedAt?: Date;
  revision: number;
}

export interface SsoChallengeView {
  id: string;
  domain: string;
  recordName: string;
  recordValue: string;
  expiresAt: Date;
  version: string;
}

const LABEL = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;

export function normalizeSsoDomain(input: string): string {
  if (typeof input !== 'string') {
    throw new BadRequestException('domain is required');
  }
  const domain = input.trim().toLowerCase().replace(/\.$/, '');
  if (!domain || domain.length > 253) {
    throw new BadRequestException('domain is invalid');
  }
  const labels = domain.split('.');
  if (
    labels.length < 2 ||
    !labels.every((l) => LABEL.test(l)) ||
    /^\d+$/.test(labels[labels.length - 1])
  ) {
    throw new BadRequestException('domain is invalid');
  }
  return domain;
}

const hash = (value: string): string => createHash('sha256').update(value).digest('hex');

@Injectable()
export class SsoDomainVerificationService {
  private readonly claims = new Map<string, SsoDomainClaim>();
  private readonly tokens = new Map<string, string>();

  constructor(
    private readonly clock: Clock,
    private readonly dns: SsoDnsResolver,
    private readonly audit: SsoAuditSink
  ) {}

  issueChallenge(actor: SsoActor, organizationId: string, rawDomain: string): SsoChallengeView {
    this.authorize(actor, organizationId);
    const domain = normalizeSsoDomain(rawDomain);
    const now = this.clock.now();

    const verifiedOwner = this.findVerified(domain);
    if (verifiedOwner && verifiedOwner.organizationId !== organizationId) {
      throw new ConflictException('Domain is already verified by another organization');
    }
    if (verifiedOwner) {
      throw new ConflictException('Domain is already verified for this organization');
    }

    const pending = [...this.claims.values()].filter(
      (c) => c.organizationId === organizationId && c.status === 'PENDING' && c.expiresAt > now
    );
    if (pending.length >= SSO_MAX_PENDING_PER_ORG && !pending.some((c) => c.domain === domain)) {
      throw new ConflictException('Too many pending domain challenges');
    }
    // Reissuing supersedes any prior pending challenge for this org+domain.
    for (const c of this.claims.values()) {
      if (c.organizationId === organizationId && c.domain === domain && c.status === 'PENDING') {
        c.status = 'EXPIRED';
        c.revision += 1;
      }
    }

    const token = randomBytes(24).toString('hex');
    const claim: SsoDomainClaim = {
      id: randomBytes(8).toString('hex'),
      organizationId,
      domain,
      status: 'PENDING',
      tokenHash: hash(token),
      expiresAt: new Date(now.getTime() + SSO_CHALLENGE_TTL_MS),
      createdAt: now,
      revision: 1,
    };
    this.claims.set(claim.id, claim);
    this.emit('sso.domain.challenge_issued', actor, domain, now);
    return {
      id: claim.id,
      domain,
      recordName: `_earnproof-challenge.${domain}`,
      recordValue: `${SSO_CHALLENGE_RECORD_PREFIX}${token}`,
      expiresAt: claim.expiresAt,
      version: SSO_DOMAIN_VERIFICATION_VERSION,
    };
  }

  /**
   * Verifies a challenge. The caller supplies the token so replays of an
   * old/superseded challenge cannot succeed. Fails closed on any doubt.
   */
  async verify(
    actor: SsoActor,
    organizationId: string,
    claimId: string,
    token: string
  ): Promise<SsoDomainClaim> {
    this.authorize(actor, organizationId);
    const claim = this.requireClaim(organizationId, claimId);
    const now = this.clock.now();

    if (claim.status !== 'PENDING') {
      throw new ConflictException(`Challenge is ${claim.status.toLowerCase()}`);
    }
    if (now.getTime() >= claim.expiresAt.getTime()) {
      claim.status = 'EXPIRED';
      claim.revision += 1;
      this.fail(actor, claim, 'challenge_expired', now, 'verification');
    }
    if (!this.tokenMatches(claim, token)) {
      this.fail(actor, claim, 'token_mismatch', now, 'verification');
    }
    const existing = this.findVerified(claim.domain);
    if (existing && existing.organizationId !== organizationId) {
      this.fail(actor, claim, 'conflicting_claim', now, 'verification', ConflictException);
    }

    await this.assertEvidence(actor, claim, token, now, 'verification');

    // Re-check after the async DNS lookup: another request may have won the race.
    const raced = this.findVerified(claim.domain);
    if (claim.status !== 'PENDING' || (raced && raced.id !== claim.id)) {
      this.fail(actor, claim, 'concurrent_claim', now, 'verification', ConflictException);
    }
    claim.status = 'VERIFIED';
    claim.verifiedAt = this.clock.now();
    claim.nextRevalidationAt = new Date(claim.verifiedAt.getTime() + SSO_REVALIDATION_INTERVAL_MS);
    claim.revision += 1;
    this.emit('sso.domain.verified', actor, claim.domain, claim.verifiedAt);
    return { ...claim };
  }

  /** Re-checks DNS for a verified claim. Failed revalidation releases the domain. */
  async revalidate(
    actor: SsoActor,
    organizationId: string,
    claimId: string,
    token: string
  ): Promise<SsoDomainClaim> {
    this.authorize(actor, organizationId);
    const claim = this.requireClaim(organizationId, claimId);
    const now = this.clock.now();
    if (claim.status !== 'VERIFIED') {
      throw new ConflictException(`Claim is ${claim.status.toLowerCase()}`);
    }
    if (!this.tokenMatches(claim, token)) {
      throw new ForbiddenException('Verification failed: token_mismatch');
    }
    try {
      await this.assertEvidence(actor, claim, token, now, 'revalidation');
    } catch (error) {
      if (claim.status === 'VERIFIED') {
        claim.status = 'RELEASED';
        claim.releasedAt = this.clock.now();
        claim.revision += 1;
      }
      throw error;
    }
    claim.nextRevalidationAt = new Date(this.clock.nowMs() + SSO_REVALIDATION_INTERVAL_MS);
    claim.revision += 1;
    this.emit('sso.domain.revalidated', actor, claim.domain, this.clock.now());
    return { ...claim };
  }

  release(actor: SsoActor, organizationId: string, claimId: string): SsoDomainClaim {
    this.authorize(actor, organizationId);
    const claim = this.requireClaim(organizationId, claimId);
    if (claim.status === 'RELEASED') {
      throw new ConflictException('Claim already released');
    }
    const now = this.clock.now();
    claim.status = 'RELEASED';
    claim.releasedAt = now;
    claim.revision += 1;
    this.emit('sso.domain.released', actor, claim.domain, now);
    return { ...claim };
  }

  /** Job entry point: claims whose revalidation deadline has passed (inclusive boundary). */
  listDueForRevalidation(): SsoDomainClaim[] {
    const now = this.clock.nowMs();
    return [...this.claims.values()]
      .filter(
        (c) =>
          c.status === 'VERIFIED' && c.nextRevalidationAt && c.nextRevalidationAt.getTime() <= now
      )
      .map((c) => ({ ...c }));
  }

  /** Domain lookup used by SSO login: only a currently verified owner is returned. */
  getVerifiedOwner(domain: string): string | undefined {
    return this.findVerified(normalizeSsoDomain(domain))?.organizationId;
  }

  getClaim(actor: SsoActor, organizationId: string, claimId: string): SsoDomainClaim {
    this.authorize(actor, organizationId);
    return { ...this.requireClaim(organizationId, claimId) };
  }

  private authorize(actor: SsoActor, organizationId: string): void {
    if (!organizationId?.trim()) {
      throw new BadRequestException('organizationId is required');
    }
    if (
      actor.organizationId !== organizationId ||
      (actor.role !== 'OWNER' && actor.role !== 'ADMIN')
    ) {
      throw new ForbiddenException('Not authorized to manage SSO domains');
    }
  }

  private requireClaim(organizationId: string, claimId: string): SsoDomainClaim {
    const claim = this.claims.get(claimId);
    // Cross-tenant lookups are indistinguishable from missing ones.
    if (!claim || claim.organizationId !== organizationId) {
      throw new NotFoundException('Domain claim not found');
    }
    return claim;
  }

  private findVerified(domain: string): SsoDomainClaim | undefined {
    for (const c of this.claims.values()) {
      if (c.domain === domain && c.status === 'VERIFIED') return c;
    }
    return undefined;
  }

  private tokenMatches(claim: SsoDomainClaim, token: string): boolean {
    if (typeof token !== 'string' || token.length === 0 || token.length > 256) return false;
    const a = Buffer.from(hash(token));
    const b = Buffer.from(claim.tokenHash);
    return a.length === b.length && timingSafeEqual(a, b);
  }

  private async assertEvidence(
    actor: SsoActor,
    claim: SsoDomainClaim,
    token: string,
    now: Date,
    phase: 'verification' | 'revalidation'
  ): Promise<void> {
    let evidence: DnsTxtEvidence;
    try {
      evidence = await this.dns.resolveTxt(`_earnproof-challenge.${claim.domain}`);
    } catch {
      this.fail(actor, claim, 'dns_lookup_failed', now, phase);
    }
    const age = this.clock.nowMs() - evidence.observedAt.getTime();
    if (!evidence.authoritative) this.fail(actor, claim, 'non_authoritative', now, phase);
    if (evidence.delegated) this.fail(actor, claim, 'delegated_evidence', now, phase);
    // Exact boundary: evidence exactly at max age is still fresh; future-dated is rejected.
    if (age < 0 || age > SSO_EVIDENCE_MAX_AGE_MS)
      this.fail(actor, claim, 'stale_evidence', now, phase);
    const expected = `${SSO_CHALLENGE_RECORD_PREFIX}${token}`;
    if (!evidence.records.some((r) => r === expected)) {
      this.fail(actor, claim, 'record_not_found', now, phase);
    }
  }

  private fail(
    actor: SsoActor,
    claim: SsoDomainClaim,
    reason: string,
    at: Date,
    phase: 'verification' | 'revalidation',
    exception: new (message: string) => Error = ForbiddenException
  ): never {
    this.audit.record({
      action:
        phase === 'verification'
          ? 'sso.domain.verification_failed'
          : 'sso.domain.revalidation_failed',
      organizationId: claim.organizationId,
      actorId: actor.userId,
      domain: claim.domain,
      reason,
      version: SSO_DOMAIN_VERIFICATION_VERSION,
      at,
    });
    throw new exception(`Verification failed: ${reason}`);
  }

  private emit(action: SsoAuditEvent['action'], actor: SsoActor, domain: string, at: Date): void {
    this.audit.record({
      action,
      organizationId: actor.organizationId,
      actorId: actor.userId,
      domain,
      version: SSO_DOMAIN_VERIFICATION_VERSION,
      at,
    });
  }
}
