import {
  ConflictException,
  ForbiddenException,
  NotFoundException,
  BadRequestException,
} from '@nestjs/common';
import {
  DnsTxtEvidence,
  SSO_CHALLENGE_TTL_MS,
  SSO_EVIDENCE_MAX_AGE_MS,
  SSO_REVALIDATION_INTERVAL_MS,
  SsoActor,
  SsoAuditEvent,
  SsoDomainVerificationService,
  normalizeSsoDomain,
} from './sso-domain-verification.service';

class TestClock {
  constructor(public t: number) {}
  now() {
    return new Date(this.t);
  }
  nowMs() {
    return this.t;
  }
}

const admin = (org: string, role: SsoActor['role'] = 'ADMIN'): SsoActor => ({
  userId: 'u1',
  organizationId: org,
  role,
});

describe('SsoDomainVerificationService', () => {
  let clock: TestClock;
  let events: SsoAuditEvent[];
  let evidence: () => Promise<DnsTxtEvidence>;
  let svc: SsoDomainVerificationService;
  const start = Date.parse('2026-01-01T00:00:00Z');

  const good = (token: string, over: Partial<DnsTxtEvidence> = {}): DnsTxtEvidence => ({
    records: [`earnproof-sso-verification=${token}`],
    authoritative: true,
    delegated: false,
    observedAt: new Date(clock.t),
    ...over,
  });

  beforeEach(() => {
    clock = new TestClock(start);
    events = [];
    evidence = async () => {
      throw new Error('no dns');
    };
    svc = new SsoDomainVerificationService(
      clock as never,
      { resolveTxt: () => evidence() },
      { record: (e) => void events.push(e) }
    );
  });

  const token = (c: { recordValue: string }) => c.recordValue.split('=')[1];

  it('issues a challenge and verifies with authoritative evidence', async () => {
    const c = svc.issueChallenge(admin('o1'), 'o1', 'Example.COM.');
    expect(c.recordName).toBe('_earnproof-challenge.example.com');
    evidence = async () => good(token(c));
    const claim = await svc.verify(admin('o1'), 'o1', c.id, token(c));
    expect(claim.status).toBe('VERIFIED');
    expect(svc.getVerifiedOwner('example.com')).toBe('o1');
    expect(events.map((e) => e.action)).toEqual([
      'sso.domain.challenge_issued',
      'sso.domain.verified',
    ]);
  });

  it('rejects non-admin and cross-tenant actors', () => {
    expect(() => svc.issueChallenge(admin('o1', 'MEMBER'), 'o1', 'example.com')).toThrow(
      ForbiddenException
    );
    expect(() => svc.issueChallenge(admin('o2'), 'o1', 'example.com')).toThrow(ForbiddenException);
  });

  it('hides claims from other tenants', () => {
    const c = svc.issueChallenge(admin('o1'), 'o1', 'example.com');
    expect(() => svc.getClaim(admin('o2'), 'o2', c.id)).toThrow(NotFoundException);
  });

  it('rejects stale, delegated, non-authoritative and missing evidence', async () => {
    const c = svc.issueChallenge(admin('o1'), 'o1', 'example.com');
    const t = token(c);
    const cases: Array<() => DnsTxtEvidence> = [
      () => good(t, { observedAt: new Date(clock.t - SSO_EVIDENCE_MAX_AGE_MS - 1) }),
      () => good(t, { observedAt: new Date(clock.t + 1) }),
      () => good(t, { delegated: true }),
      () => good(t, { authoritative: false }),
      () => good(t, { records: ['earnproof-sso-verification=other'] }),
    ];
    for (const make of cases) {
      evidence = async () => make();
      await expect(svc.verify(admin('o1'), 'o1', c.id, t)).rejects.toThrow(ForbiddenException);
    }
    evidence = async () => {
      throw new Error('timeout');
    };
    await expect(svc.verify(admin('o1'), 'o1', c.id, t)).rejects.toThrow(/dns_lookup_failed/);
    expect(svc.getVerifiedOwner('example.com')).toBeUndefined();
  });

  it('accepts evidence exactly at the max age boundary', async () => {
    const c = svc.issueChallenge(admin('o1'), 'o1', 'example.com');
    evidence = async () =>
      good(token(c), { observedAt: new Date(clock.t - SSO_EVIDENCE_MAX_AGE_MS) });
    await expect(svc.verify(admin('o1'), 'o1', c.id, token(c))).resolves.toMatchObject({
      status: 'VERIFIED',
    });
  });

  it('expires challenge exactly at TTL and accepts one ms before', async () => {
    const c = svc.issueChallenge(admin('o1'), 'o1', 'example.com');
    evidence = async () => good(token(c));
    clock.t = start + SSO_CHALLENGE_TTL_MS;
    await expect(svc.verify(admin('o1'), 'o1', c.id, token(c))).rejects.toThrow(
      /challenge_expired/
    );
    const c2 = svc.issueChallenge(admin('o1'), 'o1', 'example.com');
    evidence = async () => good(token(c2));
    clock.t += SSO_CHALLENGE_TTL_MS - 1;
    evidence = async () => good(token(c2));
    await expect(svc.verify(admin('o1'), 'o1', c2.id, token(c2))).resolves.toMatchObject({
      status: 'VERIFIED',
    });
  });

  it('rejects a wrong token and replay of a superseded challenge', async () => {
    const c1 = svc.issueChallenge(admin('o1'), 'o1', 'example.com');
    const c2 = svc.issueChallenge(admin('o1'), 'o1', 'example.com');
    evidence = async () => good(token(c1));
    await expect(svc.verify(admin('o1'), 'o1', c1.id, token(c1))).rejects.toThrow(
      ConflictException
    );
    await expect(svc.verify(admin('o1'), 'o1', c2.id, 'bad')).rejects.toThrow(/token_mismatch/);
  });

  it('prevents a second org from claiming a verified domain', async () => {
    const c = svc.issueChallenge(admin('o1'), 'o1', 'example.com');
    evidence = async () => good(token(c));
    await svc.verify(admin('o1'), 'o1', c.id, token(c));
    expect(() => svc.issueChallenge(admin('o2'), 'o2', 'example.com')).toThrow(ConflictException);
  });

  it('resolves concurrent verification races to a single owner', async () => {
    const a = svc.issueChallenge(admin('o1'), 'o1', 'example.com');
    const b = svc.issueChallenge(admin('o2'), 'o2', 'example.com');
    evidence = async () =>
      good(token(a), {
        records: [
          `earnproof-sso-verification=${token(a)}`,
          `earnproof-sso-verification=${token(b)}`,
        ],
      });
    const results = await Promise.allSettled([
      svc.verify(admin('o1'), 'o1', a.id, token(a)),
      svc.verify(admin('o2'), 'o2', b.id, token(b)),
    ]);
    expect(results.filter((r) => r.status === 'fulfilled')).toHaveLength(1);
    expect(results.filter((r) => r.status === 'rejected')).toHaveLength(1);
  });

  it('releases a domain, audits it, and frees it for another org', async () => {
    const c = svc.issueChallenge(admin('o1'), 'o1', 'example.com');
    evidence = async () => good(token(c));
    await svc.verify(admin('o1'), 'o1', c.id, token(c));
    svc.release(admin('o1'), 'o1', c.id);
    expect(events.at(-1)?.action).toBe('sso.domain.released');
    expect(() => svc.release(admin('o1'), 'o1', c.id)).toThrow(ConflictException);
    expect(() => svc.issueChallenge(admin('o2'), 'o2', 'example.com')).not.toThrow();
  });

  it('revalidates, lists due claims at the inclusive boundary, and releases on failure', async () => {
    const c = svc.issueChallenge(admin('o1'), 'o1', 'example.com');
    evidence = async () => good(token(c));
    await svc.verify(admin('o1'), 'o1', c.id, token(c));
    clock.t = start + SSO_REVALIDATION_INTERVAL_MS - 1;
    expect(svc.listDueForRevalidation()).toHaveLength(0);
    clock.t = start + SSO_REVALIDATION_INTERVAL_MS;
    expect(svc.listDueForRevalidation()).toHaveLength(1);
    evidence = async () => good(token(c));
    await svc.revalidate(admin('o1'), 'o1', c.id, token(c));
    expect(svc.listDueForRevalidation()).toHaveLength(0);

    evidence = async () => good(token(c), { records: [] });
    await expect(svc.revalidate(admin('o1'), 'o1', c.id, token(c))).rejects.toThrow(
      ForbiddenException
    );
    expect(svc.getVerifiedOwner('example.com')).toBeUndefined();
    expect(events.at(-1)?.action).toBe('sso.domain.revalidation_failed');
  });

  it('validates domain input', () => {
    for (const bad of ['', 'localhost', 'a..b', '-a.com', '1.2.3.4', 'x'.repeat(64) + '.com']) {
      expect(() => normalizeSsoDomain(bad)).toThrow(BadRequestException);
    }
    expect(normalizeSsoDomain(' Sub.Example.com. ')).toBe('sub.example.com');
  });
});
