# SSO domain ownership verification (v1)

Organizations prove control of an email domain before SSO may be bound to it.
Implementation: `src/organizations/sso/sso-domain-verification.service.ts`.

## Flow
1. An OWNER or ADMIN issues a challenge. The service returns a TXT record at
   `_earnproof-challenge.<domain>` with value `earnproof-sso-verification=<token>`.
   Only a SHA-256 hash of the token is stored. Challenges expire after 24 hours
   (expired at exactly the TTL). Reissuing supersedes earlier pending challenges.
2. The caller publishes the record and calls verify with the token.
3. Verified claims are revalidated every 30 days (due at exactly the interval).
   A failed revalidation releases the domain. Release can also be explicit.

## Fail-closed evidence rules
Evidence is rejected when it is non-authoritative, delegated (CNAME or
delegated zone), older than 5 minutes (exactly 5 minutes is accepted),
future-dated, missing the exact record, or when the lookup errors.

## Conflicts, replay and concurrency
- A domain verified by one organization cannot be challenged by another.
- Verification re-checks ownership after the DNS lookup, so concurrent claims
  resolve to a single owner.
- Superseded, expired, released or already-verified challenges cannot be replayed.

## Authorization
Only OWNER/ADMIN of the same organization may act. Cross-tenant claim lookups
return not found.

## Audit events
`sso.domain.challenge_issued`, `verified`, `verification_failed`, `released`,
`revalidated`, `revalidation_failed`, each tagged with version `v1`, actor,
organization and failure reason.

## Compatibility
Additive; no schema change. State is held in memory behind the service, like
the residency policy service, so persistence can be added without changing the
interface. The DNS resolver and audit sink are injected ports.
