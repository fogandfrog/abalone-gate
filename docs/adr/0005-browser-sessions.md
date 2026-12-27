# 0005. Opaque server-side browser sessions

- Status: accepted
- Date: 2026-12-10
- Amended 2026-12-11: every store record (sessions, pending flows, hops, codes, indexes, caches) is sealed with AES-256-GCM under a per-record key derived with HKDF, with the record type and full store key as associated data, so Redis write access cannot forge or move any record; indexes by user or provider session are keyed hashes. Every request validates the origin session and the central session together; the central session is authoritative for idle and absolute expiry, idle time is updated at most once a minute, and an origin session inherits the central session's absolute expiry (threat-model P7, P15). Central sessions are per provider. Pending login state stays in the store; threat-model P1 (cookie-held state) was not adopted (docs/reviews/resolution.md).

## Context

The browser must carry something that proves its session. The options are a self-contained signed token (a JWT in a cookie) or an opaque random identifier looked up server-side. Abalone checks the session on every request anyway, for revocation.

## Decision

### Identifier and storage

- The session identifier is 256 bits from the operating system's CSPRNG, base64url-encoded in the cookie.
- The store keys sessions by SHA-256 of the identifier. Every stored value, of every record type, is encrypted with AES-256-GCM under a per-record key derived (HKDF) from a key held in a Kubernetes Secret, never in the store, with the record type and the full store key as associated data (endpoints.md §7).
- Two store backends behind one interface: in-memory (single replica, development, tests) and Redis (multiple replicas). Redis connections use authentication with a dedicated ACL user.
- The store is consulted on every request, for the origin session and its central session together; there is no per-replica cache. If the store is unreachable, authenticated routes fail closed; readiness does not depend on the store, so unauthenticated routes stay up.
- Revocation in Redis uses `WAIT` so the call returns only once a replica has the change; the residual failover window is documented in the threat model.
- Pending login flows (state, nonce, PKCE verifier, return URL) live in the same store, sealed like sessions, with a short TTL, and are single-use.

### Cookie

- Name prefixed `__Host-`, with `Secure`, `HttpOnly`, `SameSite=Lax`, `Path=/` and no `Domain`. `Lax` because the return from the identity provider is a cross-site top-level navigation.
- Scoped to one origin. Each origin has its own session derived from the central one (ADR 0006).

### Lifecycle

- A new identifier is issued at every login; an identifier present before login is never promoted.
- Idle and absolute expiry, both enforced server-side from the central session (defaults: 2 h idle, 24 h absolute). Idle time is updated at most once per minute; absolute expiry is never extended, and derived sessions inherit it.
- Per-route maximum authentication age for sensitive applications.
- Logout deletes the central session and every session derived from it; since every request also checks the central session, a derived session missed by the deletion ends on its next request.
- One central session per provider per browser. A new login with the same provider by a different subject revokes the previous one.
- Changes of client address or user agent are logged, not enforced.

### Provider tokens

Abalone keeps no identity-provider refresh token in v1. Session lifetime is Abalone's own; it does not try to mirror the provider's.

## Consequences

- Revocation is immediate.
- A dump of the store yields neither usable session identifiers nor readable user data.
- Nothing in the cookie needs a signature, so nothing in it depends on classical or post-quantum signature algorithms.
- The store is a hard dependency of every authenticated request; its availability is the gateway's availability.

## Alternatives considered

- **JWT in the cookie.** Rejected: revocation still needs a store lookup, a stolen signing key forges any session, the cookie becomes readable, and it reintroduces algorithm-confusion risk.
- **In-memory only.** Rejected for multi-replica deployments: logins could return to another replica and revocation would not propagate.
- **Valkey.** Redis was preferred.
- **Postgres.** Durable revocation without a failover window, at a higher operational cost. Not needed for v1.
