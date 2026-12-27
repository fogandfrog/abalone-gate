# 0001. Scope and responsibilities

- Status: accepted
- Date: 2026-12-10
- Amended 2026-12-26: entry control also covers how often, and how many at once, requests may enter a route (ADR 0016). What stays out is listed below.

## Context

Abalone replaces Pomerium in projects where Pomerium's operational friction outweighed its features. The value of owning it is a small, understandable gateway with explicit trust boundaries. Every responsibility added to it enlarges the component that, if compromised, compromises every application behind it.

## Decision

Authorization is split into three layers, each owned by one system:

| Layer | Question | Owner |
|---|---|---|
| Authentication | Who is the caller? | The identity provider (Logto, Google or any OIDC provider) |
| Entry control | May this request enter: who is calling, from where, how often, and how many at once? | Abalone |
| Business authorization | May this caller do X to Y here? | The application |

Abalone owns:

- OIDC login, browser sessions, logout and revocation.
- The route table, the per-route access policy and the per-route request limits (ADR 0016).
- Removal of untrusted identity headers and issuance of the signed identity JWT and its signing keys.
- The identity lookup API (ADR 0008).
- Audit of authentication and entry-control decisions.

Abalone does not:

- Store credentials, run login or consent screens, or issue tokens to third-party clients. It is not an identity provider or an OAuth authorization server. Token issuance stays with the identity provider or with an application that needs specialised tokens (ADR 0014).
- Terminate inbound TLS (ADR 0002).
- Cache responses, transform bodies, balance load, retry requests or run plugins (ADR 0016).
- Hold cloud credentials, key management permissions or impersonation authority. Applications must authorize privileged operations independently.
- Execute module code or decide module business policy.

## Consequences

- Every application still verifies the JWT and performs its own authorization. Abalone reduces the number of things an application must get right; it does not remove them.
- A compromise of Abalone exposes the routes it protects but no stored user credentials and no cloud authority.
- Features that would require Abalone to become an identity provider (user directory, password reset, MFA enrolment) are out of scope permanently, not deferred.

## Alternatives considered

- **Abalone as identity provider and authorization server.** Rejected: an order of magnitude more attack surface, mostly user interface, and it duplicates Logto. Separating issuer and enforcer also means one compromise does not yield both.
