# 0010. Abalone behind Abalone

- Status: deferred to v2 (accepted 2026-12-10; returned to proposed 2026-12-11; deferred by the owner 2026-12-11)
- Date: 2026-12-10
- Amended 2026-12-11: the gate 1 review found this ADR contradicts ADR 0002 and ADR 0015: the replay defence it requires (mutual TLS into the inner Abalone) needs inbound TLS, which ADR 0002 excludes. The settled parts are now in the contracts (configuration.md §2.16 `[[outer_issuers]]` and `mode = "nested"`, identity-jwt.md §11): pinned outer keys and algorithm, an allowlist of provider issuers the outer deployment may assert, an inner `sid` derived from the outer one, `auth_time` copied, lookup refused. How the outer → inner link is authenticated is an owner decision (docs/reviews/resolution.md, O3); nested mode is out of wave B until it is taken.
- Deferred 2026-12-11 (owner, resolution O3): nested mode is not part of v1. When a real consumer exists, v2 adds an optional inbound mutual-TLS listener used only for the outer → inner link, and this ADR is revised to match. The v1 configuration refuses `[[outer_issuers]]` and `mode = "nested"`.

## Context

A main system may front a subsystem that has its own applications and policies, for example a company-wide gateway in front of a product's own gateway. The subsystem should be pluggable without its own login flow.

## Decision

- The inner Abalone is an application of the outer one. Its identity source is the outer Abalone's JWT, addressed to the inner Abalone's audience.
- The inner configuration pins the outer issuer, its keys (or an HTTPS JWKS URL with a pinned CA), the algorithm, the audience, and the provider issuers that outer deployment may assert. Nothing is taken from the token.
- The inner Abalone holds no sessions for these requests and serves no login pages: the outer one has already validated the session on the same request, so revocation at the outer level applies immediately.
- The inner Abalone applies its own routes and policies and issues its own JWTs to its own applications. It carries the original provider issuer and subject through unchanged and records the outer issuer in a chain claim; nesting depth is limited (*proposed default*: 2).
- The link between outer and inner must be authenticated, so that a captured outer token cannot be replayed directly against the inner Abalone until it expires. Mutual TLS was the intent; how to provide it without inbound TLS in Abalone (ADR 0002) is open.

## Consequences

- Nesting reuses the same verification code applications use; no new protocol.
- The inner Abalone depends on the outer one for every request.

## Alternatives considered

- **The outer Abalone as an OIDC provider for the inner one.** Rejected: it would make Abalone an identity provider (ADR 0001).
