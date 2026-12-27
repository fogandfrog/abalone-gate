# 0008. Identity lookup API

- Status: accepted
- Date: 2026-12-10
- Amended 2026-12-11: profile pictures are fetched only from hosts allowlisted per provider, over HTTPS, refusing private and loopback addresses and cross-host redirects (contract deviation 2). Cached lookup data and pictures are sealed store records.
- Amended 2026-12-11: the lookup answer is not cached in the store. It is computed at each call from the central session record, which already holds everything it needs (claims source data, groups, absolute expiry) and whose revocation and expiry it therefore follows with nothing else to delete. Only the profile picture is stored, as a sealed `picture` record; this replaces "cached lookup data" in the amendment above.

## Context

Some applications need more about the user than fits in a lean JWT: profile fields, group lists, a profile picture. Putting it all in the token makes every request heavier and pushes against header size limits, especially with ML-DSA.

## Decision

- Abalone exposes an identity lookup API on its internal listener (not on the public listener).
- The application authenticates the call with the JWT it received (`Authorization: Bearer <token>`). The token proves Abalone issued it for that application; Abalone re-verifies it and checks the session is still valid.
- Optionally, per application, the call must also arrive over mutual TLS with the application's client certificate, so a captured token alone cannot be used.
- The response contains only the extended claims configured for that application's audience, never another application's.
- Data comes from what Abalone already has: provider ID-token and userinfo claims, groups, configuration-derived attributes. It is read from the central session record, encrypted like every store record, at each call.
- Binary data: Abalone may serve the provider's profile picture through the API, with size and content-type limits, fetched only from hosts allowlisted for that provider, over HTTPS, never from private or loopback addresses and without cross-host redirects (the picture URL comes from a provider claim and would otherwise be a server-side request forgery path). Anything else is linked by URL, not stored.
- Rate-limited per application and per session.

Usage pattern: simple applications read the token and never call the API. Richer applications call it once per new `sid` and cache the result for the session.

## Consequences

- The JWT stays small while applications can still obtain richer data.
- Abalone does not become a user directory: it serves what the provider and configuration give it, and stores nothing of its own beyond the session and the cached profile picture.

## Alternatives considered

- **Everything in the JWT.** Rejected: size and header limits.
- **Reference handle as the only identity contract.** Rejected in favour of a signed token plus this API (ADR 0007).
- **General user-data or file storage in Abalone.** Rejected: that is the identity provider's or the application's job.
