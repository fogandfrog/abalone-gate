# Contracts, v1

These documents are what implementations, applications and operators build against. They are exact: where the ADRs give a principle, a contract gives names, types, encodings, limits and status codes. Choices the ADRs did not settle are marked **(decision)**.

| Contract | Defines |
|---|---|
| [`identity-jwt.md`](identity-jwt.md) | The JWT Abalone sends to applications, its keys and the JWKS document, verifier obligations |
| [`configuration.md`](configuration.md) | The configuration file: schema, secret references, validation rules, examples |
| [`routing.md`](routing.md) | Host and path canonicalisation, route matching, request classification, header hygiene, test vectors |
| [`endpoints.md`](endpoints.md) | Every HTTP endpoint Abalone serves, on both listeners, with cookies |
| [`lookup-api.md`](lookup-api.md) | The identity lookup API on the internal listener |
| [`audit-events.md`](audit-events.md) | Audit event envelope and event types |

## Versioning

Three things carry a version, independently:

| Artefact | Version marker | Current |
|---|---|---|
| Identity JWT | `ver` claim, and the `typ` header | `ver: 1`, `typ: abalone-assertion+jwt` |
| Configuration file | top-level `version` key | `version = 1` |
| Audit events | `schema` field | `abalone.audit/1` |
| Lookup API | path prefix | `/v1/` |
| Endpoints and routing rules | this document set | v1 |

### Compatible changes (no version bump)

- Adding an optional JWT claim. Verifiers must ignore claims they do not know.
- Adding an audit event type or an optional field to an event. Consumers must ignore unknown event types and fields.
- Adding an optional configuration key whose absence keeps today's behaviour.
- Adding a field to a lookup API response.
- Making canonicalisation reject an additional input class that is demonstrably ambiguous or dangerous. This can break a client that relied on it; it is still treated as a security fix, not a contract break, and is listed in the release notes.

### Breaking changes (version bump)

- Removing or renaming a claim, changing a claim's type or meaning, changing `sub` or `sid` derivation: `ver` increases and `typ` becomes `abalone-assertion-v<N>+jwt`. Abalone can emit either version per application during a migration window.
- Removing or renaming a configuration key or changing a default that weakens security: `version` increases; Abalone refuses a file whose `version` it does not support.
- Removing or renaming an audit field: `schema` increases.
- Changing a lookup API response incompatibly: new path prefix (`/v2/`), the old one served in parallel for at least one minor release.

A contract change is made by PR to this directory, together with the code, tests and release notes. Any change to `identity-jwt.md` or `routing.md` needs an independent security review.

## Deviations from ADRs

Resolved 2026-12-11: each ADR named below was amended to match the contract (see the `Amended` line under its status, and `docs/reviews/resolution.md`). Kept here for the record.

1. **ADR 0007, "Claims" lists `typ` among the fixed claims.** `typ` is a JOSE header parameter, not a claim (RFC 8725 §3.11). The contract places it in the header. No payload `typ` claim exists.
2. **ADR 0008, profile picture.** Fetching a picture URL taken from a provider claim is a server-side request forgery path. The contract only fetches pictures from hosts allowlisted per provider, over HTTPS, without cross-host redirects, refusing private and loopback addresses (lookup-api.md). ADR 0008 should be amended to say so.
3. **ADR 0004, routes "path prefix or exact path".** The contract makes prefixes match on segment boundaries only and rejects `;` in paths by default (routing.md). This narrows, not changes, the ADR.
4. **ADR 0004, unauthenticated non-navigation requests "401".** HTTP requires a `WWW-Authenticate` header with every 401; the contract defines the `Abalone` scheme for it (routing.md §5).
5. **ADR 0013, "access refused by policy" is audited, unauthenticated requests are not mentioned.** The contract audits 403 decisions but records 401s, 400s and 404s as metrics and operational logs only, to keep the audit stream about decisions concerning identified principals and to avoid unbounded attacker-driven volume.
