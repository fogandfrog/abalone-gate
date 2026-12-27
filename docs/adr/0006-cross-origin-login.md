# 0006. Login across origins through a central auth origin

- Status: accepted
- Date: 2026-12-10
- Amended 2026-12-11: sessions are bound to the provider that created them: the hop, the code, the central session and the origin session carry the provider, each host has exactly one provider, and the auth origin keeps one central session per provider (gate 1 review, finding 1). All absolute URLs are built from configured origins (threat-model P14). The session endpoints exist only on hosts with a `browser` route. A hop must be first visited at the auth origin within 30 s.

## Context

Applications live on separate origins, sometimes separate registrable domains. Users must log in once. A parent-domain cookie shared by all applications would let any of them read or set the others' session, and does not work across domains.

## Decision

- One configured auth origin (for example `auth.example.com`) holds the central session tied to the identity-provider login.
- An application origin without a session redirects the browser to the auth origin's sign-in hop, naming the origin's provider. If no central session for that provider exists, the auth origin runs the OIDC login with that provider first. A central session from another provider is never reused.
- The auth origin then redirects back to `https://<app-origin>/.abalone/callback` with a one-time code: random 256 bits, single-use, bound to the target origin and to a state value stored in a short-lived cookie on that origin, valid for 30 seconds.
- Abalone redeems the code server-side from the store (no network call between origins) and sets a host-only session cookie for that origin, linked to the central session and bound to its provider.
- Return URLs are validated against the configured route table: same origin as the callback, path only, no open redirects.
- Logout at the auth origin ends the central session and every derived session.

### Embedding

- Applications may live on any domain as full pages.
- An application embedded in an iframe must share the registrable domain of the page that embeds it (different subdomains). Cross-site iframes do not receive their cookies in Safari and Firefox, and identity providers refuse to be framed.
- Cross-site embedding (popup sign-in plus partitioned cookies) is out of scope for v1.

## Consequences

- No cookie is ever shared between origins; compromise of one application's origin does not yield another's session.
- Each first visit to a new origin costs one redirect round trip, with no login prompt if the central session exists.

## Alternatives considered

- **Parent-domain cookie.** Rejected: shared credential across trust boundaries, and impossible across domains.
- **Credentials in iframe URLs or `postMessage`.** Rejected: leaks reusable credentials into URLs, logs and scripts.
