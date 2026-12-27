# 0011. Identity providers

- Status: accepted
- Date: 2026-12-10
- Amended 2026-12-11: owner decision on OIDC libraries: provider ID tokens and logout tokens are verified with `jsonwebtoken` 12 (aws-lc-rs backend only, no `rust_crypto` feature); Abalone's own tokens use a narrow own JWS layer on aws-lc-rs; the OIDC flow (discovery, PKCE, state and nonce, code exchange, JWKS cache) is own code, under the conditions in docs/security-requirements.md. `openidconnect` was rejected. Gate 1 additions: one callback path per provider plus the RFC 9207 `iss` check (mix-up defence, threat-model P9); a provider `kind` with Google's deviations (`hd` for domain rules, no `max_auth_age`); `auth_time` taken from the ID token; userinfo `sub` must match; typed groups source; per-provider allowlist of endpoint hosts; no default ID-token algorithm. Back-channel logout is in v1 (Logto supports it).

## Context

The example in ADR 0014 migrates a browser application from direct Google sign-in to a federated OpenID Connect provider.

## Decision

- Abalone is a relying party using the authorization-code flow with PKCE (S256), `state` and `nonce`, one exact redirect URI per provider, the RFC 9207 `iss` response parameter when the provider supports it, and full ID-token validation (issuer, audience, `azp`, signature, algorithm allowlist, expiry, nonce, `auth_time` when re-authentication was requested).
- Providers are listed in configuration with a fixed issuer, the ID-token algorithms they use, and the hosts their endpoints may use; discovery is fetched only from that issuer, and endpoints on other hosts are refused. No caller-supplied discovery or JWKS URL.
- The first provider implemented is **Logto**; **Google** is second, to prove provider independence early. Google needs specific handling, selected by `kind = "google"`: the `hd` claim for Workspace domain restriction (never the email suffix), no logout endpoint for relying parties, no groups claim, and no maximum authentication age (Google does not honour `prompt=login` or `max_age`).
- One provider per route in v1, so no provider chooser page is needed.
- Logout uses the provider's `end_session_endpoint` when it has one, with a registered post-logout redirect.
- Back-channel logout from the provider is used when the provider supports it (Logto does, with session IDs).
- Library split (owner decision, 2026-12-11):
  - Provider ID tokens and logout tokens are verified with `jsonwebtoken` 12, `default-features = false`, feature `aws_lc_rs` only. All signature verification goes through it; Abalone's code chooses the key and the allowed algorithm and checks claims.
  - Abalone's own tokens (Ed25519, ML-DSA-65) are signed and verified by a narrow own JWS layer on aws-lc-rs: no JOSE crate supports ML-DSA on a single crypto stack.
  - The OIDC flow (discovery, authorization request, PKCE, `state` and `nonce`, callback checks, code exchange, userinfo, JWKS cache, logout) is own code, about 1,000 lines of policy over the hyper client.
  - This is an explicit exception to the "never hand-written" rule, granted under the conditions in docs/security-requirements.md: owner approval, fuzzing, conformance and red-team review, cryptography only from aws-lc-rs, provider-token validation only through `jsonwebtoken`.
  - `openidconnect` 4.1 was rejected: a single maintainer, and it depends on `chrono` (unmaintained, RUSTSEC-2026-0543) and `rsa` 0.9 (RUSTSEC-2023-0071), bringing a second crypto stack.

### To verify on Logto (phase 1)

1. Authorization-server metadata: `client_id_metadata_document_supported` (CIMD) and `registration_endpoint` (DCR), for future delegated access.
2. Access tokens for API resources: JWT format, `aud`, `scope`, `client_id`, `sub`, signing algorithm; introspection for opaque tokens.
3. Client-credentials tokens and how they differ from user tokens.
4. `end_session_endpoint`, post-logout redirect allowlist, back-channel logout.
5. Federated Google sign-in: whether the linked Google subject is available through a claim or the Management API (needed for MCP Portal's existing users).
6. PKCE enforcement, exact redirect matching, ID-token algorithms, token lifetimes, refresh-token rotation.
7. The deployed instance's version.

## Consequences

- Any standards-compliant provider (Keycloak, Zitadel, Authentik, Ory) can replace Logto.
- Google can serve human login only. It cannot issue access tokens for custom APIs, has no client registration for arbitrary clients and no client-credentials flow for custom APIs.

## Alternatives considered

- **Google first.** Rejected: it hides provider-specific assumptions behind Google's non-standard behaviour.
