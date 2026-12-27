# 0007. Downstream identity as a signed JWT

- Status: accepted
- Date: 2026-12-10
- Amended 2026-12-11: `typ` is a JOSE header parameter, not a claim (contract deviation 1). The size budget covers the whole header line, default 7,680 bytes (threat-model P2). Verifiers accept exactly one algorithm per audience, cap `exp − iat` at 300 s, check `iat`, and drop cached verifications when a key leaves the JWKS. Verifiers pin keys by default or fetch the JWKS over HTTPS; the JWKS is never served over plain HTTP outside development. ML-DSA for JOSE is RFC 9964. Emergency rotation is specified (identity-jwt.md §8.4).

## Context

Applications need to know who the caller is. Plain headers trusted because "only Abalone can reach the application" fail in the most likely incidents: a misconfigured ingress or Service exposing the application directly, a missing NetworkPolicy (Kubernetes lets every pod reach every pod by default), or one compromised workload in the cluster. In all three, a signature stops forgery because the signing key lives only in Abalone's Secret. It does not help once Abalone itself or the whole cluster is compromised.

## Decision

### Format

- A JWT (RFC 7519) in JWS compact serialization (RFC 7515), following the JWT best current practice (RFC 8725). The header name is defined in the phase-1 contract (*proposed*: `Abalone-Assertion`).
- Explicit type: `typ` is a fixed Abalone value (*proposed*: `abalone-assertion+jwt`).
- Each signing key is bound to one algorithm. Verifiers accept exactly one algorithm per audience, from their configuration, never from the token: an application on ML-DSA must not accept Ed25519 from the same issuer. `none` is never accepted. Tokens with `jku`, `x5u`, `jwk`, `x5c` or `crit` headers are rejected.

### Claims

- Fixed claims, never configurable: `iss` (the Abalone deployment), `aud` (one application), `sub`, `iat`, `nbf`, `exp`, `jti`, and a principal-kind claim (`typ` is in the JOSE header, not the claims) (`user` in v1; `delegated` and `workload` reserved, ADR 0015).
- Identity is the verified provider issuer and subject pair, carried explicitly. Email and display name are attributes, never identity keys. The exact subject encoding is fixed in the phase-1 contract.
- A per-application session reference (`sid`), different for every application and never the cookie value, so applications can correlate requests and logouts.
- Configurable claims per application: select and rename claims from the provider's ID token or userinfo, add constant values, derive roles from groups. Plain mappings only, no expression language.
- Lifetime: default 60 s, at most 300 s, with verifiers allowing at most 30 s of clock skew and refusing any token whose `exp − iat` exceeds the maximum. Abalone caches each token per session and application and issues a new one before the old one has less than half its lifetime left.

### Size budget

Every application has a maximum size for the whole `Abalone-Assertion` header line (default 7,680 bytes, configurable), so that it fits servers that limit one header line to 8 KB. `config validate` computes the largest token each application could receive from its claim mapping, its algorithm and the provider's claim limits, and refuses configurations over budget. At runtime a token that would exceed the budget is not sent: the request fails with 500 and an audit event, rather than being truncated.

Bulky data goes through the lookup API (ADR 0008), not the token.

### Algorithms

Chosen per application:

| Algorithm | Status | Signature size | Use |
|---|---|---|---|
| Ed25519 (`EdDSA`) | Standard | 64 B | Default |
| ML-DSA-65 | RFC 9964 for JOSE (FIPS 204) | 3,309 B | Post-quantum option |

The ML-DSA + Ed25519 composite signature is added once its IETF draft becomes a standard. See ADR 0009.

### Keys

- Keys are loaded from a Kubernetes Secret; every replica loads the same key set. Key loading is behind an interface so a KMS signer can be added later.
- Each key has a state: `next` (published, not used), `active` (signs), `retired` (published until every token it signed has expired plus the verifiers' cache time).
- `GET /.abalone/jwks.json` publishes `next`, `active` and `retired` public keys with cache headers, on the auth origin and on the internal TLS listener (never plain HTTP outside development). Verifiers pin keys in their configuration by default, or configure an HTTPS JWKS URL themselves; it is never taken from a token.
- Rotation: add a `next` key and roll out; once verifier caches have refreshed, promote it to `active` and roll out; later drop the retired key.

### Verifier

Abalone ships a Rust verifier crate that enforces all of the above for an application, including ML-DSA. Applications in other languages use a standard JOSE library for Ed25519 and must check `typ`, `iss`, `aud`, `exp`, `nbf`, `iat`, the lifetime cap and the single pinned algorithm.

## Consequences

- Forging an identity requires Abalone's private key, not network access to the application.
- Applications verify one signature per new token; caching verification results until `exp` is allowed, but not past the removal of the signing key from the JWKS.
- With ML-DSA-65 every forwarded request carries about 4.5 KB of signature, on the internal network only.

## Alternatives considered

- **Unsigned identity headers.** Rejected as the identity contract, for the reasons in the context.
- **PASETO.** Not an IETF standard, no post-quantum version.
- **CWT/COSE.** Standard and compact, but little support in web stacks, and HTTP headers need text encoding anyway.
- **Per-application HMAC.** Quantum-resistant and tiny, but anyone who obtains an application's secret can forge any identity to that application, and every application holds a secret.
- **A reference handle instead of a token.** Superseded by keeping the token lean and adding the lookup API (ADR 0008): one model instead of two.
