# Dependencies

Dependency review for Abalone Gate v1, done on 2026-12-11. Versions are exact pins; `Cargo.lock` is committed and CI builds with `--locked`. The policy enforced in CI is [`deny.toml`](../deny.toml).

Method: crate metadata (latest stable version, release date, licence, crates.io owners) read from the crates.io API; advisories read from a fresh clone of the RustSec advisory database; API questions answered by compiling probe programs against the pinned versions. The full planned graph (190 runtime crates) was resolved and passes `cargo deny check` with the committed policy.

"Owners" are crates.io publishing owners. A GitHub organisation team in the list means publishing is not tied to one person. Crates whose only owners are individuals, with one person doing most of the work, are flagged **single maintainer**.

## Principles

- **One crypto stack: aws-lc-rs.** It is rustls's default provider, implements every primitive we need (Ed25519, ML-DSA-65, AES-256-GCM, SHA-256, RSA and ECDSA verification, CSPRNG, constant-time comparison), and is maintained by AWS. No ring, no RustCrypto primitives, no OpenSSL or BoringSSL. `deny.toml` bans the alternatives.
- **One HTTP stack: hyper.** Server, upstream client, OIDC calls and OTLP export all use hyper and hyper-util. No reqwest.
- **No date library.** Timestamps in JWTs and sessions are Unix seconds from `std::time`. `chrono` is unmaintained (RUSTSEC-2026-0543) and banned.
- Prefer crates published by an organisation; justify every single-maintainer crate.

## Chosen stack

### Runtime and HTTP

| Crate | Version | Licence | Owners | Last release | Notes |
|---|---|---|---|---|---|
| tokio | 1.54.2 | MIT | tokio-rs core team | 2026-12-11 | Must be ≥ 1.54.1: RUSTSEC-2026-0384 (race in `time::Interval`) affects 1.54.0 only. |
| hyper | 1.13.1 | MIT | hyperium core team, seanmonstar | 2026-12-07 | HTTP/1.1 and HTTP/2 server and client. All historical smuggling advisories are in 0.x. |
| hyper-util | 0.1.22 | MIT | seanmonstar (**single maintainer** on crates.io; hyperium project) | 2026-12-09 | `server-auto` (HTTP/1.1 + h2c prior knowledge on one listener), `client-legacy` (the pooled client; "legacy" is its name, it is the client reqwest uses). 0.1.x: expect small API changes. |
| http | 1.6.0 | MIT OR Apache-2.0 | carllerche, seanmonstar | 2026-12-01 | |
| http-body / http-body-util | 1.1.0 / 0.1.5 | MIT | hyperium | 2026-07 / 2026-08 | |
| h2 | 0.4.21 | MIT | carllerche, seanmonstar, olix0r | 2026-11-24 | Must be ≥ 0.4.16 (RUSTSEC-2026-0258, empty DATA frame flood). Several past DoS advisories: keep it current. |
| bytes | 1.12.2 | MIT | tokio-rs core team | 2026-11-17 | ≥ 1.11.1 (RUSTSEC-2026-0007). |
| axum | 0.8.9 | MIT | tokio-rs core and axum release teams | 2026-04-14 | Abalone's own endpoints only. `default-features = false`. |
| tower | 0.5.3 | MIT | tower-rs | 2026-01-12 | |
| tower-http | 0.7.1 | MIT | tower-rs | 2026-08-31 | Only `limit`, `timeout`, `request-id`, `sensitive-headers`, `trace`. No `fs` (past path-traversal advisories). |
| libc | 0.2.191 | MIT OR Apache-2.0 | The Rust project (repository rust-lang/libc) | not re-checked: the version already in `Cargo.lock` | Direct dependency of abalone-core only for the `O_NONBLOCK` and `O_NOCTTY` constants, passed to `OpenOptionsExt::custom_flags` when opening secret files, so a FIFO swapped in for a secret never blocks startup (wave C review CX-F2-02). No function of it is called and no `unsafe` is added (`unsafe_code` stays forbidden). Already in the graph through tokio, mio, getrandom and others, at the same version, so the lockfile gains no package. |

### TLS (outbound, and the internal TLS listener)

| Crate | Version | Licence | Owners | Last release | Notes |
|---|---|---|---|---|---|
| rustls | 0.23.49 | Apache-2.0 OR ISC OR MIT | rustls publishers | 2026-12-11 | Must be ≥ 0.23.46: RUSTSEC-2026-0349 (unauthenticated ServerHello could downgrade later connections to classical key exchange) and three related fixes; also ≥ 0.23.45 for RUSTSEC-2026-0285. Features: `aws_lc_rs`, `std`, `prefer-post-quantum`, `logging`. `tls12` off: TLS 1.3 only. The `abalone` crate's tests enable `tls12` as a dev-dependency feature, only to run TLS 1.2 peers that the TLS 1.3-only configurations must refuse; the binary's graph does not have it. |
| hyper-rustls | 0.27.11 | Apache-2.0 OR ISC OR MIT | rustls publishers | 2026-12-15 | `default-features = false`, `aws-lc-rs`, `http1`, `http2`, `webpki-tokio`. |
| tokio-rustls | 0.26.6 | MIT OR Apache-2.0 | rustls publishers, quininer, djc | 2026-09-28 | Server side of the internal TLS listener (configuration.md §2.2). Already in the graph through hyper-rustls. `default-features = false`: its default features turn on rustls `tls12`. About 1.05 B downloads; RUSTSEC-2020-0019 only affects 0.13. |
| rustls-webpki | 0.103.17 | ISC | rustls publishers, ctz, djc | 2026-11-12 | rustls's certificate path validation, already in the graph. Direct dependency only to read the URI and DNS SANs of a verified client certificate (lookup-api.md §2). `default-features = false`, `std`. Must be ≥ 0.103.16: RUSTSEC-2026-0382 (distrusted intermediates accepted); 0.103.12 fixed RUSTSEC-2026-0098 (URI name constraints), which matters because client certificates are matched on URI SANs. |
| webpki-roots | 1.0.12 | CDLA-Permissive-2.0 | rustls publishers | 2026-11-10 | Mozilla roots compiled in, for identity providers. Internal upstreams use a configured CA file instead. |

**Post-quantum key exchange confirmed.** With `prefer-post-quantum`, the aws-lc-rs provider's default groups are, in order: `X25519MLKEM768, secp384r1, X25519, secp256r1` (printed by the probe). No configuration is needed beyond building the `ClientConfig` (and the internal listener's `ServerConfig`) from `rustls::crypto::aws_lc_rs::default_provider()`, which Abalone also installs as the process default at startup (redis-rs reads it, see below). The internal TLS listener test checks that a default rustls client negotiates TLS 1.3 with `X25519MLKEM768`.

TLS 1.3 only means every identity provider and every TLS upstream must support TLS 1.3. Logto behind Cloudflare and Google do.

### Cryptography

| Crate | Version | Licence | Owners | Last release | Notes |
|---|---|---|---|---|---|
| aws-lc-rs | 1.20.0 | ISC AND (Apache-2.0 OR ISC) | AWS aws-lc-rs team | 2026-12-12 | `default-features = false`, `features = ["aws-lc-sys"]`. Not the FIPS build. |
| aws-lc-sys | 0.47.0 | ISC, Apache-2.0, MIT, BSD-3-Clause, MIT-0 | AWS | 2026-10-28 | Must be ≥ 0.39.0 (RUSTSEC-2026-0044..0048: X.509 name constraints, CRL scope, PKCS#7, AES-CCM timing; none in code paths we use, but pinned past them). Build needs cmake and a C compiler; about 20 s on the 4-CPU build machine. |
| zeroize | 1.9.2 | Apache-2.0 OR MIT | RustCrypto | 2026-11-17 | Wiping session keys, signing-key seeds and identifiers held in memory. |

Primitives, all from aws-lc-rs:

| Need | API |
|---|---|
| Ed25519 sign / verify | `signature::Ed25519KeyPair`, `signature::ED25519` |
| ML-DSA-65 sign / verify | `signature::PqdsaKeyPair` with `ML_DSA_65_SIGNING`; `UnparsedPublicKey::new(&signature::ML_DSA_65, …)` |
| IdP ID-token verification | Through `jsonwebtoken`'s aws-lc-rs backend, which uses `RSA_PKCS1_2048_8192_SHA256` (RS256), `RSA_PSS_2048_8192_SHA256` (PS256), `ECDSA_P256_SHA256_FIXED` (ES256), `ECDSA_P384_SHA384_FIXED` (ES384), `ED25519` |
| Store record encryption | `aead::AES_256_GCM`, per-record key from `hkdf::HKDF_SHA256` (endpoints.md §7.2) |
| Subkeys, `sid`, keyed indexes, log hash, CSRF token | `hkdf::HKDF_SHA256`, `hmac::HMAC_SHA256` |
| WebSocket accept check | `digest::SHA1_FOR_LEGACY_USE_ONLY` (RFC 6455 handshake only) |
| Digests | `digest::SHA256` |
| Random | `rand::SystemRandom` |
| Constant-time compare | `constant_time::verify_slices_are_equal` (so no `subtle` crate) |

**ML-DSA in aws-lc-rs is stable API.** Since 1.18.0 it lives in `aws_lc_rs::signature` (`ML_DSA_44/65/87`, `PqdsaKeyPair`, `PqdsaSigningAlgorithm`); the old `unstable::signature` names are deprecated aliases. No `unstable` feature is needed. Measured with the probe: ML-DSA-65 signature 3,309 bytes, public key 1,952 bytes; `to_pkcs8v1()` produces a 54-byte seed-only PKCS#8 document, so the secret to store is the 32-byte seed. `PqdsaKeyPair::from_seed` and `from_pkcs8` load it back.

### JOSE / JWT: `jsonwebtoken` for provider tokens, own narrow layer for Abalone's tokens

Decided by the owner on 2026-12-11 (ADR 0011). Two different jobs:

- **Provider ID tokens and logout tokens** (RS256/PS256/ES256/ES384/EdDSA from Logto and Google): `jsonwebtoken = { version = "=12.0.0", default-features = false, features = ["aws_lc_rs"] }`. Checked in its 12.0.0 manifest: with `aws_lc_rs` and without `rust_crypto` it pulls no RustCrypto implementation (`ed25519-dalek`, `p256`, `p384`, `rsa`, `hmac`, `sha2` are all behind `rust_crypto`); `use_pem` (default) is off, as keys come from JWKS. It brings its own `base64` 0.23 (a duplicate of ours, warning only) and the `signature` trait crate (traits, no implementation). `deny.toml` bans `ed25519-dalek`, `p256`, `p384` and `rsa`, so enabling `rust_crypto` by accident fails CI. Abalone chooses the key (the provider JWKS entry whose `kid` matches; `DecodingKey::from_jwk`; a JWK whose own `alg`, `use` or `key_ops` excludes the header's algorithm is refused) and passes one `Validation` per provider and token class, built at start, with exactly the provider's configured algorithms, `iss`, `aud` = `client_id`, a 30 s leeway and the required claims (endpoints.md §3.3, resolution F5). Three behaviours of 12.0.0 shape that use, all checked in its source: a `Validation` whose algorithms span key types refuses every token (`verify_signature_body` requires every listed algorithm to suit the key), so configuration rule 15 keeps a provider's algorithms to one key type; `iat` in `required_spec_claims` is ignored, and `iss` may be an array containing the issuer, so Abalone requires both itself. Claims Abalone checks itself (`iss` as one string, `aud`, `azp`, `iat`, `nonce`, `auth_time`, `sid`, and the logout token's `events`, `jti` and absence of `nonce`) are read into typed structures from the decoded claims: unknown claims are allowed, a checked claim of the wrong type is refused.
- **Abalone's own tokens** (Ed25519 and ML-DSA-65): own narrow layer, below. No JOSE crate signs ML-DSA on one crypto stack:

| Crate | ML-DSA | Why not |
|---|---|---|
| jsonwebtoken 12.0.0 | No (only parses an ML-DSA JWK in a test) | No ML-DSA signing or verification; **single maintainer** (Keats). Used for provider tokens only (above). |
| jwt-simple 0.15.3 | Yes (ML-DSA-44/65/87) | Pulls BoringSSL (`boring`) or a pure-Rust stack plus p256/p384/k256/ed25519-compact: a second and third crypto implementation. Carries experimental algorithms (FN-DSA, UOV). **Single maintainer** (jedisct1). |
| josekit 0.11.1 | No | OpenSSL-based. |
| biscuit 0.8.0 | No | Low activity. |

**Decision: Abalone owns a narrow JWS layer on top of aws-lc-rs and serde for its own tokens.** It does only what Abalone needs:

- Compact serialization: exactly three segments, size limit checked before any decoding.
- Base64url without padding via the `base64` crate's `URL_SAFE_NO_PAD` engine (rejects padding and non-canonical trailing bits).
- Protected header parsed into a closed struct: duplicate fields rejected (serde derive does this), `crit` rejected, `jku`/`x5u`/`jwk`/`x5c` ignored and never fetched.
- The algorithm comes from the key's configuration; the header's `alg` must equal it, never select it.
- Claims validation (`iss`, `aud`, `exp`, `nbf`, `iat`, `typ`) with bounded clock skew.
- JWK and JWKS parsing for Abalone's own key types: `OKP` Ed25519 (RFC 8037) and `AKP` ML-DSA-65 (RFC 9964: members `kty`, `alg`, `pub`, private `priv` as the 32-byte seed, thumbprint over `alg`, `kty`, `pub`, empty context string). Provider JWKS (RSA, EC) are parsed by `jsonwebtoken`'s `JwkSet`.

What stays out of our code: every signature, hash and random operation (aws-lc-rs), JSON parsing (serde_json), base64 (base64). The owned part is parsing and policy, which is exactly where JWT libraries have historically failed (algorithm confusion, `none`, embedded keys), so owning it lets us make those mistakes impossible by construction. It needs fuzzing and RFC 7515/8725/8037/9964 test vectors (conditions in `docs/security-requirements.md`, "Token and OIDC code"). The same layer is the core of the verifier crate shipped to applications.

### OIDC relying party: own flow code (owner decision 2026-12-11)

The README asks for a vetted OIDC library and an explicit tradeoff before hand-writing one. The tradeoff below was put to the owner, who approved own flow code with provider-token validation through `jsonwebtoken` (ADR 0011).

**openidconnect 4.1.0** (MIT, last release 2026-10-31, about 150 dependent crates) is the established Rust choice, and its HTTP client is pluggable (an `AsyncHttpClient` trait from oauth2 5.0.0), so it could use our hyper client. But:

- **Single maintainer** (ramosbugs) for both openidconnect and oauth2; oauth2's last release was 2025-01-21.
- It depends on `chrono`, flagged unmaintained (RUSTSEC-2026-0543).
- It depends on `rsa` 0.9, which carries RUSTSEC-2023-0071 (Marvin timing attack, fixed only in 0.10). Abalone would only verify RSA signatures, where the attack does not apply, but the advisory needs a permanent exception.
- It brings a second crypto implementation (RustCrypto `rsa`, `p256`, `p384`, `ed25519-dalek`, `hmac`, `sha2`) next to aws-lc-rs, for code that must verify ID-token signatures.

**Decision: implement the relying-party flow ourselves, on the hyper client, with ID-token validation through `jsonwebtoken`.** The subset is small and precisely specified (endpoints.md §3 is the contract):

1. Fetch discovery from the configured issuer only, and check that its `issuer` equals the configured value. Cache 24 h.
2. Check every discovered endpoint's host against the provider's pinned `endpoint_hosts` (not a same-origin rule: Google's issuer, token endpoint and JWKS are on three hosts). HTTPS only, no redirects, private addresses refused unless configured, 256 KiB response cap.
3. Fetch and cache the JWKS from the discovered `jwks_uri` (cache from `Cache-Control`, clamped 5 min–24 h; refresh on unknown `kid` at most once per 60 s).
4. Build the authorization request: `response_type=code`, PKCE S256, `state`, `nonce`, the per-provider `redirect_uri`, scopes; `prompt=login` and `max_age=0` for re-authentication.
5. Handle the authorization response: provider from the callback path must match the flow; RFC 9207 `iss` required when advertised, checked when present; `error` responses handled; any `id_token` or `access_token` in the response refused.
6. Exchange the code at the token endpoint (form POST, `client_secret_basic`; `private_key_jwt` later).
7. Validate the ID token per OIDC Core §3.1.3.7 through `jsonwebtoken`: signature and algorithm allowlist, issuer, audience equal to `client_id` with no other audience, `azp`, `exp`/`iat`, then `nonce`, and `auth_time` when re-authentication was requested.
8. If configured, call userinfo; a `sub` different from the ID token's fails the login.
9. Build the logout redirect to `end_session_endpoint`; validate back-channel logout tokens (`typ: logout+jwt` when present, `events`, `sub` or `sid`, no `nonce`, `jti` replay).

Estimated 800–1,200 lines plus tests, mostly policy rather than protocol parsing. It keeps the codebase on one crypto stack with no advisory exceptions. The risks are the ones the README warns about: our own protocol code. They are mitigated by the conditions of the exception (fuzzing, the OpenID Foundation RP conformance profiles, Wycheproof vectors through the paths we use, red-team review of exactly this module) and by keeping every signature check inside `jsonwebtoken` and aws-lc-rs.

`openidconnect` 4.1.0 was rejected (above).

### Session store

| Crate | Version | Licence | Owners | Last release | Notes |
|---|---|---|---|---|---|
| redis (redis-rs) | 1.8.5 | BSD-3-Clause | mitsuhiko, redis-rs release team | 2026-12-12 | Features: `acl`, `tokio-comp`, `tokio-rustls-comp`, `connection-manager`, `sentinel`. `default-features = false`. |

- TLS: uses rustls and takes `CryptoProvider::get_default()` (checked in its source), so Abalone must install the aws-lc-rs provider before connecting. `ring` is only a dev-dependency of redis-rs.
- ACL authentication: username and password in the connection info.
- `WAIT`: issued as a plain command (`redis::cmd("WAIT")`); no special support needed.
- `connection-manager` reconnects automatically; `sentinel` covers a Sentinel deployment. Cluster mode is not needed for v1.
- Pulls `xxhash-rust` (BSL-1.0, permissive; allowed in `deny.toml`).

Rejected: **fred** 10.1.0. Last release 2025-02-27, **single maintainer** (aembke). Connection pools (`deadpool-redis`, `bb8-redis`) are unnecessary: ordinary commands share the connection manager's multiplexed connection, and revocations with `WAIT` lease one of at most 8 dedicated connections from a small pool in `abalone-session` (configuration.md §2.5).

### Configuration and data formats

| Crate | Version | Licence | Owners | Notes |
|---|---|---|---|---|
| serde | 1.0.230 | MIT OR Apache-2.0 | dtolnay, serde-rs | |
| serde_json | 1.0.157 | MIT OR Apache-2.0 | dtolnay, serde-rs | Must be ≥ 1.0.157 (RUSTSEC-2026-0649/0650: `RawValue` validation, stack overflow on untrusted input). Do not use `RawValue`. |
| toml | 1.2.3 | MIT OR Apache-2.0 | epage, toml-rs | Configuration file. |
| url | 2.5.9 | MIT OR Apache-2.0 | servo | ≥ 2.5.9 (RUSTSEC-2026-0592). Configuration URLs only; request paths go through our own canonicalisation on `http::Uri`. |
| base64 | 0.23.1 | MIT OR Apache-2.0 | two individuals (alicemaz, marshallpierce) | Flag: individual owners, but the most downloaded crate in the graph and a tiny surface. |
| cookie | 0.18.3 | MIT OR Apache-2.0 | **single maintainer** (SergioBenitez) | `default-features = false` (no private/signed cookies; RUSTSEC-2026-0594 concerns those). Parsing the `Cookie` header and building `Set-Cookie`. Replaceable by about 100 lines if it ever stalls. |
| thiserror | 2.0.21 | MIT OR Apache-2.0 | dtolnay | |
| idna | 1.1.0 | MIT OR Apache-2.0 | servo (`github:servo:cargo-publish`, `github:servo:rust-url`), SimonSapin | UTS #46 processing of `allow_email_domains` and email domains at login (configuration.md §2.11.1, resolution F4). Already in the graph through `url`; now also a direct dependency of abalone-core, pinned to the same version. Must be ≥ 1.0.0 (RUSTSEC-2024-0421: names that differ only in ignored characters compared equal). Last release 2025-08-21; about 1.3 billion downloads. |

Configuration rule 21 no longer uses the Public Suffix List (owner decision 2026-12-11): it compares the last two labels of each host, which needs no list and is stricter than browsers (configuration.md §4 rule 21). The vendored list (MPL-2.0), `publicsuffix` and `psl-types` were removed, and with them the one recorded exception to the copyleft refusal.

### Telemetry

| Crate | Version | Licence | Owners | Notes |
|---|---|---|---|---|
| tracing | 0.1.45 | MIT | tokio-rs | |
| tracing-subscriber | 0.3.23 | MIT | tokio-rs | ≥ 0.3.20 (RUSTSEC-2025-0055, ANSI escape injection). JSON formatter, ANSI disabled. |
| opentelemetry, opentelemetry_sdk, opentelemetry-otlp, opentelemetry-http, opentelemetry-appender-tracing | 0.33.1 | Apache-2.0 | OpenTelemetry Rust publishers | Pre-1.0 with frequent breaking releases: all five pinned in lockstep and upgraded together. OTLP over HTTP/protobuf with `hyper-client` (`default-features = false`; no reqwest, no tonic), features `trace`, `logs` and `metrics`. For a TLS collector, pass our own hyper-rustls client through `opentelemetry_http::HttpClient`. Metrics use the SDK's periodic reader (its own thread) with stable features only; its export requests are sent from the Tokio runtime by a small `HttpClient` wrapper. |
| tracing-opentelemetry | 0.34.0 | MIT | tokio-rs maintainers | Requires opentelemetry 0.33 (checked). |
| prometheus-client | 0.26.0 | Apache-2.0 OR MIT | Prometheus project (two maintainers) | `/metrics` on the internal listener. |

Rejected: `prometheus` (tikv) 0.14.0, last release 2025-03-27; `metrics` + `metrics-exporter-prometheus`, a second metrics API next to OpenTelemetry for no gain.

### CLI

| Crate | Version | Licence | Owners |
|---|---|---|---|
| clap | 4.6.10 | MIT OR Apache-2.0 | clap-rs and rust-cli teams |

### Testing and tooling

| Tool or crate | Version | Notes |
|---|---|---|
| cargo-nextest | 0.9.152 | Test runner, installed as a prebuilt binary in CI. |
| proptest | 1.12.0 | Property tests for canonicalisation, header hygiene, JWS parsing. |
| cargo-fuzz / libfuzzer-sys | 0.13.2 / 0.4.13 | Nightly toolchain, separate `fuzz/` workspace. libfuzzer-sys is `(MIT OR Apache-2.0) AND NCSA`: if `cargo deny` runs on the fuzz workspace, add `NCSA` there only. |
| tokio-tungstenite | 0.30.0 | Dev-dependency only, plain `ws://` (no TLS features), for WebSocket proxy tests. Two individual owners. |
| opentelemetry-proto, prost | 0.33.1, 0.14.6 | Dev-dependencies of `abalone-telemetry` only, to decode the OTLP export requests a test collector receives (`opentelemetry-proto` with `default-features = false` and `gen-tonic-messages`, `metrics`; no tonic). Both are already in the runtime graph through opentelemetry-otlp's `http-proto`, at the same versions, so the lockfile gains no package. Apache-2.0. Owners: OpenTelemetry Rust publishers; prost: the tokio-rs `prost-core` team and its original author. Last releases 2026-10-09 and 2026-11-12. |
| rcgen | 0.14.12 | Dev-dependency only (`abalone`, `abalone-proxy`): generates the test CAs, server and client certificates at test time, so no test needs the `openssl` command and no private key is committed. `default-features = false`, features `aws_lc_rs` and `pem` (the default `ring` backend is banned). MIT OR Apache-2.0. Owners: est31 and the rustls `rcgen-publish` team; repository rustls/rcgen. Releases: 0.14.12 on 2026-12-07, 0.14.11 on 2026-12-04, 0.14.10 on 2026-08-28. About 177 M downloads, 78 M recent. No RustSec advisory. It adds, to test builds only: `yasna` 0.6.0 (est31, qnighy; MIT OR Apache-2.0), `pem` 4.0.0 (jcreekmore, **single maintainer**; MIT), and `time` 0.3.55 (jhpratt, **single maintainer**; MIT OR Apache-2.0; ≥ 0.3.47 for RUSTSEC-2026-0009) with `deranged`, `num-conv`, `powerfmt` and `time-core`. `time` is a date library in the test graph only: the "no date library" principle is about the runtime, which does not link it. `x509-parser` and its parsers appear in `Cargo.lock` as an optional dependency of rcgen but are not built. |
| Redis for tests | `redis-server` 7 or 8 | A real server: CI uses a service container, local runs use the installed binary, both through `REDIS_URL`. |
| cargo-deny | 0.22.3 | Prebuilt binary in CI. |
| cargo-machete | 0.10.1 | Unused dependencies. **Single maintainer**; replaceable. |

Rejected: **testcontainers** 0.28.0. Needs a Docker daemon (absent on the build machine) and is slower than a service container.

## Single-maintainer crates in the runtime graph

| Crate | Risk | Mitigation |
|---|---|---|
| jsonwebtoken | Provider ID-token validation | Narrow use, aws-lc-rs backend only; replaceable by the own JWS layer extended to RSA and ECDSA if it stalls. |
| hyper-util | Core of the proxy | Same author and project as hyper; extremely widely used. Watch releases. |
| cookie | Small | Narrow use; replaceable. |
| base64 | Small | Two individual owners; narrow use, most downloaded crate in the ecosystem. Keep. |
| serde, serde_json, thiserror (dtolnay) | Foundational for the whole ecosystem | Accepted. |

## Watch list

- **aws-lc-sys**: C code; five advisories in March 2026. Keep current; Dependabot covers it.
- **rustls**: four advisories in October 2026, one directly about post-quantum downgrade. Never pin below 0.23.46.
- **h2**: recurring DoS fixes. Keep current.
- **OpenTelemetry**: pre-1.0, upgrade as one batch.
- **jsonwebtoken**: single maintainer; used only for provider-token validation with the aws-lc-rs backend. Watch releases and advisories; the feature set is enforced by `deny.toml` bans. On upgrade, re-check the three behaviours noted above (mixed key types, `iat`, `iss` arrays) and the `rp.rs` unit test `validations_follow_the_provider`.
- **Duplicates** reported by `cargo deny` (warnings only): `rand`/`rand_core`/`getrandom` (via opentelemetry_sdk's sampler) and `syn` 2/3 (proc macros). Abalone never uses `rand` itself; randomness comes from aws-lc-rs.

## Decisions taken by the owner

1. 2026-12-11: own OIDC flow code, provider ID tokens through `jsonwebtoken` 12 (aws-lc-rs backend), own JWS layer for Abalone's tokens (ADR 0011). The ML-DSA JOSE specification is RFC 9964.

## Reproducing the third-party notices

From the repository root, with Python 3 and the pinned Rust toolchain, run

```sh
cargo metadata --locked --format-version 1 | python3 -I .github/scripts/notices.py > notices.tmp &&
  mv notices.tmp THIRD-PARTY-NOTICES.txt
```

Review the diff alongside every lockfile change. The [inventory](../THIRD-PARTY-NOTICES.txt) covers the main workspace, including development and platform-specific crates. The generator groups identical texts, collects nested notices such as the bundled AWS-LC files and uses the workspace Apache text for explicitly reviewed packages that omit a copy. Check upstream for additional attribution or source obligations before adding dependencies. Cargo-deny checks license expressions independently. The separate fuzz and transport workspaces are development tools and are outside the distributed binaries.
