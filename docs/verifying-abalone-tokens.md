# Verifying Abalone tokens

For developers of applications behind Abalone. The wire contract is [`contracts/identity-jwt.md`](contracts/identity-jwt.md); the lookup API is [`contracts/lookup-api.md`](contracts/lookup-api.md). A working application is in [`examples/upstream`](../examples/upstream).

## What you receive

Every request Abalone forwards on a `browser` route carries exactly one `Abalone-Assertion` header: a JWS (compact JWT or General JSON) signed by Abalone, valid for 60 seconds by default. Abalone removes any copy a client sent. The header is your only proof of who the user is: **verify it on every request**, including WebSocket upgrades, and never trust other identity headers.

**The one exception: CORS preflights arrive unauthenticated.** An `OPTIONS` request carrying `Access-Control-Request-Method` is forwarded on a `browser` route without `Abalone-Assertion` and without any session check, whether or not someone is signed in, because browsers never send credentials on a preflight and your application owns its CORS policy (routing.md §5.1). Anyone can send one, with any path, query and body (up to the route's `max_body`), and your response goes back to them. Answer preflights before any application logic: from your CORS configuration alone (the `Access-Control-Allow-*` headers, or no CORS headers to refuse), without reading the body, without running handlers meant for other methods, and without anything that depends on a user or on stored data. Frameworks that send `OPTIONS` to the same handler as other methods, or to a catch-all route, must be configured to answer preflights first. On paths behind `browser` routes, refuse every other request without a valid token, an `OPTIONS` without `Access-Control-Request-Method` included (wave C review S1).

Key users on `sub` (`u1.` + 43 characters). It is stable across providers, deployments and key rotations. `idp` holds the provider's own issuer and subject, for migrating existing users. Email and name are attributes, never identity.

## In Rust: `abalone-verify`

The crate implements every check of identity-jwt.md §10 and works on Rust 1.94 and later.

```rust
use abalone_verify::{Algorithm, KeySource, PublicJwk, Verifier, VerifierConfig};

let verifier = Verifier::new(VerifierConfig::new(
    "https://auth.example.com",   // Abalone's auth origin: `iss`
    "https://wiki.example.com",   // your `audience` in Abalone's configuration: `aud`
    Algorithm::EdDsa,             // your application's single algorithm
    KeySource::Pinned(keys),      // Abalone's public keys, from a saved copy of its JWKS
))?;

// All values of the header, so that a duplicated header is refused.
let values: Vec<&[u8]> = req.headers().get_all("abalone-assertion").iter().map(|v| v.as_bytes()).collect();
match verifier.verify(&values, unix_now) {
    Ok(identity) => { /* identity.sub, identity.sid, identity.claims */ }
    Err(_) => { /* 401; log the reason, do not send it to the client */ }
}
```

Choices to get right:

- **Pin the application policy.** Pin both the format and exact algorithm set. See [JWS profiles](contracts/identity-jwt.md#general-jws-json). Requiring only one of several configured signatures permits downgrade.
- **Pinned keys (recommended).** Save Abalone's JWKS in your configuration (`keys_from_jwks` in the example keeps the keys of your algorithm). Nothing is fetched at run time. When Abalone's operator adds a `next` key, add it to your pinned set before it becomes `active` (the rotation waits at least 15 minutes for this).
- **Or JWKS over HTTPS.** `KeySource::Jwks { url }` with `Verifier::verify_with` and a `JwksFetcher` you implement with your HTTP client. The URL must be `https://`: the auth origin's `/.abalone/jwks.json`, or Abalone's internal TLS listener with its CA pinned. Never plain HTTP, never a URL found in a token. Build each `JwksDocument` with `JwksDocument::from_response(body, cache_control_values, age_value)` so the cache headers count. The crate caches the JWKS for its `max-age` (at least 30 seconds, at most 10 minutes) less the response's `Age` (raise `age` to the time since `Date` if your client exposes it), does not use a `no-store` or `no-cache` response to verify anything (fail closed), and refetches at most once per 30 seconds for an unknown `kid`.
- **Clock.** Leeway is 30 s at most. Keep your clock synchronised.
- **Caching.** The verifier caches successful verifications by token until `exp` plus the leeway, drops them when their key leaves the JWKS, and checks `exp`, `nbf` and `iat` against the current time on every use of a cached verification. Do not add your own cache keyed on anything weaker than the whole token.

## In another language

For `jws`, follow the [General JWS requirements](contracts/identity-jwt.md#general-jws-json) or use the [verifier clients](contracts/verifier-api.md). Preserve the complete JSON header value, including commas.

For compact tokens configure a JOSE library as follows.

1. Refuse the request unless it has exactly one `Abalone-Assertion` header.
2. Refuse tokens longer than 16 KiB before decoding them (Abalone never issues longer ones), and tokens with JSON duplicate member names, if your library can.
3. `typ` must equal `abalone-assertion+jwt`.
4. Look the `kid` up in your pinned keys (or an HTTPS JWKS from the configured URL).
5. Allow exactly one algorithm, yours: `EdDSA`, `ES384` or `ML-DSA-65`. Never take it from the token; refuse `none`.
6. Refuse tokens with `jku`, `jwk`, `x5u`, `x5c` or `crit` in the header. Never fetch keys a token points to.
7. Verify the signature.
8. `iss` equals Abalone's auth origin exactly (no trailing slash).
9. `aud` is a string equal to your audience exactly.
10. `exp` > now − leeway and `nbf` ≤ now + leeway, with leeway ≤ 30 s.
11. `ver` equals 1.
12. `kind` equals `user` (unless you opted into other kinds).
13. Refuse a token with `chain` unless you accept nested deployments.
14. `iat` ≤ now + leeway, `nbf` ≤ `exp`, and `exp` − `iat` ≤ 300 s.

Test your verifier against a token for another application, an expired token, a token signed with the other algorithm, and a tampered payload: each must be refused.

## Claim strings are untrusted text

Abalone refuses provider strings with ASCII control characters, U+007F, U+2028 and U+2029 (identity-jwt.md §9), but not every character that can mislead: NEL (U+0085) and other C1 controls, and bidirectional formatting characters (U+202A–U+202E, U+2066–U+2069) that make a name or e-mail address display as another, can reach you in `claims`, in the lookup answer and in `idp.sub`. Treat them as text a user controls: escape them before writing them to logs, isolate them for display (`<bdi>` or `dir="auto"` in HTML), and never compare a displayed value to decide who someone is; use `sub`.

## Extra profile data: the lookup API

The token carries a few attributes. For more (a long group list, a picture), call `GET /v1/identity` on Abalone's internal TLS listener with `Authorization: Bearer <credential>`. Use `abalone_verify::lookup_authorization` to format the field. It preserves compact JWTs and base64url-encodes dual JSON for this hop. The answer is authorization data (groups) and is not signed: its integrity comes only from TLS.

- **Over TLS, verified against the internal CA.** Call `https://<internal TLS listener>/v1/identity` and verify Abalone's server certificate against your deployment's internal CA (the CA that issued Abalone's `internal_tls` certificate), for the host name you call. Trust only that CA, never a public root store, and never disable verification: anything that can answer at the lookup address could otherwise grant your users any group. The plain internal listener serves the lookup API only with Abalone's `[development] allow_insecure`; use it in development only, and make the plaintext mode something your application must be told explicitly (the example's `ABALONE_LOOKUP_INSECURE=1`).
- **Check the echo.** Use the answer only if `ver` is 1 and `aud`, `sub` and `sid` equal your audience and the verified token's `sub` and `sid`. Refuse it otherwise, and do not cache it.
- Call it **once per new `sid`**, right after receiving the token (Abalone checks `exp` with no leeway), and cache the answer by `sid`. A new login gives a new `sid`; the data behind one `sid` never changes.
- **Bound the cache.** Never keep an answer beyond the earlier of `session_expires_at` and the validity of the latest token of that `sid` (its `exp` plus your verifier's leeway). Each new valid token of the `sid` extends it; when it passes with no newer token, drop the entry and look up again on the next token.
- Make concurrent first requests for one `sid` share one call: Abalone allows 10 calls per `sid` per minute.
- `401 session_ended`: the user logged out or was revoked; drop the cached data and treat the request as unauthenticated.
- The cache supplies attributes only. Every request still needs a valid token.
- With `lookup.require_mtls`, also present your client certificate, issued by the CA in your application's `lookup.client_ca_file`: a CA of your application's own, which no other workload can obtain certificates from (deployment.md §5.1).

The example application does all of this in about 400 lines (`examples/upstream/src/lib.rs`): `LookupSettings::Tls` takes the internal listener's `https://` origin and the internal CA (`ABALONE_LOOKUP_URL`, `ABALONE_LOOKUP_CA_FILE`), and `LookupSettings::Insecure` is the development-only plaintext mode. It does not present a client certificate; an application with `require_mtls` adds one to its rustls client configuration (`with_client_auth_cert`).
