# Identity JWT, v1

The token Abalone adds to every request it forwards on a `browser` route. ADR 0007 records why; this document is the wire contract.

## 1. Transport

- HTTP request header **`Abalone-Assertion`** **(decision)**, value: compact JWS (RFC 7515 §7.1) for `format = "jwt"` or [General JWS JSON](#general-jws-json) for `format = "jws"`. Send the value directly without a `Bearer ` prefix.
- Exactly one such header per forwarded request. Abalone removes every client-supplied copy before adding its own (routing.md §6).
- Never added to responses, never set as a cookie, never placed in a URL.
- On WebSocket and other upgraded connections, present on the upgrade request only (ADR 0004).

### General JWS JSON

Pin the format and the full algorithm set per audience. JWT accepts only a single algorithm string. JWS accepts a scalar or a list of one to three distinct algorithms. For example, to require three signatures on each assertion, set the following in both the application block and verifier configuration.

```toml
format = "jws"
algorithm = ["EdDSA", "ES384", "ML-DSA-65"]
```

Every JWS uses the General JSON envelope shown below, including single signatures. The issuer writes signatures in EdDSA, ES384, ML-DSA-65 order, omitting unselected algorithms. Require the exact set in any order. Each signature covers the same payload and includes its own algorithm, key ID and the following protected type. This prevents conversion to compact JWT or a weaker policy by stripping or rewrapping signatures.

| Required algorithms | Protected `typ` |
|---|---|
| Any one | `abalone-assertion+jws` |
| EdDSA and ES384 | `abalone-ed-es+jws` |
| EdDSA and ML-DSA-65 | `abalone-ed-ml+jws` |
| ES384 and ML-DSA-65 | `abalone-hybrid+jwt` |
| All three | `abalone-ed-es-ml+jws` |

Apply the encoding, key checks and rotation below to every selected algorithm. Invalidate cached results if any required key disappears. Only sets containing both classical and post-quantum signatures provide hybrid protection.

### Dual signatures

The application policy `ES384+ML-DSA-65` uses [RFC 7515 §7.2.1](https://www.rfc-editor.org/rfc/rfc7515.html#section-7.2.1) and [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html). The policy name appears only in configuration. This is an Abalone profile of General JWS JSON. Compact JWT parsers cannot consume it.

```json
{"payload":"P","signatures":[{"protected":"H1","signature":"S1"},{"protected":"H2","signature":"S2"}]}
```

Here P is unpadded base64url of the usual claims. H1 and H2 are unpadded base64url of protected JSON with exactly `typ`, `alg`, `kid` as in §2, using the dedicated type `abalone-hybrid+jwt` and the corresponding key thumbprint. Each key signs the ASCII bytes of its own H, a dot and the same P. S1 encodes ES384 (96 bytes, fixed-width R and S) and S2 encodes ML-DSA-65 (3,309 bytes, empty context). Both use unpadded base64url. Signature order is immaterial.

The envelope is minified ASCII without whitespace or escapes. Require exactly the fields shown, reject duplicate members at every depth and reject unprotected headers. Require **both** signatures, one of each algorithm, under the configured issuer’s trusted keys. A library default that accepts any valid signature is insufficient. Reject compact input, missing or additional signatures, repeated algorithms and invalid signatures. Compact policies reject the dual type even if a signature is extracted and repackaged. Check claims only after both signatures pass. Invalidate cached verifications if either key disappears.

Provision one P-384 PKCS#8 DER key and one ML-DSA-65 key (§8). Publish each as its own JWK. The P-384 thumbprint uses `crv`, `kty`, `x`, `y` in that order, with 48-byte coordinates. Apply §8.4 independently to each algorithm. Publish next keys to all replicas and pins before activation. Retain retired keys until old assertions and caches expire.

Deploy updated clients and verifiers first. Check proxy limits and preservation of JSON punctuation, pins, JWKS and lookup. Switch the issuer and verifier policy together on a separate audience or during a drained cutover. For rollback drain traffic and restore both policies together. Never enable fallback. Require independent security review before production rollout.

## 2. JOSE header

The following table applies to compact assertions.

| Parameter | Value |
|---|---|
| `typ` | `abalone-assertion+jwt` (RFC 8725 §3.11 explicit typing) |
| `alg` | `EdDSA` (RFC 8037), `ES384` or `ML-DSA-65` (RFC 9964), per application (ADR 0007) |
| `kid` | Key identifier, see §8.2 |

No other header parameters. Abalone never emits `jku`, `jwk`, `x5u`, `x5c`, `x5t`, `crit`, `cty` or `b64`. Header serialised as compact JSON with members in the order above.

`EdDSA` with an Ed25519 key (RFC 8037) is used rather than the fully specified `Ed25519` identifier of RFC 9864 because current JOSE libraries widely support the former **(decision)**. A later contract version may switch; the key's JWK already pins the curve, so verifiers that pin by key are unaffected.

## 3. Claims

All claims are present in every token unless marked optional. NumericDate values are integer seconds since the epoch, UTC.

### 3.1 Fixed claims

| Claim | Type | Meaning |
|---|---|---|
| `ver` | integer | Contract version. `1`. |
| `iss` | string | The Abalone deployment: the configured auth origin as an HTTPS origin without trailing slash, e.g. `https://auth.example.com` **(decision)**. |
| `aud` | string | The configured `audience` of exactly one application. A single string, never an array. |
| `sub` | string | Abalone subject, derived from the provider issuer and subject (§4). |
| `idp` | object | `{"iss": string, "sub": string}`: the verified provider issuer and subject, verbatim from the ID token (§4). |
| `kind` | string | Principal kind: `user` in v1. Reserved: `delegated`, `workload` (ADR 0015). |
| `sid` | string | Per-application session reference (§5). Unrelated to the provider's own `sid` claim, which Abalone keeps only for back-channel logout and never emits. |
| `iat` | NumericDate | Issue time. |
| `nbf` | NumericDate | Equal to `iat`. |
| `exp` | NumericDate | `iat` + the application's `token_lifetime` (§6). |
| `jti` | string | 128 random bits, base64url without padding (22 characters). Unique per token. |
| `auth_time` | NumericDate | Time the user last authenticated at the provider: the validated ID token's `auth_time` claim, never the time Abalone processed the callback **(decision)**. If the ID token has no `auth_time`, the callback time is used and the session is marked as having no provider-asserted authentication time; such a session never satisfies `max_auth_age` (configuration.md §2.11.1). |

### 3.2 Optional fixed claims

| Claim | Type | Present when |
|---|---|---|
| `chain` | array of strings | The request entered through one or more outer Abalone deployments (ADR 0010). Ordered outermost first; each element is an outer `iss`. Absent otherwise. |
| `amr` | array of strings | The provider supplied `amr` and the application maps it (it is an ordinary mapped claim with a reserved name, §7). |

### 3.3 Reserved names

Applications may not map a configurable claim onto: `ver`, `iss`, `aud`, `sub`, `idp`, `kind`, `sid`, `iat`, `nbf`, `exp`, `jti`, `auth_time`, `chain`, `act`, `typ`, `cnf`, `azp`, `nonce`, `at_hash`, `c_hash`, `scope`, `client_id`, `may_act`, or any name starting with `abl_`. `config validate` refuses them.

## 4. Subject (decision)

```
sub = "u1." || base64url_nopad( SHA-256( "abalone-sub-v1" || 0x00 || idp_iss || 0x00 || idp_sub ) )
```

- `idp_iss` and `idp_sub` are the `iss` and `sub` of the validated ID token, as UTF-8 bytes, byte for byte, with no normalisation.
- Result: `u1.` plus 43 characters, 46 in total.
- **Why derive it.** It is unique across providers (two providers may issue the same `sub`), fixed-length, safe in any identifier column, and identical across every Abalone deployment and every key rotation, because it uses no secret. Nested Abalone deployments therefore produce the same `sub` for the same person (ADR 0010).
- **Why keep `idp` too.** Applications migrating existing users (MCP Portal's Google subjects, ADR 0014) need the provider pair itself. Applications should key new records on `sub`.
- Email and display name are never identity; they appear only as mapped attributes.

## 5. Per-application session reference (decision)

```
sid = "s1." || base64url_nopad( HMAC-SHA256( sid_key, "abalone-sid-v1" || 0x00 || central_session_digest || 0x00 || aud ) )
```

- `central_session_digest` is the 32-byte SHA-256 of the central session identifier (the value stored as the session key, ADR 0005). `sid_key` is a 32-byte secret from a mounted file (configuration.md, `[secrets] sid_key_file`).
- Result: 46 characters. Stable for the life of the central session, different for every application, different after every new login, and not derivable from the cookie by anyone without `sid_key`.
- Mapped claims are fixed for the life of the central session in v1 (they are read at login; Abalone keeps no provider refresh token). A new `sid` therefore always means potentially new claim values, which is what makes "look up once per `sid`" caching correct (lookup-api.md).
- Rotating `sid_key` changes every `sid`; applications see this as new sessions and re-fetch.

## 6. Lifetime, skew and reissue

| Setting | Default | Allowed range |
|---|---|---|
| `token_lifetime` | 60 s | 30–300 s |
| Verifier clock leeway | 30 s maximum, applied to `exp` and `nbf` | 0–30 s |

- Abalone caches one token per (central session, application). It reuses it while more than half of `token_lifetime` remains and issues a fresh one otherwise. So an application sees a given `jti` for at most half the lifetime and never receives a token with less than half its lifetime left.
- Any change to the session (rotation, revocation, logout) drops the cache entries for it. Expired tokens are dropped at the first insertion at least 60 s after the previous sweep, so the cache holds about the sessions active within the last `token_lifetime` plus a minute, bounded by 100,000 sessions per replica **(decision)**.
- `iat` is never in the future by Abalone's clock.

## 7. Configurable claims

Configured per application (configuration.md, `[[applications.claims]]`). v1 supports four sources **(decision)**:

| Source | Value |
|---|---|
| `id_token:<name>` | Claim `<name>` of the validated ID token. |
| `userinfo:<name>` | Claim `<name>` from the provider's userinfo endpoint, fetched once at login. |
| `const` | A constant from configuration. |
| `roles` | A string array computed from the provider's groups claim through the application's role map: every group that maps to a role contributes that role; result deduplicated and sorted. |

Rules:

- Each mapping declares a `type`: `string`, `bool`, `integer`, or `string_array`. A value of another JSON type is treated as absent; there is no coercion. An `integer` must be within the signed 64-bit range (`i64`; a larger value is absent), and a `string_array` must hold strings only.
- Every `string` declares `max_length` (UTF-8 bytes, 1–1024). Every `string_array` declares `max_items` (1–256) and `max_item_length` (1–256).
- `on_oversize`: `omit` (default: the claim is left out and an `assertion.claim_omitted` audit event is recorded) or `reject` (the request fails, §9).
- `required = true`: if the claim would be left out (no value, a value of another type, or a value over its limits with `on_oversize = "omit"`), the request is refused with 403 and an `access.denied` event with reason `required_claim_missing`. A required claim over its limits with `on_oversize = "reject"` fails the request with 500 and `assertion.failed` reason `oversize`, as `reject` says. Default `false`: absent claims are omitted.
- The policy decision and issuance apply one check to each claim (type, integer range, limits, provider-string rule of §9) **(decision)**, so a request the policy forwards never fails at issuance for a reason that should have been a 403.
- Names: `^[a-z][a-z0-9_]{0,63}$`, not reserved (§3.3), unique per application.
- Claims are emitted in configuration order after the fixed claims.

## 8. Signing keys and JWKS

### 8.1 Algorithms and key formats

| `alg` | Key | Private key file (decision) | JWK |
|---|---|---|---|
| `ES384` | P-384 | PKCS#8 DER v1 | `{"kty":"EC","crv":"P-384","x":…,"y":…}` |
| `EdDSA` | Ed25519 | PKCS#8 DER v1 (RFC 8410) | `{"kty":"OKP","crv":"Ed25519","x":…}` (RFC 8037) |
| `ML-DSA-65` | ML-DSA-65 (FIPS 204), pure mode, empty context string | PKCS#8 DER, seed-only form (the 32-byte seed), as specified for ML-DSA by the IETF LAMPS ML-DSA certificate specification | `{"kty":"AKP","alg":"ML-DSA-65","pub":…}` (RFC 9964) |

ML-DSA signing uses the hedged (randomised) variant of FIPS 204. The signature is computed over the JWS signing input (ASCII `base64url(header) "." base64url(payload)`) with no pre-hashing.

Sizes: Ed25519 signature 64 B (86 base64url characters). ML-DSA-65 signature 3,309 B (4,412 characters); public key 1,952 B (2,603 characters).

### 8.2 Key identifier (decision)

`kid` is the RFC 7638 JWK thumbprint with SHA-256, base64url without padding (43 characters), over the required members:

- OKP: `crv`, `kty`, `x`
- AKP: `alg`, `kty`, `pub` (RFC 9964)

Abalone computes it from the key; operators never set it. Two keys with the same `kid` is a configuration error.

### 8.3 JWKS document

`GET https://<auth origin>/.abalone/jwks.json` (through the edge's TLS) and `GET https://<internal_tls listener>/jwks.json` (endpoints.md). The plain-HTTP internal listener does not serve it, except with `[development] allow_insecure` **(decision)**: the JWT exists because the cluster network is not trusted, so the keys that verify it must not travel over that network unauthenticated. Response `application/jwk-set+json`, `Cache-Control: public, max-age=300`:

```json
{
  "keys": [
    {
      "kty": "OKP",
      "crv": "Ed25519",
      "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
      "kid": "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k",
      "alg": "EdDSA",
      "use": "sig",
      "key_ops": ["verify"]
    },
    {
      "kty": "AKP",
      "alg": "ML-DSA-65",
      "pub": "<2603 base64url characters>",
      "kid": "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs",
      "use": "sig",
      "key_ops": ["verify"]
    }
  ]
}
```

The set contains every key in state `next`, `active` or `retired`, never a private key and never a key's state. Order: active keys first, then next, then retired.

**How verifiers obtain keys.** In order of preference:

1. **Pinned keys (default for the verifier crate).** The application's configuration lists the accepted public keys (JWKs) for its issuer and algorithm; rotation is a configuration change in the application, made during the `next` phase of §8.4. Nothing is fetched at run time.
2. **JWKS over HTTPS with a pinned CA**: the internal TLS listener, verified against the internal CA, or the auth origin's public URL.

A verifier never fetches a JWKS over plain HTTP, and never from a URL taken from a token.

### 8.4 Key states and rotation

| State | Published | Signs |
|---|---|---|
| `next` | Yes | No |
| `active` | Yes | Yes, for applications using its `alg` |
| `retired` | Yes | No |

At most one `active` key per algorithm. Every algorithm used by any application must have exactly one `active` key.

Rotation, one rolling restart per step:

1. Add the new key as `next`. Wait at least the JWKS `max-age` plus the longest verifier cache in use (verifier crate: 10 minutes, §10). **Minimum wait: 15 minutes.**
2. Set the new key `active` and the old one `retired` in the same change.
3. After at least the longest `token_lifetime` + 30 s leeway + JWKS `max-age` (**minimum: 15 minutes**), remove the retired key.

`config validate` refuses: two `active` keys for one algorithm; no `active` key for an algorithm in use; a key file whose algorithm differs from its declared `alg`. `abalone keys status` shows states and `kid`s. The waiting times are the operator's responsibility; the CLI prints them.

**Emergency rotation** (a signing key is believed compromised). In one change, add a new key as `active` and delete the compromised key (not `retired`: it must leave the JWKS at once), then roll out. Tokens signed by Abalone with the old key stop verifying as soon as verifiers drop it, so requests fail with 401 at applications until each verifier has the new key: immediately for verifiers that fetch on an unknown `kid` (rate-limited to once per 30 s), and at their next configuration rollout for verifiers with pinned keys, which must be updated in the same incident. With the binary's stale-on-error policy, budget for the full remaining hard window (§10) if refresh fails. Emergency removal takes effect at the next successful refresh.

## 9. Size budget

The budget applies to the whole header line as an HTTP/1.1 upstream receives it, in bytes **(decision, threat-model P2)**: nginx and many servers limit a single header line to 8 KiB.

```
size = len("Abalone-Assertion: ") + len(b64(header_json)) + 1 + len(b64(payload_json)) + 1 + sig_chars
```

For JWS count the serialized JSON envelope with all protected headers and signatures, plus the encoded payload once. The following example uses ES384 and ML-DSA-65. With two 43-character key IDs, the complete line is **4,909 + ceil(4 × payload_bytes / 3)** bytes. The default 7,680-byte limit allows up to 2,078 bytes of serialized claims. See [measurements](../verifier/performance.md#dual-signature-cost).

- `sig_chars`: 86 for `EdDSA`, 128 for `ES384`, 4,412 for `ML-DSA-65`.
- `config validate` computes the **worst-case** payload. Values that come from configuration count at their exact JSON length: `iss`, `aud`, constants, role values (the longest distinct values within the claim's `max_items` / `max_item_length`), and `idp.iss`, which the ID token must match exactly, so it counts as the longest configured `issuer` among the providers that can reach the application. Values a provider supplies (`idp.sub` at the provider's `max_subject_length`, default 255 bytes; mapped `id_token:` / `userinfo:` claims at their declared maxima) count **2 bytes per byte** plus quotes. `chain` counts at the maximum nesting depth, 255 bytes per element. If the total exceeds the application's `max_assertion_bytes` (default 7,680), the configuration is refused and the message gives the computed figure. `max_assertion_bytes` is at most 16 KiB (configuration.md §2.9), so every token Abalone can issue is shorter than the 16 KiB verifiers accept (§10) **(decision)**.
- Why 2 bytes per byte **(decision)**: at login, a provider string that contains U+0000–U+001F, U+007F, U+2028 or U+2029 is refused (`auth.login.failed`, reason `provider_string_invalid`); it is never stripped, since a stripped value is not what the provider asserted. The check covers `idp.iss`, `idp.sub` and every `id_token:` / `userinfo:` claim that any application maps, in its assertion or its lookup claims, at any depth of arrays and objects; claims no application maps are never emitted and are not checked (`address.formatted` legitimately holds newlines). What remains escapes to at most 2 bytes per byte: the JSON serializer escapes only control characters, `"` and `\`, and writes other characters as their UTF-8 bytes, so a non-ASCII character of n bytes stays n bytes. U+007F, U+2028 and U+2029 are not escaped by JSON at all; they are refused because they break line-based logs and JavaScript consumers. The previous 6-byte factor (`\u00XX` for each control byte) made `EdDSA` with an e-mail claim exceed the default and `ML-DSA-65` exceed it with no mapped claim.
- The same rule runs again at emission, on every mapped provider value (`id_token:` and `userinfo:` claims, at any depth) **(decision)**: a session outlives configuration changes, so a claim mapped after its login was never checked. Such a value is never forwarded. The policy refuses the session's requests to that application with 403 and an `access.denied` event with reason `provider_string_invalid` (the login would have been refused under the new configuration; issuance refuses the value as well), and the lookup API leaves the claim out of its answer. The session's other applications are unaffected.
- Other characters are not refused in mapped claims **(decision)**: C1 controls (U+0080–U+009F, including NEL, U+0085) appear in legitimate names that went through a Latin-1 misdecoding, and bidirectional formatting characters (U+202A–U+202E, U+2066–U+2069) in legitimate right-to-left text; refusing them would lock real users out. `idp.iss` and `idp.sub` are stricter: the sign-in callback refuses every Unicode control character in them, C1 included (endpoints.md §3.3). Applications treat claim strings as untrusted text: escape them before logging and isolate them for display (docs/verifying-abalone-tokens.md).
- At runtime, a token that would exceed the budget (possible only if a provider exceeds its declared limits) is not sent. The request fails with 500 and an `assertion.failed` audit event with reason `oversize` (audit-events.md).

## 10. Verifier obligations

An application, or an inner Abalone, accepts the token only if all of the following hold. The Rust verifier crate enforces every item. For JSON assertions the [JWS profile](#general-jws-json) replaces compact framing, type and algorithm checks in steps 2–7. Keep the same size cap and apply all key and signature checks to each signature.

1. Exactly one `Abalone-Assertion` header; otherwise reject.
2. The token is at most 16 KiB (16,384 bytes); longer tokens are refused before any decoding. Three base64url segments without padding; header and payload are valid UTF-8 JSON objects without duplicate member names.
3. `typ` equals `abalone-assertion+jwt` exactly.
4. `kid` names one of the verifier's pinned keys, or a key in the JWKS fetched over HTTPS from the **configured** URL (§8.3). Unknown `kid`: refresh the JWKS at most once per 30 s, then reject.
5. `alg` equals the algorithm of that key **and** equals the single algorithm configured for this audience **(decision)**. The verifier is configured with one algorithm per audience, not a list per issuer: the issuer's JWKS always holds both an Ed25519 and an ML-DSA key, and an ML-DSA application that also accepted `EdDSA` would lose its post-quantum protection. `none` and any other algorithm are rejected. The algorithm is never taken from the token.
6. `jku`, `jwk`, `x5u`, `x5c` and `crit` are not present; if present, reject.
7. The signature verifies.
8. `iss` equals the configured issuer exactly.
9. `aud` is a string equal to the application's own audience exactly.
10. `exp` > now − leeway and `nbf` ≤ now + leeway, leeway ≤ 30 s.
11. `ver` is a version the verifier supports (`1`).
12. `kind` is a value the application accepts (`user` unless it opts into others).
13. If `chain` is present, the application allows nested issuers and the depth is within its limit.
14. `iat` ≤ now + leeway; `nbf` ≤ `exp`; `exp` − `iat` ≤ the application's maximum token lifetime (default and ceiling 300 s). A token signed with a stolen key therefore cannot be made long-lived.

The library's default JWKS cache uses HTTP `max-age` (30 seconds to 10 minutes) less the response age the application's fetcher reports (`JwksDocument::age`); a response marked `no-store` or `no-cache` replaces the keys but verifies nothing. The [verifier binary](verifier-api.md) uses the same cryptographic checks with an application-managed snapshot. Both modes refresh on demand at HTTP freshness expiry (five minutes if absent), rate-limit attempts to once per 30 seconds and allow known keys during refresh failures only until hard expiry (at most ten minutes from fetch, reduced by response age). A successful replacement drops missing keys immediately. Explicit revalidation restrictions take precedence. During an outage, a compromised signing key may therefore remain trusted for the entire remaining hard window. A token's lifetime limits that individual token, not an attacker's ability to mint new ones. They may cache a successful verification keyed by the full token string until the earliest of: `exp` plus the leeway (after which item 10 refuses the token anyway); the moment the token's `kid` is missing from a freshly fetched JWKS or from the pinned set, at which point every cached verification under that `kid` is dropped. Every use of a cached verification applies the clock checks of items 10 and 14 (`exp`, `nbf`, `iat` against the current time) again, so a clock that steps backwards refuses a cached token exactly as it refuses a fresh one **(decision)**.

## 11. Nested mode (settled parts; transport pending)

When an inner Abalone accepts the outer deployment's assertion on a `nested` route (configuration.md §2.16; ADR 0010 is *proposed* until the outer → inner transport is decided):

- The inner deployment verifies the outer token with every obligation of §10, against the pinned keys or HTTPS JWKS of the `[[outer_issuers]]` entry, with that entry's single algorithm and audience, and refuses an `idp.iss` not in `allowed_idp_issuers`.
- It removes the outer `Abalone-Assertion` before forwarding (routing.md §6.1 already strips `abalone-*`) and issues its own token to its application.
- `sub`, `idp`, `kind` and `auth_time` are copied from the outer token. `chain` is the outer token's `chain` (if any) followed by the outer `iss`; a resulting length above `auth.max_nesting_depth` is refused.
- `sid = "s1." || base64url_nopad( HMAC-SHA256( sid_key, "abalone-sid-nested-v1" || 0x00 || outer_iss || 0x00 || outer_sid || 0x00 || aud ) )`: stable per outer session and per inner application, and never the outer `sid`.
- The inner token's `exp` is at most the outer token's `exp`.
- The lookup API is refused for nested routes (403 `lookup_disabled`): the inner deployment holds no session to answer from.

## 12. Examples

### 12.1 Ed25519

Header:

```json
{"typ":"abalone-assertion+jwt","alg":"EdDSA","kid":"kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"}
```

Payload (application `wiki`, provider Logto, two mapped claims):

```json
{
  "ver": 1,
  "iss": "https://auth.example.com",
  "aud": "https://wiki.example.com",
  "sub": "u1.3q2-Hn7XtQGZp0kL4Bz8yVm9cW1aR6sJdPfO5uEiTgA",
  "idp": {"iss": "https://logto.example.com/oidc", "sub": "x7k2m9p4q1"},
  "kind": "user",
  "sid": "s1.Lm0QwYz4Fq2cVb8nR1tKj7HdS5pXg3aUeO9iW6yZrCo",
  "iat": 1797076800,
  "nbf": 1797076800,
  "exp": 1797076860,
  "jti": "bS3d9QfK2mXc7vLp1rTw0A",
  "auth_time": 1797073200,
  "email": "ada@example.com",
  "roles": ["editor", "reader"]
}
```

Compact form: `base64url(header).base64url(payload).<86 characters>`, about 790 bytes.

### 12.2 ML-DSA-65

Header:

```json
{"typ":"abalone-assertion+jwt","alg":"ML-DSA-65","kid":"NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"}
```

Payload (application `mcpportal-console`, request through an outer Abalone):

```json
{
  "ver": 1,
  "iss": "https://auth.example.com",
  "aud": "https://mcp.example.com",
  "sub": "u1.Yc8Wq3nZp1Lk7Tx0Hb4Rm2Vf9Sd6Ga5Je3Ou8Ki1Pw",
  "idp": {"iss": "https://accounts.google.com", "sub": "107812345678901234567"},
  "kind": "user",
  "sid": "s1.Pq7Rz2Xw5Kc8Vn1Ld4Hj0Bt6Gs3Fm9Ya2Ue5Oi8Nc",
  "iat": 1797076800,
  "nbf": 1797076800,
  "exp": 1797076860,
  "jti": "Hk9Pq2Lm5Xn8Rz1Vt4Wb7g",
  "auth_time": 1797073200,
  "chain": ["https://edge.example.com"],
  "email": "ada@example.com",
  "name": "Ada Lovelace"
}
```

Compact form: `base64url(header).base64url(payload).<4,412 characters>`, about 5 KB.

Key identifiers and subjects in these examples are illustrative, not computed.
