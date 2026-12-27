# Identity lookup API, v1

Extended identity data for applications, on the internal listeners only. ADR 0008 records why.

## 1. When to use it

The JWT carries identity and a few attributes. An application that needs more (more profile fields, a long group list, a picture) calls this API **once per new `sid`** and caches the answer for that `sid`. Because mapped claims are fixed for the life of a central session (identity-jwt.md §5), a `sid` needs re-fetching only after its cache entry went idle (§7); a new `sid` always does.

## 2. Transport and authentication

The answer carries authorization data (`claims`, typically `groups`) and is not signed: its integrity and its origin come from TLS alone **(decision, wave C review JT-01)**. The same attacker that the JWKS rule keeps out (identity-jwt.md §8.3, threat model T73) could otherwise rewrite it (T77). A signed answer (a JWS with its own `typ`, verified like the token), which would not depend on the transport, is a candidate for v2.

- **Listener.** `listeners.internal_tls` (TLS 1.3). The plain internal listener (`listeners.internal`) serves `/v1/identity` and `/v1/identity/picture` only with `[development] allow_insecure`, which release builds refuse; otherwise they answer 404 there, as the JWKS does.
- **Applications** must call the lookup API over TLS, verify Abalone's server certificate against the deployment's internal CA (the CA that issued `listeners.internal_tls_cert_file`, not a public root store and never with verification disabled) for the host name they call, and refuse the answer if the handshake fails. Plaintext lookup with `allow_insecure` is for development only.
- **Client certificates.** When the application sets `lookup.require_mtls`, the call must also present a client certificate that chains to the `lookup.client_ca_file` of the application named by the token's `aud` (not merely to any configured client CA: one application's CA must not be able to mint a certificate for another application) and whose SAN matches one of `lookup.client_cert_subjects`; otherwise, and on the plain listener, it is refused with 403 `mtls_required`.
- **Handshake.** On `internal_tls` (configuration.md §2.2), the handshake accepts a connection without a client certificate, and one with a certificate that chains to any application's `client_ca_file` and is valid now; any other certificate fails the handshake, so the call gets no HTTP response. The certificate is then verified again against the `client_ca_file` of the application the token's `aud` names; the token itself is still verified as item 1 requires, for that same application. Only a certificate that passes that check has its SANs compared, each with entries of its own type (configuration.md §2.9.2): an absolute-URI entry with the certificate's URI SANs, a DNS-name entry with its DNS SANs, exact match; a URI SAN that spells a listed DNS name, or a DNS SAN that spells a listed URI, matches nothing. One from another application's CA, or with no listed SAN of the right type, is answered 403 `mtls_required`.
- `Authorization: Bearer <credential>` carries the compact assertion unchanged. For [General JWS JSON](identity-jwt.md#general-jws-json) with any number of signatures, encode the exact JSON header value once as unpadded base64url for this hop. Allow for the extra one-third in internal request limits. The gateway decodes the credential before enforcing the 16 KiB assertion cap.

Abalone accepts the call only if:

1. The token passes every verifier obligation of identity-jwt.md §10, against Abalone's own keys, with zero clock leeway on `exp` **(decision)**: an application looks up immediately on receipt.
2. `aud` names an application with `lookup.enabled = true`.
3. The central session behind `sid` still exists and is valid. Abalone keeps a `sidmap` record (endpoints.md §7, sealed like every store record) mapping each issued `sid` and audience to its central session for the session's lifetime **(decision)**; the mapping's audience must equal the token's `aud`.
4. With mTLS, the certificate's SAN is allowed for that `aud`.
5. The rate limits (§6) are not exceeded.

## 3. `GET /v1/identity`

Response `200`, `application/json`, `Cache-Control: private, no-store`:

```json
{
  "ver": 1,
  "aud": "https://mcp.example.com",
  "sub": "u1.Yc8Wq3nZp1Lk7Tx0Hb4Rm2Vf9Sd6Ga5Je3Ou8Ki1Pw",
  "sid": "s1.Pq7Rz2Xw5Kc8Vn1Ld4Hj0Bt6Gs3Fm9Ya2Ue5Oi8Nc",
  "session_expires_at": 1797160000,
  "claims": {
    "email": "ada@example.com",
    "name": "Ada Lovelace",
    "groups": ["staff", "mcpportal-admins"],
    "locale": "fr-FR"
  },
  "picture": true
}
```

| Field | Meaning |
|---|---|
| `ver` | API version, `1`. |
| `aud`, `sub`, `sid` | Echo of the token. The application must check that they equal its own audience and the verified token's `sub` and `sid`, refuse the answer otherwise, and key its cache by `sid`. |
| `session_expires_at` | NumericDate of the central session's **absolute** expiry. The application must not cache beyond it. Idle expiry is not given: Abalone stops forwarding when it happens, which is what matters. |
| `claims` | Exactly the claims configured in `lookup.claims` for this `aud`, same mapping rules as identity-jwt.md §7. Absent values are omitted, and so are values over their limits and provider values holding a refused character (identity-jwt.md §9). Computed at each call from the central session record, which holds the provider claims, groups and absolute expiry captured at login; Abalone stores no separate copy of the answer **(decision)**, so it ends with the central session, by revocation or expiry, with nothing else to delete. |
| `picture` | `true` if `GET /v1/identity/picture` can return an image for this user, else `false`. |

## 4. Errors

All errors: `application/json` body `{"error": "<code>"}`, `Cache-Control: no-store`.

| Status | `error` | When |
|---|---|---|
| 401 | `invalid_token` | Missing or malformed `Authorization`, any verification failure, expired token. Includes `WWW-Authenticate: Bearer error="invalid_token"`. |
| 401 | `session_ended` | Token valid but the central session is gone (logout, revocation, expiry). The application should drop its cached data for this `sid`. |
| 403 | `lookup_disabled` | `aud` has no lookup configuration. |
| 403 | `mtls_required` | mTLS required and absent, or certificate not allowed for this `aud`. |
| 404 | `no_picture` | `/picture` only: no picture for this user. |
| 429 | `rate_limited` | §6. Includes `Retry-After`. |
| 503 | `unavailable` | Session store unavailable. |
| 502 | `provider_unavailable` | `/picture` only: fetch from the provider failed. |

## 5. `GET /v1/identity/picture`

Same authentication. Only if `lookup.picture = true`.

- Source: the `picture` claim of the ID token or userinfo, captured at login.
- Abalone fetches it only if: the URL is `https`, has no userinfo and no non-default port, its host is in the provider's `picture_hosts`, and every address it resolves to is a public unicast address (no loopback, private, link-local, unique-local, CGNAT or metadata ranges). Redirects are followed at most twice and only to hosts in `picture_hosts` **(decision)**. These rules prevent the picture URL from making Abalone request internal services.
- Accepted responses: `image/png`, `image/jpeg`, `image/webp`, `image/gif`; size ≤ 256 KiB; the content type is checked by magic bytes, not only by header. Anything else: 404 `no_picture`.
- The image is cached in the store per central session (`picture` record, endpoints.md §7), sealed like session data, until the session ends.
- A fetch that returned no image is remembered in memory, per replica, per provider and picture URL, so that lookups do not repeat it **(decision)**: one answered 404 `no_picture` (refused URL or redirect, status other than 200, wrong or unaccepted type, too large) for 10 minutes, one answered 502 `provider_unavailable` (host unreachable, timeout, 5xx) for 60 seconds. Until then every lookup of that picture, for any session, gets the same answer without a fetch. At most 10 000 failures are remembered; when full, expired entries are dropped first and nothing is added while it stays full. A successful fetch forgets the failure. Nothing of this is stored in the session store.
- Response: `200`, the image bytes, its content type, `Cache-Control: private, max-age=3600`, `Content-Security-Policy: default-src 'none'`, `X-Content-Type-Options: nosniff`.

The picture is meant for the application to re-serve to its own pages. Abalone never exposes the internal listener to browsers.

## 6. Rate limits

| Scope | Default | Configurable |
|---|---|---|
| Per application | 50 requests/s (token bucket, burst 100) | `lookup.rate_limit_per_second` |
| Per `sid` | 10 requests/minute **(decision)** | No |

Limits are counted per replica; the per-application rate is divided by `session_store.replicas_hint`. The per-`sid` limit is checked first, and a request it refuses takes nothing from the application's bucket, so one `sid` cannot spend the budget the application's other sessions share. Each replica tracks at most 100,000 `sid`s; when that many were active in the last minute, a new `sid` gets 429 until one ages out, rather than any tracked `sid` getting a fresh budget. Exceeding a limit returns 429 and is counted in metrics, not audited. The token is verified before either limit is charged, because both are keyed by its verified `aud` and `sid`: a call with a forged token costs at most one signature verification (tens of microseconds) and no limit applies to it. This is accepted: the internal listeners are reachable only inside the cluster, behind the NetworkPolicy of threat-model T51; a pre-verification limit keyed by the claimed audience would let anyone spend a legitimate application's budget.

## 7. Caching guidance for applications

- Key the cache by `sid`. Fetch on the first request carrying an unknown `sid`; serve subsequent requests from the cache.
- Cache only an answer whose `aud`, `sub` and `sid` match (§3), received over a verified TLS connection (§2).
- Never keep an answer beyond the earlier of `session_expires_at` and a bound tied to the tokens: the `exp`, plus the verifier's leeway, of the latest valid token of that `sid`. Each new valid token of the `sid` extends the bound; once it passes with no newer token, drop the entry and look up again on the next token. Also drop it when a lookup returns `session_ended`. A shorter idle period of the application's choosing is fine.
- Never use cached lookup data to authenticate: every request must still carry a valid JWT. The cache only supplies attributes.
- Concurrent first requests for the same `sid` should share one lookup (single-flight) to stay within the per-`sid` limit.
