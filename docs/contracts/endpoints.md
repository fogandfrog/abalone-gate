# Endpoints, v1

Every HTTP endpoint Abalone serves, and the records it keeps for them. Public-listener endpoints live under the reserved `/.abalone/` prefix (routing.md §4). All responses carry `Cache-Control: no-store` unless stated, and `X-Content-Type-Options: nosniff`. HTML pages carry the headers of ADR 0012. Every absolute URL Abalone produces (redirect URIs, hop targets, callback URLs, post-logout URLs) is built from configured origins, never from `Host`, `:authority` or forwarded headers (threat-model P14).

Notation: an *app origin* is a host with at least one `browser` route; the *auth origin* is `auth.origin`. A host with only `public` or `upstream-auth` routes is neither: every `/.abalone/` path there is 404 **(decision)**, so untrusted content on such a host cannot reach the session endpoints. A route's *provider* is the provider its `provider` key names; all `browser` routes of one host share it (configuration.md §4 rule 20), so each app origin has exactly one provider.

## 1. Login flow overview

```
Browser            App origin (Abalone)           Auth origin (Abalone)            Provider P
   | GET /page            |                                |                             |
   |--------------------->| no session, navigation         |                             |
   |<---------------------| 302 → auth /.abalone/hop?h=H   |                             |
   |    Set-Cookie __Host-abalone-hop=T (app origin)       |                             |
   | GET /.abalone/hop?h=H                                 |                             |
   |------------------------------------------------------>| no central session for P    |
   |<------------------------------------------------------| 302 → P /authorize          |
   |    Set-Cookie __Host-abalone-flow=F (auth origin)     |                             |
   | login, consent ------------------------------------------------------------------->|
   |<-----------------------------------------------------------------------------------| 302 → auth callback for P
   | GET /.abalone/oidc/callback/P?code&state&iss          |                             |
   |------------------------------------------------------>| verify, create central session for P
   |<------------------------------------------------------| 302 → app /.abalone/callback?code=C&h=H
   |    Set-Cookie __Host-abalone-central-P (auth origin)  |                             |
   | GET /.abalone/callback?code=C&h=H                     |                             |
   |--------------------->| redeem C, check T               |                             |
   |<---------------------| 302 → /page                     |                             |
   |    Set-Cookie __Host-abalone-session (app origin)     |                             |
```

With a central session for P already present, the auth origin skips the provider and redirects straight to the app callback.

## 2. Public listener, app origins

### 2.1 Sign-in hop start (no endpoint of its own)

Triggered by a navigation without a valid session on a `browser` route (routing.md §5.2), or by `GET /.abalone/signin`.

1. Abalone creates a hop record (§7): `{hop_id, provider_id, target_origin, return_path, state_digest, created_at, reauth, max_auth_age}`. `provider_id` is the app origin's provider. `hop_id`: 128 random bits, base64url (22 chars). `state`: 256 random bits, base64url (43 chars); only its SHA-256 digest is stored. Subject to the login-start rate limit and the pending-login ceiling (configuration.md §2.12): over either, 429.
2. Response: `302 Location: <auth origin>/.abalone/hop?h=<hop_id>`, `Set-Cookie: __Host-abalone-hop=<state>`.
3. `return_path` is the canonical path and query of the original request, at most 2048 bytes; longer: `/`.

### 2.2 `GET /.abalone/signin`

| Input | `rd` (optional): a path starting with `/` and not `//`, canonicalised by routing.md §1.3; anything else is replaced by `/`. |
|---|---|
| Output | §2.1 with `return_path = rd`. |
| Status | 302. 429 as in §2.1. |

### 2.3 `GET /.abalone/callback`

| Input | Query `code` (43 chars), `h` (hop id). Cookie `__Host-abalone-hop`. |
|---|---|
| Checks | Hop record exists, decrypts and is unexpired; SHA-256 of the cookie equals `state_digest` (constant-time); `code` record exists, decrypts, is unexpired (`signin_code_ttl`), is bound to this `hop_id`, to this canonical origin and to the hop's `provider_id`; the central session it names is valid and was created by that provider. The code record and the hop record are deleted atomically on first use, success or failure. |
| Success | Create an origin session (§7) linked to the central session, carrying its provider and inheriting its absolute expiry; `302 Location: <return_path>`, `Set-Cookie: __Host-abalone-session=<new id>`, clear `__Host-abalone-hop`, `Referrer-Policy: no-referrer`. |
| Failure | 400 page `login_failed`, clear `__Host-abalone-hop`, audit `auth.signin_hop.failed` with reason. Never redirects. |

The code is single-use and bound to a cookie on this origin, which defeats session swapping. It does not defeat script already running on this origin that intercepts the callback navigation (a service worker): that is why service worker scripts are refused on app origins by default (routing.md §5.1).

### 2.4 `GET /.abalone/logout`

Renders the logout confirmation page: a single form `POST /.abalone/logout` with a CSRF token. The token is `base64url(HMAC-SHA256(logout_csrf_key, "abalone-logout-v1" || 0x00 || session_digest))`, with `logout_csrf_key` the HKDF subkey of configuration.md §2.6 **(decision)**; with no session, the page says the user is signed out and offers no form. Status 200.

The confirmation page uses `Referrer-Policy: same-origin` in HTTP and the equivalent HTML metadata so native form submissions preserve the request origin. Browsers can apply `form-action` to redirects as well as the submission. Only a page with a live form adds the active providers' validated end-session origins, the auth origin and the configured signed-out origin to that directive. The form always submits to the current origin.

#### Application logout tokens

On an application origin, send a same-origin `POST /.abalone/logout/token` with the session cookie, a matching `Origin`, `Content-Type: application/json` and a JSON object. If present, `Sec-Fetch-Site` must be `same-origin`. Both fields are optional. Use `{}` for defaults.

```json
{"expires_in":600,"redirect_uri":"/goodbye"}
```

The response is JSON with `Cache-Control: no-store`. The lifetime is an integer from 1 through 1800 seconds, defaults to 300, and is capped at the remaining absolute session lifetime. Session expiry or revocation invalidates the token earlier.

```json
{"csrf_token":"<opaque value>","expires_in":600}
```

Put the returned value in a hidden `csrf` field and submit a normal form POST to `/.abalone/logout` on that same origin. Keep the token out of URLs and logs. Its MAC binds the session, origin, expiry and approved destination. The token is authenticated but unencrypted, so keep secrets out of redirect URLs. An expired token for a live session returns 303 to a fresh confirmation on HTML requests or 403 for scripts. A session already gone completes sign-out without using the supplied destination.

The request must be a JSON object. Duplicate or unreadable `Sec-Fetch-Site` values fail the same-origin check on token issuance and tokenless logout.

The token endpoint returns JSON errors for invalid input or disallowed redirects (400), absent sessions (401), origin failures (403), unsupported media types (415) and unavailable storage (503).

### 2.5 `POST /.abalone/logout`

| Input | `application/x-www-form-urlencoded`, field `csrf` (page form), or no body when called by an application. |
|---|---|
| Checks | `Origin` header present and equal to this canonical origin (`https://<host>`); a missing or different `Origin` is 403 **(decision, threat-model P17)**. If `csrf` is present it must match. A request without `csrf` additionally needs `Sec-Fetch-Site: same-origin` when Fetch Metadata is sent. |
| Effect | Revoke the central session and every origin session derived from it (§7); clear `__Host-abalone-session` on this origin; `Clear-Site-Data: "cache", "storage"` on this origin, which also unregisters service workers. |
| Response | Provider with `end_session_endpoint` and `end_session = true`: 302 to it with `id_token_hint`, `client_id` and `post_logout_redirect_uri=<auth origin>/.abalone/logged-out`. Otherwise 302 to `<auth origin>/.abalone/logged-out`. |
| Store failure | A revocation that failed before its deletions (no revocation connection within `redis_timeout`, a store read or the delete itself failing) may leave the session valid: the answer is the `unavailable` page (503, or its JSON form for a script request, §4), with no redirect, no `Clear-Site-Data` and no cookie cleared, so the browser keeps what a retry needs; audit `store.unavailable` with the store's reason **(decision, CX-FN-01)**. A failure after the deletions (a `WAIT` replica shortfall, configuration.md §2.5) does not stop the logout: cookies cleared, redirect as above, and `store.unavailable` reason `replication` audited. On the auth origin each provider's central session is revoked in turn, and the answer is 503 if any of them failed before its deletions; the ones revoked before it stay revoked, which changes the CSRF binding of §2.4, so the page form must be reloaded before it is sent again (a request without `csrf` is unaffected). |

The ID token is kept, encrypted, in the central session solely for `id_token_hint` **(decision)**.

### 2.6 `GET /.abalone/assets/abalone.css`

The built-in or operator-supplied local stylesheet. `Cache-Control: public, max-age=86400`. Served on the auth origin and on app origins. With `pages.stylesheet_url`, HTML links directly to the remote CSS instead.

### 2.7 `GET /.abalone/assets/logo.png`

Serves the configured public PNG with `nosniff`, a sandbox policy and `Cache-Control: no-cache`. Returns 404 when no logo is configured.

## 3. Public listener, auth origin only

The auth origin serves the endpoints in §2 except the application logout token API. Logging out there ends every central session in the browser, one per provider.

### 3.1 `GET /.abalone/hop`

| Input | Query `h`. Cookie `__Host-abalone-central-<provider id>` for the hop's provider (optional). |
|---|---|
| Checks | Hop record exists, decrypts and is unexpired. The first request to this endpoint for a hop must arrive within 30 s of `created_at` **(decision)**; the record is then marked visited, and later visits are refused. This narrows the window in which a hop created in one browser can be completed in another. |
| Central session for the hop's provider valid, not `reauth`, and (if the hop carries `max_auth_age`) its `auth_time` is provider-asserted and recent enough | Create a code record `{code_digest, hop_id, provider_id, target_origin, central_session_digest, expires}`; `302 Location: <target_origin>/.abalone/callback?code=<code>&h=<hop_id>`, `Referrer-Policy: no-referrer`. `code`: 256 random bits, base64url. |
| Otherwise | Start an OIDC flow with the hop's provider (§3.2). A central session from another provider is never used. |
| Failure | Unknown, expired or already visited hop: 400 page `login_expired`. |

`target_origin` must be an app origin whose provider is the hop's provider; the hop record was created by Abalone itself on that origin, so this holds by construction, and is checked again here.

### 3.2 OIDC flow start (no endpoint of its own)

1. Flow record (§7): `{flow_id, provider_id, state_digest, nonce, pkce_verifier, hop_id, reauth, requested_at}`, TTL `login_flow_ttl`. `provider_id` is the hop's provider.
2. `302` to the provider's `authorization_endpoint` with `response_type=code`, `client_id`, `redirect_uri=<auth origin>/.abalone/oidc/callback/<provider id>`, `scope`, `state`, `nonce`, `code_challenge`, `code_challenge_method=S256`, the provider's `extra_authorize_params`, and, when re-authentication is required, `prompt=login` and `max_age=0`.
3. `Set-Cookie: __Host-abalone-flow=<state>`.

`state`: 256 random bits; `nonce`: 256 random bits; PKCE verifier: 256 random bits (43 chars).

### 3.3 `GET /.abalone/oidc/callback/<provider id>`

One redirect URI per provider, registered at that provider (mix-up defence, RFC 9700 §4.4).

| Input | Query `code`, `state`, `iss` (RFC 9207) — or `error`, `error_description`, `state`. Cookie `__Host-abalone-flow`. |
|---|---|
| Response checks | Cookie present and equal to `state` (constant-time); flow record found by `state` digest, decrypts, unexpired, deleted atomically on first use; the flow's `provider_id` equals the `<provider id>` in the path. If the provider's discovery advertises `authorization_response_iss_parameter_supported: true`, `iss` is required; whenever `iss` is present it must equal the provider's issuer exactly. A response carrying `id_token`, `access_token` or `token_type` is refused (only the code flow is used). `error` present: failure with reason `provider_error` (the `error` code is recorded, `error_description` is not). |
| Token request | POST to the discovered `token_endpoint` with the code, the PKCE verifier, the per-provider `redirect_uri` and `client_secret_basic`. Response size limit 64 KiB. |
| ID token checks (OIDC Core §3.1.3.7) | Through `jsonwebtoken` (ADR 0011), with one validation per provider built at start: exactly the provider's `id_token_algorithms` (one key type, configuration.md §4 rule 15), `iss` = the issuer, `aud` = `client_id`, 30 s leeway, `exp`, `iat`, `iss`, `aud` and `sub` required, `exp` and (when present) `nbf` checked. The algorithm is taken from the allowlist and the key, never from the token alone. **Key selection**: the provider JWKS entry whose `kid` equals the header's; a token without `kid` is accepted only when the JWKS holds a single key (OIDC Core §10.1). The key's type and curve must suit the header's algorithm, and its own `alg`, `use` and `key_ops`, when present, must be that algorithm, `sig`, and include `verify`; a key where any of the three is `null` is never used, like one whose members exclude the algorithm (RFC 7517 §4.2–§4.4 give them no `null` value; `jsonwebtoken` alone would read `null` as absent); exactly one entry may fit (a duplicated `kid` with two usable keys fails). An unknown `kid` refetches the JWKS (below); a known `kid` whose key does not fit fails at once. Then, on the decoded claims: `iss` is a string equal to the issuer (an array is refused); `aud` is `client_id` or an array of only `client_id` **(decision)**; `azp`, if present, equals `client_id`; `iat` within the last 5 minutes and not in the future, `exp` not passed, `nbf` reached, each with the 30 s leeway (at the bounds: `exp` + 30 s = now fails, RFC 7519 §4.1.4; `iat` = now − 330 s, `iat` = now + 30 s and `nbf` = now + 30 s pass); `nonce` equals the flow's (else `nonce_mismatch`); `required_claims`. Claims are typed: `iss`, `sub`, `nonce`, `azp`, `sid` are strings, `aud` a string or array of strings, `exp`, `iat`, `nbf`, `auth_time` non-negative integers; a checked claim of another JSON type, `null` included, fails with `id_token_invalid`. Other claims may have any type. A provider string with a refused character (identity-jwt.md §9: `iss`, `sub` and mapped claims), or a verified `email` (`email_verified` the boolean `true`) whose domain does not convert by UTS #46 (configuration.md §2.11.1), fails with `provider_string_invalid`; issuer and subject lengths over the declared limits fail with `identifier_too_long`; `sid`, if present, is at most 255 bytes without control characters. If the flow was a re-authentication: `auth_time` present and ≥ `requested_at` − 30 s, else failure `stale_authentication`. |
| Userinfo | If `fetch_userinfo`: GET the `userinfo_endpoint` with the access token; its `sub` must equal the ID token's, else failure `userinfo_subject_mismatch`. The access token is then discarded. |
| Success | If the browser already holds a valid central session for this provider, that session and its derived sessions are revoked **(decision)**: with a different (`iss`, `sub`), reason `subject_changed` (one browser never holds two identities from one provider); with the same identity, reason `superseded` (a copy of the old central cookie does not outlive the new login, T35; the user's other app origins hop again, silently, on their next navigation). Create the central session for this provider (new identifier, never reusing one sent by the browser). Once it is written and indexed, read the logout markers (§3.4, §7.1) for its `sub` and, if it has one, its provider `sid`: if one is live and holds an `iat` at or after the ID token's `iat` (both from the provider's clock), the provider logged this identity out after issuing the token, possibly before the session was indexed; the session is revoked again and the login fails with 400 page `login_failed`, audit reason `logged_out_during_login` **(decision)**. A marker that fails to open also fails the login (503 `unavailable`). Otherwise set `__Host-abalone-central-<provider id>`, clear `__Host-abalone-flow`, continue the hop (§3.1, now with a valid session). |
| Failure | 400 page `login_failed` (or 502 page `provider_unavailable` if the provider could not be reached); audit `auth.login.failed`. |

**Outbound requests to providers** (discovery, JWKS, token, userinfo, end-session target, back-channel key fetches) **(decision)**: HTTPS only (TLS 1.3, Mozilla's roots), through the hyper client with rustls; only to hosts in the provider's `endpoint_hosts`, on the issuer's port or one in `endpoint_ports`; redirects are not followed; addresses that resolve to loopback, private, link-local, unique-local, CGNAT or metadata ranges are refused unless the provider sets `allow_private_addresses = true`; timeouts 5 s connect, 10 s total; response bodies capped at 256 KiB. Discovery is cached for 24 h; past that the cached document keeps being served while one request at a time refreshes it, and a failed refresh is retried at most once per 60 s, so an outage costs one slow request a minute rather than every login. The JWKS is cached for its `Cache-Control` max-age, clamped to 5 min–24 h, and refetched on an unknown `kid` at most once per 60 s for ID tokens and, separately, once per 60 s for back-channel logout tokens: anonymous posts to §3.4 cannot spend the refetch a login needs after a key rotation. Every discovery and JWKS fetch is single-flight per provider **(decision, CX-FN-03)**: at most one discovery request and one JWKS request run at a time, and a request that needs a document being fetched waits for that fetch and uses its result instead of starting another (a stale discovery document is served at once instead). This holds for the first load, a reload after expiry, an unknown-`kid` refetch (none when the set was fetched after the token arrived) and a retry after a failure. A fetch belongs to the provider, not to the request that started it **(decision, CX-F3-03)**: it runs to its end, within the 10 s total timeout, even when that request is cancelled or its connection reset, and its one result goes to every request waiting for it, failures counted as below; resetting requests therefore neither cancels a fetch nor starts another, and a request waits for at most one fetch of each document, the one in flight when it arrives (whichever budget started it) or the one it starts. A load that fails with nothing usable cached (no discovery document yet, or a JWKS past its max-age, whose keys are never used) is retried no sooner than 1 s after the failure, then 2 s, 4 s and so on up to 60 s while failures continue; logins (the flow start, the callback and the logout redirect) and back-channel logout tokens keep separate retry budgets, as for the `kid` refetch, and a failure counts against the budget whose request started the fetch, so posts to §3.4 against a failing provider cannot stop a login from starting its own attempt once the fetch in flight has ended, and a success by either resets both. In the meantime a request that needs the document fails as the provider being unreachable (`provider_unavailable` for a login, 400 for a logout token). `auth_time` may not lie after `iat` or now by more than the 30 s leeway (else `id_token_invalid`) and is stored as at most now.

### 3.4 `POST /.abalone/oidc/backchannel-logout/<provider id>`

OIDC Back-Channel Logout 1.0. Only if the provider sets `backchannel_logout = true`.

| Input | `application/x-www-form-urlencoded`, `logout_token`. |
|---|---|
| Checks | Logout token validated through `jsonwebtoken` like an ID token from that provider (§3.3: the provider's validation with `exp`, `iat`, `iss` and `aud` required, the same key selection, signature, algorithm allowlist, 30 s leeway); if the header has `typ`, it is `logout+jwt` or `application/logout+jwt`, compared without case (RFC 7515 §4.1.9). On the decoded claims, typed as in §3.3: `iss` a string equal to the issuer; `aud` `client_id` or an array of only `client_id`; `azp`, if present, `client_id`; `iat` within the last 5 minutes and not in the future, `exp` not passed, `nbf` (when present) reached, with the bounds of §3.3; `exp` required (Back-Channel Logout 1.0 incorporating errata set 1, §2.4; node-oidc-provider, on which Logto is built, sets it to `iat` + 120 s in `lib/models/id_token.js`, `issue({ use: 'logout' })`, checked at its v9.16.1 and in the fork Logto 1.46.0 pins, commit `8cd31af`, version 9.11.3); `events` an object whose `http://schemas.openid.net/event/backchannel-logout` member is an object; no `nonce` member, not even `null`; `jti` a string; `sub` and `sid`, when present, strings; `sub` or `sid` present (§2.4); `sub` within `max_subject_length`, `sid` and `jti` at most 255 bytes, none with control characters; `jti` not seen before (store, TTL 10 minutes; a marker that fails to open, §7.2, or is past its sealed expiry is not a sighting, so the revocation, which is idempotent, runs again). The `jti` is recorded only after the revocation succeeded, so a delivery answered 503 can be retried with the same token; a `jti` that cannot be recorded after the revocation is also answered 503, so the retry records it and the token cannot be replayed against a later session of the same `sub`. |
| Effect | First, on the connection the revocation then uses, write or raise the logout marker (§7.1) for the token's `sid`, or without one its `sub`, to the token's `iat`; a marker is never lowered, and lives 10 minutes, longer than an ID token stays acceptable (§3.3). A login whose session the revocation below misses because it was not yet indexed finds the marker and is refused (§3.3): the marker is written before the indexes are read, and the login reads it after its session is indexed, so one always sees the other. Then, through the keyed indexes of §7: revoke every central session of this provider whose provider `sid` matches, if `sid` is present; otherwise every central session of this provider's (`iss`, `sub`). Matching is always scoped to the provider (its id, not only its issuer: two providers may share an issuer). Only the revoked index members, and members whose session no longer exists, are removed from the index, by compare-and-set: a login landing during the revocation stays findable. Derived origin sessions end with their central session. An index, or the central record of one of its members, that fails to open is never read as "no session" (§7.1): the sessions that can be read are still revoked, and the delivery fails with `store.unavailable` reason `integrity`. |
| Response | 200 empty on success, 400 on any validation failure, 503 if the store failed, including a record of the revocation that failed to open (nothing recorded, no `session.revoked`; the provider retries), with `Cache-Control: no-store`. A valid token that matches no session is a success (200; the session may have ended already) audited as `session.revoked` with count 0 and reason `provider_backchannel_unmatched_sid` (the token named a `sid`) or `provider_backchannel_unmatched_sub` (it named only a `sub`) **(decision, security review H2)**; a token that revoked sessions has reason `provider_backchannel`. |

A provider may put `sid` in its logout tokens but not in its ID tokens: the central session then holds no provider `sid`, and a logout token naming one revokes nothing, since `sid` takes precedence over `sub` and no fallback from one to the other is made **(decision, H2)**. Such logins are accepted; `auth.login.succeeded` records, for a provider with `backchannel_logout = true`, whether the ID token carried `sid` (`backchannel_sid`), and the unmatched reasons above make the failed logouts visible (configuration.md §2.7). Logto advertises `backchannel_logout_session_supported` (docs/logto-check.md); a deployment should check both in its audit log after enabling back-channel logout.

### 3.5 `GET /.abalone/logged-out`

Every logout that revokes sessions attempts to create a sealed, five-minute record keyed by `logout-v2-<SHA-256 of random state>`. It binds the initiating host, optional destination and revoked provider/session digests. The provider receives only opaque state and the registered callback. Without a provider redirect, the gateway appends state to its own callback. Failure to create the record cannot undo revocation.

GET atomically consumes the record. Only central cookies matching the revoked provider and session are cleared. A matching cookie also permits the application destination after a second configuration check. HEAD never consumes state or clears cookies.

Missing, duplicate, expired, replayed or mismatched state leaves cookies untouched. Without a matching completion, a live central session or an unavailable session lookup returns a 403 page to avoid reporting a false sign-out. Otherwise the global `signed_out` redirect or built-in page applies. A provider that drops state can leave a revoked cookie until its normal expiry.

### 3.6 `GET /.abalone/jwks.json`

identity-jwt.md §8.3. `Cache-Control: public, max-age=300`. 200.

## 4. Pages and error codes

Error responses negotiate HTML separately from login navigation (routing.md §5.1). A form POST that prefers HTML receives a local error page with the original status, even if a navigation redirect is configured. A logout rejection offers a retry message without echoing submitted data. The confirmation page sets both the HTTP and HTML referrer policies to `same-origin` so browsers submit the expected Origin. Other pages retain `no-referrer`.

Codes used in `[pages] redirects` and in audit reasons:

| Code | Status | When |
|---|---|---|
| `bad_request` | 400 | Canonicalisation failure or unstable route on a navigation |
| `not_found` | 404 | No route, unknown `/.abalone/` path |
| `login_failed` | 400 | Callback or hop validation failed |
| `login_expired` | 400 | Hop or flow expired or already used |
| `access_denied` | 403 | Policy refused |
| `too_many_requests` | 429 | Login-start rate or pending-login ceiling |
| `request_limited` | 429 | A route's request limit reached (configuration.md §2.18) |
| `provider_unavailable` | 502 | Provider unreachable or returned an invalid response |
| `unavailable` | 503 | Session store unavailable, or a `total` concurrency limit reached |
| `error` | 500 | Internal error, including assertion over budget |
| `signed_out` | 200 | Logout completed |
| `logout_confirm` | 200 | Logout confirmation (cannot be redirected) |

## 5. Cookies

All cookies: `Secure; HttpOnly; Path=/`, no `Domain`, no `Partitioned`, names with the `__Host-` prefix.

| Name | Origin | Value | `SameSite` | Lifetime |
|---|---|---|---|---|
| `__Host-abalone-session` | each app origin | 256-bit origin session id, base64url (43 chars) | `Lax` | Session cookie (no `Max-Age`); the server enforces expiry **(decision)** |
| `__Host-abalone-central-<provider id>` | auth origin | 256-bit central session id for that provider | `Lax` | Session cookie; server-enforced expiry |
| `__Host-abalone-hop` | app origin | hop `state` | `Lax` | `Max-Age` = `signin_hop_ttl` |
| `__Host-abalone-flow` | auth origin | flow `state` | `Lax` | `Max-Age` = `login_flow_ttl` |

Clearing a cookie sets it to an empty value with `Max-Age=0` and the same attributes. A request carrying two cookies of one of these names is treated as carrying neither (routing.md §6.2 step 5).

## 6. Internal listeners

Plain HTTP on `listeners.internal`; the same endpoints over TLS 1.3 on `listeners.internal_tls` when configured (configuration.md §2.2; client certificates as in lookup-api.md §2). Not routed through the load balancer. The two listeners share one connection budget of 1,024 connections per replica, separate from the public listener's `limits.max_connections` (configuration.md §2.12); beyond it their new connections wait in the accept queue. On shutdown both keep serving and accepting, `/readyz` answering 503 `draining`, until the public listener has drained (`shutdown_grace`); then every connection still open on them is closed, a request in flight included (a lookup then gets no response), and they stop.

| Method and path | Purpose | Response |
|---|---|---|
| `GET /healthz` | Liveness: the process serves requests. Does not touch the store. | 200 `ok` |
| `GET /readyz` | Readiness: configuration and keys loaded, not shutting down. Does **not** check the session store **(decision)**: a Redis outage must not remove every replica from the load balancer and take `public` and `upstream-auth` routes down with it. Store health is reported by `abalone_store_up` and `store.unavailable` audit events; authenticated routes fail closed on their own (503). | 200 `ready`, or 503 with a one-word reason (`keys`, `draining`) |
| `GET /metrics` | OpenMetrics text format (`application/openmetrics-text`), which Prometheus scrapes; every name has the `abalone_` prefix (requests, request duration, route-stability refusals, long-lived closures, audit events and write failures, store availability and integrity failures, lookup requests, rate-limited logins, requests over a request limit, dropped OTLP records, internal errors by code and undelivered error reports). Label values come only from configuration (route id, upstream id, application id, provider id, request limit id) and from fixed sets (status class, reason codes); never from request data. When OTLP export is on, the same metrics are also pushed over OTLP (audit-events.md §6.1). | 200 |
| `GET /jwks.json` | Same document as §3.6. `internal_tls` only; on the plain listener only with `[development] allow_insecure`, otherwise 404. | 200 |
| `GET /v1/identity` | Lookup API (lookup-api.md). | |
| `GET /v1/identity/picture` | Lookup API picture (lookup-api.md). | |

No administration endpoint exists on any listener in v1 (ADR 0003).

`abalone_request_limited_total{limit, route, action}` counts the requests over a request limit (configuration.md §2.18). `action="enforce"` were refused by that limit; `action="observe"` would have been.

**Edge keep-alive.** The edge's keep-alive to Abalone must be shorter than `limits.idle_timeout` (default 120 s), or the edge reuses connections Abalone has closed and returns 502s. The Google Cloud load balancer keeps backend connections for 600 s: raise `idle_timeout` above it (for example `"620s"`) on that edge. On HTTP/2 the rule counts time without an open request, so `PING` frames do not extend it, and a new HTTP/2 connection must carry its first request within `limits.header_read_timeout`, so an edge that opens HTTP/2 connections ahead of need (pre-connect) must use them within that time. The deployment guide lists the value per supported edge.

## 7. Store records (decision)

Every record Abalone writes to the session store, in either backend. Slots of concurrency limits share the same Redis but are not records (§7.4).

### 7.1 Records

| Type | Key (after `key_prefix`) | Content | Lifetime |
|---|---|---|---|
| `central` | `c:` + SHA-256(central id) | provider id, `iss`, `sub`, provider `sid`, `auth_time` and whether provider-asserted, mapped claims source data, ID token (for `id_token_hint`), `created_at`, `last_seen`, `absolute_expiry` | until idle or absolute expiry |
| `origin` | `o:` + SHA-256(origin id) | central session digest, provider id, origin, `created_at`, `absolute_expiry` (copied from the central session, never later) | same as its central session, at most |
| `hop` | `h:` + hop id | §2.1, plus `visited` | `signin_hop_ttl` |
| `code` | `k:` + SHA-256(code) | §3.1 | `signin_code_ttl` |
| `flow` | `f:` + SHA-256(state) | §3.2 | `login_flow_ttl` |
| `sidmap` | `s:` + `sid` claim value | central session digest, audience | central session lifetime |
| `picture` | `p:` + central digest | image bytes and type | central session lifetime |
| `jti` | `j:` + provider id + SHA-256(`jti`) | marker (no bytes) and its expiry | 10 minutes |
| `logout` | `l:` + provider id + `:p:` + HMAC(index key, provider `iss` ‖ 0x00 ‖ provider `sid`), or `:u:` + the same over `sub` | the highest back-channel logout token `iat` seen (8 bytes) and its expiry | 10 minutes from the last write |
| `idx-psid` | `x:p:` + HMAC(index key, provider `iss` ‖ 0x00 ‖ provider `sid`) | set of central session digests | longest member |
| `idx-sub` | `x:u:` + HMAC(index key, provider `iss` ‖ 0x00 ‖ `sub`) | set of central session digests | longest member |
| `idx-derived` | `x:d:` + central digest | set of the full keys of its `origin`, `sidmap` and `picture` records | central session lifetime |

Indexes are keyed hashes under the index subkey (configuration.md §2.6), so a store reader cannot tell which user or provider session a set belongs to, and cannot compute the key for a known user. `sessions revoke --user` uses `idx-sub`; back-channel logout uses `idx-psid` or `idx-sub`; logout uses `idx-derived`. Index members that no longer exist are ignored and pruned. `idx-derived` holds at most 1,000 live members **(decision)**: a redemption, `sidmap` or `picture` write that would add one more fails closed (503, `store.unavailable` reason `limit`) and deletes the record it had just written; the central session and its existing derived sessions are unaffected and stay revocable.

Each member must have the shape of its index: a 32-byte central digest in `idx-psid` and `idx-sub`, the key of an `origin`, `sidmap` or `picture` record in `idx-derived`; otherwise the index fails to open (§7.2). An index that fails to open is never read as empty, nor overwritten **(decision)**: it may list sessions that are still live. A revocation through it fails with `store.unavailable` reason `integrity` and leaves it as it is; a login, redemption, `sidmap` or `picture` write that would add a member to it fails closed (503) and deletes the record it had just written. A member whose central record fails to open also stays in the index and fails the revocation the same way; the other members are still revoked.

### 7.2 Encryption

Every record value, of every type above, is sealed; nothing is stored in plaintext **(decision)**:

- Per-record key: `K = HKDF-SHA256(ikm = store AEAD master, salt = 32 random bytes, info = "abalone-store-record-v1")`. The salt is stored with the record. A fresh key per write removes the AES-GCM limit of about 2^32 random-nonce encryptions under one key.
- Cipher: AES-256-GCM with a 96-bit random nonce, from aws-lc-rs.
- Associated data: `"abalone-store-v1" || 0x00 || record type || 0x00 || full store key`. A value moved to another key, or presented as another record type, fails to decrypt.
- Stored value: `version byte (0x01) || salt || nonce || ciphertext || tag`.
- Both backends store only the sealed bytes; sealing and opening happen in one place above them, so the memory backend cannot treat a value differently from Redis. A value that fails to decrypt, or decrypts to something that is not a record of its type (a missing or unknown field, or a field that does not decode: a byte string that is not base64url, an index member of the wrong shape, a `jti` marker that carries bytes, a `logout` marker that does not carry exactly 8), is treated as absent and counted in `abalone_store_integrity_failures_total{type}` (one count per value read, under that record type only); on session records it also emits `store.unavailable` with reason `integrity`. Revocation indexes, and the central records a revocation reads through them, are the exception: one that fails to open fails the operation (§7.1, §7.3). Tests write hand-made hop, code and session records without a valid seal and require redemption to fail, and tamper with one record of every type, on both backends, and require exactly one count under that type.

Expiry is enforced from the encrypted content, not only from the store's TTL, so a Redis writer who extends a TTL gains nothing.

### 7.3 Session validity, idle time and revocation (threat-model P7, P15)

Administrative revocation by session hash or with `--all` walks canonical central keys in the configured namespace. It can remove a central session even if the current replica lacks the key to decrypt its value. An unreadable derived index still makes the command report incomplete cleanup.

- Every request on a `browser` route reads the origin record and its central record in one pipelined round trip. Both must decrypt, be unexpired, and agree on the provider; the central record is authoritative for idle and absolute expiry. Revoking the central session therefore ends every derived session on its next request, even if an index entry was missed.
- Idle time is tracked on the central record only: `last_seen` is updated at most once per 60 s per central session, by a compare-and-set that never changes `absolute_expiry`. Activity on any origin keeps the whole login alive; idleness everywhere ends it everywhere.
- An origin session's `absolute_expiry` is copied from its central session at creation and never extended.
- Revocation deletes the central record, its derived records through `idx-derived`, and its `sidmap` and `picture` records, then issues `WAIT` (configuration.md §2.5); on Redis with `redis_replicas_ack` above 0, all of it runs on a connection leased for that revocation alone, so `WAIT` acknowledges its writes and blocks no other request. If `idx-derived` fails to open, the central record, its `picture` and the index are deleted all the same (every derived session then ends on its next request, above) and the revocation is reported failed with reason `integrity`.

### 7.4 Request slots (ADR 0016)

With several replicas, the open requests of a concurrency limit are counted in Redis (configuration.md §2.18), in one sorted set per limit and caller.

- **Key** (after `key_prefix`): `r:` + limit id + `:` + HMAC(slot key, limit id ‖ 0x00 ‖ kind of caller ‖ 0x00 ‖ caller), where the caller is the address (IPv6: its /64), the `sub`, or nothing for `total`. `r::probe` is used for an instant to test Redis after a failure.
- **Members**: 16 random bytes per open request, scored with the slot's expiry in milliseconds on Redis's clock. They are not sealed: they say nothing, and no access depends on them. A writer can only make a limit refuse or let through more than it should (threat-model T80).
- **Lifetime**: 30 s after the last slot was taken or renewed.
