# Routing and request handling, v1

How Abalone turns a received request into one decision and one forwarded request. ADR 0004 records the principles. The decision and the forwarding use the **same canonical host and path**, computed once (§1); nothing downstream of §1 looks at the raw request target again.

Processing order for every request on the public listener:

1. Framing and limits (hyper, `[limits]`), `CONNECT` (§1.1) and `Expect` (§5.3). Request headers whose name contains `_` are dropped here (§6.1).
2. Canonicalisation (§1). Failure: 400.
3. Client address and scheme (§7).
4. Reserved paths (§4). If `/.abalone/…`, handled by Abalone; stop.
5. Route matching and route stability (§3). No match: 404. Unstable: 400.
6. `client_ip` request limits (§5.2.1). Over: 429.
7. Mode handling, classification and origin checks (§5).
8. `user`, then `total` request limits (§5.2.1). Over: 429 or 503.
9. Request header hygiene (§6), JWT injection, forwarding.
10. Response header hygiene (§6.3).

## 1. Canonicalisation

### 1.1 Request target form

| Form | Treatment |
|---|---|
| origin-form (`/path?query`) | Accepted. |
| absolute-form (`http://host/path`) in HTTP/1.1 | Accepted only if its authority, after §1.2, equals the canonical `Host`; then treated as origin-form. Otherwise 400. |
| authority-form (`CONNECT host:port`) | 400. `CONNECT` is never supported, including RFC 8441 extended CONNECT in v1 **(decision)**. On HTTP/1.1 the 400 carries `Connection: close` and the connection is closed, so bytes a client sends after `CONNECT` in the hope of a tunnel are never read as a request. On HTTP/2 a plain `CONNECT` (`:authority` only) gets 400; Abalone never advertises `SETTINGS_ENABLE_CONNECT_PROTOCOL`, so a stream carrying `:protocol` (WebSocket over HTTP/2) is reset with `PROTOCOL_ERROR` before it is routed, and clients fall back to WebSocket over HTTP/1.1. |
| asterisk-form (`OPTIONS *`) | 400. |

HTTP versions: HTTP/1.1 and HTTP/2 (h2c prior knowledge). An HTTP/1.0 request gets 505 and the connection is closed **(decision)**: every supported edge speaks HTTP/1.1 or HTTP/2 to Abalone, and HTTP/1.0's optional `Host` and different keep-alive rules are not worth a second set of rules.

Allowed methods: `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS`. Anything else: 405 **(decision)**.

### 1.2 Host

1. Source: HTTP/1.1 `Host` header; HTTP/2 `:authority` pseudo-header.
   - HTTP/1.1: exactly one `Host` header, else 400. Missing: 400.
   - HTTP/2: `:authority` required; a request with `Host` and no `:authority` gets 400 **(decision)**, although RFC 9113 §8.3.1 allows it from intermediaries: no supported edge sends it. If a `Host` header is also present, both are normalised by steps 2–6 and must then be equal, else 400. A `Host` header is never forwarded as received; Abalone sets it (§6.2).
2. Reject (400) if the value contains userinfo (`@`), a path, a query, whitespace, control characters, or any byte outside `A–Z a–z 0–9 - . : [ ]`.
3. Split host and port. A port must be 1–5 digits, without leading zeros, at most 65535; an empty port (`host:`), a leading zero or a value above 65535 is 400. A well-formed port not equal to `listeners.external_port` matches no route (404, not 400).
4. IP literals (IPv4 dotted quad or bracketed IPv6): match no route (404). Abalone never routes by IP.
5. Lowercase ASCII.
6. Reject (400): empty labels (`a..b`), a trailing dot, labels longer than 63, total longer than 253, labels starting or ending with `-`. Internationalised names must arrive in A-label (`xn--`) form; they are compared as ASCII.
7. Result: the canonical host, used for matching, for `Host` upstream when `preserve_host = true`, and for `X-Forwarded-Host`.

### 1.3 Path

Input: the request target up to the first `?`; everything after it is the query.

A fragment (`#` and what follows) never reaches these steps: the HTTP parser (the `http` crate, on HTTP/1.1 and HTTP/2 alike) discards it while parsing the target, before Abalone sees the bytes, so the `#` rows of step 2 and §1.4 apply only to a `#` that survives parsing. The effect is benign: routing, policy and the upstream all see the same target, without the fragment. Pinned by the transport's tests.

1. Empty path, or a path not starting with `/`: 400.
2. Byte check. Allowed raw bytes: `A–Z a–z 0–9 - . _ ~ ! $ & ' ( ) * + , ; = : @ / %`. Anything else (space, `"`, `<`, `>`, `\`, `^`, `` ` ``, `{`, `|`, `}`, `#`, control bytes, bytes ≥ 0x80): 400.
3. Percent-encoding. Every `%` must be followed by two hex digits, else 400. Then for each triplet:
   - Decodes to an unreserved byte (`A–Z a–z 0–9 - . _ ~`), except `.`: replace by the literal byte.
   - Decodes to `.` (`%2E`, `%2e`): 400.
   - Decodes to `/` (`%2F`), `\` (`%5C`), `;` (`%3B`), NUL (`%00`) or any control byte (`%01`–`%1F`, `%7F`): 400.
   - Anything else: keep encoded, hex digits uppercased.
4. Encoded bytes ≥ 0x80. Every maximal run of kept triplets that decode to bytes ≥ 0x80 must be valid UTF-8 in shortest form (no overlong encodings such as `%C0%AE`, no surrogates, nothing above U+10FFFF), else 400.
5. Double encoding, checked on the **result** of step 3: any `%25` immediately followed by two hex digits (in literal or kept-encoded form) is 400. Checking the output, not the input, catches `%25%32%65` (which step 3 turns into `%252e`).
6. Segment parameters. The **matching form** of the path is the path with everything from the first `;` to the end of each segment removed; the forwarded path keeps the original text **(decision)**. Step 7 and the route match (§3) use the matching form. If the path contains `;` and the matched route does not set `allow_semicolon`, 400. `allow_semicolon` is refused on a route whose upstream is strict (configuration.md §4 rule 29): a strict upstream keeps segment parameters, so it would not match on the matching form.
7. Segments. Split on `/`. Reject (400): any empty segment except the final one (`//`, but `/a/` is allowed), any segment equal to `.` or `..`. With segment parameters this applies to the matching form, so `/static/..;/x` is refused.
8. Length after normalisation ≤ `limits.max_uri_bytes`, else 414.
9. Result: the canonical path (forwarded) and its matching form (equal to it unless step 6 applied). Matching is case-sensitive; §3.1 then refuses requests whose route would change under the interpretations common upstreams apply.

### 1.4 Query

Not normalised and not decoded. Byte check as in §1.3 step 2, plus `?` and `/` allowed; `#` and anything else rejected with 400. Forwarded byte-for-byte. The query plays no part in routing or policy.

### 1.5 Forwarded target

`canonical path` + (`?` + query, if a `?` was present). Abalone never forwards the raw target.

## 2. Hosts without routes

- Canonical host is the auth origin's host: only `/.abalone/…` exists there (§4); everything else is 404.
- Any other host with no route at all: 404 with the `not_found` page for navigations and an empty body otherwise. Abalone does not reveal which hosts it serves: the response is identical to an unknown path on a known host **(decision)**.

## 3. Matching and precedence

Each route has a host and either a prefix `P` or an exact path `=E`. P and E are canonical paths without a trailing slash, except the root `/`.

- Exact `=E` matches path `p` iff `p == E`.
- Prefix `P = "/"` matches every path.
- Prefix `P` (not root) matches `p` iff `p == P` or `p` starts with `P + "/"`. Segment boundaries only: `/app` matches `/app`, `/app/`, `/app/x`; it does not match `/apple`.

Among routes on the canonical host that match:

1. An exact route wins over any prefix route.
2. Otherwise the prefix with the most segments wins (`/a/b` beats `/a`; `/` has zero segments).

Two routes with the same host and the same exact path, or the same host and the same prefix, are a configuration error, so the result is always unique.

### 3.1 Route stability (decision)

Many upstreams interpret paths more loosely than Abalone: Express and ASP.NET Core match case-insensitively and fold trailing slashes; Tomcat and Spring strip `;parameters` per segment. ADR 0001 makes entry control Abalone's job, so a request must not be able to reach a stricter route's handler through a laxer route.

Abalone defines the **upstream-normal form** of a matching form `p` as what a lax upstream matches on. Segment parameters are already gone from `p` (§1.3 step 6). Then:

1. Kept escapes of the bytes allowed raw in a path, `! $ & ' ( ) * + , = : @` (`%21`, `%24`, …, `%40`), are decoded: every common upstream decodes them before matching, so `/%40admin` is `/@admin` there.
2. Kept escapes of UTF-8 are decoded far enough to fold the code points whose simple case mapping is an ASCII letter to that letter: `İ` (U+0130) and `ı` (U+0131) to `i`, `ſ` (U+017F) to `s`, the Kelvin sign (U+212A) to `k`. Java's `equalsIgnoreCase`, .NET ordinal-ignore-case and Python's `str.lower()` fold them so, and they are the only such code points. Every other escape stays encoded, with uppercase hex digits (RFC 3986 §2.1; no upstream distinguishes `%c3` from `%C3`).
3. ASCII letters outside escapes are lowercased.
4. A trailing `/` is removed, unless the path is `/`.

For every request, if the route selected for `p` differs (a different route `id`) from the route selected for the upstream-normal form of `p`, the request is refused with 400 and counted in `abalone_route_unstable_total{route}`, where `route` is the id of the route selected for `p` (the route Abalone refused to forward to). Requests refused for a `;` (§1.3 step 6) are counted there too. It is not audited (no principal is known yet). In words: **a request is refused if decoding, case folding or trailing-slash removal, as a lax upstream applies them, or the removal of a format suffix (below), would select a different route** (gate 1 review; wave B red team, RT-06 and RT-07). The normal form applies all four steps at once; since every route path on a lax upstream is itself in normal form (below), that is the form in which an upstream reaches a route's handler.

The comparison is one-directional on purpose: a request is refused when a lax upstream would treat it as the path that a different, possibly stricter, route was written for. A request already in normal form is never refused, except for a format suffix (below), and a canonical path with an escape (`/caf%C3%A9`) is in normal form (RT-08). `config validate` therefore requires every route path on a non-strict upstream to be in normal form (rule 24: no ASCII uppercase, no escaped `! $ & ' ( ) * + , = : @`, no escaped `İ ı ſ K`; a trailing slash is already refused by rule 7), and every route path on a strict upstream to be in strict normal form (below; rule 24: no escaped `! $ & ' ( ) * + , = : @`), so that the route an operator writes is the one normal-form requests reach. A route for `/@user` is written with the literal `@`; `/%40user` then reaches it only through this check (400), never as another route.

**Format suffixes.** Rails (`(.:format)` in every route) and Spring MVC before 5.3 (suffix pattern matching) route `/admin.json` to the `/admin` handler. The **format-suffix form** of `p` is its upstream-normal form without the suffix of its last segment: a `.` followed by one or more ASCII letters or digits at the end of the segment, removed only if the segment does not start with `.` (a dotfile such as `/.env` keeps its name) and only the last such suffix (`/app.min.js` becomes `/app.min`). A request is also refused if the route selected for the format-suffix form differs from the route selected for `p`, the two are not both on strict upstreams, and the route selected for `p` still matches the format-suffix form. The last condition keeps the suffix of the operator's own route path out of the comparison: with routes `/` and `=/robots.txt`, `/robots.txt` is routed to `=/robots.txt` although `/robots` selects `/`, and a request equal to a prefix route `/app.v2` is routed to it. With routes `/` and `=/admin`, `/admin.json` is refused; `/static/app.js` (the form `/static/app` selects `/static` again) and, on a host with no `/favicon` route, `/favicon.ico` are routed as usual. The suffix is compared only where a lax upstream can be involved: strict upstreams are not known to strip suffixes, and their operator asserts that path matching is literal.

An upstream may declare `path_semantics = "strict"` (configuration.md §2.10): the operator asserts that it matches paths case-sensitively, keeps trailing slashes significant and does not strip segment parameters. It does not assert that escapes stay undecoded: nginx and Go's `ServeMux` decode `%40` before they match. The **strict normal form** of `p` is therefore step 1 alone: kept escapes of `! $ & ' ( ) * + , = : @` decoded, no case folding (steps 2 and 3), no trailing-slash removal (step 4). A request is also refused, with the same status and counter, if the route selected for the strict normal form of `p` differs from the route selected for `p`, whatever the upstreams of the two routes. When both routes in the comparison forward to strict upstreams, only this comparison applies: on a host whose routes are `/` and `/@staff`, both strict, `/%40staff` is refused (the strict normal form `/@staff` selects `/@staff`), while `/@STAFF` and `/@staff/` are routed to `/` and to `/@staff` as written. The strict normal form is compared for every pair, so a pair with a lax route can be refused by it alone: next to a lax `/`, a strict route `/@Staff` makes `/%40Staff` a refusal, although that path's upstream-normal form `/@staff` selects `/`.

This is a check on the route table, not on paths that exist: on a host whose routes are `/` and `/static`, `/Static/app.js` is refused because its normal form selects `/static`, even if the upstream would have answered 404. On a host whose only route is `/`, nothing is ever refused by this rule.

**Cost (F7).** The second route lookups are skipped where they cannot change the outcome: for a request already in normal form (it is then in strict normal form too) whose last segment has no format suffix, and on any host where no pair of routes can be told apart by the form compared. When the route table is built, a host is marked as needing the upstream-normal-form lookup if, for some two of its routes A and B not both on strict upstreams, A's path is not its own normal form, or A is a prefix that covers B's path (B's path equals A's prefix or lies under it; the prefix `/` covers every path). It is marked as needing the strict-normal-form lookup if, for some two of its routes A and B on any upstreams, A's path is not its own strict normal form, or A is a prefix that covers B's path. Otherwise the form of any path that selected A still matches A and nothing more specific, so it selects A again. The format-suffix form needs no flag of its own: it is compared only where A still matches it, so a route B can win there only by being more specific, which means A covers B, a pair the upstream-normal-form flag already marks. A property test compares this shortcut with the rule above applied with the second lookup every time, mostly on requests derived from the generated routes (exact and prefix routes on the same or nested paths, some with a format suffix of their own, strict and lax upstreams, each of the four steps applied, trailing slashes and format suffixes added), and fails unless its cases include refusals produced by each step, hosts where the shortcut skips the lookup, pairs exempted from the upstream-normal form as both strict, and pairs of strict routes refused by the strict normal form, and suffixes kept out of the comparison as part of the selected route's own path.

## 4. Reserved paths

On every host, the path `/.abalone` and every path under `/.abalone/` belong to Abalone and are handled before route matching. A request target whose raw form contains `/.abalone` in any encoding that canonicalises to it (for example `/%2Eabalone/`) has already been rejected in §1.3 step 3. A path that is not reserved but whose upstream-normal form (§3.1) is, such as `/.ABALONE/signin`, gets 404 before route matching and never reaches an upstream **(decision, RT-I5)**; `config validate` refuses route paths in that range too (rule 4). Unknown paths under `/.abalone/` return 404. The session endpoints exist only on the auth origin and on hosts that carry at least one `browser` route; on any other host every `/.abalone/` path is 404 (endpoints.md §2). The endpoints are listed in endpoints.md.

## 5. Modes and classification

### 5.1 Classification of a request (decision)

A request is a **navigation** iff its method is `GET` or `HEAD` and:

- `Sec-Fetch-Mode` is present: its value is `navigate` and `Sec-Fetch-Dest` is `document` (or absent). Frames (`iframe`, `frame`) are not navigations for this purpose: an embedded page without a session gets 401, because identity providers refuse to be framed (ADR 0006).
- `Sec-Fetch-Mode` is absent: the `Accept` header contains the media type `text/html`, whatever its `q` value (ADR 0004 is worded to match).

All other requests are non-navigations for sign-in decisions.

**Error representation.** For errors with an HTML page, an explicit `Accept: text/html` with a positive quality at least as high as JSON selects HTML, including on POST. Explicit JSON preference or `text/html;q=0` selects the normal non-HTML response. A missing Accept header or `*/*` alone retains the navigation default. The HTML preference never initiates login or enables an error redirect for a POST. A 401 still carries the authentication challenge. API-only endpoints keep their existing contracts.

A **CORS preflight** is an `OPTIONS` request carrying `Access-Control-Request-Method`. On a `browser` route it is forwarded to the upstream without a JWT and with Abalone's cookies removed as usual, whether or not a session exists **(decision)**: browsers never send credentials on a preflight, and the upstream owns its CORS policy. It is never redirected and never gets 401.

**Service worker scripts.** On a host with `browser` routes, a request carrying `Service-Worker: script` is refused with 403 unless the matched route sets `allow_service_worker = true` **(decision)**. A service worker registered by one-time script injection would otherwise outlive the fix and intercept `/.abalone/callback` navigations (endpoints.md §2.3).

### 5.2 Outcomes

| Mode | Situation | Navigation | API request |
|---|---|---|---|
| `public` | any | forward, no JWT | forward, no JWT |
| `upstream-auth` | any | forward, no JWT | forward, no JWT |
| `browser` | valid session, policy allows | forward with JWT | forward with JWT |
| `browser` | no valid session on this origin, or the session's provider is not the route's provider | 302 to sign-in hop (endpoints.md §2.1) | 401 |
| `browser` | valid session, `max_auth_age` exceeded | 302 to sign-in hop with re-authentication | 401 |
| `browser` | valid session, policy refuses | 403 page `access_denied` | 403 |
| `browser` | session store unavailable | 503 page `unavailable` | 503 |
| `browser` | token over size budget / signing failure | 500 page `error` | 500 |
| any | request limit reached (§5.2.1) | 429 page `request_limited`, or 503 page `unavailable` | 429 or 503 |

API 401 response:

```
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Abalone realm="<canonical host>"
Content-Type: application/json
Cache-Control: no-store

{"error":"authentication_required"}
```

API 403 body: `{"error":"access_denied"}`. 429: `{"error":"request_limited"}` with `Retry-After`. 503: `{"error":"unavailable"}` with `Retry-After: 5`. 500: `{"error":"internal"}`. All with `Cache-Control: no-store`.

Abalone-generated responses carry `X-Content-Type-Options: nosniff` and, for HTML, the page headers of ADR 0012.

A non-navigation `POST` without a session is never redirected: the body would be lost and a redirect could replay it.

"Valid session" means: the origin session exists and is unexpired, the central session it derives from exists and is unexpired (both read in one pipelined round trip, endpoints.md §7), and both were created by the provider the route names. Configuration validation guarantees one provider per host (configuration.md §4), so the last check never fails on a valid configuration; it is kept as defence in depth.

#### 5.2.1 Request limits

A route's `[[request_limits]]` (configuration.md §2.18, ADR 0016) are checked from the narrowest key to the broadest, so a caller over its own limit spends nothing that others share:

1. `client_ip`, right after route matching and before the session is read: it also bounds the reads of the session store.
2. `user`, after the policy allowed the request and before the assertion is issued.
3. `total`, right after `user`, or last on the other modes. The checks of `max_body` and `max_concurrent_upgrades` come later, so a request they refuse has taken its tokens.

| Limit reached | Status | `Retry-After` |
|---|---|---|
| Rate, any key | 429 `request_limited` | Seconds until the next token, rounded up |
| Concurrency, `client_ip` or `user` | 429 `request_limited` | 5 |
| Concurrency, `total` | 503 `unavailable` | 5 |

With several replicas, a concurrency limit is counted in Redis (configuration.md §2.18): `client_ip` in one round trip, `user` and `total` in another unless a rate limit stands between them. A Redis failure never refuses a request here; each replica then counts alone.

HTML or JSON is chosen as for the other errors (§5.1), and both carry `Retry-After`; a configured page redirect (configuration.md §2.14) replaces the page. A CORS preflight on a `browser` route has no identity and is checked against `client_ip` only. A slot of a concurrency limit is held until the request ends (audit-events.md §7); an upgrade gives it back when its tunnel opens (§6.4). The outcome of a refused request is `request_limited`.

### 5.3 Errors not tied to a route

| Condition | Status |
|---|---|
| Canonicalisation failure, unstable route (§3.1) | 400, empty body (HTML page `bad_request` for navigations) |
| Origin refused (§5.4), service worker script refused (§5.1) | 403 |
| Method not allowed | 405 |
| HTTP/1.0 | 505 |
| Request target too long | 414 |
| Headers too large or too many | 431 |
| Body over `max_body` | 413 |
| `Expect` other than exactly one `100-continue` field | 417 |
| Login start rate exceeded for this client address, or global pending-login ceiling reached (configuration.md §2.12) | 429 |
| Upstream connect failure or invalid response | 502 |
| Upstream response header timeout | 504 |

**`Expect` (decision, F6).** Abalone answers `Expect: 100-continue` itself and never forwards `Expect` (§6.2 step 2). On HTTP/1.1 hyper sends `100 Continue` when Abalone first reads the request body, and Abalone reads it only when forwarding starts: after the route, session, origin and policy decisions and the `max_body` check on `Content-Length`. A request refused before that gets its final status without `100 Continue`, and the connection is closed after the response unless the body had already arrived. On HTTP/2 Abalone sends no interim response; a client sends the body after its own wait (RFC 9110 §10.1.1). Abalone's own endpoints (§4) read their body, at most 64 KiB, before their own checks, so there `100 Continue` comes first. Any other expectation, a list or a repeated `Expect` field gets 417 at step 1, before routing; nothing is forwarded.

### 5.4 Origin enforcement on `browser` routes (decision)

`SameSite=Lax` does not stop requests from sibling subdomains of the same site, and most CSRF middleware does not cover the WebSocket handshake. On `browser` routes, after the session check and before the policy:

- Applies to: every upgrade request (§6.4), and every method other than `GET`, `HEAD` and `OPTIONS`.
- `Origin` present: it must equal the route's own origin (`https://<canonical host>`, with the port if `external_port` ≠ 443) or one of the route's `allowed_origins`. `Origin: null` never matches.
- `Origin` absent: refused if `Sec-Fetch-Site` is `same-site` or `cross-site`; allowed if `Sec-Fetch-Site` is `same-origin` or `none` or absent (non-browser clients).
- Duplicate or unreadable Fetch Metadata fields count as unknown values. Only a missing field permits the fallback for clients that omit it.
- Refusal: 403 with `{"error":"origin_refused"}` (page `access_denied` never applies: these are not navigations), counted in `abalone_origin_refused_total{route}`, not audited as a policy denial.

Applications keep their own CSRF protection (ADR 0014); this is defence in depth.

## 6. Header hygiene

### 6.1 Built-in identity headers to strip (decision)

Removed from every request on every route, case-insensitively, all occurrences:

Names ending in `*` are prefixes: every header whose lowercased name starts with the text before `*` is removed.

**Separator rule (decision, RT-01).** Before routing, and so before the gate or any policy sees the request, every request header whose name contains `_` is dropped, whatever its name; the request summary records the reason `header.dropped`. This is nginx's default (`underscores_in_headers off`) and Envoy's `DROP_HEADER`: CGI, WSGI, Rack, PHP-FPM and servers built on them read `X_Forwarded_User` as `X-Forwarded-User` (`HTTP_X_FORWARDED_USER`), so a deny-list compared byte for byte would let the client set the very header it removes, or contest Abalone's own `X-Forwarded-For`. An upstream known to need such names can set `allow_underscore_headers = true` (configuration.md §2.10): requests to it get them back after the rest of §6.2, except any whose name, with `_` read as `-`, is denied by this list, by §6.2 step 3, by the route's `strip_request_headers`, by the hop-by-hop list of §6.2 step 2 (including names the `Connection` header nominates), by the request headers Abalone replaces (`Content-Length`, `Host`, `X-Request-Id`, tracing) or by the trailer-forbidden fields of §6.2 step 2a. A `Connection` header that nominates a §6.1 name in its `_` spelling is malicious, as in §6.2 step 2.

- `abalone-*` (the prefix is reserved)
- `x-pomerium-*`
- `x-forwarded-*` (covers `x-forwarded-user`, `-email`, `-groups`, `-access-token`, and the scheme and rewrite headers of §6.2 step 3; Abalone re-adds its own three in step 9)
- `x-auth-request-*`, `x-authenticated-*`, `x-webauth-*` (Grafana's auth-proxy default `X-WEBAUTH-USER`)
- `remote-*` (Authelia's `Remote-User`, `-Groups`, `-Email`, `-Name`), `x-remote-*` (`X-Remote-User`, `X-Remote-Group`), `x-user`, `x-email`, `x-user-id`
- Keycloak Gatekeeper / Louketo: `x-auth-user`, `x-auth-userid`, `x-auth-username`, `x-auth-subject`, `x-auth-email`, `x-auth-name`, `x-auth-roles`, `x-auth-groups`, `x-auth-audience`, `x-auth-expiresin`. Not the `x-auth-*` prefix **(decision)**: `X-Auth-Token` is the client's own credential in several APIs (OpenStack Keystone and Swift) and an `upstream-auth` route must be able to receive it; an application that trusted Gatekeeper's `X-Auth-Token` lists it in `strip_request_headers`.
- `x-authentik-*` (authentik), `x-vouch-*` (Vouch: `X-Vouch-User`, `X-Vouch-IdP-*`)
- `x-goog-authenticated-user-*`, `x-goog-iap-jwt-assertion`, `x-appengine-*`
- `x-ms-client-principal*`
- `x-amzn-oidc-*`
- `cf-access-*` (covers `cf-access-jwt-assertion`, `cf-access-authenticated-user-email`, and the service-token credentials `cf-access-client-id` and `cf-access-client-secret`, which must never reach an upstream)
- `tailscale-user-*`
- client certificates passed on by a TLS-terminating proxy: `ssl-client-*`, `x-ssl-client-*` (nginx ingress, HAProxy set-ups), `x-client-cert*` (Traefik and others), `x-arr-clientcert` (Azure App Service / IIS ARR)
- plus the route's `strip_request_headers` (exact names, or prefixes ending in `*`)

### 6.2 Request procedure (ordered)

1. **Framing.** hyper has already rejected duplicate differing `Content-Length`, obsolete line folding and invalid header bytes. A request with both `Content-Length` and `Transfer-Encoding: chunked` is **neutralised**, not rejected: hyper ignores `Content-Length`, reads the body with chunked framing, and Abalone closes the connection after the response, so no second request is ever parsed from that connection (RFC 9112 §6.1; prototype finding 1). Abalone never forwards the original `Content-Length` (step 2 removes `Transfer-Encoding`; the outbound framing is Abalone's own). Abalone also rejects (400) any `Transfer-Encoding` on HTTP/2 and any `Content-Length` that disagrees with an HTTP/2 body. Bare LF as a line terminator is accepted by hyper (RFC 9112 §2.2); the edge in front of Abalone must reject or normalise bare LF and CL+TE requests (security-requirements.md "Edge requirements"), because a front end that does not treat a bare LF as a line end can desynchronise from Abalone. A request with more than one transfer coding across its `Transfer-Encoding` lines (`chunked` twice, `identity, chunked`) is refused with 400 **(decision, RT-I2)**: RFC 9112 forbids applying `chunked` twice and an edge may read it differently. A malformed chunk after the request head has been forwarded (for example a chunk size `0x3`) cannot be answered with 400 any more: the upstream sees an aborted request and the client gets 502 (RT-I3, kept as is).
2. **Hop-by-hop.** Collect the names listed in every `Connection` header. Remove: those names, `Connection`, `Keep-Alive`, `Proxy-Connection`, `Proxy-Authorization`, `Proxy-Authenticate`, `Transfer-Encoding`, `TE` (except that `TE: trailers` is re-added when forwarding over HTTP/2), `Upgrade` (unless §6.4 applies), `HTTP2-Settings`, `Expect` (answered by Abalone, §5.3).
   A `Connection` header naming any header from §6.1, `Host`, `Cookie`, `Authorization` or a pseudo-header is treated as malicious: 400 **(decision)**. This blocks the trick of asking a proxy to drop the identity header it adds. Names are compared with `_` read as `-`.
   **Trailers, step 2a (decision, RT-02).** By default request trailers are dropped (the body ends at its last data frame) and the `Trailer` request header is removed. A route with `trailers = true` (configuration.md §2.11, for gRPC) forwards them after hygiene: a trailer is removed if its name contains `_`, if steps 2–4 or the route's `strip_request_headers` would remove it as a header, or if RFC 9110 §6.5.1 forbids it in trailers (`Host`, `Cookie`, `Authorization`, `Content-Length`, `Content-Type`, `Transfer-Encoding`, `TE`, `Trailer`, `Cache-Control`, `Expect`, `Range`, the `If-*` conditionals, `Set-Cookie`, …); the `Trailer` header then declares only the names that remain.
3. **Forwarding, scheme and rewrite headers.** If the peer is trusted (§7), read the client address and scheme first. Then remove from every request, by prefix where marked `*`: `Forwarded`, `X-Forwarded-*`, `X-Original-*` (covers `X-Original-URL`, `-URI`, `-Host`, `-Method`), `X-Envoy-*`, `CF-Connecting-*`, `CF-Visitor`, `CF-Ray`, `CF-IPCountry`, `X-Real-IP`, `True-Client-IP`, `X-Client-IP`, `X-Cluster-Client-IP`, `X-Rewrite-URL`, `X-Host`, `X-Url-Scheme`, `Front-End-Https`, `X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override`, and the configured `trusted_proxies.proto_header` whatever its name (the default `X-Forwarded-Proto` is already covered; a custom one such as `CloudFront-Forwarded-Proto` is removed too, from trusted and untrusted peers alike). Abalone forwards no client-supplied header in these families; the ones it sets are added in step 9.
4. **Identity headers.** Remove §6.1.
5. **Cookies.** Parse every `Cookie` header. Remove each cookie whose name is one of Abalone's (endpoints.md §5), including any cookie whose name, compared case-insensitively after trimming whitespace, starts with `__host-abalone` or `abalone`, and any nameless cookie whose value, case-insensitively, starts with `__host-` or `__secure-`. If cookies remain, forward them in one `Cookie` header joined with `; ` (HTTP/2 to HTTP/1.1 requires a single header). If none remain, no `Cookie` header. **Duplicates:** if the request carries more than one cookie with the same Abalone cookie name (cookie tossing from a sibling host, older-browser prefix bypasses), Abalone treats the request as having none of that cookie, and on a response it generates it clears that cookie **(decision)**: neither first-wins nor last-wins is safe.
6. **Authorization.** Kept unless the route sets `forward_authorization = false`, in which case removed. Abalone never adds one.
7. **Tracing.** Remove `traceparent`, `tracestate`, `baggage`; set Abalone's own `traceparent` for the request's span (ADR 0013).
8. **Request ID.** Remove any `X-Request-Id`; set `X-Request-Id` to Abalone's request ID (32 lowercase hex characters, from 128 random bits).
9. **Set forwarding headers.** `X-Forwarded-For: <client address>` (a single address, replacing, not appending **(decision)**), `X-Forwarded-Proto: https`, `X-Forwarded-Host: <canonical host>`.
10. **Host.** `preserve_host = true`: `Host` (or `:authority` to an HTTP/2 upstream) is the canonical host. Otherwise the upstream's host and port.
11. **JWT.** `browser` routes only: `Abalone-Assertion: <token>`.
12. **Target.** The forwarded target of §1.5.

### 6.3 Response procedure

1. Remove hop-by-hop headers as in §6.2 step 2 (except during an accepted upgrade, §6.4).
2. Remove any response header whose name starts with `abalone-`.
2a. **Via.** Unless `proxy.response_via = false`, append a [Via](https://www.rfc-editor.org/rfc/rfc9110.html#section-7.6.3) entry to proxied responses, including upstream errors and accepted WebSocket upgrades. Preserve surviving upstream entries in order. The entry uses the protocol Abalone received from the upstream (`1.0 Abalone`, `1.1 Abalone` or `2 Abalone`) and omits the product version. Locally generated responses and trailers get no addition.
3. Remove any `Set-Cookie` whose cookie name, parsed per RFC 6265 and trimmed, is one of Abalone's (§6.2 step 5 rule), and any nameless `Set-Cookie` (no `=` before the first `;`, or an empty name) whose value starts, case-insensitively, with `__host-` or `__secure-`. Remove `Clear-Site-Data`: its `"cookies"` (or `"*"`) directive makes the browser delete every cookie of the registrable domain, Abalone's included **(decision, RT-10)**. A route with `allow_clear_site_data = true` keeps the header without its `"cookies"`, `"storage"` and `"*"` directives (and drops it if nothing remains); Abalone sends its own on logout. An upstream can never set or clear Abalone's cookies through headers **(decision)**. Script served by an upstream on the same origin can still overwrite them through cookie-jar overflow; that limit is recorded under threat T14.
3a. **Route response headers.** For each field in the selected route's `response_headers` (configuration.md §2.11), replace all upstream occurrences regardless of case with one configured value, adding it if absent. No other route contributes fields. Apply this to the proxied response head, including redirects, upstream errors and streams, without buffering the body. Gateway-generated responses (including login and error pages) and trailers never receive these overrides.

4. **Caching**, on `browser` routes, and on `upstream-auth` routes for requests that carried `Authorization` **(decision)**:
   - Remove `CDN-Cache-Control`, `Cloudflare-CDN-Cache-Control`, `Surrogate-Control` and `Surrogate-Key`: CDNs honour them before `Cache-Control` (RFC 9213).
   - Rewrite `Cache-Control`: remove the directives `public`, `s-maxage` and the qualified form `private="…"`; if no `Cache-Control` remains, or it contains neither an unqualified `private` nor an unqualified `no-store`, or its only protection is `no-store` next to `must-understand`, add `private` in front; if the upstream sent no `Cache-Control` at all, send `Cache-Control: private, no-store`. Only the unqualified forms keep a shared cache from storing the response: `private="set-cookie"` lets it store everything except that field (RFC 9111 §5.2.2.7, RT-03), and a cache that understands the status code ignores `no-store` when `must-understand` is present (§5.2.2.3). A value whose quoted strings do not close becomes `private, no-store`.
   - This rewrite also applies to configured `Cache-Control`. A route may set `cache_control = "upstream"` to skip step 4 while retaining explicit replacements from step 3a. `config validate` lists such routes with the `public` and `upstream-auth` ones.
   - Abalone itself caches nothing. Operators must not configure CDN rules that override the edge TTL on hosts with `browser` routes (deployment guide).

5. **Trailers (decision, RT-02, RT-I4).** Response trailers are dropped and the `Trailer` response header removed, unless the route sets `trailers = true`; then hop-by-hop fields, `abalone-*`, and the trailer-forbidden fields of §6.2 step 2a (which include `Set-Cookie` and `Clear-Site-Data`) are removed from them, and `Trailer` declares only what remains. gRPC needs `grpc-status` and `grpc-message` here.

Both directions also exclude the browser policy fields supported by `response_headers`, CDN cache controls, `Origin`, Fetch Metadata, `Service-Worker` and CORS preflight request fields from trailers and their declarations.

### 6.4 Upgrades

Accepted only if: the route sets `allow_upgrade`, the method is `GET`, the request is HTTP/1.1, `Connection` contains `upgrade`, `Upgrade` is exactly `websocket` (case-insensitive), `Sec-WebSocket-Key` is present and decodes to 16 bytes, and, on `browser` routes, the origin check of §5.4 passes. Then `Connection: upgrade` and `Upgrade: websocket` are forwarded, together with `Sec-WebSocket-*` headers. Any other `Upgrade` value, or an upgrade on a route without `allow_upgrade`: the `Upgrade` header is removed and the request is forwarded as ordinary HTTP. A `101` from the upstream on a request that was not accepted as an upgrade: 502. On HTTP/1.1, any response other than `101` to a request whose `Upgrade` names `websocket` (refused by the gate, not accepted as an upgrade, or answered without switching by the upstream) carries `Connection: close` and the connection is closed, so bytes a client or edge sends in expectation of a tunnel are never read as a request.

An accepted upgrade uses a **dedicated upstream connection**, never taken from or returned to the pool. The client connection keeps its `limits.max_connections` slot until the tunnel closes, and graceful shutdown waits for it like any other connection (RT-05). Abalone switches to byte forwarding only if the upstream's response is `101` with `Upgrade: websocket` and `Sec-WebSocket-Accept` equal to `base64(SHA-1(Sec-WebSocket-Key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))`; any other `101` gets 502 and both connections are closed **(decision)**. Otherwise a non-WebSocket handler answering 101 would leave a raw HTTP/1.1 connection on which the client's further requests bypass routing and header hygiene. Concurrent upgraded connections are limited per route and per session (`max_concurrent_upgrades`, configuration.md §2.11). The session re-check interval is the route's `recheck_interval`.

A tunnel ends when either side closes, after `limits.idle_timeout` without bytes in either direction, at `stream_max_duration`, when a session re-check fails, or when the shutdown grace period ends. Abalone then closes both connections at the TCP level. It forwards bytes without parsing WebSocket frames, so it cannot send a close frame (it may be in the middle of forwarding one of the upstream's frames): the client sees close code 1006 (abnormal closure) and must reconnect, which runs the handshake, and with it the gate, again **(decision)**. A close frame (`1001` going away, `1008` policy violation) would need a frame parser on the upstream-to-client direction; it is not planned for v1.

## 7. Trusted proxies, client address and scheme

Use `trusted_proxies.peer_cidrs` to authorize direct TCP peers. If omitted, use `trusted_proxies.cidrs` as before. An explicit empty list disables trust. Only `cidrs` and `skip_cidrs` exclude addresses from the chain. When clients and proxies share a subnet, restrict direct ingress to the proxy and ensure it overwrites the chain or appends the observed client address. Keep client ranges out of both exclusion lists so that a client-supplied prefix cannot win the walk. See [the Traefik example](../deployment.md#67-traefik-on-a-shared-pod-subnet).

- **Untrusted peer**. Use the TCP peer address and remove all forwarding headers unread.
- **Trusted peer**, by `client_ip_header`:
  - `cf-connecting-ip`: exactly one header containing one valid IP address; else 400.
  - `x-forwarded-for`: concatenate all `X-Forwarded-For` headers in order; split on `,`; trim spaces; every element must be a valid IP address, else 400. Walk from the right, skipping addresses inside `trusted_proxies.cidrs` or `trusted_proxies.skip_cidrs` (intermediate proxies whose addresses appear in the header but which are not TCP peers, such as the Google Cloud load balancer's forwarding-rule address); the first address in neither is the client address. If every element is skipped, the request gets 400 **(decision)**: the leftmost element is never used, because it is whatever the original sender wrote.
  - `forwarded`: RFC 7239 parsing of `for=`; same right-to-left rule; obfuscated identifiers or `unknown`: 400.
- `proto_header` from a trusted peer: exactly one value; `https` passes; `http` while `external_scheme = "https"` is 400 (a load balancer forwarded plain HTTP); absent or anything else is 400 **(decision)**.
- IPv4-mapped IPv6 addresses are normalised to IPv4 before comparison.
- **Use of the client address.** It is never an input to authorization in v1 **(decision, P13)**. It is used for audit fields, logs, the login-start rate limit and `client_ip` request limits only. With a Cloudflare tunnel the trusted peers are the cloudflared pods, so any compromised pod can claim any address; the limits are designed so that such a claim cannot lock other users out for long (configuration.md §2.12 and §2.18).

## 8. Test vectors

Host `app.example.com` has routes `/` (browser), `/static` (public), `=/health` (public), `/api` (browser), `/api/v2/webhook` (upstream-auth). `external_port = 443`.

| # | Request | Expected |
|---|---|---|
| 1 | `GET /` | route `/` |
| 2 | `GET /static/app.js` | route `/static` |
| 3 | `GET /staticx` | route `/` (segment boundary) |
| 4 | `GET /static` | route `/static` |
| 5 | `GET /health` | route `=/health` |
| 6 | `GET /health/` | 400 (route `/`, but normal form `/health` selects `=/health`, §3.1) |
| 7 | `POST /api/v2/webhook` | route `/api/v2/webhook` |
| 8 | `POST /api/v2/webhook/../../admin` | 400 (dot segment) |
| 9 | `GET /static/%2e%2e/api` | 400 (encoded dot) |
| 10 | `GET /static%2F..%2Fapi` | 400 (encoded slash) |
| 11 | `GET /%61pi/x` | canonical `/api/x`, route `/api` |
| 12 | `GET /api/%7euser` | canonical `/api/~user` |
| 13 | `GET /api/a%2fb` | 400 |
| 14 | `GET /api/a%252e%252e/` | 400 (double encoding) |
| 15 | `GET /api/a%zz` | 400 (malformed escape) |
| 16 | `GET //api/x` | 400 (empty segment) |
| 17 | `GET /api/x/` | route `/api`, forwarded as `/api/x/` |
| 18 | `GET /api;jsessionid=1/x` | 400 (matching form `/api/x` selects `/api`, which does not set `allow_semicolon`) |
| 19 | `GET /api\x` | 400 |
| 20 | `GET /API/x` | 400 (route `/`, but normal form `/api/x` selects `/api`, §3.1) |
| 21 | `GET /.abalone/callback?...` | Abalone endpoint, no upstream |
| 22 | `GET /%2Eabalone/callback` | 400 |
| 23 | `GET /.abalonex` | route `/` (segment boundary) |
| 24 | `GET /.abalone/unknown` | 404 from Abalone |
| 25 | `Host: APP.Example.COM` | canonical `app.example.com` |
| 26 | `Host: app.example.com.` | 400 |
| 27 | `Host: app.example.com:443` | route matching proceeds |
| 28 | `Host: app.example.com:8443` | 404 |
| 29 | `Host: 10.0.0.5` | 404 |
| 30 | Two `Host` headers | 400 |
| 31 | `Host: user@app.example.com` | 400 |
| 32 | HTTP/2 `:authority: app.example.com`, `Host: evil.example.com` | 400 |
| 33 | HTTP/1.1 `GET http://evil.example.com/ HTTP/1.1`, `Host: app.example.com` | 400 |
| 34 | `GET /api/x` with `Abalone-Assertion: forged` and a valid session | forged header removed, Abalone's added |
| 35 | `GET /static/x` with `ABALONE-ASSERTION: forged` | removed, nothing added (public) |
| 36 | `GET /api/x` with `X-Forwarded-User: admin` | removed |
| 37 | `Connection: close, Abalone-Assertion` | 400 |
| 38 | `Connection: x-custom` + `X-Custom: 1` | `X-Custom` removed |
| 39 | Untrusted peer, `X-Forwarded-For: 1.2.3.4` | client = peer address; header replaced |
| 40 | Trusted peer, `X-Forwarded-For: 1.2.3.4, 10.42.0.9`, `cidrs = [10.42.0.0/16]` | client = 1.2.3.4 |
| 41 | Trusted peer, `X-Forwarded-For: garbage` | 400 |
| 42 | `Cookie: __Host-abalone-session=x; theme=dark` | upstream receives `Cookie: theme=dark` |
| 43 | `Cookie: __HOST-ABALONE-session=x` | removed |
| 44 | Upstream `Set-Cookie: __Host-abalone-session=evil` | removed from response |
| 45 | `GET /api/x`, no session, `Sec-Fetch-Mode: navigate`, `Sec-Fetch-Dest: document` | 302 to sign-in hop |
| 46 | `GET /api/x`, no session, `Sec-Fetch-Mode: cors` | 401 |
| 47 | `GET /api/x`, no session, `Sec-Fetch-Mode: navigate`, `Sec-Fetch-Dest: iframe` | 401 |
| 48 | `GET /api/x`, no session, no Fetch Metadata, `Accept: text/html` | 302 |
| 49 | `POST /api/x`, no session, form submission (`Sec-Fetch-Mode: navigate`) | 401 |
| 50 | `CONNECT app.example.com:443` | 400 |
| 51 | `OPTIONS *` | 400 |
| 52 | `PROPFIND /` | 405 |
| 53 | `Upgrade: websocket` on a route without `allow_upgrade` | `Upgrade` removed, plain request |
| 54 | `Upgrade: h2c` | `Upgrade` removed |
| 55 | `POST /api/x` with `Content-Length: 5` and `Transfer-Encoding: chunked` (HTTP/1.1) | Neutralised: one request handled with chunked framing, no `Content-Length` forwarded, connection closed after the response, no second request parsed (a 400 is also acceptable) |
| 56 | `GET /api/é` (raw UTF-8) | 400 |
| 57 | `GET /api/%C3%A9` | canonical `/api/%C3%A9` |
| 58 | `GET /api?x=%2F..%2F` | route `/api`, query forwarded unchanged |
| 59 | `X-HTTP-Method-Override: DELETE` | removed |
| 60 | Host with no routes | 404, same response as an unknown path |

Vectors added at gate 1 (resolution of `docs/reviews/gate1-http-ops.md`). Unless stated, host `app.example.com` as above, plus: route `=/admin` (browser, `allow_groups = ["admins"]`), and on host `semi.example.com` routes `/` (browser, `allow_semicolon = true`) and `/admin` (browser, admins only) and `/static` (public, `allow_semicolon = true`). No upstream is strict.

| # | Request | Expected |
|---|---|---|
| 61 | `GET /ADMIN` | 400 (normal form `/admin` selects `=/admin`) |
| 62 | `GET /admin/` | 400 (normal form `/admin` selects `=/admin`) |
| 63 | `GET /admin` | route `=/admin` (already normal) |
| 64 | `semi`: `GET /admin;x/panel` | 400 (matching form `/admin/panel` selects `/admin`, not `/`; `/admin` does not set `allow_semicolon`) |
| 65 | `semi`: `GET /static/..;/admin` | 400 (matching form contains `..`) |
| 66 | `GET /api/%25%32%65%25%32%65/` | 400 (canonical output contains `%252e`) |
| 67 | `GET /api/%C0%AE%C0%AE/` | 400 (overlong UTF-8) |
| 68 | `GET /api/%3B` | 400 (encoded `;`) |
| 69 | `GET /api/%E2%82%AC` | canonical `/api/%E2%82%AC` (valid UTF-8 kept encoded) |
| 70 | `Host: app.example.com:` | 400 (empty port) |
| 71 | `Host: app.example.com:0443` | 400 (leading zero) |
| 72 | `Host: app.example.com:70000` | 400 |
| 73 | HTTP/2 `:authority: APP.example.com`, `Host: app.example.com:443` | accepted (equal after normalisation) |
| 74 | HTTP/2 with `Host` and no `:authority` | 400 |
| 75 | `GET / HTTP/1.0` | 505 |
| 76 | `POST /api/x` with a session, `Origin: https://evil.example.com` | 403 `origin_refused` |
| 77 | `POST /api/x` with a session, no `Origin`, `Sec-Fetch-Site: same-site` | 403 `origin_refused` |
| 78 | `POST /api/x` with a session, no `Origin`, no Fetch Metadata | forwarded with JWT (non-browser client) |
| 79 | WebSocket upgrade on a `browser` route with `allow_upgrade`, `Origin: https://other.example.com` | 403 `origin_refused` |
| 80 | Accepted WebSocket upgrade, upstream answers `101` without a correct `Sec-WebSocket-Accept` | 502, both connections closed |
| 81 | `OPTIONS /api/x` with `Access-Control-Request-Method: POST`, no session | forwarded without JWT |
| 82 | `GET /sw.js` with `Service-Worker: script` on a `browser` route without `allow_service_worker` | 403 |
| 83 | Upstream response on a `browser` route: `Cache-Control: public, max-age=3600` | forwarded as `Cache-Control: private, max-age=3600` |
| 84 | Upstream response on a `browser` route: `CDN-Cache-Control: max-age=600` and `Cloudflare-CDN-Cache-Control: max-age=600` | both removed; `Cache-Control: private, no-store` added |
| 85 | `X-Forwarded-Ssl: off`, `X-Original-URI: /admin`, `X-Envoy-Original-Path: /admin`, `Cf-Access-Client-Secret: s` | all removed |
| 86 | `X-WEBAUTH-USER: admin`, `Tailscale-User-Login: a@b` | removed |
| 87 | `Cookie: __Host-abalone-session=a; __Host-abalone-session=b` | treated as no session (navigation: 302 to sign-in hop); response clears the cookie |
| 88 | Upstream `Set-Cookie: =__Host-abalone-session=x` (nameless) | removed |
| 89 | Trusted peer, `X-Forwarded-For: 10.42.0.7`, `cidrs = [10.42.0.0/16]` | 400 (every element skipped) |
| 90 | Trusted peer, `X-Forwarded-For: 203.0.113.9, 34.120.0.1`, `skip_cidrs = [34.120.0.1/32]` | client = 203.0.113.9 |
| 91 | Trusted peer, no `X-Forwarded-Proto` | 400 |
| 92 | `GET /.abalone/signin` on a host with only `public` routes | 404 |

Vectors added after the wave B transport red team (`docs/reviews/waveb-transport.md`). Same hosts; `cafe` is a route `/caf%C3%A9` on a strict upstream next to the lax `/`.

| # | Request | Expected |
|---|---|---|
| 93 | `GET /static/x` with `X_Forwarded_User: admin`, `Abalone_Assertion: x`, `X_Forwarded_For: 6.6.6.6` | all dropped before routing; summary reason `header.dropped` |
| 94 | As 93, on an upstream with `allow_underscore_headers = true`, plus `X_Custom: 1` | only `X_Custom` forwarded |
| 95 | Chunked request with `Trailer: x-forwarded-user` and that trailer | trailer dropped, `Trailer` header removed |
| 96 | Upstream response `Cache-Control: max-age=3600, private="set-cookie"` on a `browser` route | `Cache-Control: private, max-age=3600` |
| 97 | `Remote-Groups: admins`, `X-Authentik-Username: a`, `Client-IP: 6.6.6.6`, `X-Scheme: http` | all removed |
| 98 | `GET /%40admin` with a route `/@admin` (admins) next to `/` | 400 (normal form `/@admin`) |
| 99 | `GET /adm%C4%B1n` | 400 (normal form `/admin` selects `=/admin`) |
| 100 | `GET /caf%C3%A9` | route `cafe` (already in normal form) |
| 101 | Upstream response `Clear-Site-Data: "cookies"` | removed |
| 102 | `GET /.ABALONE/signin` | 404, no upstream |
| 103 | `Transfer-Encoding: identity, chunked`, or two `Transfer-Encoding: chunked` lines | 400 |

Vectors added with the proxy follow-ups (F6, F7, extended `CONNECT`). Same hosts.

| # | Request | Expected |
|---|---|---|
| 104 | HTTP/1.1 `CONNECT app.example.com:443`, followed at once by `GET /api/x` on the same connection | 400 with `Connection: close`; the connection closes; the `GET` is never read |
| 105 | `POST /api/x`, `Expect: 100-continue`, `Content-Length: 5`, no session, body not sent | 401 without `100 Continue`; no upstream |
| 106 | As 105 with a session | `100 Continue`, then the body is forwarded without `Expect`; 200 |
| 107 | `Expect: 100-continue-please` | 417, no upstream |
| 108 | `Expect: 100-continue, foo` | 417, no upstream |
| 109 | Two `Expect: 100-continue` fields | 417, no upstream |
| 110 | HTTP/2 `HEADERS` with `:method CONNECT`, `:protocol websocket` | no `SETTINGS_ENABLE_CONNECT_PROTOCOL` in the server's `SETTINGS`; `RST_STREAM` `PROTOCOL_ERROR`; no upstream |
| 111 | HTTP/2 `CONNECT` with `:authority` only | 400, no upstream |

Vectors added with the path-confusion follow-ups. Same hosts, plus `strict.example.com` with routes `/` (public) and `/@staff` (browser), both on a strict upstream.

| # | Request | Expected |
|---|---|---|
| 112 | `strict`: `GET /%40staff` | 400 (strict normal form `/@staff` selects `/@staff`) |
| 113 | `strict`: `GET /@staff/x` | route `/@staff` |
| 114 | `strict`: `GET /@STAFF` | route `/` (case is significant on a strict upstream) |
| 115 | `strict`: `GET /x%40y` | route `/` (the strict normal form selects `/` again) |

Format suffixes (§3.1): host `app.example.com` as in the first table, plus a route `=/sw.js` (browser).

| # | Request | Expected |
|---|---|---|
| 116 | `GET /admin.json` | 400 (format-suffix form `/admin` selects `=/admin`) |
| 117 | `GET /health.json` | 400 (format-suffix form `/health` selects `=/health`) |
| 118 | `GET /api/v2/webhook.json` | 400 (route `/api`; format-suffix form selects `/api/v2/webhook`) |
| 119 | `GET /favicon.ico` | route `/` (`/favicon` selects `/` again) |
| 120 | `GET /static/app.js` | route `/static` (`/static/app` selects `/static` again) |
| 121 | `GET /sw.js` | route `=/sw.js` (the suffix is part of the route's own path) |
| 122 | `strict`: `GET /@staff.json` | route `/` (both routes strict: the suffix is not compared) |
