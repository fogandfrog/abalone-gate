# Wave B red team: transport, routing and header hygiene

Scope: `crates/abalone-core` (canon, route, policy, validate) and `crates/abalone-proxy`, at integration commit 1de9f92 (branch `wave-b/rt-transport`), read against `routing.md`, `configuration.md`, ADRs 0002 and 0004, the threat model, the security requirements and the transport spike findings. OIDC and sessions are reviewed separately.

Every finding has a test. Tests that demonstrate an open bug are marked `#[ignore = "red-team: RT-NN"]` so the suite stays green; each one fails when run:

```
cargo test -p abalone-proxy --test proxy redteam -- --ignored
cargo test -p abalone-core rt0 -- --ignored
```

Proxy tests are in `crates/abalone-proxy/tests/proxy/redteam.rs`, core tests at the end of `crates/abalone-core/src/policy/tests.rs`. Tests named `held_*` pass and pin behaviour that withstood the attacks listed at the end. No production code was changed.

## Summary

| ID | Severity | Title | Status |
|---|---|---|---|
| RT-01 | high | Underscore spellings of stripped headers reach the upstream | fixed, changed contract |
| RT-02 | medium | Request trailers bypass header hygiene | fixed, changed contract |
| RT-03 | medium | Qualified `private="…"` counts as private: authenticated responses stay shared-cacheable | fixed, changed contract |
| RT-04 | medium | Built-in deny-lists miss common forward-auth and client-address headers (contract gap) | fixed, changed contract |
| RT-05 | low | Upgraded connections leave the `max_connections` semaphore | fixed |
| RT-06 | low | Route stability ignores percent-encoded reserved bytes (`%40` vs `@`) | fixed, changed contract |
| RT-07 | low | Route stability folds ASCII case only (`ı`, `ſ`, Kelvin sign) | fixed, changed contract |
| RT-08 | low | Upstream-normal form lowercases escape hex digits: routes with an escape are unreachable | fixed, changed contract |
| RT-10 | low | Upstream `Clear-Site-Data: "cookies"` clears Abalone's cookies site-wide | fixed, changed contract |
| RT-I1–I6 | info | See "Informational" | I1 documented; I2 fixed (400); I3 documented, kept; I4 fixed with RT-02; I5 fixed (404); I6 kept |

## Resolution (branch `wave-b/fix-transport`)

Every `#[ignore = "red-team: RT-NN"]` was removed: the tests now pass and pin the fixes. Contract changes are in `docs/contracts/routing.md`, `docs/contracts/configuration.md` and `docs/threat-model.md`, in the same commit as the code.

- **RT-01, fixed (changed contract).** Every request header whose name contains `_` is dropped before canonicalisation and routing, so neither the gate nor the policy sees it; the request summary carries the reason `header.dropped` (`observe::Reason::HeaderDropped`). Upstream opt-in `allow_underscore_headers = true` gives such names back after hygiene, except those that, with `_` read as `-`, match the built-in lists, the route's `strip_request_headers`, hop-by-hop or `Connection`-nominated names, the headers Abalone replaces or the trailer-forbidden fields. `connection_is_malicious` compares with `_` read as `-`. routing.md §6.1 (separator rule), processing order step 1; configuration.md §2.10; threat model T12. Tests: `rt01_…`, `underscore_headers_dropped_and_opt_in`, `hygiene::tests::underscore_names`.
- **RT-02, fixed (changed contract).** Request and response trailers are dropped and the `Trailer` headers removed by default. Route opt-in `trailers = true` (gRPC) filters trailers in both directions: request trailers with the request header rules (built-in, route, hop-by-hop, `_` names), response trailers with the response rules (hop-by-hop, `abalone-*`), both with the RFC 9110 §6.5.1 trailer-forbidden fields (`Host`, `Cookie`, `Authorization`, framing, `Set-Cookie`, `Clear-Site-Data`, …); `Trailer` then declares only what remains. routing.md §6.2 step 2a, §6.3 step 5; configuration.md §2.11; threat model T10. Tests: `rt02_…_h1`, `rt02_…_h2`, `trailers_opt_in_filters_and_default_drops`, `hygiene::tests::trailers`.
- **RT-03, fixed (changed contract).** Only an unqualified `private`, or an unqualified `no-store` without `must-understand`, counts as protective; qualified `private="…"` is removed (the unqualified `private` added in front supersedes it). Re-checked against RFC 9111: `must-understand` lets a cache that implements the status code ignore `no-store` (§5.2.2.3), so `must-understand, no-store` now gets `private`; `no-store=…` is not the directive and gets `private`; qualified `no-cache="…"` is kept (harmless, `private` is added); directive names are matched case-insensitively, quoted commas and unbalanced quotes were already handled. The `header_hygiene` fuzz target asserts the stricter property and ran clean for 100 s (about 756 000 runs, nightly); `route_match` ran 60 s (2.3 M runs). routing.md §6.3 step 4; threat model T16. Tests: `rt03_…`, `hygiene::tests::cache_rewrite_qualified_and_odd_forms`.
- **RT-04, fixed (changed contract).** Added to §6.1: `remote-*` (replaces `remote-user`), the Keycloak Gatekeeper identity names `x-auth-user`, `-userid`, `-username`, `-subject`, `-email`, `-name`, `-roles`, `-groups`, `-audience`, `-expiresin`, `x-authentik-*`, `x-vouch-*`, and client-certificate headers `ssl-client-*`, `x-ssl-client-*`, `x-client-cert*`, `x-arr-clientcert`. Added to §6.2 step 3: `x-forwarded`, `forwarded-for`, `client-ip`, `x-proxyuser-ip`, `fastly-client-ip`, `fly-client-ip`, `cloudfront-viewer-address`, `x-azure-clientip`, `x-azure-socketip`, `x-scheme`, `x-arr-ssl`. Already covered by existing prefixes: `X-Real-IP`, `True-Client-IP`, `X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-Prefix`, `X-Original-Forwarded-For`, `X-Remote-User`/`-Group`, `X-Auth-Request-*`, `X-Pomerium-*`, `X-Goog-Authenticated-User-*`, `Cf-Access-*`, `X-Amzn-Oidc-*`, `X-Ms-Client-Principal*`. **Deviation:** not the `x-auth-*` prefix, because `X-Auth-Token` is the client's own credential in OpenStack-style APIs and an `upstream-auth` route must be able to receive it (there is no way to un-strip a built-in name); the Gatekeeper identity names are listed exactly and the contract tells operators who trusted Gatekeeper's `X-Auth-Token` to add it to `strip_request_headers`. Tests: `rt04_…`, `extended_builtin_lists`.
- **RT-05, fixed.** The handler no longer spawns the tunnel: it hands it to the connection (`ConnState::set_tunnel`), and the connection task runs it after hyper hands the socket over. The `max_connections` permit and the listener's `JoinSet` entry therefore last until the tunnel closes. After `shutdown_grace`, the listener now waits up to 1 s for tasks to finish on `Phase::Closing` (tunnels close themselves and report `shutdown`) before aborting the rest. configuration.md §2.12 and routing.md §6.4 say so; threat model T55 now names its test. Test: `rt05_…` (also checks that the slot is released when the tunnel closes).
- **RT-06, RT-07, fixed (changed contract).** The upstream-normal form now also decodes kept escapes of `! $ & ' ( ) * + , = : @` and folds escaped `İ`, `ı`, `ſ` and the Kelvin sign (the only code points whose simple case mapping is ASCII) to their ASCII letter. Rule stated in routing.md §3.1: a request is refused (400) if decoding, case folding or trailing-slash removal, as a lax upstream applies them, would select a different route. Rule 24 now requires lax route paths to be fixed points of the normal form (so `/a%40b` and `/%C5%BFx` are refused; write `/a@b`). Tests: `rt06_…`, `rt07_…`, `route_stability_covers_decoding_and_folding`, `canon::tests::normal_form`, proptest `normal_form_is_idempotent`.
- **RT-08, fixed (changed contract).** The normal form keeps escape hex digits uppercase and lowercases only outside escapes, so `/caf%C3%A9` is its own normal form and reachable; rule 24 accepts it on a lax upstream. configuration.md §4 rule 24. Tests: `rt08_…`, `rule_24_accepts_escapes_in_normal_form`.
- **RT-10, fixed (changed contract).** `Clear-Site-Data` from an upstream is removed on every route. Route opt-in `allow_clear_site_data = true` keeps it without `"cookies"`, `"storage"` and `"*"` (dropped entirely if nothing remains). routing.md §6.3 step 3; configuration.md §2.11; threat model T14. Tests: `rt10_…`, `clear_site_data_opt_in`, `hygiene::tests::clear_site_data`.
- **RT-I1, documented.** configuration.md §2.12: `header_read_timeout` applies to HTTP/1.1 only.
- **RT-I2, fixed.** More than one transfer coding across the `Transfer-Encoding` lines (`identity, chunked`, `chunked` twice, `chunked, chunked`) is refused with 400 (`hygiene::transfer_coding_count`). `held_framing_variants` now pins these as refused. routing.md §6.2 step 1.
- **RT-I3, documented, kept.** routing.md §6.2 step 1 says a malformed chunk after the head has been forwarded gives 502.
- **RT-I4, fixed with RT-02.** Response trailers are dropped by default and filtered on `trailers = true` routes.
- **RT-I5, fixed.** A path whose upstream-normal form is reserved but which is not itself reserved (`/.ABALONE/signin`) is 404 before route matching and never reaches an upstream; rule 4 refuses route paths in that range. routing.md §4. Tests: `reserved_prefix_case_variants_are_404` (core and proxy).
- **RT-I6, kept.** The `upstream-auth` cache rewrite stays keyed on `Authorization`, as the contract says.

Nothing is deferred.

(RT-09 was withdrawn: see RT-I1.)

## Findings

### RT-01. Underscore spellings of stripped headers reach the upstream (high)

**Where:** `crates/abalone-proxy/src/hygiene.rs:28-35` (`NameRule::matches` compares the exact lowercase name), applied at `crates/abalone-proxy/src/handler.rs:284-285`.

**Problem.** The identity and forwarding deny-lists (§6.1, §6.2 step 3) match the header name byte for byte after lowercasing. `_` is a valid token character, hyper accepts it, and `Abalone_Assertion`, `X_Forwarded_User`, `X_Forwarded_For`, `Remote_User`, `X_WEBAUTH_USER`, `Cf_Access_Authenticated_User_Email` and mixed forms such as `X-Forwarded_Email` are all forwarded. Every gateway interface that maps header names to variables (CGI, WSGI, Rack, PHP-FPM, and servers built on them: wsgiref, uWSGI, waitress, Puma before 6.4.3, Unicorn, Thin) turns both `X-Forwarded-User` and `X_Forwarded_User` into `HTTP_X_FORWARDED_USER`. On those upstreams the client sets exactly the header Abalone promises to remove, and on headers Abalone sets itself (`X-Forwarded-For`, `-Proto`, `-Host`) the two values collide, with server-specific precedence. This is the class of Puma CVE-2024-45614 and the reason Envoy has `headers_with_underscores_action` and nginx drops such headers by default (`underscores_in_headers off`).

Impact: on a `public` or `upstream-auth` route (no assertion added), `Remote_User: admin` or `X_Forwarded_User: admin` reaches applications that trusted a previous auth proxy; on every route, the client can contest `X-Forwarded-For`/`-Host`/`-Proto` that the application uses for audit, URL generation or IP allowlists. The signed assertion itself is not forgeable this way, but a replayed assertion can be placed under `Abalone_Assertion` on routes where Abalone adds none.

**Reproduce:** `rt01_underscore_spellings_of_denied_headers_are_stripped` (sends the headers on `/static/x` and on `/api/x` with a session; all seven arrive upstream).

**Suggested fix.** Refuse (400) or drop every request header whose name contains `_` (Envoy's `REJECT_REQUEST`/`DROP_HEADER`, nginx's default); dropping is the compatible choice. At minimum, match the deny-lists and `strip_request_headers` on the name with `_` mapped to `-`, and do the same in `connection_is_malicious`.

**Contract:** routing.md §6.1 ("removed … case-insensitively, all occurrences") should name the separator rule; threat model T5, T12.

### RT-02. Request trailers bypass header hygiene (medium)

**Where:** `crates/abalone-proxy/src/body.rs:95-109` (`RequestBody` forwards trailer frames unchanged); the `Trailer` request header is not removed (`hygiene.rs:84-107`).

**Problem.** Header hygiene runs on the request head only. A client declares `Trailer: x-forwarded-user, abalone-assertion, x-forwarded-for` and sends those fields after the last chunk (HTTP/1.1) or in a final HEADERS frame (HTTP/2). The `Trailer` header survives hygiene, the upstream hop is chunked whenever the client did not send a length, and hyper's client re-emits every declared trailer. To an HTTP/2 upstream the trailers go through without any declaration. Upstreams that fold trailers into the header set then see forged identity and forwarding fields, including a second `X-Forwarded-For` after Abalone's: Tomcat with `allowedTrailerHeaders`, Apache httpd with `MergeTrailers On`, and application code that reads "the last value" of a field from servlet `getTrailerFields()` or Node's `req.trailers`.

**Reproduce:** `rt02_request_trailers_do_not_carry_denied_fields_h1` (raw chunked request) and `rt02_request_trailers_do_not_carry_denied_fields_h2` (h2 client, body of unknown length). The upstream reports `x-forwarded-user: admin`, `abalone-assertion: forged`, `x-forwarded-for: 6.6.6.6` as trailers.

**Suggested fix.** Drop request trailers (Abalone forwards no gRPC and has an HTTP/1.1 upstream hop by default; spike: "Trailers and gRPC … out of scope for v1"), and remove the `Trailer` request header. If trailers must survive for HTTP/2 upstreams, apply `remove_matching` with the built-in and route rules to the trailer map, and refuse trailer names that are pseudo-headers, `host`, `cookie`, `authorization` or framing fields. Consider the same for response trailers (RT-I4).

**Contract:** routing.md §6.2 (procedure covers headers only); threat model T10, T12.

### RT-03. Qualified `private="…"` counts as private (medium)

**Where:** `crates/abalone-proxy/src/hygiene.rs:389-400` (`protective` compares only the directive name).

**Problem.** `Cache-Control: max-age=3600, private="set-cookie"` uses the qualified form of `private`: shared caches may store the response and must only omit the named field (RFC 9111 §5.2.2.7). The rewrite treats any directive named `private` as protective and adds nothing, so an authenticated `browser` response leaves Abalone shared-cacheable for an hour. Whether a given CDN honours the qualified form as unqualified is CDN-specific; the contract's guarantee should not depend on it.

**Reproduce:** `rt03_qualified_private_does_not_count_as_private` (both quoted and token forms are forwarded unchanged).

**Suggested fix.** Count only an unqualified `private` (no `=`) or `no-store` as protective; drop qualified `private=…` (and `no-cache=…`, which is harmless but misleading) or keep them and prepend an unqualified `private`. Add vector: upstream `Cache-Control: max-age=3600, private="set-cookie"` → `private, max-age=3600, …`.

**Contract:** routing.md §6.3 step 4 ("contains neither `private` nor `no-store`" should say unqualified); threat model T16.

### RT-04. Built-in deny-lists miss common forward-auth and client-address headers (medium, contract gap)

**Where:** `crates/abalone-proxy/src/hygiene.rs:39-81`, which implements routing.md §6.1 and §6.2 step 3 faithfully.

**Problem.** The lists cover Pomerium, oauth2-proxy, Grafana, Google, Azure, AWS, Cloudflare and Tailscale, but not:

- Authelia (and Caddy/Traefik forward-auth set-ups using it): `Remote-Groups`, `Remote-Email`, `Remote-Name` (only `Remote-User` is listed);
- Keycloak Gatekeeper / Louketo: `X-Auth-Username`, `X-Auth-Email`, `X-Auth-Roles`, `X-Auth-Groups`, `X-Auth-Userid`, `X-Auth-Token`;
- authentik: `X-authentik-username`, `-groups`, `-email`, `-uid`, …;
- Vouch: `X-Vouch-User`, `X-Vouch-IdP-*`;
- client-address and scheme headers read by common "real IP" helpers and frameworks: `Client-IP` (PHP's `HTTP_CLIENT_IP`), bare `X-Forwarded` and `Forwarded-For`, `X-Scheme` (Tornado `xheaders`), `X-ProxyUser-IP`, `Fastly-Client-IP`.

An application migrated from one of those proxies to Abalone keeps trusting the headers, and a client sets them. `strip_request_headers` can cover them per route, but the built-in list is the safety net the contract promises.

**Reproduce:** `rt04_common_auth_proxy_headers_are_stripped` (all thirteen planted headers arrive upstream).

**Suggested fix.** Extend §6.1 with `remote-*` (or the four Authelia names), `x-auth-*`, `x-authentik-*`, `x-vouch-*`, and §6.2 step 3 with `client-ip`, `x-forwarded`, `forwarded-for`, `x-scheme`, `x-proxyuser-ip`, `fastly-client-ip`. Check `x-auth-*` against `x-auth-request-*` (already covered) and against legitimate application headers before adopting the prefix.

**Contract:** routing.md §6.1, §6.2 step 3; threat model T5, T12.

### RT-05. Upgraded connections leave the `max_connections` semaphore (low)

**Where:** `crates/abalone-proxy/src/server.rs:187-190` and `:265` (the permit is dropped when `serve_connection` returns), `crates/abalone-proxy/src/handler.rs:431` (the tunnel runs in a detached `tokio::spawn`).

**Problem.** When hyper hands an upgraded socket over, the connection future completes, `serve_connection` returns and the permit is released, while the tunnel keeps both sockets open in a task the listener's `JoinSet` does not track. `limits.max_connections` ("per replica; beyond it new connections wait in the accept queue") therefore does not bound sockets: each route adds up to `max_concurrent_upgrades` client sockets plus as many upstream sockets on top of it. Shutdown still closes tunnels through `Phase::Closing`, so the impact is a weaker resource ceiling, bounded by the per-route caps.

**Reproduce:** `rt05_upgraded_connections_count_against_max_connections` (with `max_connections = 1`, a WebSocket is open and a second client is served at once).

**Suggested fix.** Move the permit into the tunnel task (pass an `OwnedSemaphorePermit` through the connection state into the spawned task), and track tunnel tasks in the listener's `JoinSet` or a dedicated one so drain accounting sees them. Alternatively document that upgrades count separately and make the total explicit.

**Contract:** configuration.md §2.12 `max_connections`; threat model T8, T55 ("needs test").

### RT-06. Route stability ignores percent-encoded reserved bytes (low)

**Where:** `crates/abalone-core/src/canon.rs:358-365` (kept escapes), `:401-407` (`upstream_normal_form`), `crates/abalone-core/src/policy.rs:294-303`.

**Problem.** Canonicalisation keeps escapes of reserved bytes (`%40`, `%3A`, `%21`, `%24`, `%2B`, `%2C`, `%3D`, …) encoded, and the upstream-normal form does not decode them, but every common upstream decodes them before matching. With routes `/` (browser, any user) and `/@admin` (browser, admins), `/%40admin/x` selects `/` in Abalone and the `/@admin` handler upstream, without the admins policy. The reverse holds for a route written with an escape (`/a%40b`) and a request using the literal byte. Route paths with reserved characters are uncommon (`/@user`, `/v1/things:batchGet`, `/+/`), which keeps this low.

**Reproduce:** `rt06_encoded_reserved_bytes_do_not_escape_a_stricter_route`.

**Suggested fix.** Add to the upstream-normal form: decode every kept escape of an ASCII byte that is allowed raw in a path (`! $ & ' ( ) * + , = : @`), or refuse (400) such escapes outright, as §1.3 step 3 already does for `/`, `\`, `;` and `.`; and have `config validate` reject route paths containing escapes of those bytes.

**Contract:** routing.md §1.3 step 3, §3.1.

### RT-07. Route stability folds ASCII case only (low)

**Where:** `crates/abalone-core/src/canon.rs:401-407`.

**Problem.** Case-insensitive matchers built on Unicode case mapping fold more than ASCII: Java's `equalsIgnoreCase` (and Spring/JAX-RS matchers configured case-insensitive) maps `ı` (U+0131) to `I` and `ſ` (U+017F) to `S`; Python's `str.lower()` maps the Kelvin sign (U+212A) to `k`; .NET ordinal-ignore-case uses simple uppercase mapping. `/adm%C4%B1n` selects `/` in Abalone and can reach the `=/admin` handler on such an upstream. Node (`path-to-regexp` without the `u` flag) and the strict frameworks are not affected.

**Reproduce:** `rt07_unicode_case_folding_does_not_escape_a_stricter_route`.

**Suggested fix.** In the normal form, decode kept escapes that form valid UTF-8 and apply a fold that maps every code point whose simple case mapping lands in ASCII (`ı`, `İ`, `ſ`, `K` U+212A, `Å` U+212B, …) to that ASCII letter, or refuse paths containing those code points on hosts with more than one route on a lax upstream.

**Contract:** routing.md §3.1 (upstream-normal form).

### RT-08. Upstream-normal form lowercases escape hex digits (low)

**Where:** `crates/abalone-core/src/canon.rs:401-407`, with `push_encoded` uppercasing at `:245-252` and validation rule 24 at `crates/abalone-core/src/validate.rs:1179-1193`.

**Problem.** The canonical form uppercases escape hex digits; the normal form lowercases the whole path, hex digits included. A route whose path carries an escape (`/caf%C3%A9`, possible only on a strict upstream, since rule 24 refuses uppercase on a lax one) on a host that also has a lax `/` route is unreachable: its own canonical requests normalise to `/caf%c3%a9`, which selects `/`, so every request is refused as unstable. On lax upstreams, rules 7 and 24 together make any route path with an escape impossible to configure.

**Reproduce:** `rt08_canonical_request_to_a_route_with_an_escape_is_not_refused`.

**Suggested fix.** Lowercase only characters outside `%XX` triplets in the normal form (no upstream distinguishes `%c3` from `%C3`), and let rule 24 ignore hex digits of escapes.

**Contract:** routing.md §3.1 ("a request already in normal form is never refused"), configuration.md §4 rule 24.

### RT-10. Upstream `Clear-Site-Data: "cookies"` clears Abalone's cookies site-wide (low)

**Where:** `crates/abalone-proxy/src/hygiene.rs:282-302` (`response_hygiene` filters `Set-Cookie` only).

**Problem.** `Clear-Site-Data: "cookies"` (or `"*"`) from an upstream is forwarded. Browsers delete the cookies of the response's registrable domain: `__Host-abalone-session` on this origin, the session cookies of every sibling app origin and, when the auth origin shares the site, its central-session cookies. One upstream (attacker A3) signs every user out of every application, which §6.3 step 3 excludes ("an upstream can never set or clear Abalone's cookies through headers"). Abalone emits the header itself on logout (endpoints.md, logout), so it is not otherwise needed from upstreams on `browser` hosts.

**Reproduce:** `rt10_upstream_clear_site_data_cannot_clear_abalone_cookies`.

**Suggested fix.** On hosts with `browser` routes, remove `Clear-Site-Data` from upstream responses, or remove the `"cookies"` and `"*"` directives and keep the rest.

**Contract:** routing.md §6.3 step 3; threat model T14.

## Informational

- **RT-I1. `header_read_timeout` is not applied to HTTP/2** (`crates/abalone-proxy/src/conn.rs:137`). A client can open a header block and trickle CONTINUATION frames up to `idle_timeout` apart; h2's CONTINUATION cap ends it with `GOAWAY(ENHANCE_YOUR_CALM)` after a few frames, so the stall is bounded by a few `idle_timeout`s rather than `header_read_timeout`. An h2 connection can be held indefinitely with PINGs, but so can an HTTP/1.1 one with a cheap request every `idle_timeout`, so this adds no new exhaustion path. Withdrawn as RT-09 after testing; document that the head timeout is HTTP/1.1 only.
- **RT-I2. Duplicate `Transfer-Encoding: chunked` lines and `identity, chunked` are accepted** and decoded once (pinned in `held_framing_variants`). Abalone stays consistent (one framing, connection closed), but RFC 9112 forbids applying chunked twice; an edge that rejects or double-decodes differs. Add both to the "Edge requirements" fixtures.
- **RT-I3. A malformed chunk-size line after the head is forwarded gives 502, not 400.** The head is already upstream when the body fails to parse (for example `0x3`); `violated` is only set for limit breaches, so the client gets 502 and the upstream sees an aborted request. Consider setting `violated` on any client-side body error so the stream is reset and the outcome is recorded as a body abort.
- **RT-I4. Response trailers are forwarded without hygiene** (`ResponseBody` passes trailer frames). Browsers ignore response trailers, so no Set-Cookie or `Abalone-*` effect today; filter them with the response rules for consistency if RT-02 is fixed by filtering rather than dropping.
- **RT-I5. Case variants of the reserved prefix reach the upstream.** `/.ABALONE/signin` is not reserved (case-sensitive check) and is routed normally (with policy) to the upstream. Harmless unless the upstream is a nested Abalone on a case-insensitive path layer; worth one line in routing.md §4.
- **RT-I6. Cache rewrite on `upstream-auth` depends on `Authorization` only** (`handler.rs:415-416`): an `upstream-auth` application that authenticates by its own cookie and sends `Cache-Control: public` keeps it. This is the contract's decision; note it in the deployment guide.

## Tried and held up

Each of these was attempted end to end or against the core; most are pinned by the `held_*` tests or by existing tests.

- **Framing:** CL+TE (neutralised, connection closed), `chunked, identity`, `xchunked`, `Content-Length: 3, 3`, `+3`, `CHUNKED`, tab before the value, chunk extensions, control bytes in names, obs-fold, space before colon: refused or decoded once with Abalone's own outbound framing (`held_framing_variants`, `framing.rs`). Client `Content-Length`, `Transfer-Encoding`, `Expect` never reach the upstream.
- **Request target:** absolute form with userinfo, non-HTTP scheme or a mismatching authority, authority form, `OPTIONS *`, `CONNECT` (h1 and h2): 400. Accepted absolute forms are reduced to origin form (`held_absolute_form_reduced`).
- **h2c upgrade:** `Upgrade: h2c` + `HTTP2-Settings` on HTTP/1.1 is a plain request; the next pipelined request is parsed and gated as HTTP/1.1 (`held_h2c_upgrade_is_plain_http11`). Extended CONNECT is not enabled.
- **Host:** duplicate `Host`, userinfo, trailing dot, leading-zero, empty and out-of-range ports, IPv6 and IPv4 literals, `:authority`/`Host` disagreement, `Host` without `:authority`, commas and spaces.
- **Paths:** encoded dot, slash, backslash, `;`, NUL and other controls, `%2%35%32%46`-style double encoding, overlong, surrogate and out-of-range UTF-8, truncated sequences, dot segments behind `;` parameters, `//`, `.`/`..`, encoded `/.abalone` (`held_path_tricks_refused`); fragments are dropped by the parser for decision and forwarding alike.
- **Route stability:** ASCII case, trailing slash and segment-parameter variants of exact and prefix routes.
- **Connection header:** nominations of identity headers, `Host`, `Cookie`, `Authorization`, pseudo-headers (400); nominated custom headers removed; Abalone's own headers are added after hop-by-hop removal, so no nomination can remove them.
- **Cookies:** Abalone cookies in any case, with whitespace, nameless prefixed values, split h2 `cookie` fields; upstream `Set-Cookie` for Abalone names, nameless and case variants.
- **Response side:** `Abalone-*` response headers, hop-by-hop and nominated response headers, `Connection`-nominated `Cache-Control` (removed before the cache rewrite, which then adds `private, no-store`), CDN cache headers, unbalanced quotes in `Cache-Control`.
- **Trusted proxies:** spoofed `X-Forwarded-For`, `Forwarded`, `CF-Connecting-IP` from untrusted peers (ignored and replaced), malformed lists, obfuscated and `unknown` nodes, every element skipped (400).
- **Upgrades:** WebSocket on routes without `allow_upgrade` (plain request), unrequested or unverified 101 (502, both sides closed), `Upgrade: websocket` with POST or HTTP/2, per-route and per-session limits, re-check closing the tunnel.
- **HTTP/2 resources:** rapid reset, CONTINUATION flood and trickle, oversized header lists, PING flood, `max_concurrent_streams`, `Transfer-Encoding` on h2 (existing `h2.rs`).
- **Origin checks:** duplicate `Origin` (treated as `null`), `Origin: null`, case of the origin; duplicate `Sec-Fetch-*` fields degrade to "absent", which only non-browser clients can produce and which those can produce anyway.
- **Error bodies:** no request data reflected (existing `error_bodies_carry_no_request_data`).
