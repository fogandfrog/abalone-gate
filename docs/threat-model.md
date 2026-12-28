# Threat model

Version 1, written in wave A against ADRs 0001–0015 and `docs/security-requirements.md`; updated 2026-12-11 with the gate 1 resolutions (`docs/reviews/resolution.md`): mitigations now name the contract section that implements them, and T71–T76 were added; T76 was revised after security review 2026-12-10 (F1, F2: release reproducibility and signing gate). It lists what Abalone protects, from whom, how each threat is handled, and what risk remains. Every threat has a test reference or is marked **needs test**; "SR" refers to a section of the security requirements document.

## 1. System and trust boundaries

```text
 Browser / API client
      |  TLS (hybrid PQ key exchange, classical certificate)        [B1]
 Load balancer or Cloudflare tunnel (cloudflared pod)
      |  plain HTTP/1.1 or h2c, inside the cluster                  [B2]
 Abalone public listener ---- Redis (sessions, pending state)       [B3]
      |        \------------- Identity provider (TLS, outbound)     [B4]
      |  TLS (optionally mTLS); plain HTTP only by exception (R6)    [B5]
 Upstream applications / nested Abalone
      |
 Abalone internal listener (metrics, lookup API)                    [B6]
 Kubernetes Secrets (signing keys, session key, log HMAC key)       [B7]
 Operator CLI via kubectl exec                                      [B8]
```

| Boundary | What crosses it | Trust assumption |
|---|---|---|
| B1 Client ↔ edge | Cookies, navigations, API calls | Outside Abalone. TLS terminated by the edge. |
| B2 Edge ↔ public listener | Requests plus forwarded headers | The TCP peer is trusted for forwarded headers only if it is in the configured trusted-proxy ranges. Everything else from the client is untrusted. |
| B3 Abalone ↔ Redis | Session digests and encrypted values, pending login state | Redis is not trusted with secrets: it sees only digests and ciphertext. It is trusted for availability and, imperfectly, for revocation durability. |
| B4 Abalone ↔ identity provider | Discovery, JWKS, token exchange | The provider is trusted to authenticate users. Its responses are still validated fully. |
| B5 Abalone ↔ upstream | Request plus signed JWT; responses | Upstreams are trusted for their own business logic only. A module may be malicious. Over plain HTTP (`allow_plaintext`, R6), everything that can listen on the private network between them is trusted too. |
| B6 Internal listener | Lookup API calls, metrics scrapes | Reachable from inside the cluster; every lookup call is authenticated by a JWT (optionally mTLS on the TLS 1.3 internal listener, the client certificate checked against the CA of the application the JWT names) and, outside development, answered only over TLS that the application verifies against the internal CA (T77). |
| B7 Secrets | Key material at startup | Kubernetes RBAC is the boundary. Whoever reads the Secret can sign identities. |
| B8 CLI | Session listing and revocation | Whoever can `kubectl exec` into Abalone already controls it. |

## 2. Assets

| Asset | Where | Impact if disclosed or forged |
|---|---|---|
| Session identifiers (central and per-origin) | Browser cookie; digest in Redis | Impersonation of the user on that origin (per-origin) or everywhere (central) until expiry or revocation |
| JWT signing keys | Secret, Abalone memory | Forge any identity to every application that trusts the key |
| Session-encryption key | Secret, Abalone memory | Read session contents from Redis; combined with Redis write access, forge sessions |
| Log-correlation HMAC key | Secret | Link hashed session identifiers in logs back to sessions only if identifiers are also known; low |
| Pending login state (state, nonce, PKCE verifier, return URL) | Redis or cookie (see P1) | Login CSRF, code injection, open redirect |
| Cross-origin one-time codes | URL query, store | Session on the target origin for the victim's identity |
| Issued JWTs | Request headers to upstreams, upstream logs | Impersonation at that application for up to the JWT lifetime, only for someone who can reach the application directly or call the lookup API |
| Audit log | stdout, log pipeline, OTLP | Loss of evidence; disclosure of personal data |
| Configuration | Git, ConfigMap | Changing who can reach what |

## 3. Attackers

| ID | Attacker | Capabilities | Main goals |
|---|---|---|---|
| A1 | Anonymous internet user | Sends arbitrary HTTP through the edge, controls a website the victim visits | Bypass authentication, CSRF, open redirects, denial of service |
| A2 | Authenticated low-privilege user | A valid session | Reach applications or routes their policy forbids, escalate inside applications |
| A3 | Malicious or compromised application or module | Runs code behind Abalone, receives JWTs, may serve browser content on its origin | Use received JWTs elsewhere, attack sibling origins, tamper with Abalone cookies |
| A4 | Compromised workload elsewhere in the cluster | Network access to pods and services, no Abalone secrets | Forge identities to applications, call the internal listener, spoof forwarded headers |
| A5 | Attacker with Redis access | Read and write Redis | Read or forge sessions, undo revocations, deny service |
| A6 | Network attacker inside the cluster | Observe or modify pod-to-pod traffic | Capture JWTs and application data, replay, tamper |
| A7 | Malicious or compromised identity-provider response | Controls one provider's responses, or a mix-up between providers | Log in as someone else |
| A8 | Operator mistake | Wrong configuration, wrong ingress, missing NetworkPolicy | Unintended exposure |
| A9 | Supply-chain compromise | Malicious crate, action or base image | Code execution in Abalone or CI |
| A10 | Future quantum adversary | Recorded traffic now, quantum computer later | Decrypt recorded traffic, forge classical signatures once able |

## 4. Data flows

### F1. First login with the cross-origin hop

1. Browser requests `https://app.example.com/x` on a `browser` route without a cookie. Abalone sees a top-level navigation and redirects to the auth origin's sign-in hop, carrying the target origin, the host's provider and a state value; it sets a short-lived state cookie on `app.example.com`.
2. The auth origin has no central session for that provider: it creates sealed pending login state (provider, state, nonce, PKCE verifier, hop) and redirects to the provider.
3. The provider authenticates the user and redirects to the auth origin's callback for that provider with `code` and `state` (and `iss` if RFC 9207 is supported, required when advertised).
4. Abalone checks state, the callback path's provider and `iss`, exchanges the code with the PKCE verifier over TLS, validates the ID token through `jsonwebtoken`, applies no policy yet, and creates the central session for that provider with a fresh identifier. Because the session is bound to its provider and each host has one provider, a login through one provider never satisfies another provider's routes.
5. Abalone mints a one-time hop code bound to `app.example.com`, the provider and the state value from step 1, and redirects to `https://app.example.com/.abalone/callback?code=…`.
6. Abalone on `app.example.com` checks the state cookie, redeems the code from the store, creates the per-origin session linked to the central one (same provider, inherited absolute expiry), sets its `__Host-` cookie, and redirects to the original path with `Referrer-Policy: no-referrer`.

### F2. Request on a browser route

Canonicalise host and path → match route and check route stability → read cookie → look up per-origin session and its central session in one round trip → check expiry and provider → check `Origin` for state-changing requests → apply route policy → remove identity headers and Abalone cookies → attach cached or new JWT for the route's audience → forward → filter response headers → audit.

### F3. Request on an upstream-auth route

Canonicalise → match → header hygiene and limits only → forward with the client's `Authorization` header untouched → return the upstream's response (including its `401` and `WWW-Authenticate`) after response-header filtering.

### F4. WebSocket lifetime

F2 for the upgrade request (JWT attached once) → hyper upgrade on both sides → bidirectional copy → session re-checked at fixed times, every interval from admission → connection closed on revocation, absolute expiry, idle timeout, or a session store outage seen by two re-checks in a row (a re-check still waiting for the store when the next falls due counts as both).

### F5. Logout

`POST /.abalone/logout` with same-origin check (or the confirmation page's form) → delete per-origin session, central session and every derived session → clear cookies → redirect to the provider's `end_session_endpoint` if any, then to a configured post-logout URL.

### F6. Lookup API call

Upstream calls the internal TLS listener (the plain internal listener only in development) with `Authorization: Bearer <JWT it received>`, verifying Abalone's server certificate against the internal CA (optionally presenting a client certificate) → Abalone verifies the JWT and its audience → checks the session behind `sid` is still valid → returns only the extended claims configured for that audience → the upstream checks that the echoed `aud`, `sub` and `sid` are those of the token it verified and caches the answer per `sid`, no longer than the session's absolute expiry and the validity of its latest token (lookup-api.md §2, §3, §7).

### F7. Key rotation

Operator adds a `next` key to the Secret and rolls out → JWKS publishes it → after verifier caches expire, `next` becomes `active` → the old key becomes `retired`, published until every token it signed has expired plus the JWKS cache time → removed.

### F8. Nested Abalone

(ADR 0010 is proposed; the transport is an open owner decision.) Outer Abalone treats the inner one as an upstream with its own audience → inner verifies the outer JWT against the pinned outer issuer, keys, algorithm and allowed provider issuers, over an authenticated link → strips the outer assertion → applies its own routes and policies → issues its own JWT to its applications, carrying the original provider issuer and subject and a chain claim.

## 5. Threats

Columns: threat, attacker, mitigation, residual risk, test. "SR" = `docs/security-requirements.md` section.

### 5.1 Edge, transport and request handling

| ID | Threat | By | Mitigation | Residual | Test |
|---|---|---|---|---|---|
| T1 | Request smuggling between the edge and Abalone (CL/TE conflicts, duplicate `Content-Length`, obsolete folding) lets a second request bypass authentication | A1 | hyper rejects duplicate `Content-Length` and obsolete folding, and neutralises CL+TE (chunked framing wins, connection closed after the response, prototype finding 1); Abalone never re-parses (routing.md §6.2) | Edge and hyper disagree on a framing corner case not in fixtures; bare LF is T71 | SR "Routing and headers": framing fixtures, including the close after CL+TE |
| T2 | Smuggling or header injection on the Abalone → upstream hop, including HTTP/2 → HTTP/1.1 downgrade with CR/LF or colon-bearing values | A1 | hyper validates header values on both sides; Abalone constructs outbound requests itself | Upstream parser bugs | **needs test**: h2c request with invalid header bytes must be refused, not forwarded |
| T3 | Route confusion: decision made on one path, forwarded on another (encoded slashes, dot segments, double encoding, `;` parameters, case, trailing slashes, overlong UTF-8), or the upstream interpreting the forwarded path as another route's | A1, A2 | One canonicalisation used by both decision and forwarding; ambiguous input refused; route-stability rule refuses requests a case-insensitive, slash-folding or parameter-stripping upstream would map to another route (routing.md §1.3, §3.1) | Upstream normalisations beyond case, trailing slash and `;` parameters (for example `%2F` decoded by the application, Unicode case folding) | SR "Routing and headers"; vectors 61–69; fuzz target |
| T4 | Host or `:authority` confusion: duplicate Host, Host vs `:authority` mismatch, absolute-form request target, ports, trailing dots | A1 | Conflicts refused; exact host match | — | SR "Routing and headers" |
| T5 | Forged `X-Forwarded-*` / `Forwarded` / `CF-Connecting-IP` changes Abalone's view of scheme, host or client | A1, A4 | Believed only from trusted-proxy ranges, then rebuilt (ADR 0004) | With a Cloudflare tunnel the trusted peer is the cloudflared pod, so the trusted range is often the whole pod CIDR: any compromised pod (A4) can spoof the client IP. See P13. | SR "Routing and headers" |
| T6 | Host-header or forwarded-host poisoning of generated URLs (redirect URIs, callback URLs, post-logout URLs) | A1 | All absolute URLs built from configured origins, never from request headers (P14) | — | **needs test** |
| T7 | HTTP/2 resource attacks: resets, CONTINUATION flood, oversized headers and control frames | A1 | h2 bounds stream resets, CONTINUATION frames, header size and empty DATA frames. Abalone additionally budgets control frames before hyper processes them: 1,000 units/s per connection and 20,000 shared across connections, four-second bursts; large control payloads cost more; WINDOW_UPDATE frames acknowledging data Abalone wrote are free within a capped per-connection credit, so fast downloads do not drain the shared budget. Exceeding the budget closes the connection. Public and internal traffic have independent shared budgets. | Legitimate traffic and distributed floods still need edge capacity controls; incomplete later headers are bounded by idle timeout and CONTINUATION count (R11). | h2.rs flood and slow-client tests; frame_limit.rs fragmented frames and shared-budget tests |
| T8 | Slow clients and slow upstreams exhaust connections or memory (slowloris, slow POST, never-read responses, slow HTTP/2 preface, `SETTINGS` or header blocks, idle HTTP/2 connections kept open with `PING`) | A1 | Timeouts, body-read inactivity timeout, body limits, backpressure, `stream_max_duration`, `max_concurrent_upgrades` per route and per session (configuration.md §2.11). HTTP/2 (configuration.md §2.12): the first request must be complete within `header_read_timeout` of the first byte; a connection without an open request is closed after `idle_timeout` whatever frames arrive; a client that stops acknowledging keep-alive `PING`s is closed. A response the client does not read (HTTP/1.1 socket buffers full, HTTP/2 stream window at zero) still ends at `request_timeout`, `stream_max_duration` or a re-check that closes, which no longer depend on hyper polling the body, and releases its upstream (Codex reviews CX-F2-01, CX-FN-02); so does a finite response whose last frame HTTP/2 holds for want of the client's window (Codex review CX-F3-02). The request ends with it, also while hyper is not polling its body: the client's request body is released (its stream reset) and, for an HTTP/2 upstream that answered early and withholds upload capacity, the upload task is dropped with the chunk it held and the upstream stream reset (Codex review CX-F3-01) | Long-lived WebSocket and SSE are intentionally slow. On an HTTP/2 connection with another open request, a later header block is bounded only by the `CONTINUATION` limit and by `idle_timeout` between bytes (at most one such block per connection). Once HTTP/2 has accepted a response's last frame (one byte of the stream's window suffices), what it could not send yet waits for the client's window outside every bound: per stream at most hyper's 400 KiB send buffer plus the last upstream chunk, the stream counted against `max_h2_streams` until it drains, the client resets it or the connection closes (`idle_timeout` after its last open request, so a client can hold such streams as long as it keeps another request open). On HTTP/1.1, the last bytes in the connection's write buffer (at most `max_header_bytes` plus the last chunk) are flushed under `idle_timeout` only. An HTTP/1.1 upstream that answers early and stops reading a request body larger than hyper's write buffer keeps its own connection (hyper's write to it waits) until it reads or closes; the client's side is released at the bound | SR "Routing and headers": limits; `h2.rs` slow-client tests; `backpressure.rs` |
| T9 | Unbounded work for unauthenticated users: each navigation creates pending login state in Redis | A1 | Optional `client_ip` request limits are checked before the session store is read (routing.md §5.2.1). Login starts rate-limited per client address (token bucket; IPv6 per /64) plus a global ceiling on pending records; short TTL (configuration.md §2.12). The limiter's memory is bounded. Unauthenticated back-channel posts cannot spend the JWKS refetch logins need, and cannot multiply provider fetches: discovery and JWKS fetches are single-flight per provider and back off after a failure, with separate budgets for logins and back-channel posts (endpoints.md §3.3, CX-FN-03). A fetch outlives the request that started it, so resetting forged posts neither restarts a fetch nor escapes the backoff, and a login or logout waits for at most the one fetch in flight (CX-F3-03). P1 (cookie-held state) not adopted | Client address is spoofable inside the cluster and shared behind NAT: for one client, a rate limit bounds the lockout to the bucket's refill time, not the flow TTL. The global ceiling is shared: an attacker spread across many buckets (one IPv6 /48 holds 65,536 /64 buckets) can fill `max_pending_logins` and refuse every login start (429) until the pending records' TTL passes. That is a login outage, not an access bypass; edge rate limiting is the mitigation. A login that arrives while a fetch started by a back-channel post is in flight waits for that fetch (at most the 10 s timeout) and shares its result, failure included | SR "Routing and headers": limits |
| T10 | Hop-by-hop or `Connection`-nominated headers used to strip Abalone's own headers in transit or to smuggle; trailers used to deliver headers after hygiene | A1 | Removed before forwarding; Abalone adds its headers after removal; trailers dropped unless the route sets `trailers`, then filtered like headers (routing.md §6.2 step 2a) | — | SR "Routing and headers" |
| T11 | Abalone error responses reflect request data (XSS on the authentication origin, log injection) | A1 | Static pages, no echo (ADR 0012); typed audit events (ADR 0013) | — | **needs test**: grep error bodies for planted values |

### 5.2 Identity headers and upstream interaction

| ID | Threat | By | Mitigation | Residual | Test |
|---|---|---|---|---|---|
| T12 | Client sends its own `Abalone-Assertion` or legacy identity headers, in any case, duplicated or spelled with `_` | A1, A2 | Removed case-insensitively including duplicates, on every route mode (ADR 0004); every header name containing `_` dropped before routing (routing.md §6.1) | — | SR "Routing and headers" |
| T13 | Request reaches the application without passing Abalone (misrouted ingress, exposed Service, missing NetworkPolicy, port-forward) | A1, A4, A8 | Applications verify the signed JWT; unsigned identity is never the contract (ADR 0007) | Applications that skip verification. Abalone cannot force it. | SR "Identity JWT": forged header without a token |
| T14 | Upstream response sets a cookie with Abalone's name or for its path (`__Host-abalone…`), overwriting or fixing the user's session on that origin | A3 | Upstream `Set-Cookie` for Abalone names removed, including nameless and whitespace variants; upstream `Clear-Site-Data` removed, or stripped of `"cookies"`, `"storage"` and `"*"` on opt-in; duplicate Abalone cookies on a request make it unauthenticated (routing.md §6.2, §6.3) | Script served by an upstream on the same origin can still overwrite the cookie through cookie-jar overflow; no header filter stops that | SR "Routing and headers": response filtering |
| T15 | Upstream response leaks the JWT or Abalone internals to the browser (debug echo pages, header reflection) | A3, A8 | JWT lifetime 60 s; JWT alone does not grant access through Abalone | An XSS on the application plus an echo endpoint gives script access to a JWT; usable only by someone who can reach the application directly or the internal listener | Accepted; documented in the verification guide |
| T16 | Authenticated responses cached by the edge (Cloudflare) or a shared cache and served to other users or anonymous visitors | A1, A8 | On `browser` routes, and `upstream-auth` responses to requests with `Authorization`: CDN-targeted cache headers removed, `public`, `s-maxage` and qualified `private="…"` removed, `private` added unless an unqualified `private` (or `no-store` without `must-understand`) is present (routing.md §6.3); edge rules must not override TTLs (SR "Edge requirements") | Operator opt-out per route (`cache_control = "upstream"`), listed by `config validate` | SR "Routing and headers": caching |
| T17 | Malicious module on a sibling subdomain (same site) sends authenticated state-changing requests or opens a WebSocket to the console origin: `SameSite=Lax` does not stop same-site requests | A3 | `Origin` / `Sec-Fetch-Site` enforcement on `browser` routes for every non-safe method and upgrade (routing.md §5.4, P3); applications' CSRF protection (ADR 0014) | Requests without `Origin` and without Fetch Metadata pass (non-browser clients) | SR "Routing and headers": origin enforcement |
| T18 | Two upstreams of different trust on one origin (different paths): code served by one runs in the other's origin and acts as the user against it | A3, A8 | One trust domain per host and per application audience (configuration.md §4 rules 18–19, P4) | Operator declares unrelated upstreams one trust domain | SR "Routing and headers": configuration validation |
| T19 | Abalone injects a JWT into a route serving untrusted HTML (artifacts), where attacker-authored content could exfiltrate it via the application | A3 | `untrusted_content` routes cannot be `browser`, and their host shares its last two labels with no `browser` route host and not with the auth origin's host, so it is never the same host or the same site (configuration.md §4 rule 21; owner decision 2026-12-11, stricter than browsers: hosts under `co.uk` or `github.io` are refused together) | Depends on the operator marking the route | SR "Routing and headers": configuration validation |
| T20 | `upstream-auth` route misused as a way around policy (operator marks a human-facing path as upstream-auth) | A8 | `config validate` lists them explicitly (ADR 0004) | Review discipline | SR "Routing and headers" |

### 5.3 Login and the identity provider

| ID | Threat | By | Mitigation | Residual | Test |
|---|---|---|---|---|---|
| T21 | Login CSRF: attacker logs the victim into the attacker's account | A1 | `state` bound to the browser (ADR 0005, 0011) | — | SR "Login and sessions" |
| T22 | Authorization-code injection or replayed callback | A1 | PKCE S256, single-use pending state, nonce | — | SR "Login and sessions" |
| T23 | Mix-up attack between providers: the authorization response from provider X is redeemed at provider Y | A7 | One callback path per provider checked against the flow's provider; RFC 9207 `iss` required when advertised and checked when present (endpoints.md §3.3, P9) | — | SR "Login and sessions": mix-up |
| T24 | ID-token forgery or confusion: wrong issuer, audience, algorithm (`none`, HS256 with the public key), expired, nonce mismatch, `azp` mismatch with multiple audiences | A7 | Full validation through `jsonwebtoken` (aws-lc-rs backend) with an algorithm allowlist fixed per provider; extra audiences refused (ADR 0011, endpoints.md §3.3) | Library bugs | SR "Login and sessions": each malformed token class |
| T25 | Policy on email or domain bypassed with an unverified email, or a Google account whose email belongs to a Workspace domain it is not a member of | A2, A7 | `email_verified` must be boolean `true`, IDNA-normalised comparison; Google providers use `hd` only (configuration.md §2.11.1, P8) | Logto's `email_verified` is only as good as the connector that set it | SR "Login and sessions": email and domain policy |
| T26 | Account linking at Logto by email lets an attacker who controls an unverified or recycled address take over a linked identity | A7 | Outside Abalone; identity is the provider's issuer and subject pair, not the email | Depends on Logto's linking settings | Logto check (wave A) |
| T27 | SSRF through provider discovery or JWKS URLs | A1 | Fixed issuer; discovered endpoints only on the provider's `endpoint_hosts`, on the issuer's port unless `endpoint_ports` lists another; no redirects; private addresses refused unless configured (endpoints.md §3.3) | — | SR "Login and sessions": outbound requests |
| T28 | Provider unavailable or slow: logins hang, workers exhausted | A1, A7 | Timeouts on provider calls; existing sessions unaffected (SR) | — | SR "Login and sessions" |
| T29 | Open redirect through return URLs, post-logout URLs or the sign-in hop target | A1 | Return paths only, validated against the route table (ADR 0006) | — | SR "Login and sessions" |

### 5.4 Cross-origin hop

| ID | Threat | By | Mitigation | Residual | Test |
|---|---|---|---|---|---|
| T30 | Attacker starts the sign-in hop with a target origin they control and receives a hop code for the victim | A1 | The auth origin issues codes only to origins present in the route table (ADR 0006) | — | **needs test** (critical) |
| T31 | Hop code leaks via `Referer`, browser history or logs | A1, A3 | 30 s, single-use, bound to the state cookie on the target origin; callback responds with `Referrer-Policy: no-referrer` and an immediate 302 (endpoints.md §2.3) | Code in history until used, but already single-use | **needs test**: callback response headers |
| T32 | Session swapping: attacker gets the victim's browser to redeem the attacker's hop code (or vice versa) | A1 | Code bound to the state cookie set on that origin in step 1 | — | SR "Login and sessions" |
| T33 | Derived sessions survive central logout | A2 | Logout deletes all derived sessions, and every request also validates the central session, so a missed derived session ends on its next request (endpoints.md §7.3, P15) | — | SR "Login and sessions" |

### 5.5 Sessions and Redis

| ID | Threat | By | Mitigation | Residual | Test |
|---|---|---|---|---|---|
| T34 | Session identifier guessed or brute-forced | A1 | 256-bit CSPRNG (ADR 0005) | — | — |
| T35 | Session fixation | A1 | New identifier at every login; pre-login identifiers never promoted; a login revokes the central session the browser already held for that provider, whatever its identity, so a copied central cookie does not outlive the user's next login (endpoints.md §3.3) | — | SR "Login and sessions" |
| T36 | Session cookie stolen from the browser (infostealer malware, XSS cannot read it since `HttpOnly`) | A1 | Short idle timeout, maximum authentication age per route, IP/UA change logging (ADR 0005) | The main real-world risk; accepted. DBSC is a later option. | — |
| T37 | Redis read access discloses sessions | A5 | Keys are digests; values AES-256-GCM with the key outside Redis | Metadata: number of sessions, timing | **needs test**: Redis dump contains no identifier or plaintext claim |
| T38 | Redis write access forges a session, a hop, a code or another record, or moves a victim's encrypted value under an attacker-chosen key | A5 | Every record type is sealed (AES-256-GCM, per-record HKDF key) with the record type and full store key as associated data (endpoints.md §7.2). A tampered or unreadable revocation index is never read as empty: the revocation fails (reason `integrity`) and the provider retries, rather than the listed sessions surviving a logout (§7.1) | A writer who corrupts an index makes revocation through it fail until it is restored or expires; the sessions it lists stay live meanwhile, which a failed revocation reports | SR "Login and sessions": store contents, unreadable revocation index |
| T39 | Redis write access re-inserts a revoked session's saved ciphertext (rollback), undoing revocation | A5 | Expiry inside the encrypted value bounds the revival | Revival up to the absolute lifetime. Accepted residual R4. | **needs test**: documents the behaviour |
| T40 | Redis failover after a revocation loses the deletion (asynchronous replication) | — | `WAIT` for one replica (ADR 0005), bounded by half of `redis_timeout`, on a connection leased for that revocation alone so it covers exactly its writes; a shortfall, or that connection lost before `WAIT` answers, fails the revocation with `store.unavailable` reason `replication` or `connection` (configuration.md §2.5); a revocation that deleted nothing (no leased connection in time) is not reported as a logout: 503, cookies kept (endpoints.md §2.5, CX-FN-01) | Small window; accepted residual R3 | SR "Login and sessions": replica shortfall (no replica: reported, not timed out); **needs test** with a replica for the success path |
| T41 | Redis unavailable | A1, A5 | Authenticated routes fail closed (ADR 0005). Open long-lived connections survive one re-check that finds the store unavailable and close on the second in a row (owner decision 2026-12-10); re-checks run on a fixed schedule from admission, also while the request waits for its response head and whether or not the client reads, and one still waiting for the store when the next falls due is abandoned and closes the connection, so neither a store that hangs, a late response head nor a client that stops reading can stretch the schedule (configuration.md §2.4, Codex review CX-F2-01) | Availability of every authenticated route equals Redis's; an outage ends open WebSockets and streams two intervals after the last valid re-check, plus the time the store takes to fail: exactly two intervals when it does not answer, less than three in every case | SR "Login and sessions" |
| T42 | Pending login state forged or tampered in Redis | A5 | Sealed like every record (endpoints.md §7.2) | — | SR "Login and sessions": store contents |
| T43 | Idle-expiry updates on every request become a Redis write per request (load, and a lost-update race between replicas extending a session past its absolute limit) | — | Idle tracked on the central session only, touched at most once per 60 s by compare-and-set; absolute expiry sealed and never extended (endpoints.md §7.3, P7) | — | SR "Login and sessions": concurrent touches |

### 5.6 Identity JWT, keys and the lookup API

| ID | Threat | By | Mitigation | Residual | Test |
|---|---|---|---|---|---|
| T44 | JWT for application A replayed at application B | A3 | `aud` per application, verified (ADR 0007) | Applications that skip `aud` | SR "Identity JWT" |
| T45 | Algorithm confusion, `none`, key-in-header (`jku`, `jwk`, `x5u`, `x5c`), `kid` injection, or downgrade of an ML-DSA application to the issuer's Ed25519 key | A1, A3, A10 | One algorithm per audience in the verifier; headers rejected; `kid` looked up only in pinned keys or the configured HTTPS JWKS (identity-jwt.md §10) | Applications using generic libraries without these checks | SR "Identity JWT" |
| T46 | Captured JWT replayed directly at the application within its lifetime | A4, A6 | 60 s lifetime; outbound TLS (ADR 0002); a `browser` route on an upstream with `allow_plaintext` is refused at startup (configuration.md §4 rule 8), and the transport never sends such an upstream an assertion; NetworkPolicy | An attacker inside the application or with its TLS key. Plain HTTP in debug development mode | SR "Routing and headers": plaintext upstreams |
| T47 | Signing key stolen from the Secret | A4 with RBAC, A8 | Kubernetes RBAC; key only mounted in Abalone pods; verifiers cap `exp − iat` and drop cached verifications when a key leaves the JWKS; emergency rotation specified (identity-jwt.md §8.4, §10) | Forged tokens accepted until verifiers drop the key (at most 5 minutes for fetching verifiers; until redeployed for pinning ones) | SR "Identity JWT": emergency rotation |
| T48 | Replicas with different key sets sign tokens other replicas' JWKS does not publish | A8 | All replicas load the same Secret; `next` published before `active` (ADR 0007) | Rolling update with a changed Secret: old and new replicas coexist. JWKS must be the union during rollout. | SR "Identity JWT": rotation across replicas |
| T49 | Oversized claims break applications (431) or are truncated | A7 (large provider claims) | Size budget on the whole header line, 7,680 bytes by default and at most 16 KiB so that verifiers accept every token, checked at load; provider strings with control characters refused at login and again at emission, which keeps the budget's 2-bytes-per-byte count valid; runtime refusal; forwarded head checked against the upstream's limit (identity-jwt.md §9, §10, configuration.md §2.9, P2) | — | SR "Identity JWT"; `jt03_…`, `jt04_…` |
| T50 | Lookup API called with a JWT obtained elsewhere (captured, or forwarded by an application) | A3, A4 | JWT audience check, session still valid, optional mTLS (ADR 0008); lookup calls over TLS outside development, so the lookup hop itself does not expose the token (lookup-api.md §2) | Any holder of a live JWT gets that application's extended claims for 60 s | SR "Identity JWT" |
| T51 | Lookup API or metrics abused for enumeration or denial of service | A4 | Internal listeners only; rate limits, the per-`sid` limit charged before the per-application bucket so one `sid` cannot drain it; bounded caches that drop expired entries (ADR 0008, lookup-api.md §6, identity-jwt.md §6) | Metrics labels may reveal route and application names. A forged token costs one signature verification before any limit (accepted, lookup-api.md §6). Needs a NetworkPolicy template. | `jt02_…`, `jt05_…`; NetworkPolicy **needs test** |
| T52 | Profile picture fetch through the lookup API becomes SSRF or a content-type confusion vector | A7 | Size and content-type limits (ADR 0008) | Fetch target is a provider-supplied URL | **needs test**: allowed hosts for picture fetches |

### 5.7 Long-lived connections

| ID | Threat | By | Mitigation | Residual | Test |
|---|---|---|---|---|---|
| T53 | Revoked or expired session keeps an open WebSocket or SSE stream | A2 | Re-check at fixed times, every interval from admission, close on revocation or absolute expiry (ADR 0004), also when the store answers late, when the response head came late (a request still waiting for it is ended) and when the client has stopped reading the stream (HTTP/2: the stream is reset; Codex review CX-F2-01), including when HTTP/2 holds the stream's last frame for want of window (Codex review CX-F3-02); the request's upload ends with it, also to an upstream that withholds upload capacity (Codex review CX-F3-01); a replica that cannot reach the store closes on its second failed re-check in a row, and a re-check still waiting for the store when the next falls due closes the connection, so an outage or a hung store cannot hide a revocation for long | Up to one interval of continued access plus the time the store takes to answer (less than one more interval); while the replica cannot reach the session store, up to two intervals plus the time the store takes to fail, less than three in every case. Bytes already written to the client's socket before the close (kernel buffers) may still reach a client that resumes reading, and so may the end of a stream whose last frame HTTP/2 accepted before the close (T8) | SR "Login and sessions" |
| T54 | Cross-site WebSocket hijacking from a same-site sibling origin | A3 | Lax cookie blocks cross-site but not same-site | See P3 | **needs test** |
| T55 | Upgraded connections exhaust resources | A1, A2 | Per-route connection caps (T8); an upgraded connection keeps its `max_connections` slot until it closes. The internal listeners have a fixed budget of their own, shared by both (1,024, configuration.md §2.12), so the public listener's load cannot starve health checks and lookups | — | `rt05_upgraded_connections_count_against_max_connections`, `internal_listeners_share_one_connection_budget` |

### 5.8 Logout, pages and the CLI

| ID | Threat | By | Mitigation | Residual | Test |
|---|---|---|---|---|---|
| T56 | Logout CSRF | A1 | GET never logs out; POST with same-origin check (ADR 0012) | — | **needs test** |
| T57 | Clickjacking of Abalone pages | A1 | `frame-ancestors 'none'` (ADR 0012) | — | **needs test**: page headers |
| T58 | CLI misuse | A8 | Requires `kubectl exec`, which already implies control of the pod (ADR 0003) | Kubernetes RBAC is the only control. Audit events for every CLI action (audit-events.md §3, RF-03); a `sessions revoke` that did not complete is audited as a failure (RF-02) | SR "Telemetry": every CLI action emits an audit event (red-team RF-03 test) |

### 5.9 Configuration, telemetry, supply chain

| ID | Threat | By | Mitigation | Residual | Test |
|---|---|---|---|---|---|
| T59 | Misconfiguration exposes a route (wrong mode, missing policy, shadowing `/.abalone/`) | A8 | Full validation at startup; `config validate` in CI; `explain` (ADR 0003) | Valid but wrong intent | SR "Routing and headers" |
| T60 | Secrets placed inline in the configuration file and committed to git | A8 | No schema key takes a secret value and unknown keys are errors, so an inline secret cannot be expressed (configuration.md §1, P16) | A secret pasted into a non-secret field (a comment, a claim constant) | SR "Routing and headers": configuration validation |
| T61 | Credentials or personal data in logs, spans, metric labels, OTLP export or error reports | — | Content rules on every sink, formatted panic messages withheld, fixed span schema without query, dependency logs capped at `info`, labels from configuration only (audit-events.md §4, ADR 0013) | — | SR "Telemetry": canary test at trace level |
| T62 | Audit events lost or altered | A4, A8 | stdout is authoritative and shipped off the node (ADR 0013) | Node-level attacker before shipping. Accepted residual R7. | — |
| T63 | Malicious crate, action or base image | A9 | cargo-deny, pinned versions and actions, Dependabot review, signed images, SBOM (SR "Engineering rules") | Malicious code in a reviewed version; C code in aws-lc-sys | — |

### 5.10 Nested Abalone

| ID | Threat | By | Mitigation | Residual | Test |
|---|---|---|---|---|---|
| T64 | Outer JWT replayed directly at the inner Abalone | A4, A6 | Authenticated outer → inner link (ADR 0010, transport undecided: owner decision O3) | Nested mode not built until decided | **needs decision** |
| T65 | Inner forwards the outer assertion to its applications, which accept the wrong issuer | A8 | Inner strips the incoming assertion before adding its own (same header name) | — | **needs test** |
| T66 | Chain loops or unbounded depth | A8 | Depth limit (ADR 0010) | — | **needs test** |

### 5.11 Quantum

| ID | Threat | By | Mitigation | Residual | Test |
|---|---|---|---|---|---|
| T67 | Recorded edge traffic decrypted later | A10 | Hybrid key exchange at the edge (ADR 0009) | Depends on edge configuration | — |
| T68 | Recorded internal traffic decrypted later | A10 | Required outbound TLS with hybrid key exchange | Requests to an upstream with `allow_plaintext`, which should never leave one machine (R6); plain HTTP in debug development mode | SR "Routing and headers": plaintext upstreams |
| T69 | Forged identity JWTs once Ed25519 is breakable | A10 | ML-DSA-65 per application | Applications left on Ed25519 | — |
| T70 | Forged ID tokens or TLS impersonation of the provider once classical signatures are breakable | A10 | None available today | Full login bypass at that point. Accepted residual R2. | — |

### 5.12 Added at gate 1

| ID | Threat | By | Mitigation | Residual | Test |
|---|---|---|---|---|---|
| T71 | Bare LF desync: hyper accepts bare LF as a line end; a front end that does not sees `X-A: b\nTransfer-Encoding: chunked` as one header, so the two disagree on the body and the connection is poisoned | A1 | Required of the edge: reject or normalise bare LF and CL+TE, or speak HTTP/2 to Abalone (SR "Edge requirements") | Edges not in the supported list | Per-edge test in the deployment guide |
| T72 | A login through one provider (any Google account) satisfies another provider's routes (`allow_any_authenticated` meant for Logto users) through the shared central session | A1, A2 | Sessions, hops and codes bound to their provider; one provider per host; one central session per provider (endpoints.md §2–§3, I1) | — | SR "Login and sessions": provider binding |
| T73 | JWKS answered by an attacker on the cluster network (plain-HTTP fetch, DNS or Service spoofing) adds a key, so the attacker forges every identity | A4, A6 | Verifiers pin keys by default or fetch over HTTPS with a pinned CA; no plain-HTTP JWKS outside development (identity-jwt.md §8.3, I3) | — | SR "Identity JWT" |
| T74 | Script on an app origin (one-time XSS) registers a service worker that later intercepts `/.abalone/callback` and steals sign-in codes for an attacker-created hop | A1, A3 | `Service-Worker: script` refused by default on app origins; `Clear-Site-Data` at logout; hop first visit within 30 s (routing.md §5.1, endpoints.md §3.1, I13) | Routes that allow service workers; script on the origin can still act as the user while it runs | SR "Login and sessions" |
| T75 | An upstream answering `101` without switching to WebSocket leaves a raw HTTP connection on which the client's further requests bypass routing and header hygiene | A1, A3 | `101` accepted only with `Upgrade: websocket` and a correct `Sec-WebSocket-Accept`; dedicated, never-pooled upstream connection (routing.md §6.4, H7) | — | SR "Routing and headers": upgrades |
| T76 | Release signing key stolen by build code or tag-owned workflow YAML | A9 | Signing environment admits only branch main, with no tag policy. Release is dispatched from main with a validated tag input; workflow code comes from main, source commit is resolved once and must be on main with green CI, and both commits must carry the same public key. Build jobs have no signing secret; independent builds compare all release outputs before publishing and signing. | Main-branch workflow writers and environment administrators remain trusted. Identical supply-chain compromise in both builds is not detected. | Release workflow review; environment policy readback; zizmor in CI |

### 5.13 Added in the wave C review

| ID | Threat | By | Mitigation | Residual | Test |
|---|---|---|---|---|---|
| T77 | Lookup answer forged or rewritten by an attacker on the cluster network (plain-HTTP call, DNS or Service spoofing, a pod on the path): the application reads any `groups` the attacker chooses for a genuine user, and receives the bearer tokens sent to the lookup API | A4, A6 | Lookup API served only on the internal TLS listener outside development; applications verify Abalone's certificate against the internal CA, refuse an answer whose echoed `aud`, `sub` or `sid` differs from the verified token's, and cache it no longer than the session's absolute expiry and the validity of their latest token of that `sid` (lookup-api.md §2, §3, §7; docs/verifying-abalone-tokens.md) | Applications that skip the certificate or echo check; a compromised internal CA, or one from which another namespace can obtain a certificate for Abalone's name (the deployment guide gives Abalone a namespaced CA of its own, §5.1, security review H1). Signed answers (JWS), independent of the transport, are a v2 candidate. | `jt01_lookup_answer_from_an_impersonator_is_trusted`, `jt01_lookup_answer_for_another_session_is_trusted` (example application) |

### 5.14 Added with request limits (ADR 0016)

| ID | Threat | By | Mitigation | Residual | Test |
|---|---|---|---|---|---|
| T78 | Request limits used against other users: a caller uses up a shared budget, claims another client's address, or fills the table of tracked callers | A1, A4 | Checked from the narrowest key to the broadest, so a request its own limit refuses spends nothing shared; `config validate` warns about a `total` limit that nothing protects from one anonymous caller. The table is bounded (65,536 callers per limit) and full tables forget the caller with the most tokens left in a small sample, never share a bucket between callers | A pod in the trusted range can use up any address's budget while it keeps sending (T5, R10). Users behind one address share a `client_ip` budget. An attacker with many addresses can use up a `total` budget: the edge's job. Forgetting a caller gives back the tokens it had spent | SR "Routing and headers": request limits |
| T79 | A slot of a concurrency limit is never given back, so its caller stays refused until the process restarts or, with several replicas, for as long as Redis remembers it; or it is held for free by a client that does not read | A1 | The slot is a guard freed when the request ends, however it ends, and `request_timeout` or `stream_max_duration` ends it whether or not the client reads (T8). Upgrade headers do not free it: only a verified `101` does, and `max_concurrent_upgrades` counts the tunnel from then. In Redis a slot also expires after 30 s unless its replica renews it, so a crashed replica, a lost release or an abandoned take holds none for longer | A client may hold its own slots for those times. A client that opens requests and aborts them frees its slots at once, while an application that does not notice keeps working: combine with a rate limit. A caller may be refused for up to 30 s after a replica crashed | `hold.rs`: every completion of audit-events.md §7; `slots/tests.rs` and `e2e.rs`: completion, abort, timeout, shutdown, crash and Redis outage across replicas |
| T80 | Concurrency limits shared through Redis: a reader learns who is connected; a writer blocks a caller or lifts a limit; an attacker makes Redis fail to escape a limit, or floods it with takes | A1, A5 | Key names are HMACs under a subkey of their own and members are random (endpoints.md §7.4). Nothing but overload protection depends on the count. While Redis fails each replica enforces the full limit in memory, and puts its open slots back before it counts there again. A check never waits more than 1 s, and after a failure no request waits at all | A reader sees how many requests an unnamed caller of a limit has open. A Redis writer can make a limit refuse everyone, as they can delete every session (R4). During an outage a caller spread over N replicas can hold N times the limit. Each request on such a route costs Redis one or two short scripts, also when refused: list a rate limit first | SR "Routing and headers": shared concurrency limits |

## 6. Accepted residual risks

| ID | Risk | Why accepted |
|---|---|---|
| R1 | Compromise of Abalone (code execution or read access to its Secret) gives full control of every protected route | Inherent to a gateway. Limited by small code, no stored user credentials and no cloud authority (ADR 0001). |
| R2 | Identity-provider ID tokens and TLS certificates are classical | Outside Abalone's control until providers and browsers adopt post-quantum signatures |
| R3 | Redis asynchronous failover can lose a revocation | `WAIT` narrows it to a small window; Postgres would remove it at higher cost (ADR 0005) |
| R4 | An attacker with Redis write access can revive a revoked session until its absolute expiry, and can delete sessions | Redis is protected by ACLs and network policy; revival bounded by absolute lifetime |
| R5 | Stolen browser cookies are usable until idle or absolute expiry | Mitigated by timeouts and maximum authentication age; device binding is a later option |
| R6 | Plaintext Abalone to upstream traffic, on upstreams with `allow_plaintext` | Reopened 2026-12-26 for deployments on a single machine (ADR 0002); closed for every other upstream, since rule 8 requires HTTPS with a configured CA. Off by default, set per upstream, `public` and `upstream-auth` routes only, private addresses only, checked at every connection, and shown by `config validate` and `abalone explain`. What remains: whoever can listen on that private network, or controls the machine, reads and changes the requests and responses, including the credentials an `upstream-auth` application receives and, on a host that also has `browser` routes, script running on that host's origin. A private address is not proof of a single machine: Abalone cannot check that the traffic stays on it, so the operator is responsible, and HTTPS remains required between machines. The allowed ranges also contain whatever else has a private address, such as Abalone's own container when named by the upstream: review every upstream name. The IPv6 metadata addresses of AWS and Google Cloud are refused. |
| R7 | Audit events can be altered by a node-level attacker before shipping | Log pipeline integrity is outside Abalone |
| R8 | Applications that skip JWT verification trust anything | Abalone cannot enforce it; the verifier crate and guide make verification the easy path |
| R9 | Up to one re-check interval of access after revocation on open long-lived connections, plus the time the store takes to answer the re-check (less than three intervals in all, the worst case being a store that fails slowly; exactly two when it does not answer at all, configuration.md §2.4), and up to the JWT lifetime for direct replay at applications | Bounded by configuration |
| R10 | Client IP is unreliable inside the cluster | Never used for authorization (P13) |
| R11 | HTTP/2 control-frame CPU exhaustion | Control frames, resets and unknown extension frames now share token buckets: 1,000 units/s per connection and 20,000 units/s across connections, four-second burst capacity. One unit plus one per 16 payload bytes, charged before hyper handles the frame. Public and internal listeners have separate shared budgets. Excess closes the connection. Later incomplete header blocks remain bounded by idle timeout and CONTINUATION limits; the edge still limits aggregate client traffic. |

## 7. Proposed changes to ADRs and defaults

| ID | ADR | Proposal | Reasoning |
|---|---|---|---|
| P1 | 0005 | Keep pending login state in a short-lived `__Host-` cookie encrypted with AES-256-GCM (provider, state, nonce, PKCE verifier, return target, expiry), and write to Redis only at the callback to mark the state as used. If the store remains the home of pending state, encrypt it with associated data like sessions. | Removes a Redis write per unauthenticated navigation (T9) and closes T42. Single use is still enforced at the callback. |
| P2 | 0007 | The size budget measures the whole header line (name, separator and token), default 7,680 bytes. | Nginx and many servers limit a single header line to 8 KB; the budget must fit that, not just the token. |
| P3 | 0004 | On `browser` routes, Abalone refuses state-changing methods (anything but GET, HEAD, OPTIONS) and WebSocket upgrades whose `Origin` (or `Sec-Fetch-Site`) is not the route's own origin or a configured allowed origin. | Same-site sibling modules are not stopped by `SameSite=Lax` (T17, T54). Defence in depth; applications keep their own CSRF checks. |
| P4 | 0003, 0004 | Each route declares an upstream; configuration validation refuses one host serving several upstreams unless the operator explicitly marks them as one trust domain. | Paths are not a security boundary (T18); this makes the rule mechanical. |
| P5 | 0004 | On `browser` routes, Abalone adds `Cache-Control: private` to responses that do not already say `private` or `no-store`, and `Vary: Cookie` where caching remains possible; a route may opt out explicitly. | Prevents edge caching of authenticated responses (T16). |
| P6 | 0004 | Response filtering: remove `Set-Cookie` headers from upstreams that target Abalone's cookie names, remove any `Abalone-*` response headers, and remove hop-by-hop response headers. | Stops an application from fixing or clearing Abalone sessions on its origin (T14). |
| P7 | 0005 | Update idle expiry at most once per 60 s per session; never extend absolute expiry. | One Redis write per minute per active session instead of per request (T43); idle precision of one minute is acceptable. |
| P8 | 0011 | Access policy on email or domain requires `email_verified = true`; for Google Workspace, domain rules use the `hd` claim, never the email suffix. | Prevents takeover through unverified or non-Workspace addresses (T25). |
| P9 | 0011 | Bind pending login state to the provider; when the authorization response carries `iss` (RFC 9207), it must match; providers that advertise `authorization_response_iss_parameter_supported` must send it. | Mix-up defence (T23). |
| P10 | 0007 | JWKS responses carry `Cache-Control: max-age=300`; the verifier crate refetches on an unknown `kid` at most once per 30 s; document an emergency rotation that removes a compromised key immediately and accepts up to 5 min of verifier lag. | Bounds T47 and makes rotation timing concrete. |
| P11 | 0004 | Re-check interval configurable per route, default 60 s, minimum 10 s, applying to SSE and any streaming response as well as WebSockets. | Sensitive routes need tighter revocation (T53); streaming responses have the same issue as WebSockets. |
| P12 | 0002, 0008 | Ship a NetworkPolicy template: public listener reachable only from the edge, internal listener only from configured application namespaces; recommend outbound TLS for every upstream that receives ML-DSA-protected identities or sensitive data. | Reduces A4 and A6 exposure (T46, T51). |
| P13 | 0004 | State explicitly: the client IP is never an input to authorization in v1; it is used for logging and rate limiting only. | With Cloudflare tunnels the trusted range is the pod CIDR (T5). |
| P14 | 0006 | All absolute URLs (redirect URIs, hop targets, post-logout redirects) are built from configured origins, never from `Host` or forwarded headers. | T6. |
| P15 | 0006 | Every request validates both the per-origin session and the central session it derives from (one pipelined Redis round trip), instead of relying only on deleting derived sessions at logout. | Central revocation becomes instant and complete even if a derived session was missed (T33). |
| P16 | 0003 | Configuration validation refuses secret values inline; secrets only by reference to mounted files. | T60. |
| P17 | 0012 | The logout confirmation page's form and `POST /.abalone/logout` accept the request only when `Origin` matches the serving origin (or `Sec-Fetch-Site: same-origin`); missing `Origin` on POST is refused. | Makes T56's same-origin check concrete. |

Resolution of each proposal (adopted, adopted with changes, or not adopted, and where): `docs/reviews/resolution.md`, section "Threat model". P1 was not adopted; the others are in the contracts.

Defaults reviewed and kept: 2 h idle and 24 h absolute session lifetime, 60 s JWT lifetime with 30 s skew, 60 s re-check interval (now with a per-route minimum, P11), nesting depth 2, 8 KB budget restated as 7,680 bytes for the whole header line (P2).

## 8. Missing requirements

All 24 were added to `docs/security-requirements.md` on 2026-12-11 (mapping in `docs/reviews/resolution.md`). The list is kept for traceability. Requirements and tests that were not in `docs/security-requirements.md` at wave A:

1. Outbound requests (provider discovery, JWKS, token endpoint, profile pictures) do not follow redirects to hosts outside configuration and refuse private, loopback and link-local addresses unless configured (T27, T52).
2. HTTP/2 abuse fixtures: rapid reset, CONTINUATION flood, oversized header lists (T7).
3. Per-route concurrent-connection caps, including upgraded connections (T8, T55).
4. h2c requests with invalid header bytes are refused rather than forwarded to HTTP/1.1 upstreams (T2).
5. Error bodies and pages never contain request data (T11).
6. Response filtering: upstream `Set-Cookie` for Abalone cookies, `Abalone-*` response headers and hop-by-hop response headers are removed (T14, P6).
7. Cache headers on `browser` routes (T16, P5).
8. Origin enforcement for state-changing requests and WebSocket upgrades (T17, T54, P3).
9. Configuration validation: one upstream trust domain per host (P4), routes marked as serving untrusted content receive no JWT (T19), no inline secrets (P16).
10. Mix-up defence and RFC 9207 `iss` checks (T23, P9).
11. Policy on email and domain requires verified email; Google domain rules use `hd` (T25, P8).
12. Each malformed ID-token class: wrong issuer, audience, `azp`, algorithm, `none`, HS256 with public key, expired, nonce mismatch (T24).
13. Sign-in hop refuses target origins not in the route table (T30) and the callback response sets `Referrer-Policy: no-referrer` and redirects immediately (T31).
14. Absolute URLs never derived from `Host` or forwarded headers (T6, P14).
15. Redis contents: no identifier or plaintext claim in a dump; values moved between keys are rejected; documented rollback behaviour; pending state encrypted (T37, T38, T39, T42). Key names of request slots reveal no user and no address (T80).
16. Absolute expiry holds under concurrent idle touches from several replicas (T43).
17. Central session revocation ends derived sessions on their next request (P15).
18. Emergency key rotation procedure, and the JWKS published during a rolling update covers keys of both old and new replicas (T47, T48).
19. Size budget counted on the whole header line (P2).
20. Lookup API rate limits and picture-fetch host restrictions (T51, T52).
21. Logout requires a matching `Origin` on POST; Abalone pages carry the specified security headers (T56, T57, P17).
22. Every CLI action emits an audit event (T58).
23. Nested Abalone: inner strips the outer assertion, enforces mTLS when configured, enforces the depth limit (T64–T66).
24. A NetworkPolicy template and its verification in the deployment guide (P12).
