# Wave B red team: OIDC login and sessions

Scope: `crates/abalone-oidc`, `crates/abalone-session` and the login-time `abalone_jwt::check_provider_strings` call, at integration commit 1de9f92. Read against `endpoints.md`, `configuration.md`, ADRs 0005, 0006, 0011 and 0012, `threat-model.md`, `security-requirements.md` and `logto-check.md`.

Tests marked `#[ignore = "red-team: <id>"]` assert the contract and fail on the current code. **Update (fix-oidc):** every finding is fixed or, for part of RT-OIDC-7, deferred; the `#[ignore]` marks are removed and each finding has a **Status** line below. Run them with `cargo test -p abalone-oidc --test redteam_oidc -- --ignored` and `cargo test -p abalone-session --test redteam_session -- --ignored`. The test IdP support module gained a JWKS rotation knob (`jwks_extra_kid`), a `FlakyBackend` whose reads can be made to fail, and `world_on` / a generic `Browser::send`, so the flows can run on other backends.

No critical or high finding. The core flow held: state, nonce, PKCE, mix-up, `iss`, the hop code binding and the sealed store all resisted the attacks tried (list at the end).

## Findings

### RT-OIDC-1 (medium): a back-channel logout that hit a store error can never be retried

- **Where:** `crates/abalone-oidc/src/endpoints.rs:1044` (`record_logout_jti`) before `:1059` (`revoke_by_provider`).
- **Problem:** the `jti` is marked as seen before the revocation runs. If the revocation then fails (store timeout, connection drop, or `WAIT` reaching fewer than `redis_replicas_ack` replicas), the endpoint answers 503 and the provider retries the same token. The retry is refused with 400 `jti_replayed`, so the provider's logout is lost and the session stays valid until it expires (up to `session_absolute_timeout`). An attacker who can make Redis slow, or an ordinary failover, turns an IdP-side "log this user out everywhere" into a silent no-op.
- **Reproduction:** log in with `sid = psid-1`; fail store reads; POST the logout token, which returns 503; restore the store; POST the same token again. The result is 400 `jti_replayed` and the session is still valid.
- **Test:** `redteam_oidc::rt_backchannel_retry_after_store_failure_is_refused_as_replay`.
- **Fix:** record the `jti` only after the revocation succeeded, or delete the `jti` marker when the revocation fails. Revocation is idempotent, so processing a replay a second time is harmless. The replay check then mainly guards against log noise.
- **Contract:** endpoints.md §3.4 (`jti` not seen before; 200 only on success), ADR 0005 (revocation durability), threat-model T33.
- **Status: fixed.** The endpoint checks the `jti` read-only (`Sessions::logout_jti_seen`), revokes, and records the `jti` only after the revocation and its `WAIT` succeeded; a failure to record it after a successful revocation still answers 200. The reproduction passes, and `fix_backchannel_retry_after_short_wait_then_replay_refused` covers a failure inside the revocation (`WAIT` short) followed by a successful retry and a refused replay. Contract clarified: endpoints.md §3.4 (jti recorded after the revocation; 503 on store failure).

### RT-OIDC-2 (medium): anyone can use up the JWKS unknown-`kid` refetch, blocking logins after a key rotation

- **Where:** `crates/abalone-oidc/src/rp.rs:438–470` (`select_key`, the shared `last_forced_jwks` at :461), reached from the unauthenticated back-channel endpoint through `backchannel_logout` → `verify` (:489).
- **Problem:** key selection, including the forced refetch on an unknown `kid`, happens before any signature check. One budget is shared by ID tokens and logout tokens. Anyone who can reach `POST /.abalone/oidc/backchannel-logout/<id>` (any provider with `backchannel_logout = true`, as in the Logto example) sends a garbage token whose header names an unknown `kid`, once every 59 s. When the provider rotates its signing key, ID tokens with the new `kid` find no key and cannot trigger a refetch. Every login fails with `id_token_invalid` until the cached JWKS expires: its `Cache-Control` max-age, up to 24 h.
- **Reproduction:** log in (JWKS cached), POST `base64({"alg":"ES384","kid":"zz"}).e30.AAAA…`, then rotate the provider to `kid` es-2: the next login fails. The test's control half shows that the same rotation without the forged POST succeeds.
- **Test:** `redteam_oidc::rt_backchannel_unknown_kid_starves_jwks_refetch_after_rotation`.
- **Fix:** do not let back-channel tokens force a refetch, or keep a separate budget for them (the provider retries logout tokens anyway). ID tokens arrive over the authenticated TLS token-endpoint response, so an unknown `kid` there is a trustworthy signal. Also consider refetching on an unknown `kid` when the cache is older than the 60 s interval, whatever the budget.
- **Contract:** endpoints.md §3.3 (JWKS refetched on unknown `kid` at most once per 60 s), threat-model T28 (provider-side availability) and T9 (unbounded unauthenticated work).
- **Status: fixed (separate budgets).** The unknown-`kid` refetch has one 60 s budget for ID tokens and another for logout tokens; a refetch by either refreshes the shared cache. Refusing unknown-`kid` logout tokens outright was not chosen: genuine logout tokens after a rotation would then fail until the JWKS expired (up to 24 h). Residual: an attacker can still spend the back-channel budget, delaying a genuine logout token with a new `kid` until a login (or the cache expiry) refetches; the provider retries. Tests: the reproduction (whose control half is a login refetching after a rotation) and `fix_rotation_refetch_budgets_are_per_token_class`. Contract: endpoints.md §3.3 states the two budgets.

### RT-OIDC-3 (medium): no login-start rate limit and no pending-login ceiling

- **Where:** `crates/abalone-oidc/src/endpoints.rs:338` (`sign_in`), `:405` (`/.abalone/signin`), `:440` onwards (`hop`). `login_starts_per_ip` and `max_pending_logins` are parsed (`abalone-core` config) but read nowhere else in the workspace.
- **Problem:** every GET of `/.abalone/signin` writes a hop record, and every first hop visit writes a flow record and makes a discovery call. This applies to any GET, not only navigations. It is never refused with 429. With the memory backend, which only sweeps expired entries, an attacker can grow the store without bound for `signin_hop_ttl` and `login_flow_ttl`. With Redis, they can fill it until evictions or out-of-memory errors hit real sessions.
- **Reproduction:** 200 GETs of `/.abalone/signin` from one address all answer 302, and 200 records are stored.
- **Test:** `redteam_oidc::rt_login_starts_are_never_rate_limited`.
- **Fix:** implement the token bucket per client address (burst 30) and the global pending ceiling in `AuthService` (or in the gate in front of it), and return the `too_many_requests` page. Consider starting hops only for navigations (`Sec-Fetch-Mode: navigate`), as §2.1 describes.
- **Contract:** configuration.md §2.12 (`login_starts_per_ip`, `max_pending_logins`), endpoints.md §2.1 ("over either, 429"), threat-model T9.
- **Status: fixed.** `abalone_oidc::limits::LoginLimiter` in `AuthService`: a token bucket per client address (`RequestMeta::client_ip`, i.e. the proxy's trusted-proxy resolution; IPv6 per /64) charged for every hop created (`sign_in`, so the gate and `/.abalone/signin`) and every OIDC flow started at `/.abalone/hop`, and a per-replica pending ceiling (`max_pending_logins / replicas_hint`) counting the hop and flow records this replica created until their TTL. Over either: 429 `too_many_requests`, page for navigations, `{"error":"too_many_requests"}` otherwise. Memory: at most 65 536 buckets (refilled ones dropped, then one shared overflow bucket), pending counts kept per expiry second. Configured through `AuthService::with_login_limits(LoginLimits::from_config(..))`; defaults apply otherwise. Starting hops only for navigations was not added (`/.abalone/signin` is linked by applications; the bucket bounds it). Tests: the reproduction, `fix_login_start_limits`, `limits::tests`. Contract: configuration.md §2.12 states the /64 grouping, the memory bound and how pending records are counted; threat-model T9 updated.

### RT-OIDC-4 (low): back-channel logout revokes sessions of other providers that share the issuer

- **Where:** `crates/abalone-session/src/lib.rs:1116` (match on `identity.iss` only), called from `endpoints.rs:1059`.
- **Problem:** `config validate` does not require provider issuers to be unique. Two `[[providers]]` on one Logto tenant (two applications, two `client_id`s) are a natural setup. A logout token for provider A, whose `aud` is A's client, then revokes provider B's central sessions for the same `sub` or `sid`. The contract scopes the revocation to "every central session of this provider".
- **Reproduction:** create an `idp-c` central session with idp-a's issuer and `sub = alice`. POST idp-a's logout token with `sub = alice`: the idp-c session is gone.
- **Test:** `redteam_oidc::rt_backchannel_revokes_other_provider_sharing_the_issuer`.
- **Fix:** pass the provider id to `revoke_by_provider` and require `c.provider == provider` next to the issuer check. Alternatively, have `config validate` refuse duplicate issuers and document why.
- **Contract:** endpoints.md §3.4 (Effect), threat-model T72 (provider binding).
- **Status: fixed.** `Sessions::revoke_for_provider(provider, issuer, ..)` re-checks `c.provider == provider` next to the issuer; the back-channel endpoint uses it. `revoke_by_provider` (no provider id) stays for `sessions revoke --user`, which is issuer-wide by design. Tests: the reproduction and `provider_revocation_scoped_to_provider_id` (memory and Redis). Contract: endpoints.md §3.4 says the scope is the provider id.

### RT-OIDC-5 (low): `AuthService::sign_in` accepts `//host` return paths, which become an open redirect

- **Where:** `crates/abalone-oidc/src/endpoints.rs:349`.
- **Problem:** `sign_in` is the entry point the gate uses. It only checks that the path starts with `/`, so `//evil.test/x` (or `/\evil.test`) is stored in the hop. After login, `/.abalone/callback` answers `302 Location: //evil.test/x`. `/.abalone/signin` itself is safe because it runs `safe_return_path`. A canonical request path never starts with `//` (routing §1.3 refuses empty segments), so this is defence in depth against a future caller that passes a non-canonical path.
- **Test:** `redteam_oidc::rt_sign_in_keeps_protocol_relative_return_path`.
- **Fix:** call `safe_return_path` inside `sign_in`, or apply the same shape check (`//`, `/\`, `\`, non-graphic bytes).
- **Contract:** endpoints.md §2.1 and §2.2, ADR 0006, threat-model T29.
- **Status: fixed.** `sign_in` keeps a return path only if `safe_return_path` leaves it unchanged (so `//`, `/\`, backslashes, non-printable bytes and anything non-canonical become `/`). Tests: the reproduction and `fix_sign_in_return_paths`.

### RT-OIDC-6 (low): a future `auth_time` satisfies every `max_auth_age` for the session's lifetime

- **Where:** `crates/abalone-oidc/src/rp.rs:656` (`auth_time` accepted without an upper bound), `crates/abalone-oidc/src/endpoints.rs:497` (`now.saturating_sub(auth_time) <= max`).
- **Problem:** an ID token whose `auth_time` is ahead of `now` (provider clock skew or a provider bug) is stored as provider-asserted. `now - auth_time` saturates to 0, so every later hop with any `max_auth_age` issues a code without re-authenticating. Step-up routes are silently bypassed for the session's lifetime. `iat` is bounded at +30 s, but `auth_time` is not.
- **Reproduction:** log in with `auth_time = iat + 1 day`. An hour later, a sign-in with `max_auth_age = 60` goes straight to the app callback.
- **Test:** `redteam_oidc::rt_future_auth_time_defeats_max_auth_age`.
- **Fix:** refuse `auth_time > now + LEEWAY_SECS` at login (`id_token_invalid`), or clamp it to `now`. Also treat `auth_time > now` as stale in the hop check.
- **Contract:** endpoints.md §3.1 ("auth_time is provider-asserted and recent enough") and §3.3; threat-model B4 ("its responses are still validated fully").
- **Status: fixed.** At login, `auth_time` later than `min(iat, now) + 30 s` is refused (`id_token_invalid`) and an accepted one is clamped to `now`; the hop also treats an `auth_time` after `now` as not recent. Tests: the reproduction and `fix_auth_time_bounds`. Contract: endpoints.md §3.3 states the bound.

### RT-OIDC-8 (low): a back-channel or CLI revocation racing a login drops the new session from the index

- **Where:** `crates/abalone-session/src/lib.rs:1127` (`delete_many(&index_keys)` after reading the members).
- **Problem:** `revoke_by_provider` reads `idx-sub` or `idx-psid`, revokes the members it read, then deletes the whole index key. A login of the same user whose `index_add` lands between the read and the delete loses its index entry. The next back-channel logout or `sessions revoke --user` for that user finds nothing, and the new session stays valid until it expires. The window is small, but logins and IdP-initiated logouts often happen close together (a user logs out at the IdP and back in).
- **Reproduction:** a backend that pauses the index `DEL`; create a second `alice` central session in the pause; a second revocation of `alice` then returns 0.
- **Test:** `redteam_session::rt_revoke_by_provider_drops_concurrent_login_from_index`.
- **Fix:** remove only the members that were revoked, with a compare-and-set on the index (the same loop as `index_add`), or leave the index for TTL and pruning instead of deleting it.
- **Contract:** endpoints.md §3.4 (Effect) and §7.1 (indexes; "members that no longer exist are ignored and pruned").
- **Status: fixed.** Revocation removes from the index only the members it revoked and members whose central session no longer exists, by compare-and-set on the sealed index value (the `index_add` loop); an emptied index is written with a zero TTL. Tests: the reproduction (its gate now holds the first index write after the read, delete or compare-and-set) and `revocation_prunes_index_members` (memory and Redis). Contract: endpoints.md §3.4.

### RT-OIDC-7 (info): discovered endpoints may use any port on an allowed host; the address rules are not in this crate

- **Where:** `crates/abalone-oidc/src/rp.rs:280` (`check_url`).
- **Observation:** `check_url` enforces HTTPS, the host allowlist, and no userinfo or fragment. A discovery document can still send the token request, which carries the client secret, to `https://<allowed host>:6379/`. The "no redirects, refuse private addresses" rules of §3.3 belong to the production `HttpClient`, and nothing in the workspace implements it yet, so there is nothing to test. When it is written, it must cover them. Consider also pinning endpoints to port 443 unless configured.
- **Test:** `redteam_oidc::rt_info_discovered_endpoint_port_is_not_restricted` (not ignored; documents behaviour).
- **Contract:** endpoints.md §3.3 (outbound requests), threat-model T27.
- **Status: port rule fixed, production client deferred to the binary track.** `RelyingParty::check_url` now requires the issuer's port (443 for `https://host`) or one listed in the new provider key `endpoint_ports` (contract change: configuration.md §2.7, endpoints.md §3.3, threat-model T27; `config validate` refuses port 0). The test now asserts the refusal, and the allowed case with `endpoint_ports`. The production `HttpClient` was not added to `abalone-oidc`: the binary track has one in progress (`crates/abalone/src/outbound.rs` in its worktree: hyper + rustls/aws-lc-rs, host allowlist, address check in the resolver, no redirects, 5 s / 10 s, 256 KiB), and a second copy would conflict at integration. Gaps to close there: TLS 1.3 only is not pinned (rustls defaults also allow 1.2), and its tests should cover every refusal on a local listener.

### Other observations (info, no test)

- Re-authentication of the same identity keeps the previous central session alive (`login_central` revokes only on a subject change). A stolen central cookie therefore survives the user's re-login. This is consistent with T35, but worth stating.
  - **Status: fixed (changed contract).** `login_central` revokes the browser's previous valid central session for the provider whatever its identity, with the new `session.revoked` reason `superseded` for the same identity (`Sessions::login_central` now returns `Option<Revoked>`). Cost: derived origin sessions end too, so other app origins hop again on their next navigation. Contracts: endpoints.md §3.3 (success), audit-events.md (`superseded`), threat-model T35. Tests: `fix_relogin_supersedes_previous_central_session`, `subject_change_revokes_previous`.
- With a stale discovery cache and an unreachable provider, every request retries the fetch inline (up to 10 s each) instead of in the background as §3.3 describes.
  - **Status: fixed (changed contract).** No background task (the crate spawns none): the stale document is served while one request at a time refreshes it, and a failed refresh is retried at most every 60 s. endpoints.md §3.3 now says so. Test: `rp::tests::stale_discovery_is_served_and_refreshed_at_most_once_a_minute`.
- threat-model T31 says the app callback answers 303, while endpoints.md §2.3 and the code use 302. The documents disagree.
  - **Status: fixed.** T31 now says 302.

## Attacks that held

- Login CSRF: the callback needs the `__Host-` flow cookie equal to `state`, compared in constant time. Duplicate cookies or parameters are refused.
- Code injection and replay: the flow is taken atomically and used once, with PKCE S256 and a constant-time nonce compare.
- Mix-up: one callback path per provider, checked against the flow. RFC 9207 `iss` is required when advertised, compared exactly, and refused when duplicated.
- Implicit or hybrid downgrade: `id_token`, `access_token` and `token_type` in the query are refused. Only `response_type=code` is sent, and `response_mode` cannot be overridden through `extra_authorize_params`.
- Algorithm confusion: `none` and HS256 are refused, the algorithm comes from the per-provider allowlist and must fit the key, and an embedded `jwk` header is ignored (`held_embedded_jwk_header_is_ignored`).
- Logout token presented as an ID token and the reverse (`held_logout_token_and_id_token_are_not_interchangeable`).
- Extra `aud` values, a mismatched `azp`, `iat` outside the window and a userinfo `sub` mismatch are refused. `email_verified` must be the boolean `true`, and Google `hd` is checked on the claim.
- Hop: first visit within 30 s, a revisit refused, the code bound to the hop, the origin, the provider and the state cookie on the target origin. A code issued at another origin or for another provider is refused, and redemption consumes code and hop on failure too.
- Session fixation and swapping: new identifiers at every login, a planted origin cookie replaced, and a planted central cookie with another subject revoked.
- Logout CSRF: `Origin` must equal this origin; the token is an HMAC over the session digests; cross-site Fetch Metadata without a token is refused.
- Sealed store: AAD binds the record type and the full key, so moved, retyped or hand-made records read as absent. Index names are keyed HMACs. A store outage fails closed (503 / `StoreUnavailable`).
- Unknown-`kid` floods are bounded to one JWKS fetch per 60 s; RT-OIDC-2 is the cost of that bound.
- Provider strings: `iss`, `sub`, `sid` and mapped claims with control characters, U+2028 or U+2029 are refused. Error pages reflect nothing from the request.

## Wave C review of the session store (Codex)

An independent review of the session store at `c9baf25` found four issues and left three questions open. All are resolved below.

### CX-ST-01 (high): an unreadable revocation index was read as "no members"

- **Problem:** `index_members` turned an `idx-sub` or `idx-psid` value that failed to open into an empty list. A tampered or unreadable index made back-channel logout answer 200 with `session.revoked` count 0, and record the `jti`, while the sessions it listed stayed live. Other paths did the same: `revoke_indexed` pruned a member whose central record failed to open, and `index_add` and `index_remove` overwrote an unreadable index with a new one, dropping its members.
- **Status: fixed (changed contract).** An index that fails to open is an error (`StoreError::Integrity`), never empty, and is never overwritten. A revocation through it fails, so back-channel logout answers 503 with `store.unavailable` reason `integrity`, emits no `session.revoked` and records no `jti`. A member whose central record fails to open stays in the index and fails the revocation the same way; readable members are still revoked. If `idx-derived` fails to open, the central record is still deleted and the revocation is reported failed. A login, redemption, `sidmap` or `picture` write that would add to an unreadable index fails closed and deletes the record it had just written. An absent index still has no members. A `jti` marker that fails to open, or is past its sealed expiry, is not a sighting, so the idempotent revocation runs again. Reads of a single record (session, hop, code, flow, `sidmap`, `picture`, central lookups and listing) still treat an unreadable value as absent: that refuses whatever the record would have allowed. Tests: `unreadable_revocation_index_fails_closed` and the updated `integrity_failures_counted_per_type`, on memory and Redis; `redteam_oidc::fix_backchannel_unreadable_index_answers_503`. Contracts: endpoints.md §3.4, §7.1–§7.3, audit-events.md §3, security-requirements.md "Login and sessions", threat-model T38.

### CX-ST-02 (medium): `WAIT` blocked the shared multiplexed connection

- **Problem:** `WAIT` was sent on the one multiplexed connection that every request uses. Redis blocks the connection a `WAIT` runs on, so while a revocation waited for replicas every other store command queued behind it, and the `WAIT` also acknowledged other requests' writes.
- **Status: fixed (changed contract).** Each revocation leases a connection of its own (`Lease`, `Backend::lease`) and sends its reads, its writes and its `WAIT` on it. Leases come from a pool of at most 8 connections per Abalone process (`REVOCATION_CONNECTIONS`), separate from the shared connection and used only when `redis_replicas_ack` is above 0. Waiting for a lease counts against `redis_timeout`. A lease goes back to the pool only after a clean command. A leased connection does not reconnect, so if it is lost between the writes and `WAIT`, the revocation fails. The shared connection now refuses `WAIT`. Tests on Redis without a replica: `redis_wait_does_not_block_other_requests` (6 concurrent revocations with a short `WAIT`; every read of another session stays valid and under `redis_timeout`; it fails when `WAIT` is moved back to the shared connection), `redis_revocation_pool_bounded`, `redis_lease_lost_before_wait_fails` (`CLIENT KILL` between the writes and `WAIT`). Contracts: configuration.md §2.5, endpoints.md §7.3, threat-model T40, security-requirements.md.

### CX-ST-03 (low): OTLP metric streams were capped at the SDK's 2,000 combinations

- **Problem:** the OpenTelemetry SDK keeps at most 2,000 label combinations per stream and merges the rest into one `otel.metric.overflow=true` series. `abalone_requests_total` alone can take more than 2,000 combinations from 23 configured routes on (14 outcome codes times 6 status classes per route), and then the OTLP export no longer matched `/metrics`.
- **Status: fixed.** Each stream's limit is set from the configuration (`SeriesBounds::from_config`: routes and applications, times bounds on the fixed label sets). Every limit is at least 2,000 and at most 1,000,000, a cap reached at about 5,000 routes. Tests: `otlp_streams_sized_from_configuration` (2,520 combinations exported as themselves and equal to `/metrics`; with the default limit, 2,000 plus one overflow series) and `cardinality_limits_follow_the_configuration`. Contracts: configuration.md §2.13, audit-events.md §6.1.

### CX-ST-04 (low): the open path did not validate encoded fields

- **Problem:** `IndexWire::members` skipped members that were not base64url, and a `jti` marker opened without decoding its payload. A correctly sealed value with malformed fields was partly used instead of counted as an integrity failure.
- **Status: fixed.** Index and payload records now open only into validated types (`Index`, `Blob`, via `TryFrom`), like the other record types. An index member must have its index's shape: 32 bytes in `idx-psid` and `idx-sub`, or the key of an `origin`, `sidmap` or `picture` record in `idx-derived`, so a sealed `idx-derived` cannot make a revocation delete another session. A `jti` marker carries no bytes. Any malformed field is an integrity failure counted under the record's type. Test: `malformed_sealed_payloads_rejected`, on memory and Redis. Contract: endpoints.md §7.1 and §7.2.

### Open questions

- **Lost connection before `WAIT`:** simulated with `CLIENT KILL ID` on the leased connection (CX-ST-02 test).
- **`redis_timeout` too small for `WAIT`:** Redis answers a `WAIT` up to 100 ms after its own timeout, and `WAIT` gets half of `redis_timeout`. `config validate` now refuses `redis_timeout` below `400ms` (rule 1; configuration.md §2.5). Tests: `every_rule_refuses`, `redis_timeout_minimum`.
- **Slow or refusing collector:** recording stays an in-memory update or a queue push, and `Telemetry::shutdown` returns within its bound. The last metric collection now starts first, so it runs even when the bound runs out during the span and log flush, and an exporter that is dropped stops its export task. Tests: `slow_collector_does_not_block`, `refusing_collector_does_not_block`. Contract: configuration.md §2.13.
- **`sessions revoke --all` after a failure:** a revocation that now fails closed (an unreadable `idx-derived`, a replica shortfall) used to stop the command at the first session. It now goes on with the others, audits the count revoked, and exits with an error naming how many central sessions were not revoked and the first error (lead, at the merge).
