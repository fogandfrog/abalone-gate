# Wave C final red-team review

Independent attack pass on the integrated gateway at `wave-c/redteam-final` (base `c599ec8`), done from the code and the specifications only: `docs/threat-model.md`, `docs/security-requirements.md`, `docs/contracts/*.md`, `docs/adr/`, `docs/deployment.md` and `docs/verifying-abalone-tokens.md`. Earlier reviews, the roadmap, the handover notes and commit messages were not read, so some findings may repeat known items and some known items may be missing here.

Each demonstrated finding has a test that fails because of the defect, marked `#[ignore = "red-team: <id> <title>"]`; `cargo test -- --ignored` runs them. Each test was also run against a temporary patch of its defect (rule 22 unwrapping mapped addresses and refusing numeric shorthands; `revoke` printing the truncation notice; `keys status` and `explain` emitting an `admin.*` event) and passed; the patches were then reverted. No production code was changed.

## Summary

No high or medium finding. Every attack on authorization, identity, sessions, OIDC, the identity JWT and the lookup API that was traced end to end held; the findings are in configuration validation and in the administration CLI.

| ID | Severity | Title | Test |
|---|---|---|---|
| RF-01 | low | Rule 22 misses IPv4-mapped and shorthand spellings of loopback, link-local and unspecified upstream addresses | `crates/abalone/tests/redteam_final.rs`: `rf01_rule_22_misses_mapped_and_shorthand_loopback_addresses` |
| RF-02 | low | `sessions revoke --all` stops silently after `SCAN_LIMIT` sessions | `crates/abalone/tests/redteam_final.rs`: `rf02_revoke_all_stops_silently_at_the_scan_limit` |
| RF-03 | info | `keys status` and `explain` emit no audit event | `crates/abalone/tests/redteam_final.rs`: `rf03_every_cli_action_emits_an_audit_event` |

## Demonstrated findings

### RF-01 Rule 22 misses mapped and shorthand loopback addresses (low)

**Description.** `rule_22_upstream_hosts` (`crates/abalone-core/src/validate.rs`) refuses an upstream whose host is `localhost`, or whose host parses with Rust's strict `IpAddr` parser as a loopback, link-local or unspecified address. Two classes of spelling name the same addresses and pass:

- IPv4-mapped IPv6 literals. `Ipv6Addr::is_loopback` is true only for `::1`, and `is_unicast_link_local` only for `fe80::/10`, so `http://[::ffff:127.0.0.1]:3000` and `http://[::ffff:169.254.169.254]` are accepted. On Linux a connection to `::ffff:a.b.c.d` reaches `a.b.c.d`.
- IPv4 shorthands. `127.1`, `2130706433` and `0` are not IP literals to Rust, so rule 22 treats them as host names; hyper-util's `HttpConnector` hands such a host to `getaddrinfo`, which reads the `inet_aton` forms and returns 127.0.0.1, 127.0.0.1 and 0.0.0.0 (a connection to 0.0.0.0 reaches the local host).

The comparison with Abalone's own listener addresses has the same gap, and it cannot work at all when the listeners bind `0.0.0.0`, as in the configuration.md §5 example (see S3).

The outbound client does this right: `crates/abalone/src/outbound.rs` unwraps embedded IPv4 addresses (`embedded_v4`) before its address rule, so the two checks now disagree on what a loopback address is.

**Clause broken.** configuration.md §4 rule 22: "Upstream `url` whose host is a loopback, link-local or unspecified address, `localhost`, or any address and port of Abalone's own listeners." security-requirements.md, "Configuration validation: every rule of configuration.md §4".

**Reproduction.** `rf01_rule_22_misses_mapped_and_shorthand_loopback_addresses` takes the configuration.md §5 example, replaces the `wiki` upstream URL, and runs `check_with`. The control (`http://127.0.0.1:3000`) gets a rule 22 error; the test then checks, through the system resolver, that `127.1`, `2130706433` and `0` resolve to loopback and unspecified addresses, and fails because `http://[::ffff:127.0.0.1]:3000`, `http://[::ffff:169.254.169.254]:80`, `http://127.1:3000`, `http://2130706433:3000` and `http://0:3000` all validate without a rule 22 error.

**Impact.** Rule 22 is a guard against operator error and against a configuration change that slips through review: an upstream pointing at Abalone's own internal listener or at the cloud metadata service would expose it on a public route. Loopback traffic inside the pod is not subject to NetworkPolicy, so a route to `http://127.1:9090` would serve the replica's own `/metrics` (and, in development, the JWKS and the lookup API) to the internet; the egress rules of `deploy/kubernetes/networkpolicy.yaml` do block 169.254.0.0/16. The configuration is trusted input, so the gap needs a mistake or a malicious reviewed change to matter. Low.

**Suggested fix.** In rule 22, normalise before comparing: unwrap IPv4-mapped (and IPv4-compatible) IPv6 addresses as `outbound.rs` does, and refuse any host made only of numeric or `0x` labels that is not a canonical dotted-quad (rule 8 can require the canonical form for IP literals, as rule 7 already does for route hosts). Reuse one address classifier for the outbound client and for rule 22.

### RF-02 `sessions revoke --all` stops silently at `SCAN_LIMIT` (low)

**Description.** `admin::revoke` (`crates/abalone/src/admin.rs`) handles `--all` and `--session` by reading at most `SCAN_LIMIT` (200,000) central sessions with `list_central` and revoking those. With more live central sessions, the rest are never read: they stay valid, the command exits 0, prints `N session(s) revoked`, and emits `admin.sessions_revoked` with that count. `sessions list` prints `(stopped after 200000 sessions)` in the same situation; `revoke` does not, although the constant's own documentation says "past it, the output says it was truncated". `--session <hash>` has the same gap: a session the scan did not reach is reported as `0 session(s) revoked`, which reads as "already gone". Redis `SCAN` order is arbitrary, so any session can be in the part that is not reached.

**Clause broken.** The `SCAN_LIMIT` contract in `admin.rs` ("past it, the output says it was truncated"); ADR 0003 defines `sessions revoke --all`, whose name promises every session; threat model T58 relies on the CLI's audit events, and `admin.sessions_revoked` (audit-events.md §3) then records an incomplete revocation as a success.

**Reproduction.** `rf02_revoke_all_stops_silently_at_the_scan_limit` creates `SCAN_LIMIT + 1` live central sessions through `Sessions::create_central`, runs `admin::revoke` with `Selector::All`, and fails because one central session is still listed while the output is `200000 session(s) revoked` with no truncation notice. A scan returns at most `SCAN_LIMIT` keys, so one session is left whatever the iteration order. The test runs on a minimal map backend with the scan contract of the real ones, because the memory backend sweeps its whole map on every operation above 4,096 entries (S6), which makes 200,001 sessions too slow to create in a test.

**Impact.** `sessions revoke --all` is the incident-response control (for example after a session key or provider compromise). Only a large deployment holds more than 200,000 live central sessions; there, the operator is told the revocation is complete while sessions survive. Low: it needs that many sessions, and it weakens a control rather than bypassing one.

**Suggested fix.** For revocation, do not cap: scan in pages and revoke page by page until a scan returns nothing (new sessions created meanwhile are the operator's to handle with a key rotation, as today). If a cap stays, make `revoke` exit non-zero with the truncation notice and say in the audit event that the revocation was partial. For `--session`, look the hash up without a cap, or say that the scan stopped before the session was found.

### RF-03 `keys status` and `explain` emit no audit event (info)

**Description.** `abalone config validate` emits `admin.config_validated` and `sessions list`/`revoke` emit `admin.sessions_listed`/`admin.sessions_revoked`, but `abalone keys status` (which loads the private signing key files) and `abalone explain` write nothing to the audit stream. audit-events.md §3 defines no event for them, so the implementation follows the audit contract; the gap is between that contract and the requirement.

**Clause broken.** security-requirements.md, Telemetry: "Every CLI action emits an audit event [T58]"; threat-model.md T58 ("Audit events for every CLI action") and the wave A requirement list item 22.

**Reproduction.** `rf03_every_cli_action_emits_an_audit_event` writes the configuration.md §5 example with its secret files, runs the built `abalone` binary, checks that `config validate` prints an `admin.config_validated` line (control), and fails because `keys status` and `explain https://wiki.example.com/` print no `admin.*` line.

**Impact.** Reading the signing keys from inside the pod leaves no trace in the audit stream beyond what Kubernetes records for `kubectl exec`. T58 already accepts that whoever can run the CLI controls the pod, so this is a traceability gap, not a control gap. Info.

**Suggested fix.** Either add `admin.keys_status` and `admin.request_explained` events to audit-events.md §3 and emit them, or narrow the requirement and T58 to the commands that read or change sessions and configuration.

## Suspicions and observations (not demonstrated)

- **S1 CORS preflights reach `browser` upstreams unauthenticated, with any path, query and body.** routing.md §5.1 forwards an `OPTIONS` request carrying `Access-Control-Request-Method` without a session check (decision). Nothing bounds it to what a browser sends: a client can send any path, query and body (up to `max_body`). An upstream that dispatches `OPTIONS` to the same handlers as other methods (catch-all routes in several frameworks) runs them without a user, and the response goes back to the client. The upstream sees no `Abalone-Assertion` and a verifying upstream refuses the request, but `docs/verifying-abalone-tokens.md` does not tell application authors that unauthenticated `OPTIONS` requests reach them on `browser` routes, or that they must answer them without running application logic. Suggest documenting it there, and dropping the body of a preflight (browsers never send one).
- **S2 Re-checks of long-lived connections do not re-evaluate `max_auth_age`.** A WebSocket or event stream admitted just before `max_auth_age` runs out stays open until revocation, expiry or `stream_max_duration`. configuration.md §2.4 defines the re-check as revocation and expiry only, so this matches the contract; it is worth stating next to `max_auth_age` in configuration.md §2.11.
- **S3 The own-listener part of rule 22 cannot match a wildcard bind.** With `listeners.internal = "0.0.0.0:9090"` (the §5 example), an upstream naming the pod's address, its Service name or `127.1` on port 9090 is not detected. Validation cannot resolve this statically; the deployment guide could say that upstreams must never name Abalone's own Service.
- **S4 `upstream-auth` responses are cache-rewritten only when the request carried `Authorization`.** An `upstream-auth` application that authenticates with its own cookies (an administration console) keeps `Cache-Control: public` on personalised responses. This matches routing.md §6.3 and relies on the edge requirement that the edge caches nothing beyond `Cache-Control`; `config validate` already lists `upstream-auth` routes for review.
- **S5 Streaming responses without `text/event-stream` on routes without `streaming = true` are bounded only by `request_timeout`.** A revoked session keeps such a response until the deadline. This matches the contract (re-checks apply to upgraded connections and streaming responses), and `request_timeout` bounds it.
- **S6 The memory store does O(n) work on every operation above 4,096 entries.** `MemoryBackend::lock` (`crates/abalone-session/src/memory.rs`) runs `retain` over the whole map, under its single mutex, on every call once the map holds more than 4,096 entries ("bounded work per call is not needed at this scale"). ADR 0005 allows the memory store for a single replica, and the map holds every session record, index, hop and flow record: about 800 signed-in users already cross the threshold, and an unauthenticated client can add up to `max_pending_logins` (100,000) hop and flow records within the login-start limits (from an IPv6 /48, the documented T9 residual). Each session check then sweeps the map, so the cost of every authenticated request grows with the number of records. Not measured here; suggest an expiry queue or a sweep at most once per interval, as the bounded maps elsewhere do, or documenting the memory store as development-only.

## Attacked and found holding

**Authorization bypass.** Host canonicalisation (duplicate and conflicting `Host`, absolute-form targets with other schemes and userinfo, ports, IP literals, trailing dots, HTTP/2 `:authority` against `Host`); path canonicalisation (encoded slash, backslash, dot and `;`, dot segments after parameter stripping such as `/public/..;/admin`, double encoding, invalid UTF-8, control bytes); route stability on `lax` upstreams including the `normalisation_sensitive` shortcut and the `İ ı ſ K` folds; exact against prefix selection with public routes next to protected ones; HTTP/1.0 (505), `CONNECT` (400), method allowlist, `Expect`, transfer-coding counts; WebSocket upgrades (strict handshake checks, `Sec-WebSocket-Accept` verification, origin enforcement on upgrades, a stray `101` gets 502); the reserved `/.abalone` prefix on every host.

**Identity spoofing.** Every identity and forwarding header in any case and with `_` for `-`, `Connection`-nominated removal before Abalone adds its own headers and 400 on a nominated protected name, the client `Host` (always replaced), `X-Forwarded-*` and `Forwarded` from untrusted peers, the `skip_cidrs` walk, trailers, HTTP/2 to HTTP/1.1 forwarding, Abalone cookies in requests (named, nameless, prefixed and whitespace variants, several `Cookie` fields) and in upstream `Set-Cookie`, upstream `Abalone-*` and `Clear-Site-Data` response headers.

**Sessions and cookies.** Session fixation through redemption (the old origin session is deleted), duplicate session cookies (unauthenticated plus clearing cookie), the hop binding (state cookie digest, origin, provider, first visit within 30 s, atomic take of code and hop), a hop link delivered to another browser, open redirects through `rd` and the post-logout URL, logout CSRF (`Origin` exact match, CSRF token, Fetch Metadata), provider binding of origin and central sessions, absolute and idle expiry, revocation by logout, back-channel and re-login, re-checks of long-lived connections including store outages, fail-closed store errors.

**OIDC.** State, nonce and PKCE; RFC 9207 `iss` and mix-up by callback path; implicit parameters in the callback; duplicated callback parameters; ID-token algorithm allowlist, key selection without `kid`, `aud` arrays, `azp`, time bounds, future `auth_time`; logout token `typ`, `events`, `nonce` and `jti` replay window; userinfo `sub` binding; outbound and picture SSRF (address checks in the resolver, IPv4-mapped addresses included, HTTPS only, redirect host allowlist, size cap and magic-byte sniffing).

**JWT and lookup.** Strict header and claim parsing in `abalone-verify` (only `typ`, `alg`, `kid`; exact `typ`; signature length; lifetime and `iat` bounds; cached verifications re-checked); audience selection by the unverified `aud` matching the verifier's own check; per-`sid` before per-application rate limits; the mTLS re-verification against the CA of the token's application with typed SAN matching; the plain internal listener serving the lookup API and the JWKS only in development.

**Internal listeners and operations.** Metric labels from configuration and fixed sets only (lookup metrics name an application only when the unverified audience is a configured one); secret-file checks (FIFO refused before opening, mode bits, size); the Kubernetes manifests (NetworkPolicy ingress per listener, egress only to the named in-cluster services and to public addresses on port 443, read-only root, `defaultMode: 0400`).

**Denial of service by one unauthenticated client.** Login starts and pending records are limited per address and globally (the IPv6 /64 and shared-overflow residuals are documented in configuration.md §2.12 and T9); the bounded maps (recorded `sid`s, token cache, per-`sid` buckets, login buckets); HTTP/2 stream, reset and `CONTINUATION` limits; head and idle timeouts. Nothing beyond the documented residuals was demonstrated; S6 is a suspicion for deployments on the memory store.

## Resolution

Fixed on the integration branch after this pass, together with the findings of the other final reviews of the integrated gateway: a Codex whole-gateway review (CX-FN), a Codex review of the wave C fixes (CX-F2) and a Codex follow-up on the fixes for both (CX-F3), all read-only, and a `/security-review` pass (F, N, H). Each fix has a regression test that fails without it.

| Id | Source | Severity | Resolution |
|---|---|---|---|
| RF-01 | this report | low | Fixed: rule 22 classifies IPv6 literals by the IPv4 address they carry and refuses numeric hosts that are not a canonical dotted quad, zone identifiers and `localhost.`; one classifier (`abalone_core::addr`) shared with the outbound client. Test un-ignored. |
| RF-02 | this report, security review F3 | low | Fixed: `sessions revoke --all` and `--session` walk the whole store page by page; an incomplete revocation exits non-zero and is audited as a failure (`incomplete`). Test un-ignored. |
| RF-03 | this report | info | Fixed: `admin.keys_status` and `admin.request_explained` (audit-events.md §3). Test un-ignored. |
| S1 | this report | — | Documented in `docs/verifying-abalone-tokens.md`. Dropping the body of a preflight is left open: it changes routing.md, which needs its own review. |
| S2, S3 | this report | — | Documented: configuration.md §2.11.1 (`max_auth_age`), deployment.md §7.1 and rule 22. |
| S4 | this report | — | Matches routing.md §6.3; no change. |
| S5 | this report | — | `request_timeout` now bounds such responses (CX-FN-02). |
| S6 | this report | — | Fixed: the memory store sweeps at most once a minute above 4,096 entries; reads stay exact. |
| CX-FN-01 | Codex | medium | Fixed: a logout whose revocation deleted nothing answers 503 and keeps the cookies; a `WAIT` shortfall after the deletion still logs out. |
| CX-FN-02 | Codex | medium | Fixed: ready upstream frames are checked against `request_timeout` before they are forwarded, and the deadline also ends a response the client does not read. |
| CX-FN-03 | Codex | medium | Fixed: single-flight discovery and JWKS fetches per provider, backoff from 1 s to 60 s after a failure, separate login and back-channel budgets. |
| CX-F2-01 | Codex | high | Fixed: re-checks, `stream_max_duration` and `request_timeout` are armed in a watch polled by the task that sends the response, independently of body polling: HTTP/1.1 closes the connection, HTTP/2 resets the stream; the upstream is released. Re-checks count from admission, also while the response head is awaited. |
| CX-F2-02 | Codex | medium | Fixed: secret files are opened with `O_NONBLOCK` and the opened descriptor is checked. |
| CX-F2-03 | Codex | medium | Fixed within bounds: on HTTP/2 the report of a request aborted without a known cause waits up to 1 s (at most `max_h2_streams` reports) for the connection's cause; residual in audit-events.md §7. |
| F1, F2 | security review | medium, low | Fixed: both release builds produce every output and must agree; signing moved to `sign.yml`, loaded from `main` on `workflow_run`, with a Workload Identity Federation condition bound to it. Untested until the first release candidate. |
| N1, N3, H1 | security review | — | Fixed in the deployment guide and manifests: lookup on `internal_tls` only, OTLP over HTTPS, separate CAs for Abalone's server certificate and each application's client certificates. |
| N2 | security review | — | Fixed: the upstream mTLS client key goes through the secret-file checks. |
| H2 | security review | — | Made visible: `auth.login.succeeded` records whether the ID token carried `sid`; an unmatched back-channel logout is audited with its reason. |
| CX-F3-01 | Codex (follow-up) | medium | Fixed: when a bound ends a request, the client's request body is released at once, and the task hyper spawns to upload it to an HTTP/2 upstream is dropped, which resets the upstream stream. Residual: an HTTP/1.1 upstream that answers early and stops reading keeps its own pooled connection (threat-model.md T8). |
| CX-F3-02 | Codex (follow-up) | medium | Fixed: the bound stays armed until hyper drops the response body, so a last frame held by a zero window ends at the bound; the summary reports either `complete` or the bound's completion, never both. Residual: data HTTP/2 has already accepted (at most its send buffer) waits for the client's window (T8). |
| CX-F3-03 | Codex (follow-up) | medium | Fixed: a provider fetch runs in a task owned by the provider and publishes one result to every waiter; a cancelled request neither cancels nor restarts it, and a request waits for at most one fetch. |

2026-12-11: signing moved from Cloud KMS in `sign.yml`, which carried the F2 fix, to a cosign key held as a secret of the `release` environment and used by the `sign` job of `release.yml` (owner decision; threat-model.md T76). F2's residual, that whoever can create a `v*` tag can reach the key, is accepted.
