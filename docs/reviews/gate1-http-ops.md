# Gate 1 review: HTTP, routing and operations

Reviewer focus: canonicalisation and matching, decision/forwarding agreement, header hygiene, framing and smuggling, trusted proxies, classification, upgrades, limits, `upstream-auth`, response handling, configuration validation, telemetry content, supply chain. Read against README, ADRs 0001–0015, `security-requirements.md`, the six contracts, `threat-model.md`, `dependencies.md`, `deny.toml`, the transport spike, the workflows, Dependabot and the Dockerfile.

## Verdict

The transport base is sound: one parse, one canonical path used for both decision and forwarding, strict rejection of encoded slashes and dot segments, `Connection`-nomination defended, and forwarding headers rebuilt rather than appended. The design is not ready to build as written. Four gaps permit authentication or policy bypass under configurations the documents themselves use or invite. First, matching assumes the upstream interprets paths exactly as Abalone does; test vectors 6 and 20 treat the dangerous outcome as correct. Second, `untrusted_content` is checked per route rather than per origin or site. Third, the threat model's Origin enforcement (P3) was dropped from the routing contract. Fourth, response caching lets an upstream's `public` or CDN-targeted cache headers through to Cloudflare. The release workflow keeps a long-lived signing key in a repository secret, in the same job that runs every build script and unpinned tool, and any pushed tag can trigger it. The framing contract contradicts the prototype's own findings. All of these can be fixed in the contracts before wave B.

## Findings

### 1. Route policy bypass when the upstream interprets paths differently (high)

**Where:** `routing.md` §1.3, §3, §8 (vectors 6, 14, 18, 20); `configuration.md` §2.11 `allow_semicolon`; ADR 0001 (entry control belongs to Abalone).

**Problem.** Abalone matches case-sensitively, treats `/x` and `/x/` as distinct, matches `allow_semicolon` routes "on the full segment text", and decodes once. Applications behind it often do not:

- Express (`caseSensitive: false`, `strict: false` by default) and ASP.NET Core routing are case-insensitive and fold trailing slashes.
- Tomcat, and Spring on top of it, strip `;params` from each segment before mapping.

ADR 0001 tells applications that entry control is Abalone's job, so an application will not re-check the group policy Abalone applied.

**Attacks.**

- With routes `/` (browser, `allow_any_authenticated`) and `/admin` (browser, `allow_groups = ["admins"]`) to an Express or ASP.NET upstream, an ordinary user requests `/ADMIN/users`. It matches `/`, carries a valid JWT, and the upstream serves `/admin/users` (vector 20 asserts exactly this routing).
- With `=/admin` (strict) and `/` (lax), the request `/admin/` reaches the upstream's `/admin` handler (vector 6, same pattern).
- With `allow_semicolon = true` on the lax `/` route and a Tomcat or Spring upstream, `/admin;x/panel` matches `/` (segment text `admin;x` ≠ `admin`), and the upstream maps it to `/admin/panel`. `/static/..;/admin` on a public `/static` route with `allow_semicolon` passes the dot-segment check (`..;` ≠ `..`) and reaches `/admin` on the upstream: the classic Tomcat traversal.
- Double encoding is detected only as "decoded `%` immediately followed by two hex digits". `%25%32%65%25%32%65` is not caught if the check runs on raw input: `%25` is followed by `%3`, the next two triplets decode to the literals `2` and `e`, and the canonical path is `/%252e%252e`. An upstream that decodes twice sees `/../`. Two implementers will place this check differently.
- Overlong or invalid UTF-8 in kept-encoded triplets (`%C0%AE%C0%AE`) is forwarded unchanged; lenient decoders map it to `..`.

**Recommendation.**

1. Add a **route-stability rule** to §3. For every request, compute the route for each upstream-equivalent variant of the canonical path: ASCII-lowercased, trailing slash removed or added, and with `;params` stripped from each segment. If any variant selects a different route (different id, mode or policy), refuse with 400.
2. Alternatively, make `config validate` refuse a more specific route with a different mode or policy nested under a broader route to the same upstream, unless the upstream declares `path_semantics = "strict"`.
3. With `allow_semicolon`, strip parameters before the empty-segment and dot-segment checks and before matching. Forward the original text.
4. Run the double-encoding check on the canonical output: reject any `%25` followed by two hex digits in the result. Also reject percent-decoded byte sequences of 0x80 or above that are not valid shortest-form UTF-8.
5. Change vectors 6 and 20 to assert the stability rule. Add vectors for `/ADMIN`, `/admin/` against `=/admin`, `/admin;x/panel`, `/static/..;/x`, `%25%32%65` and `%C0%AE`.

### 2. `untrusted_content` isolation is per route, not per origin or site (high)

**Where:** `configuration.md` §2.11 `untrusted_content`, §4 rule 6; ADR 0014 "Modules"; threat model T18, T19, P4.

**Problem.** Validation only forbids `untrusted_content` on a `browser` route. Nothing stops an `untrusted_content` route sharing a host with `browser` routes. Nothing keeps it off the registrable domain of the console or the auth origin either. P4 (one trust domain per host) never reached §4.

**Attack.** On host `mcp.example.com`, `/artifacts` is `public` with `untrusted_content = true` and `/console` is `browser`. An attacker-authored artifact runs `fetch('/console/api/projects', {credentials: 'include'})`. The request is same-origin, so the session cookie is sent, Abalone injects the victim's JWT, and the script reads the response. On a sibling host (`preview.example.com`), the same artifact is same-site to every `*.example.com` application, which feeds finding 3.

**Recommendation.** Add three rules to `config validate`:

- An `untrusted_content` route's host carries no `browser` route.
- That host is not the auth origin.
- That host does not share a registrable domain (Public Suffix List) with any `browser` route host or the auth origin.

Also implement P4 as a validation rule, and add a test vector for each case.

### 3. No Origin or Fetch Metadata enforcement on `browser` routes: cross-site WebSocket hijacking and same-site CSRF (high)

**Where:** `routing.md` §5, §6.4; threat model P3, T17, T54; `configuration.md` §5 (the wiki route has `allow_upgrade = true`).

**Problem.** The threat model proposes rejecting state-changing methods and WebSocket upgrades whose `Origin` (or `Sec-Fetch-Site`) is not the route's own origin. The routing contract, written afterwards, contains no such check. `SameSite=Lax` does not stop same-site requests. Most CSRF middleware does not cover the WebSocket handshake.

**Attack.** Script on any sibling subdomain opens `new WebSocket('wss://wiki.example.com/socket')`: a module origin (A3), an XSS on any `*.example.com` application, or an untrusted preview origin (finding 2). The victim's session cookie is sent, Abalone attaches the victim's JWT to the handshake, and the attacker holds an authenticated bidirectional channel for up to the absolute session lifetime. The same applies to `fetch` POSTs with `credentials: 'include'`: the response is opaque, but the side effect happens.

**Recommendation.**

- Move P3 into `routing.md` §5. On `browser` routes, refuse with 403 (not audited as a policy denial) any upgrade, and any method other than GET, HEAD or OPTIONS, when `Origin` is present and is not the route's origin or a per-route `allowed_origins`. When `Origin` is absent, refuse if `Sec-Fetch-Site` is `same-site` or `cross-site`.
- Add vectors: a WebSocket upgrade with a sibling `Origin`, a POST with `Sec-Fetch-Site: same-site`, and a POST with no `Origin` and no Fetch Metadata (allowed, for non-browser clients).

### 4. Authenticated responses can be cached by Cloudflare and served without reaching Abalone (high)

**Where:** `routing.md` §6.3 step 4; threat model T16, P5 (contradicted).

**Problem.** Abalone adds `private, no-store` only when the upstream sent no `Cache-Control`, and keeps any explicit value. It ignores the targeted cache headers. Cloudflare honours `Cloudflare-CDN-Cache-Control` and `CDN-Cache-Control` (RFC 9213) in preference to `Cache-Control`. A cached object is then served at the edge with no request to Abalone. P5 said to add `private` unless already `private` or `no-store`; the contract does not.

**Attack.** A `browser` route upstream sends:

- `Cache-Control: public, max-age=3600` on `/reports/q3.pdf` (frameworks commonly send this for downloads); or
- `Cache-Control: private` together with `CDN-Cache-Control: max-age=600`.

Cloudflare caches the response by URL. Any anonymous user requesting the URL gets the authenticated content. Web cache deception (`/console/profile.css` served by a suffix-tolerant router) widens this for operators who add "cache by extension" rules.

**Recommendation.**

- On `browser` routes, remove `CDN-Cache-Control`, `Cloudflare-CDN-Cache-Control`, `Surrogate-Control` and `Surrogate-Key` from responses.
- Rewrite `Cache-Control`: drop `public` and `s-maxage`, and ensure `private` is present (or `no-store` when absent). Allow a per-route explicit opt-out.
- Apply the same rule to `upstream-auth` responses to requests that carried `Authorization`.
- Document that Cloudflare Cache Rules with an edge-TTL override must not match `browser` hosts.
- Add test vectors.

### 5. Release signing key exposed to build code, tag pushers and same-repository PRs (high)

**Where:** `.github/workflows/release.yml`; `ci.yml`.

**Problem and attacks.**

- **Shared job.** The signing step runs in the same job as `cargo build` (every dependency's `build.rs`, plus the aws-lc-sys cmake build) and `cargo-cyclonedx`. `taiki-e/install-action` installs cargo-cyclonedx at its latest version. Code in a build script or in that tool can append `BASH_ENV=…` or `LD_PRELOAD=…` to `$GITHUB_ENV`, or a directory to `$GITHUB_PATH` (which would let it shadow `cosign`). The later signing step then runs attacker code with `COSIGN_PRIVATE_KEY` and `COSIGN_PASSWORD` in its environment.
- **Trigger.** Any tag `v*` on any commit runs the release. There is no environment protection, no requirement that the commit is on `main` or passed CI, and no tag ruleset. Anyone with push access can publish and sign an arbitrary build and move `:latest`.
- **Secret scope.** The key is a repository secret, so a `pull_request` workflow from a same-repository branch can be edited in that branch to print it.
- **Detection.** `--tlog-upload=false` means a stolen key's signatures cannot be detected or revoked.

**Recommendation.**

- Split the release into three jobs:
  1. Build: `contents: read`, no secrets. Uploads the binary, SBOM and image tarball by digest.
  2. Publish: `packages: write`. Pushes by digest.
  3. Sign: runs in a protected `release` environment with required reviewers. Downloads only digests and runs cosign alone.
- Move the cosign key into that environment's secrets, or switch to keyless signing or GitHub artifact attestations (with `id-token: write` in the sign job only). If the repository is private and a public Rekor entry is unwanted, use a KMS-held key (`--key gcpkms://…`) so the key cannot be exported.
- Add a tag ruleset (only maintainers, only commits reachable from `main`) and a check that the tagged commit has a successful CI run.
- Pin every `install-action` tool version (`cargo-cyclonedx@x.y.z`).

### 6. Framing contract contradicts the prototype; bare LF and HTTP/1.0 unspecified (medium)

**Where:** `routing.md` §6.2 step 1, vector 55; `security-requirements.md` "Conflicting framing … is rejected"; threat model T1; `spikes/transport/FINDINGS.md` pitfalls 1–2.

**Problem.**

- Vector 55 expects 400 for `Content-Length` plus `Transfer-Encoding`. hyper instead removes `Content-Length`, uses chunked framing and closes after the response. This is allowed by RFC 9112 §6.1, which requires the close. The handler cannot see it, so 400 is unimplementable without a hand-written pre-parser, which ADR 0002 forbids.
- The spike test asserts only `forwarded <= 1`, not that the connection closed.
- Bare LF is accepted (RFC 9112 §2.2 permits it). The threat model has no item for it. A front end that does not treat LF as a line end sees `X-A: b\nTransfer-Encoding: chunked` as one header, so Abalone reads a chunked body the front never sent: TE.0 desync and connection poisoning.
- HTTP/1.0 requests (no `Host` requirement, different keep-alive and TE rules) are not addressed.

**Recommendation.**

- Rewrite vector 55 and the security requirement as "rejected, or neutralised: one request forwarded, chunked framing, connection closed after the response, no second request parsed". Make the spike test assert the close.
- Add a T-item for bare LF with a required front-end property ("the edge rejects or normalises bare LF and CL plus TE"), verified per supported edge: cloudflared and the GKE load balancer.
- Recommend h2c from cloudflared (`http2Origin`) for non-upgrade traffic, which removes HTTP/1 framing from hop B2.
- Specify HTTP/1.0: either refuse it with 505, or require `Host` and apply the same rules.

### 7. Upgraded connections escape routing: upstream 101 is not validated (medium)

**Where:** `routing.md` §6.4; spike `handle()` upgrade branch.

**Problem.** After a 101, the client's bytes go straight to the upstream connection. Abalone checks only the status code. It does not check the upstream's `Upgrade: websocket`, the `Sec-WebSocket-Accept` value, or whether the upstream actually switched protocols. A 101 from a non-WebSocket handler (a buggy or proxying endpoint, or a malicious module) leaves an HTTP/1.1 connection on which the client can send raw requests. Those requests skip route matching, canonicalisation and header hygiene, including the identity-header strip (R8 applications), on any path of that upstream. Upgrades on `public` or `upstream-auth` routes make this reachable without a session.

**Recommendation.**

- Accept a 101 only if `Upgrade` is `websocket` and `Sec-WebSocket-Accept` equals base64(SHA-1(client key + GUID)); otherwise return 502 and close.
- Use a dedicated, never-pooled upstream connection for upgrades.
- Make `config validate` flag `allow_upgrade` on non-`browser` routes whose upstream also serves `browser` routes.

### 8. Trusted-proxy model conflates trusted peers with hops to skip; per-IP login cap becomes a DoS lever (medium)

**Where:** `routing.md` §7; `configuration.md` §2.3, §2.12 `max_pending_logins_per_ip`; threat model T5, T9.

**Problem and failures.**

- Behind the Google Cloud Application Load Balancer, `X-Forwarded-For` ends in `<client-ip>,<load-balancer-ip>`. The right-to-left walk skips only addresses inside `trusted_proxies.cidrs`, so the client address becomes the load balancer's own IP for every user. The only fix today is to add the forwarding-rule IP to `cidrs`, which also makes that IP a trusted TCP peer.
- "If all are trusted, the leftmost is used" returns an attacker-supplied value when the request originates in-cluster.
- `max_pending_logins_per_ip = 20` counts concurrent pending hops and flows that live 5–10 minutes. Users behind one NAT, CGNAT, WARP or iCloud Private Relay egress share the count. One attacker loop of 20 navigations locks every user behind that IP out of login for the TTL. With a Cloudflare tunnel, any pod (A4) can set `CF-Connecting-IP` to a victim's address and lock it out.
- `trusted_proxies.cidrs` accepts `0.0.0.0/0`.
- The case of a trusted peer with no proto header is unspecified.

**Recommendation.**

- Separate `trusted_proxies.cidrs` (peers whose headers are read) from `trusted_proxies.hops` (number of right-hand XFF entries to drop) or `skip_cidrs`.
- When the walk exhausts the list, use the last untrusted entry or 400, never the leftmost.
- Replace the concurrent cap with a creation-rate bucket keyed by IP plus a global ceiling, or adopt P1 (cookie-held pending state) so no server state exists before the callback.
- Refuse `/0` CIDRs and CIDRs with host bits set.
- Specify that a missing proto header from a trusted peer is a 400.

### 9. Telemetry content rules bind audit events but not spans, operational logs or metrics (medium)

**Where:** ADR 0013 "Content rules"; `audit-events.md` §4; `dependencies.md` (tower-http `trace`, OTLP); `configuration.md` §1 (`ABALONE_LOG`).

**Problem and failures.**

- tower-http's default `MakeSpan` records the full `uri`, including the query. OpenTelemetry HTTP conventions add `url.full`, `url.query` and `user_agent.original`. The query of `/.abalone/oidc/callback` carries `code` and `state`, and `/.abalone/callback` carries the sign-in code. These would reach stdout or OTLP at debug level, or by default in span attributes.
- `ABALONE_LOG=trace` raises hyper, h2, redis and rustls, whose trace output includes header and command detail.
- The canary test only names "captured output", not the log level. Metric labels are unspecified: labelling by canonical host or path on 404s gives attacker-controlled cardinality.

**Recommendation.**

- State that the content rules apply to every sink.
- Use a fixed span schema: method, route id, status, canonical path only on routed requests, never the query.
- Hard-cap dependency targets at `info` regardless of `ABALONE_LOG`.
- Take metric label values only from configuration (route id, upstream id, status class).
- Run the canary test at `trace` with OTLP export enabled.

### 10. Identity and forwarding strip lists miss headers common frameworks trust (medium)

**Where:** `routing.md` §6.1, §6.2 step 3.

**Problem.** These are deny-lists, and they omit:

- Scheme headers Rack, Rails, Django and others honour from a trusted proxy: `X-Forwarded-Ssl`, `X-Forwarded-Scheme`, `X-Url-Scheme`, `Front-End-Https`, `Cf-Visitor`.
- Rewrite headers: `X-Original-URI`, `X-Original-Method`, `X-Forwarded-Uri`, `X-Forwarded-Path`, `X-Envoy-Original-Path`, `X-Envoy-Internal`.
- Identity headers: `X-WEBAUTH-USER` (Grafana auth-proxy default), `X-Authenticated-User`, `X-Appengine-User-Email` and other `X-Appengine-*`, `Tailscale-User-*`.
- Cloudflare Access service-token credentials `Cf-Access-Client-Id` and `Cf-Access-Client-Secret`, which would be forwarded to every upstream.

Since every upstream trusts Abalone's address as its proxy, a client-supplied `X-Forwarded-Ssl: off` or `X-Original-URI: /admin` reaches code that believes it.

**Recommendation.**

- Strip by prefix: all `x-forwarded-*`, `x-original-*`, `x-envoy-*`, `x-appengine-*`, `cf-access-*` and `cf-connecting-*`, re-adding only Abalone's own.
- Add the named identity headers to §6.1.
- Test with a generated list of every name, in every case.

### 11. Readiness depends on Redis, taking down routes that do not need it; drain and keep-alive unspecified (medium)

**Where:** `endpoints.md` §6 `/readyz`; ADR 0005 ("authenticated routes fail closed"); `configuration.md` §2.12.

**Problem.** A Redis outage marks every replica unready. Kubernetes removes all endpoints, so `public` and `upstream-auth` routes (MCP Portal `/mcp`, OAuth, discovery) go down too, contrary to the fail-closed scope. Flapping Redis gives flapping endpoints.

Two operational points are also open:

- The front end's backend keep-alive must be shorter than Abalone's `idle_timeout`, or the front gets 502s from reused connections Abalone has closed. The GCP load balancer keeps backend connections for 600 s; the default here is 120 s.
- SIGTERM handling is unspecified: drain time, HTTP/2 GOAWAY, and what happens to WebSockets on every rolling restart (ADR 0003 makes every reload a restart).

**Recommendation.**

- Readiness checks only that configuration and keys are loaded. Store health goes to metrics and `store.unavailable` audit events.
- Document a per-edge keep-alive constraint (`idle_timeout` > the edge's keep-alive) and validate it in the deployment guide.
- Specify the shutdown sequence: stop accepting, GOAWAY, drain non-upgraded requests for N seconds, then close upgrades.

### 12. Limits schema is incomplete for the threats it is cited against (medium)

**Where:** `configuration.md` §2.11, §2.12; threat model T8, T55; FINDINGS pitfall 7.

**Problem.**

- The threat model's mitigations cite per-route connection caps, but no key exists: nothing bounds upgraded connections or SSE streams per route or per session.
- `request_timeout` applies to "non-upgraded requests" while "streaming responses are bounded by `idle_timeout` instead". How Abalone recognises a streaming response is undefined. One implementer exempts every chunked response, which an upstream or slow client can hold open indefinitely; another cuts large downloads at 300 s.
- `max_header_bytes` has no minimum: hyper panics below 8192, and the spike silently raises the limit with `.max(8192)`.
- The forwarded head is client headers (up to 32 KiB) plus the JWT plus Abalone's headers. Node's default total header limit is 16 KiB, so ML-DSA routes get upstream 431s that the size budget (P2) does not catch.
- Behaviour when `max_body` is exceeded mid-stream, after forwarding has begun, and handling of `Expect: 100-continue` are unspecified.

**Recommendation.**

- Add `max_concurrent_upgrades` (per route and per session) and a separate body-read inactivity timeout.
- Define "streaming" (for example `text/event-stream`, or no `Content-Length`) and keep an absolute ceiling for all responses.
- Give `max_header_bytes` a range of 8 KiB–64 KiB.
- Add `upstreams.max_request_header_bytes`, validated against the worst-case forwarded head.
- Specify that `max_body` overflow after forwarding resets both sides, and that `Expect` is answered by Abalone only after the decision and is not forwarded.

### 13. Duplicate and malformed Abalone cookies unspecified (low)

**Where:** `routing.md` §6.2 step 5, §6.3 step 3; `endpoints.md` §5.

**Problem.** Which `__Host-abalone-session` wins when several arrive is undefined. Cookie tossing from a sibling host, or nameless-cookie prefix bypasses in older browsers, can place a second one with a longer path, which browsers send first. That makes first-wins session fixation into the attacker's account possible.

The response filter is defined by cookie name. Parsing of nameless `Set-Cookie: =__Host-abalone-session=x` and of whitespace variants is unspecified. An upstream serving script on the origin can still overwrite the cookie through cookie-jar overflow, which no header filter stops.

**Recommendation.**

- More than one Abalone cookie of the same name: treat the request as unauthenticated and clear the cookie.
- Filter `Set-Cookie` on the parsed name after trimming, and drop nameless cookies whose value starts with `__host-` or `__secure-` (case-insensitive).
- Record the script limitation under T14.

### 14. Classification gaps: CORS preflights and wording divergence (low)

**Where:** `routing.md` §5.1, §5.2; ADR 0004.

**Problem.** A CORS preflight (`OPTIONS`, never credentialed) on a `browser` route gets 401, so credentialed cross-origin calls between application origins can never work. Implementers will diverge on whether to pass preflights through. ADR 0004 says "`Accept` preferring HTML"; the contract says "contains `text/html`" (`Accept: application/json, text/html;q=0.1` classifies differently).

**Recommendation.** Specify preflights: `OPTIONS` with `Access-Control-Request-Method` and no cookie is forwarded without a JWT, or answered 403. Then align the ADR with the contract.

### 15. Host and authority edge cases (low)

**Where:** `routing.md` §1.2, §7.

**Problem.**

- "Differs byte-for-byte" for `Host` against `:authority` rejects values RFC 9113 §8.3.1 says to compare after normalisation (case, default port). This fails closed but breaks some converting intermediaries.
- HTTP/2 requests with `Host` and no `:authority` are legal for intermediaries (RFC 9113 §8.3.1) but always get 400.
- The status for an empty port (`host:`), a leading-zero port and a port above 65535 is not stated.

**Recommendation.** Compare after §1.2 normalisation, decide explicitly whether `Host` alone is accepted on HTTP/2, and state 400 for every malformed port, with vectors.

### 16. Configuration validation gaps (low)

**Where:** `configuration.md` §1, §2.3, §2.4, §2.10, §4; threat model P4, P11.

**Problem.**

- Kubernetes Secret volumes default to mode 0644, which the world-readable check refuses. That is secure, but the first deployment fails unless `defaultMode` is documented.
- Size units are not defined (is `KB` accepted, and is it 1000 or 1024?).
- An upstream `url` can point at loopback or Abalone's own internal listener, exposing metrics, JWKS and the lookup API on a public route.
- `long_lived_recheck_interval` is global, although P11 asks for per-route values.
- P4 is not a rule.

**Recommendation.**

- Document `defaultMode: 0400`.
- Accept only IEC units.
- Refuse loopback, link-local and own-listener upstreams.
- Make the re-check interval per-route with a global default.
- Add the P4 rule.

### 17. CI and dependency-policy weaknesses (low)

**Where:** `ci.yml`, `weekly.yml`, `deny.toml`, `dependabot.yml`, `release.yml`.

**Problem.**

- **Unpinned tools.** `install-action` tools are unpinned (`cargo-deny`, `cargo-machete`, `cargo-nextest`, `cargo-fuzz`), so a compromised tool release runs in CI.
- **Docs-only skip.** Docs-only PRs skip tests, but `.md` files pulled in with `include_str!` (crate docs, doctests) would change compiled code untested.
- **Feature coverage.** `deny.toml` checks `all-features = false` while clippy and tests build `--all-features`, so feature-gated dependencies escape the policy.
- **Missing bans.** `reqwest` is not banned, despite the "no reqwest" principle (opentelemetry-otlp defaults would pull it).
- **Toolchain updates.** `rust-toolchain.toml` is not tracked by Dependabot, so std security releases are missed.
- **Reproducibility unproven.** "Reproducible release builds" is asserted but never checked: no second build to compare, `musl-tools` comes from apt unpinned, the Docker image is built without timestamp rewriting, and the SBOM is not attested to the image digest.

**Recommendation.**

- Pin tool versions.
- Restrict the docs-only skip to `docs/**` only.
- Set `all-features = true` in `deny.toml`.
- Ban `reqwest`.
- Add a toolchain-bump job.
- Add a reproducibility job that builds twice in clean runners and compares hashes; build the image with `SOURCE_DATE_EPOCH` and `rewrite-timestamp`.
- Attach the SBOM with `cosign attest`.

### 18. `/.abalone/` session endpoints exist on hosts that need none (low)

**Where:** `routing.md` §4; `endpoints.md` §2 ("app origin is any host with at least one route").

**Problem.** Hosts with only `public` or `upstream-auth` routes, including untrusted-content hosts, serve `/.abalone/signin`, `/callback` and `/logout`. Script on such a host passes the same-origin check on `POST /.abalone/logout`, so it can revoke the visitor's central session and every derived session at will.

**Recommendation.** Serve the session endpoints only on hosts with at least one `browser` route (plus the auth origin); return 404 elsewhere.

## Checked and found sound

- One canonicalisation feeding both decision and forwarding, and forwarding the canonical target, never the raw one (ADR 0002, routing §1.5).
- Rejection of `%2F`, `%5C`, `%2E`, raw dot segments, empty segments, control bytes and bytes ≥ 0x80 (vectors 8–16, 19, 22, 56 are correct).
- Segment-boundary prefix matching and exact-over-prefix precedence with uniqueness enforced at load (vectors 1–5, 7, 17, 23).
- Ordering in §6.2: `Connection` nominations removed before Abalone adds headers, and a `Connection` header naming identity, `Host`, `Cookie` or `Authorization` refused (vectors 37–38, FINDINGS pitfall 4).
- Rebuilding `X-Forwarded-For` as a single value rather than appending, and stripping forwarding headers from untrusted peers unread.
- Method allowlist with `CONNECT`, extended CONNECT, `OPTIONS *` and `Upgrade: h2c` refused (vectors 50–54).
- Absolute-form authority checked against `Host`, duplicate `Host` refused, HTTP/2 `Host` against `:authority` (vectors 30–33).
- Case-insensitive removal of Abalone cookies and of upstream `Set-Cookie` for them; the `abalone-*` request and response header prefix reserved.
- Inbound `traceparent` and `X-Request-Id` replaced, never adopted (ADR 0013).
- Absolute URLs built from configured origins only (P14 reflected in endpoints).
- RFC 9112 §6.1 behaviour of hyper on CL plus TE (close after response) and RFC 9112 §2.2 permission for bare LF, as reported in FINDINGS.
- Streaming backpressure, cancellation propagation and revocation closing streams and WebSockets in the spike.
- Workflows: top-level `permissions: {}`, actions pinned by SHA, `persist-credentials: false`, no `pull_request_target`, cache saved only from `main`, no cache in the release job, gitleaks and Trivy checksum-verified, zizmor in CI.
- `deny.toml`: git and unknown registries denied, copyleft excluded, unmaintained and unsound advisories denied, second crypto stacks banned.
- Dockerfile: distroless static base pinned by digest, non-root UID, no shell, binary mode 0555; Dependabot covers Docker, Actions and Cargo with a 7-day cooldown.
