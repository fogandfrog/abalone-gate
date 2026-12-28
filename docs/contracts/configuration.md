# Configuration, v1

One TOML file (TOML 1.0), path given by `--config` or `ABALONE_CONFIG`. ADR 0003 records why; this document is the schema.

## 1. General rules

- Unknown keys are errors, at every level **(decision)**. A typo never silently falls back to a default.
- **Secrets are never inline.** Every secret is a `*_file` key holding an absolute path to a file mounted from a Kubernetes Secret. Abalone reads the file at startup, refuses it if it is world-readable, group-writable or world-writable (any of the mode bits `0o026`) **(decision)**, and keeps the content in zeroizing memory. Every secret of §3 goes through these checks, the upstream mTLS client key included (security review N2). Signing keys (§2.8) are read with the same checks by every command that loads them, `serve` and `abalone keys status` included. A path that is not a regular file (a FIFO, a device, a directory) is refused without being waited on: it is checked before opening, the file is opened non-blocking (symlinks followed, as Secret volumes use them), and the opened file is checked again, so a path replaced by a FIFO between the two checks cannot hang startup either (wave C reviews CX-FX-01, CX-F2-02). The configuration file itself therefore contains no secret and can live in git. No key of the schema takes a secret value, and unknown keys are errors, so an inline secret cannot be expressed at all (threat-model P16); the test suite checks that every secret-bearing key ends in `_file`. Kubernetes mounts Secret volumes with mode 0644 by default, which this check refuses: set `defaultMode: 0400` (or `0440` with an `fsGroup`) on the Secret volume.
- **Trusted files are not writable by others.** The configuration file and every CA, certificate, stylesheet and logo file (`listeners.internal_tls_cert_file`, `session_store.redis_ca_file`, `lookup.client_ca_file`, `upstreams.tls_ca_file`, `upstreams.tls_client_cert_file`, `pages.stylesheet_file`, `pages.logo_file`) hold no secret but decide policy and whom Abalone trusts, so they get the same checks as secret files except that world-readable is allowed: absolute path (the configuration file's path is resolved against the working directory), a regular file opened non-blocking, not group- or world-writable (mode bits `0o022`) **(decision)**, not empty, at most 1 MiB. A writable `client_ca_file`, for example, would let a local principal mint client certificates for the lookup API before the next restart. ConfigMap volumes with `defaultMode: 0444` or `0644` pass.
- Durations are strings with a unit: `"30s"`, `"5m"`, `"2h"`, `"7d"`. Sizes are strings with an IEC unit: `"7680B"`, `"8KiB"`, `"1MiB"` (`B`, `KiB`, `MiB`, `GiB`, powers of 1024). SI units (`KB`, `MB`) and bare numbers are refused **(decision)**.
- Identifiers (`id` fields) match `^[a-z][a-z0-9-]{0,62}$` and are unique within their table.
- Environment variables are not interpolated into the file **(decision)**. The only environment variables Abalone reads are `ABALONE_CONFIG` (path of this file), `ABALONE_LOG` (overrides `telemetry.log_level`), `ABALONE_OPERATOR` (who runs a CLI command, for its audit event), `HOSTNAME` (the replica name in audit events) and the standard `OTEL_*` variables (§2.13, ADR 0013).
- The process refuses to start on any validation error (§4) and prints every error, not only the first.

## 2. Schema

Defaults are shown; keys without a default are required.

### 2.1 Top level

| Key | Type | Default | Meaning |
|---|---|---|---|
| `version` | integer | | Must be `1`. |

### 2.2 `[listeners]`

| Key | Type | Default | Meaning |
|---|---|---|---|
| `public` | string | `"0.0.0.0:8080"` | Address for proxied traffic and `/.abalone/` endpoints. HTTP/1.1 and h2c with prior knowledge. |
| `internal` | string | `"0.0.0.0:9090"` | Address for health, readiness and metrics, over plain HTTP. Must differ from `public`. Never exposed through the load balancer. Serves the JWKS and the lookup API only with `[development] allow_insecure = true` (identity-jwt.md §8.3, lookup-api.md §2). |
| `internal_tls` | string | none | Optional third address serving the internal endpoints over TLS, including the JWKS for in-cluster verifiers that fetch keys rather than pin them, and the lookup API, which outside development is served only here (lookup-api.md §2). Required when any application sets `lookup.require_mtls` **(decision)**. TLS 1.3 only, with the same aws-lc-rs provider as outbound TLS: hybrid `X25519MLKEM768` key exchange first (dependencies.md). ALPN `h2` and `http/1.1`. No session resumption, so every connection presents its own certificate. Client certificates are requested but optional, so verifiers without one can still fetch the JWKS. A client certificate must chain to one of the applications' `client_ca_file` and be valid now, or the handshake fails; the lookup API then verifies it again against the CA of the application the token names (lookup-api.md §2). A handshake not finished within `limits.header_read_timeout` is dropped. On shutdown it stops with the plain internal listener (§2.12). |
| `internal_tls_cert_file` | path | | Server certificate chain for `internal_tls`: PEM, the server certificate first, then intermediates. |
| `internal_tls_key_file` | path | | Secret. Server key for `internal_tls`: one PEM private key (PKCS #8, SEC 1 or PKCS #1). |
| `external_scheme` | string | `"https"` | Scheme browsers use. Only `"https"` is allowed in v1 **(decision)**; `"http"` is accepted only with `[development] allow_insecure = true`. |
| `external_port` | integer | `443` | Port browsers use. A `Host` carrying any other explicit port matches no route (routing.md §2). |

### 2.3 `[trusted_proxies]`

| Key | Type | Default | Meaning |
|---|---|---|---|
| `peer_cidrs` | array of CIDR strings | inherits `cidrs` | TCP peers allowed to supply forwarding headers. An explicit list replaces inherited trust. `[]` trusts nobody. This list never adds exclusions to the chain walk. |
| `cidrs` | array of CIDR strings | `[]` | Skip these proxy addresses in the right-to-left walk (routing.md §7). Also trust them as direct peers when `peer_cidrs` is omitted. |
| `skip_cidrs` | array of CIDR strings | `[]` | Skip additional intermediate addresses in `X-Forwarded-For` or `Forwarded`. This list never grants direct peer trust. |
| `client_ip_header` | string | `"x-forwarded-for"` | One of `x-forwarded-for`, `cf-connecting-ip`, `forwarded`. |
| `proto_header` | string | `"x-forwarded-proto"` | Header carrying the original scheme from a trusted peer. Used only to refuse plain-HTTP requests that reached the load balancer: value `http` while `external_scheme = "https"`, an absent header, or any value other than `https` → 400 (routing.md §7). Never forwarded, whatever the name (routing.md §6.2 step 3). |

### 2.4 `[auth]`

| Key | Type | Default | Meaning |
|---|---|---|---|
| `origin` | string | | Central auth origin, `https://host` with no path. Also the JWT `iss`. Must be a host that has no route other than Abalone's own. |
| `session_idle_timeout` | duration | `"2h"` | ADR 0005. Range 5m–24h. |
| `session_absolute_timeout` | duration | `"24h"` | Range 1h–30d, ≥ idle. |
| `login_flow_ttl` | duration | `"10m"` | Pending OIDC flow lifetime. Range 1m–30m. |
| `signin_hop_ttl` | duration | `"5m"` | Pending cross-origin hop lifetime. Range 1m–15m. |
| `signin_code_ttl` | duration | `"30s"` | One-time code lifetime. Range 10s–60s. |
| `long_lived_recheck_interval` | duration | `"60s"` | Default for each route's `recheck_interval`: session re-check for upgraded connections and streaming responses. Re-checks are due at fixed times, one interval after the request was admitted and then every interval, however long each took and whenever the response head arrived (Codex review CX-F2-01). Until its response head arrives, a request that carries a session (`browser` routes) is re-checked whatever its response turns out to be, as that is not known yet: a re-check that closes then ends the request without a response (stream reset, status 0, completion `recheck`, audit-events.md §7). Closing does not wait for the client to read: a response that the client has stopped reading (HTTP/1.1 socket buffers full, HTTP/2 stream window at zero) is ended all the same, HTTP/1.1 by closing the connection, HTTP/2 by resetting the stream (`RST_STREAM` `CANCEL`, the connection stays open), and the upstream connection or stream is released with it. A re-check that finds the session revoked or expired closes the connection at once, also when the store answered late. One that finds the session store unavailable leaves it open; the second such re-check in a row closes it, and a successful re-check resets the count (owner decision 2026-12-10). A re-check still waiting for the store when the next one is due is abandoned: it and the one due then both count as failed, so the connection is closed (`store.unavailable` reason `timeout`). Counted from the due time of the last re-check that found the session valid (or from admission), a store outage therefore closes the connection two intervals later, plus the time the store takes to fail the re-check due then: exactly two intervals when the store does not answer at all, and less than three in every case, whatever `redis_timeout` is, whenever the response head arrived and whether or not the client reads the response. Range 10s–10m. |
| `max_nesting_depth` | integer | `2` | Maximum `chain` length accepted from outer Abalone deployments. Range 0–4. |

### 2.5 `[session_store]`

| Key | Type | Default | Meaning |
|---|---|---|---|
| `backend` | string | | `"redis"` or `"memory"`. `memory` refuses to start if `replicas_hint > 1`. The memory store never returns an expired entry; past 4,096 entries it also sweeps expired ones out of its map, at most once per 60 s, so a large store does not pay a full sweep on every operation (red-team S6). |
| `replicas_hint` | integer | `1` | Declared replica count, at least 1. Used for store validation and per-replica budgets. Above 1, concurrency limits are counted in Redis (§2.18). |
| `redis_url` | string | | Required for `redis`. `rediss://`, host and port and database index only; **no credentials in the URL** (refused). Plaintext `redis://` is accepted only with `[development] allow_insecure = true` (security review 2026-12-11): the ACL password and every sealed record would cross the network in clear, open to replay and deletion on the path (threat-model T39, T40). |
| `redis_username` | string | | ACL user. |
| `redis_password_file` | path | | Secret. |
| `redis_ca_file` | path | none | CA bundle for `rediss://`. |
| `redis_replicas_ack` | integer | `1` | Replicas `WAIT` must reach on revocation (ADR 0005). `0` disables `WAIT`. `WAIT` blocks for at most half of `redis_timeout`, so a shortfall is reported as such and not as a timeout: the deletion stays applied on the primary, the revocation is reported failed with `store.unavailable` reason `replication` (audit-events.md §3), logout still clears the cookie and redirects, and back-channel logout answers 503 so the provider retries. Above `0`, each revocation sends its reads, its writes and its `WAIT` on a Redis connection of its own, leased from a pool of at most 8 per Abalone process that serves nothing else, so `WAIT` covers exactly that revocation's writes and delays no other request; waiting for a free connection counts against `redis_timeout` (then reason `timeout`; that revocation deleted nothing, so logout answers 503 and keeps its cookies, endpoints.md §2.5, CX-FN-01), and if that connection is lost before `WAIT` answers, the revocation fails (reason `connection`) rather than waiting on another connection. |
| `redis_timeout` | duration | `"500ms"` | Per-operation timeout, `WAIT` included (it blocks for at most half of it). On timeout the request fails closed (503). At least `400ms` **(decision)**: Redis answers a `WAIT` up to 100 ms after its own timeout, and below that a replica shortfall would be reported as a timeout. |
| `key_prefix` | string | `"abalone:"` | Prefix for every Redis key. |

### 2.6 `[secrets]`

All required, except `session_encryption_key_previous_file`. Each file holds exactly 32 random bytes, raw or base64 (standard alphabet, padded); anything else is refused.

| Key | Used for |
|---|---|
| `session_encryption_key_file` | AES-256-GCM encryption of stored session data (ADR 0005). |
| `session_encryption_key_previous_file` | Optional, during rotation: the key being replaced. New data is written with the current key; both are tried for reading. |
| `sid_key_file` | Per-application `sid` derivation (identity-jwt.md §5). |
| `log_hash_key_file` | Keyed hash of session digests in logs (audit-events.md §2). |

`sid_key_file` and `log_hash_key_file` have no previous key, because they only produce values.

**Subkeys (decision).** No key is used for two purposes. From `session_encryption_key`, Abalone derives purpose-specific keys with HKDF-SHA256 (RFC 5869), empty salt, `info` = the label below:

| Derived key | From | `info` label |
|---|---|---|
| Store record encryption master | `session_encryption_key` | `abalone-store-aead-v1` |
| Logout CSRF token key | `session_encryption_key` | `abalone-logout-csrf-v1` |
| Store index key (keyed indexes, endpoints.md §7) | `session_encryption_key` | `abalone-store-index-v1` |
| Request slot key (key names of shared concurrency limits, §2.18) | `session_encryption_key` | `abalone-store-slots-v1` |

`sid_key` and `log_hash_key` each have a single purpose and are used directly, as identity-jwt.md §5 and §11 and audit-events.md §2 specify.

Rotating `session_encryption_key` therefore changes the index key too: during rotation, index lookups try the keys derived from both the current and the previous file. Request slots use the current one only: while replicas with the old and the new key run together, each group counts concurrency limits on its own.

### 2.7 `[[providers]]`

| Key | Type | Default | Meaning |
|---|---|---|---|
| `id` | identifier | | Named by routes; part of the redirect URI below. |
| `kind` | string | `"generic"` | `"generic"` or `"google"`. `google` switches on Google's known deviations: domain policy through `hd` only, no `max_auth_age` (Google does not honour `prompt=login` or `max_age`), no `end_session`, no groups (ADR 0011). |
| `issuer` | string | | Exact HTTPS OIDC issuer with a host, optional port and optional tenant path. Credentials, query strings and fragments are forbidden. Discovery is fetched only from `<issuer>/.well-known/openid-configuration`, over HTTPS. |
| `endpoint_hosts` | array of hostnames | | Hosts the provider's discovered endpoints (`authorization_endpoint`, `token_endpoint`, `jwks_uri`, `userinfo_endpoint`, `end_session_endpoint`) may use. Required. At runtime, a discovery document naming an endpoint on any other host is refused (provider unavailable). `config validate --online` prints the hosts discovery actually uses, the discovery URL's own included, and the listed hosts it does not use, to pin them (§4). For Google: `accounts.google.com`, `oauth2.googleapis.com`, `www.googleapis.com`, `openidconnect.googleapis.com`. |
| `endpoint_ports` | array of ports | `[]` | Ports the discovered endpoints may use besides the issuer's own (443 for `https://host`, or the port in `issuer`). At runtime, an endpoint on any other port of an allowed host is refused (provider unavailable): a discovery document cannot send the token request, which carries the client secret, to another service on that host. |
| `allow_private_addresses` | bool | `false` | Allow provider endpoints that resolve to private, loopback or link-local addresses (an in-cluster provider). Off: such addresses are refused (endpoints.md §3.3). |
| `client_id` | string | | OAuth client ID registered at the provider. |
| `client_secret_file` | path | | Secret. Client authentication `client_secret_basic` **(decision)**. |
| `scopes` | array | `["openid", "email", "profile"]` | Must include `openid`. |
| `id_token_algorithms` | array | | Required, no default **(decision)**: the operator states the provider's algorithm (Logto: `["ES384"]`; Google: `["RS256"]`). Allowed values: `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384`, `EdDSA`. `none` and `HS*` refused. All values of one provider must use one key type (RSA: `RS*` and `PS*`; EC: `ES*`; OKP: `EdDSA`): each provider's tokens are verified with one `jsonwebtoken` validation holding exactly these algorithms, and that library refuses a validation spanning key types (rule 15). |
| `fetch_userinfo` | bool | `false` | Fetch userinfo once at login (needed for `userinfo:` claim and groups sources). A userinfo response whose `sub` differs from the ID token's fails the login (OIDC Core §5.3.2). |
| `groups_claim` | string | none | Typed source of the user's groups (array of strings), for policies and role maps: `id_token:<claim>` or `userinfo:<claim>` (the latter requires `fetch_userinfo`). No fallback from one source to the other. Refused for `kind = "google"`. |
| `extra_authorize_params` | table of strings | `{}` | Extra authorization parameters, e.g. `{ hd = "example.com" }` for Google. `response_type`, `client_id`, `redirect_uri`, `scope`, `state`, `nonce`, `code_challenge*` cannot be set. |
| `required_claims` | table | `{}` | ID-token claims that must equal given values, e.g. `{ hd = "example.com", email_verified = true }`. Compared by JSON type and value: `true` does not match `"true"`. |
| `end_session` | bool | `true` | Use `end_session_endpoint` at logout if the provider advertises it. |
| `backchannel_logout` | bool | `false` | Accept OIDC back-channel logout tokens at `/.abalone/oidc/backchannel-logout/<id>`. A logout token naming a `sid` matches only sessions whose ID token carried the same `sid`: with a provider that puts `sid` in logout tokens but not in ID tokens, those logouts revoke nothing. Logins are not refused for it; `auth.login.succeeded` records whether the ID token carried `sid` (`backchannel_sid`) and an unmatched logout is audited as such (endpoints.md §3.4, security review H2), so check both after enabling it. |
| `picture_hosts` | array of hostnames | `[]` | Hosts the lookup API may fetch profile pictures from (lookup-api.md §5). Empty: no picture fetching. |
| `max_issuer_length` / `max_subject_length` | integer | `255` | A longer value at login fails the login. `max_subject_length` bounds `idp.sub` in the size budget; `idp.iss` counts as the configured `issuer` (identity-jwt.md §9). |

The redirect URI registered at the provider is `<auth.origin>/.abalone/oidc/callback/<provider id>`, one per provider (endpoints.md §3.3), so an authorization response can only be processed as coming from the provider whose callback it reached (mix-up defence, RFC 9700 §4.4).

### 2.8 `[[keys]]`

| Key | Type | Meaning |
|---|---|---|
| `alg` | string | `"EdDSA"`, `"ML-DSA-65"` or `"ES384"`. |
| `state` | string | `"next"`, `"active"` or `"retired"`. |
| `private_key_file` | path | Secret. PKCS#8 DER (identity-jwt.md §8.1). |

`kid` is computed, never configured.

### 2.9 `[[applications]]`

One per JWT audience.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `id` | identifier | | Named by routes. |
| `audience` | string | | JWT `aud`. Absolute URI, recommended `https://<primary host>`. Unique. |
| `logout_redirect_uri` | string | none | Default absolute HTTPS destination after logout from this application. Also accepted as a token destination. |
| `logout_redirect_uris` | array of strings | `[]` | Additional exact HTTPS destinations for browser [logout tokens](../logout.md). Same-origin paths need no entry. |
| `format` | string | `"jwt"` | `"jwt"` for compact JWT or `"jws"` for General JWS JSON. The legacy `"ES384+ML-DSA-65"` string defaults to JWS. |
| `algorithm` | string or array of strings | `"EdDSA"` | Choose `"EdDSA"`, `"ES384"` or `"ML-DSA-65"`. JWT requires a scalar and rejects even a one-element array. With explicit `format = "jws"`, a nonempty array requires every listed signature exactly once. Order is immaterial. No duplicates or unknown names. Provision an active key for each algorithm. See [assertion profiles](identity-jwt.md#general-jws-json). |
| `token_lifetime` | duration | `"60s"` | 30s–300s. |
| `max_assertion_bytes` | size | `"7680B"` | Size budget for the whole `Abalone-Assertion: <token>` header line, 1KiB–16KiB (identity-jwt.md §9). The ceiling keeps every token Abalone can issue within what verifiers accept (16 KiB, identity-jwt.md §10) **(decision)**; header lines above it also exceed most upstream servers' default header limits. |
| `accept_nested` | bool | `false` | Whether this application allows tokens carrying `chain` (only meaningful when Abalone itself is nested). Nested mode is not available yet (§2.16): for now it only reserves room for `chain` in the size budget. |
| `lookup` | table | disabled | §2.9.2. |
| `claims` | array of tables | `[]` | Extra claims in the token (§2.9.1). |
| `roles` | table | `{}` | Group → role map for the `roles` claim source, e.g. `{ "wiki-editors" = "editor" }`. |

#### 2.9.1 `[[applications.claims]]`

| Key | Type | Default | Meaning |
|---|---|---|---|
| `name` | string | | Claim name (identity-jwt.md §7). |
| `from` | string | | `id_token:<claim>`, `userinfo:<claim>`, `const` or `roles`. |
| `value` | any | | Only with `const`; must match `type`. |
| `type` | string | | `string`, `bool`, `integer`, `string_array`. |
| `max_length` | integer | | Required for `string`. |
| `max_items`, `max_item_length` | integer | | Required for `string_array`. |
| `required` | bool | `false` | A user without a value for this claim is refused (403). |
| `on_oversize` | string | `"omit"` | A value over its limits: `"omit"` leaves the claim out (403 if it is `required`), `"reject"` fails the request with 500. |

#### 2.9.2 `[applications.lookup]`

| Key | Type | Default | Meaning |
|---|---|---|---|
| `enabled` | bool | `false` | Serve the lookup API for this application. Outside development it is reached only on `listeners.internal_tls` (lookup-api.md §2). |
| `claims` | array of tables | `[]` | Same shape as `[[applications.claims]]`; may also name claims already in the token. Not counted in the size budget. |
| `picture` | bool | `false` | Serve the profile picture (lookup-api.md §5). |
| `require_mtls` | bool | `false` | Lookup calls must present a client certificate issued by `client_ca_file`. |
| `client_ca_file` | path | | Required with `require_mtls`. PEM, one or more CA certificates. Client certificates are verified against it on the `internal_tls` listener: a certificate must chain to the `client_ca_file` of the application named by the token's `aud`, not to another application's (lookup-api.md §2). Use a CA that issues certificates for this application only and that no other namespace can obtain certificates from, never the CA of Abalone's own server certificate: a CA shared with other workloads leaves `client_cert_subjects` as the only separation (deployment.md §5.1, security review H1). |
| `client_cert_subjects` | array | `[]` | Allowed client certificate names, each matched against SANs of its own type only, exactly (case included; no wildcard). An entry with a scheme is an absolute URI (RFC 3986 §4.3, no fragment; a SPIFFE ID such as `spiffe://example.com/ns/mcpportal/sa/mcpportal`) and matches only a URI SAN. Any other entry must be a DNS name (ASCII letters, digits and hyphens, labels of 1 to 63 bytes neither starting nor ending with a hyphen, at most 253 bytes, no trailing dot, not an IP address) and matches only a DNS SAN: a URI SAN `admin.example.com` never satisfies the entry `admin.example.com`, so DNS name constraints on a CA cannot be sidestepped with a URI SAN. An entry that is neither is refused (§4 rule 17). A URI SAN that is not an absolute URI, and a DNS SAN that is not a DNS name in this sense, match no entry. |
| `rate_limit_per_second` | integer | `50` | Per application, across replicas approximately (per replica: divided by `replicas_hint`). |

### 2.10 `[[upstreams]]`

| Key | Type | Default | Meaning |
|---|---|---|---|
| `id` | identifier | | Named by routes. |
| `url` | string | | `https://`, host and optional port only, no path, query, fragment or credentials. Plain `http://` requires `allow_plaintext = true`, or `[development] allow_insecure = true`, which release builds refuse. |
| `allow_plaintext` | bool | `false` | Accepts an `http://` `url` for this upstream only, for an application on the same machine (ADR 0002). Only `public` and `upstream-auth` routes may use such an upstream, and no TLS setting may be set on it (§4 rule 8). Abalone connects to private addresses only: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` and `fc00::/7` except the cloud metadata addresses `fd00:ec2::/32` and `fd20:ce::254`. It checks the resolved addresses of every new connection, WebSocket ones included, and dials only addresses it checked; other addresses in a mixed DNS answer are skipped. If none is left, the request fails like any other failed connection (502), and an operational log line (`warn`) names the upstream and the refused address, at most every 10 s per upstream. **Abalone cannot check that the traffic stays on one machine: that is the operator's responsibility, and HTTPS remains required between machines** (deployment.md §10). |
| `tls_ca_file` | path | system roots refused **(decision)** | Required for `https://`: upstream certificates are verified against this CA only. |
| `tls_server_name` | string | host of `url` | Name sent in the TLS handshake and checked against the upstream's certificate. |
| `trust_domain` | identifier | the upstream's `id` | Upstreams sharing a value are declared one trust domain: they may share a host and an application (§4 rules 18–19). |
| `path_semantics` | string | `"lax"` | `"lax"` or `"strict"`. `strict` asserts the upstream matches paths case-sensitively, keeps trailing slashes significant and does not strip `;` parameters; between two routes on strict upstreams the route-stability check then compares only the strict normal form, in which escaped `! $ & ' ( ) * + , = : @` are decoded as every upstream does, and nothing else changes; format suffixes (`/admin.json` read as `/admin`) are not compared between them either (routing.md §3.1). |
| `max_request_header_bytes` | size | `"16KiB"` | Largest request head the upstream accepts (Node's default is 16 KiB). `config validate` refuses a route whose worst-case forwarded head (`limits.max_header_bytes` + the application's `max_assertion_bytes` + Abalone's own headers, 1 KiB) exceeds it. Range 8KiB–1MiB. The defaults do not fit together (32 KiB + 1 KiB already exceeds 16 KiB), so every configuration sets this to what the upstream really accepts, or lowers `limits.max_header_bytes` **(decision: refused rather than guessed)**. |
| `tls_client_cert_file`, `tls_client_key_file` | path | none | Client certificate for mutual TLS; the key file is a secret, read with the checks of §1 (rule 13). |
| `http2` | bool | `false` | Use HTTP/2 to the upstream (h2 over TLS via ALPN, or h2c prior knowledge over plain HTTP). |
| `connect_timeout` | duration | `"5s"` | Time to open a connection. |
| `response_header_timeout` | duration | `"60s"` | Time to the first response byte. |
| `pool_idle_timeout` | duration | `"90s"` | An idle pooled connection is closed after this long. |
| `max_idle_connections` | integer | `32` | Idle connections kept for reuse. |
| `allow_underscore_headers` | bool | `false` | Forward request headers whose name contains `_`, which Abalone otherwise drops before routing (routing.md §6.1). Names that, with `_` read as `-`, are on a deny-list, nominated by `Connection`, hop-by-hop or replaced by Abalone are still removed. Set it only for an upstream that does not map header names to variables (CGI, WSGI, Rack, PHP-FPM): on those, `X_Forwarded_User` and `X-Forwarded-User` are the same field. |

### 2.11 `[[routes]]`

| Key | Type | Default | Meaning |
|---|---|---|---|
| `id` | identifier | | Reported in audit events and `abalone explain`. |
| `host` | string | | Exact lowercase hostname. No wildcard in v1 **(decision)**. |
| `path` | string | | `"/prefix"` (segment-boundary prefix) or `"=/exact"` (routing.md §3). |
| `mode` | string | | `"public"`, `"browser"` or `"upstream-auth"`. |
| `upstream` | string | | Upstream `id`. |
| `application` | string | | Application `id`. Required for `browser`, forbidden otherwise. |
| `provider` | string | the only provider | Provider `id`. Required for `browser` when several providers exist. Every `browser` route on one host names the same provider (§4 rule 20): an origin session belongs to exactly one provider. |
| `policy` | table | | Required for `browser` (§2.11.1). |
| `allowed_origins` | array of origins | `[]` | Extra origins (`https://host[:port]`) accepted by the origin check of routing.md §5.4. `browser` only. |
| `allow_service_worker` | bool | `false` | Accept requests carrying `Service-Worker: script` on this route (routing.md §5.1). `browser` only. |
| `cache_control` | string | `"abalone"` | `"abalone"` (routing.md §6.3 step 4 rewrites caching headers) or `"upstream"` (skip that rewrite, listed by `config validate`). |
| `response_headers` | table of strings | `{}` | Static replacements on proxied responses only, before the cache rewrite (routing.md §6.3 step 3a). |
| `recheck_interval` | duration | `auth.long_lived_recheck_interval` | Session re-check for upgraded connections and streaming responses on this route, at fixed times from admission, also while the request waits for its response head and whether or not the client reads the response: revocation or expiry closes at once, a session store outage on the second failed re-check in a row, or when a re-check is still waiting for the store as the next one falls due (§2.4, Codex review CX-F2-01). Range 10s–10m. |
| `max_concurrent_upgrades` | integer | `100` | Per replica: concurrent upgraded connections on this route; a further upgrade gets 503. Per session: at most a tenth of it, minimum 4, then 429. An upgrade request holds a slot from when it is forwarded until its tunnel closes; the slot is released earlier if the upstream does not accept the upgrade, or if the client connection closes before the `101` was written in full. |
| `request_limits` | array of `request_limits` ids | `[]` | The rate and concurrency limits this route applies (§2.18). At most 4. |
| `forward_authorization` | bool | `true` | Forward the client's `Authorization` header. |
| `preserve_host` | bool | `true` | Send the canonical external host as `Host` upstream; `false` sends the upstream's host. |
| `allow_upgrade` | bool | `false` | Allow `Upgrade: websocket`. |
| `allow_semicolon` | bool | `false` | Accept `;` in paths (routing.md §1.3). Refused on a route whose upstream is `strict` (§4 rule 29). |
| `max_body` | size | `"10MiB"` | Request body limit. Exceeded before forwarding: 413. Exceeded after forwarding has begun: both the client and upstream streams are reset (HTTP/2 `RST_STREAM`, HTTP/1.1 connection close); no response is synthesised. |
| `body_read_timeout` | duration | `"30s"` | Longest pause between two received body chunks. Over: as `max_body` overflow. |
| `request_timeout` | duration | `"300s"` | Total time for a non-streaming request, from the first request byte to the last response byte. Enforced whether or not the client reads: no response byte is forwarded after it, also when the upstream's are always ready, and a response still being sent then is ended, HTTP/1.1 by closing the connection, HTTP/2 by resetting the stream (`RST_STREAM` `CANCEL`), with the upstream request (completion `timeout`; Codex review CX-FN-02). A response is still being sent until its last frame has been handed to the connection: on HTTP/2, until the stream's flow control accepts it (at least one byte of window), so a last frame held for want of the client's window is ended too (Codex review CX-F3-02), and what HTTP/2 accepted but could not send yet is bounded as threat-model.md T8 states; on HTTP/1.1, once it is in the connection's write buffer, whose flushing `limits.idle_timeout` bounds (§2.12). The request body goes with the request, also when the upstream answered early and is not reading it: the client's body is released (HTTP/2: its stream reset) and nothing more of it is forwarded; an HTTP/2 upstream's stream is reset with the chunk it had not accepted yet (Codex review CX-F3-01). The same holds for every bound of a response: `stream_max_duration`, re-checks (§2.4) and shutdown. |
| `stream_max_duration` | duration | `"24h"` | Absolute ceiling for streaming responses and upgraded connections, counted from admission and enforced whether or not the client reads, as re-checks are (§2.4, Codex review CX-F2-01), and ending a streaming response and its request as `request_timeout` ends a non-streaming one (Codex reviews CX-F3-01, CX-F3-02). A response is **streaming** if its `Content-Type` is `text/event-stream`, or it has no `Content-Length` and the route sets `streaming = true`; streaming responses are bounded by `limits.idle_timeout` between bytes and by this ceiling, not by `request_timeout` **(decision)**. Range 1m–7d. |
| `streaming` | bool | `false` | Treat responses without `Content-Length` as streaming (above). Without it, a chunked download is bounded by `request_timeout`. |
| `strip_request_headers` | array | `[]` | Extra request headers to remove, in addition to the built-in list (routing.md §6). |
| `untrusted_content` | bool | `false` | The upstream serves untrusted HTML (artifact previews, ADR 0014). Forbids `mode = "browser"`, and the host must share its last two labels with no `browser` route host and not with the auth origin's host: untrusted content needs a domain of its own (§4 rule 21, owner decision 2026-12-11). |
| `trailers` | bool | `false` | Forward request and response trailers, after header hygiene (routing.md §6.2 step 2a, §6.3 step 5). Without it both are dropped and `Trailer` headers removed. gRPC needs it (with `http2 = true` on the upstream). |
| `allow_clear_site_data` | bool | `false` | Forward the upstream's `Clear-Site-Data` without its `"cookies"`, `"storage"` and `"*"` directives. Without it the header is removed (routing.md §6.3 step 3). |

`response_headers` accepts only `Content-Security-Policy`, `Strict-Transport-Security`, `Referrer-Policy`, `Permissions-Policy`, `X-Content-Type-Options`, `Cache-Control` and `Pragma`. Names are case-insensitive and must be unique. Configuration parsing rejects all other names (including cookies, framing, hop-by-hop and gateway fields). Values must be nonempty ASCII HTTP field values without leading or trailing whitespace. Abalone checks field syntax only. The deployment supplies the policies. Omit `Cache-Control` to preserve per-asset caching subject to the usual cache rewrite.

#### 2.11.1 `[routes.policy]`

Access is granted if **any** allow rule matches and no deny rule matches. An empty policy is a validation error **(decision)**; to allow every authenticated user, write `allow_any_authenticated = true` explicitly.

| Key | Type | Meaning |
|---|---|---|
| `allow_any_authenticated` | bool | Any user whose session was created by a login with the route's provider. A session from another provider never matches: it is not valid on this route at all (routing.md §5.2). |
| `allow_subjects` | array of `{ iss, sub }` | Provider issuer and subject pairs. `iss` must be the route's provider's issuer. |
| `allow_groups` | array | Groups from the provider's `groups_claim`. |
| `allow_email_domains` | array | `kind = "generic"` only. Matches only if `email_verified` is the JSON boolean `true` in the ID token and `email` contains exactly one `@` after a non-empty local part. Both sides are compared in canonical form: UTS #46 processing to ASCII (`idna` crate; non-transitional mapping, STD3 rules, DNS length limits, punycode A-labels), lowercased, without the trailing dot. Configured domains may be written in any form that converts (Unicode, mixed case, trailing dot) and are stored converted; one that does not convert, or is an IP address or address literal, is refused by `config validate` (rule 1). A verified email whose domain does not convert refuses the login (endpoints.md §3.3, reason `provider_string_invalid`). Conversion maps case, width and compatibility variants to one form (`ＥＸＡＭＰＬＥ.com` is `example.com`), but different code points stay different domains: a confusable such as `exаmple.com` with a Cyrillic `а` converts to an `xn--` A-label and never matches `example.com`. |
| `allow_hosted_domains` | array | `kind = "google"` only: matches if the ID token's `hd` claim equals one of the values (Google Workspace membership). Google consumer accounts carry verified addresses on any domain, so the email suffix is never used there (threat-model P8). Configured values are converted and stored as `allow_email_domains` values are (`Example.COM.` is stored as `example.com`); one that does not convert is refused by `config validate` (rule 1). The `hd` claim is compared as received, byte for byte, with the stored values: Google sends it in lowercase ASCII. |
| `deny_subjects` | array of `{ iss, sub }` | Always refused, overrides allows. |
| `max_auth_age` | duration | The ID token must supply `auth_time`. The stored authentication time must fall between `now - max_auth_age` and `now`, inclusive (identity-jwt.md §3.1). If either check fails, navigations trigger login with `prompt=login` and `max_age`. Other requests get 401. Refused on `kind = "google"` providers, and with `--online` on providers whose discovery does not list `auth_time` in `claims_supported`. Checked when a request is admitted only: the re-checks of upgraded connections and streaming responses (§2.4, `recheck_interval`) look for revocation and expiry, not for `max_auth_age`, so a WebSocket or event stream admitted just before the login gets too old stays open until revocation, session expiry or `stream_max_duration` (wave C review S2). |

### 2.12 `[limits]`

| Key | Default | Meaning |
|---|---|---|
| `max_header_bytes` | `"32KiB"` | Total request header size. Over: 431. On HTTP/2 it is also the advertised `SETTINGS_MAX_HEADER_LIST_SIZE`: a larger header list gets 431 or a stream reset, and a header block may use at most max(5, 1.25 × this ÷ 16 KiB) `CONTINUATION` frames before the connection is closed with `GOAWAY` `ENHANCE_YOUR_CALM` (h2's limit). Range 8KiB–64KiB (hyper panics below 8 KiB). |
| `max_headers` | `100` | Header count. Over: 431. |
| `max_uri_bytes` | `"8KiB"` | Request target length. Over: 414. |
| `header_read_timeout` | `"10s"` | HTTP/1.1: time from the first byte of a request head to its end; an idle keep-alive connection is bounded by `idle_timeout` instead. HTTP/2, where Abalone does not see where a header block starts: time from the first byte of the connection to its first complete request (connection preface, `SETTINGS`, the first header block and its `CONTINUATION` frames), whatever other frames arrive meanwhile. Over: the connection is closed without a response. A later HTTP/2 header block is bounded by the `idle_timeout` rules and by the `CONTINUATION` limit of `max_header_bytes`; h2 forbids interleaving, so a connection carries at most one incomplete header block (wave B review, RT-I1). |
| `idle_timeout` | `"120s"` | A connection with no bytes in either direction is closed. HTTP/2 also: a connection with no open request for this long (counted from the end of its last request) is closed, whatever frames (`PING`, `SETTINGS`, `WINDOW_UPDATE`, `PRIORITY`) keep bytes flowing; and a client that sent no request head, body data or `PING` acknowledgement for this long gets a keep-alive `PING`, which it must acknowledge within 20 s (or this value, if shorter) or the connection is closed, its unfinished requests ending with completion `timeout` (with the bound of audit-events.md §7 on how long their summaries wait for that cause, Codex review CX-F2-03). |
| `max_connections` | `10000` | Connections the public listener holds at once, per replica; beyond it new connections wait in the accept queue. An upgraded (WebSocket) connection keeps its slot until the tunnel closes. The internal listeners do not draw on it: `internal` and `internal_tls` share a fixed budget of their own, 1,024 connections per replica (not configurable; beyond it their new connections wait in the accept queue too), so public load cannot starve health probes and lookups and the internal listeners cannot starve the public one. A replica holds at most `max_connections` + 1,024 client connections. |
| `login_starts_per_ip` | `30` | Token bucket per client address, per replica: sign-in hops and OIDC flows started per minute, burst 30. The address is the one the proxy resolved (routing.md §7); IPv6 addresses share a bucket per /64. Over: 429. At most 65 536 addresses are tracked per replica; past that, refilled buckets are dropped and, while all are active, new addresses share one bucket. A rate, not a count of pending logins, so an attacker (or a spoofed address, routing.md §7) can deny a shared address at most for the seconds the bucket takes to refill, not for the flow TTL **(decision)**. |
| `max_pending_logins` | `100000` | Global ceiling on pending hop and flow records in the store (counted per replica as this divided by `session_store.replicas_hint`: the records this replica created, each until its TTL, `signin_hop_ttl` or `login_flow_ttl`, has passed, used or not). Over: 429 for new logins; existing sessions are unaffected. |
| `max_h2_streams` | `200` | Concurrent HTTP/2 streams per connection, advertised as `SETTINGS_MAX_CONCURRENT_STREAMS`; a stream over it is refused (`RST_STREAM`). The other HTTP/2 bounds are fixed: at most 20 streams reset by the client before Abalone accepted them (rapid reset, [CVE-2023-44487](https://www.openadvisories.org/vuln/CVE-2023-44487)) and 1024 streams reset by Abalone for the client's protocol errors, then `GOAWAY`; at most 100 empty `DATA` frames per connection, then `GOAWAY` `ENHANCE_YOUR_CALM`; one pending `PING` and one pending `SETTINGS` acknowledgement at a time (threat-model T7). |
| `shutdown_grace` | `"25s"` | On SIGTERM or SIGINT: readiness answers 503 `draining`, the public listener stops accepting and sends HTTP/2 `GOAWAY`, and in-flight non-upgraded requests get up to this long to finish, while the internal listeners keep serving. Then every connection left, on every listener, is closed: upgraded connections, streams and any request still in flight, which gets no response (an internal lookup included). The internal listeners stop accepting, telemetry is flushed (OTLP export, audit-events.md §6), and the process exits with status 0. One deadline counts from the signal: the process exits within this plus a fixed cleanup budget of 5 s, whatever is still pending (a collector that does not answer is given up on). Upgraded connections are closed at the TCP level without a WebSocket close frame, because Abalone forwards their bytes without parsing WebSocket frames: clients see close code 1006 and reconnect (to another replica) **(decision)**. The pod's `terminationGracePeriodSeconds` must exceed the preStop sleep plus this plus 5 s (deployment.md). |

HTTP/2 control frames (all types except `DATA`, `HEADERS` and `CONTINUATION`, which have separate limits) are also subject to fixed admission budgets before hyper processes them: 1,000 units/s per connection and 20,000 units/s shared across connections, each with four seconds of burst capacity. A frame costs one unit plus one per 16 payload bytes; oversized `SETTINGS` frames therefore cost more. Exceeding either budget closes the connection. Public and internal connections have separate shared budgets, preserving internal capacity during a public-listener flood. These limits apply to acknowledgements, resets of accepted streams and unknown extension frames too; they require no payload buffering. They complement the edge limits and the h2 memory bounds above (threat-model T7, R11).

### 2.13 `[telemetry]`

| Key | Default | Meaning |
|---|---|---|
| `log_format` | `"json"` | `"json"` or `"pretty"`. Accepted, but **has no effect yet**: output is always JSON. |
| `log_level` | `"info"` | `"trace"`, `"debug"`, `"info"`, `"warn"` or `"error"`: operational log level of Abalone's own crates; audit events are always emitted. Dependencies (hyper, h2, rustls, redis, opentelemetry) are capped at `info` whatever this or `ABALONE_LOG` says **(decision)**: their debug and trace output contains header values and commands. |
| `log_email` | `false` | Include `email` in audit events (audit-events.md). |
| `deployment` | `""` | Free label added to every event and span, e.g. `"prod"`. |

OTLP export is configured only through the standard `OTEL_*` environment variables and is off unless `OTEL_EXPORTER_OTLP_ENDPOINT` is set. It sends traces, logs and metrics over OTLP/HTTP with protobuf encoding to `<endpoint>/v1/traces`, `/v1/logs` and `/v1/metrics`, over HTTPS (server certificates checked against the Mozilla root set built into the binary). Every endpoint variable that is set must be an `https://` URL, or an `http://` URL whose host is loopback (`localhost`, `127.0.0.0/8`, `[::1]`: a collector in the same pod), without credentials; otherwise Abalone refuses to start. Plain `http://` to any other host is accepted only with `[development] allow_insecure = true` (security review 2026-12-11): audit events and logs carry user identifiers, and `OTEL_EXPORTER_OTLP_HEADERS` usually a collector token. The variables read:

| Variable | Meaning |
|---|---|
| `OTEL_EXPORTER_OTLP_ENDPOINT` | Base URL of the collector; turns export on. |
| `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT`, `OTEL_EXPORTER_OTLP_LOGS_ENDPOINT`, `OTEL_EXPORTER_OTLP_METRICS_ENDPOINT` | Full URL for one signal, used as is in place of the base URL. |
| `OTEL_EXPORTER_OTLP_HEADERS`, `OTEL_EXPORTER_OTLP_TRACES_HEADERS`, `OTEL_EXPORTER_OTLP_LOGS_HEADERS`, `OTEL_EXPORTER_OTLP_METRICS_HEADERS` | Extra request headers, `key=value` pairs separated by commas, for example a collector token; a per-signal variable replaces the general one for its signal. Set them from a Kubernetes Secret, not in the manifest. |
| `OTEL_METRIC_EXPORT_INTERVAL` | Milliseconds between two metric exports; default `60000`. Metrics are also exported once at shutdown. |
| `OTEL_SDK_DISABLED` | `true` turns export off whatever the endpoint. |

Each export request times out after 10 s. Records wait in a queue of 8,192 for export; when it is full they are dropped, so a slow or unreachable collector never delays a request. A batch whose export fails (collector unreachable, wrong token) is dropped too, without a retry. Both are counted in `abalone_otlp_dropped_total`. At shutdown, exporting what is queued and a last metric collection takes at most 5 s, then the rest is lost (stdout keeps the complete audit record). Metrics are cumulative, with the names, descriptions, units and labels of `GET /metrics` (audit-events.md §6.1). Each metric keeps every label combination the configuration allows (its routes and applications times the fixed sets of outcome codes, status classes, reasons and record types), at least 2,000 and at most 1,000,000 per metric; past that bound, which takes about 5,000 routes, the OpenTelemetry SDK merges the excess into one series labelled `otel.metric.overflow=true`.

#### `[telemetry.error_reporting]`

Sends Abalone's internal errors (audit-events.md §8) to Sentry or GlitchTip. Off unless the table is present.

| Key | Default | Meaning |
|---|---|---|
| `dsn_file` | | Secret. File holding the project's DSN, `https://<key>@<host>[:port][/<prefix>]/<project id>`. Surrounding whitespace is ignored. |

The DSN must be `https://`, or `http://` to a loopback host; plain `http://` elsewhere only with `[development] allow_insecure = true`. The older form with a secret key (`<key>:<secret>@`) is refused. The server's certificate is checked against the Mozilla root set built into the binary, as for OTLP, so one from an internal CA is refused. `telemetry.deployment` becomes the event's environment.

One request is sent per report, with a 10 s timeout and no retry. Up to 64 reports wait in a queue. A report that does not fit, or that the server does not accept, is dropped and counted in `abalone_error_reports_dropped_total`. Shutdown sends what is queued within the same 5 s as the OTLP export.

### 2.14 `[pages]`

| Key | Default | Meaning |
|---|---|---|
| `default_language` | `"en"` | `"en"` or `"fr"`. |
| `redirects` | `{}` | Error code → external HTTPS URL, e.g. `{ access_denied = "https://help.example.com/denied" }`. Abalone appends `?code=<code>` and nothing else. Codes: endpoints.md §4. |
| `stylesheet_file` | none | Local CSS replacing the built-in stylesheet, read at startup. Limit 64 KiB. |
| `stylesheet_url` | none | Direct browser link to an HTTPS stylesheet on a trusted DNS host. Credentials and fragments are forbidden. Mutually exclusive with `stylesheet_file`. |
| `product_name` | none | Escaped brand text above the heading, up to 128 UTF-8 bytes. |
| `logo_file` | none | Local public PNG image, read at startup. Limit 256 KiB. |

With neither stylesheet setting, the responsive built-in theme follows the browser's light or dark preference. For a custom theme, copy [pages.css](../../crates/abalone-oidc/src/pages.css) and adjust the color variables under `:root` and `prefers-color-scheme`. Either CSS setting replaces the full stylesheet.

The browser requests `stylesheet_url` directly with no page referrer, subject to the asset server's caching policy. Abalone never fetches that URL. The stylesheet host sees browser requests and controls the appearance of authentication forms. Use a trusted origin, keep credentials out of the URL and avoid cross-origin redirects. A failed load leaves the page unstyled. External images, scripts and custom fonts remain blocked. When a logo is configured, same-origin images are allowed.

### 2.15 `[development]`

| Key | Default | Meaning |
|---|---|---|
| `allow_insecure` | `false` | Allows `external_scheme = "http"`, cookies without `Secure` (names then lose the `__Host-` prefix), plaintext `http://` upstreams without the limits of `allow_plaintext` (§2.10), plaintext `redis://`, plain `http://` OTLP export to a host that is not loopback (§2.13), and the JWKS and the lookup API on the plain internal listener. Refused unless the binary is a debug build **(decision)**. |

### 2.16 `[[outer_issuers]]` (nested mode; transport pending owner decision)

For an inner Abalone fronted by an outer one (ADR 0010, now *proposed*). **Not available yet: a file that uses these keys or `mode = "nested"` is refused.** The keys below are settled; how the outer → inner link is authenticated (ADR 0010 requires mutual TLS, ADR 0002 excludes inbound TLS) is an open owner decision, so nested mode is not part of wave B.

| Key | Type | Meaning |
|---|---|---|
| `id` | identifier | |
| `issuer` | string | The outer deployment's `iss`, exact. |
| `audience` | string | The `aud` the outer deployment uses for this inner deployment. |
| `algorithm` | string | `"EdDSA"` or `"ML-DSA-65"`; the only algorithm accepted. |
| `keys` | array of JWKs | Pinned public keys (default and recommended), or: |
| `jwks_url` + `jwks_ca_file` | string, path | An `https://` JWKS URL verified against this CA only. |
| `allowed_idp_issuers` | array | Provider issuers this outer deployment may assert in `idp.iss`. An `idp.iss` outside the list is refused, so a less-trusted outer gateway cannot claim the inner deployment's own provider's users. |

Routes consume it with `mode = "nested"` and `outer_issuer = "<id>"`, plus the usual `application` and `policy`. Policy rules on `allow_subjects` compare against the carried `idp` pair; `max_auth_age` compares against the carried `auth_time` and can only refuse (403 with reason `auth_too_old`), since the inner deployment runs no login.

### 2.17 `[proxy]`

| Key | Type | Default | Meaning |
|---|---|---|---|
| `response_via` | boolean | `true` | Append Abalone's hop to `Via` on proxied responses (routing.md §6.3). Set to `false` to retain only the existing chain. |

To disable the addition globally, add this table to the configuration.

```toml
[proxy]
response_via = false
```

### 2.18 `[[request_limits]]`

Limits how often, or how many at once, requests enter a route (ADR 0016). A route applies the limits its `request_limits` names (§2.11) and none by default. The count belongs to the limit, not to the route: routes that name the same limit share its budget.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `id` | identifier | | Named by routes; the `limit` label of the metric. |
| `key` | string | | What is counted separately: `"client_ip"` (the address of routing.md §7; IPv6 per /64), `"user"` (the identity's `sub`, across all its sessions; `browser` routes only) or `"total"` (every caller together). |
| `requests` | integer | | Rate limit: requests allowed per `per`, refilled continuously. 1–1,000,000. |
| `per` | duration | | Rate limit: the period. 1s–1h. |
| `burst` | integer | `requests` | Rate limit: requests that may arrive at once after a quiet time. 1–1,000,000. |
| `concurrent` | integer | | Concurrency limit: requests open at the same time. 1–10,000. Excludes the three keys above. |
| `methods` | array of strings | every method | Methods the limit applies to, in uppercase. `GET` does not include `HEAD`. |
| `action` | string | `"enforce"` | `"observe"` counts what would be refused and refuses nothing. |

- **Order.** `client_ip` before the session is read, `user` once the policy allows the request, then `total`. A refused request keeps the tokens it took and gives back its slots. On `browser` routes, a request without a valid session reaches only `client_ip`, and so does a CORS preflight.
- **Slots.** A request holds its slot until it ends (audit-events.md §7), so a stream holds one until it closes. `request_timeout` and `stream_max_duration` bound it, whether or not the client reads.
- **Upgrades.** A WebSocket upgrade is checked like any request, and gives its slot back when the tunnel opens: `max_concurrent_upgrades` limits open tunnels. An upgrade request that gets an ordinary answer keeps its slot until that answer ends.
- **Refusal.** 429 `request_limited` with `Retry-After`: seconds until the next token, or 5 for a concurrency limit. A `total` concurrency limit answers 503 `unavailable` instead, with `Retry-After: 5` (routing.md §5.2). With a page redirect configured for the code (§2.14), a navigation gets that redirect instead; never point it at a route under the same limit.
- **Replicas.** Rates are counted in each replica's memory and start afresh with the process. `client_ip` and `user` rates apply per replica, undivided. A `total` rate, and its burst, are divided by `session_store.replicas_hint`, at least 1.
- **Shared slots.** Concurrency limits are counted in memory with `replicas_hint = 1`, whatever the session store, and together in Redis above that. A request on such a route then waits for one Redis round trip per check (`client_ip`; `user` and `total` together), at most `redis_timeout` and never more than 1 s. A slot expires after 30 s and is renewed every 10 s while its request is open (*proposed default*), so those of a crashed replica free themselves. A slot that Redis lost while its request is open is put back, even over the limit.
- **Redis fails.** No request is refused for it: each replica counts alone, at the full limit and including the slots it already holds, and asks Redis again every second (*proposed default*). Up to `replicas_hint` times the limit can be open meanwhile. The log says when that starts (`warn`, with the reason) and ends (`info`). `abalone_store_up` and `store.unavailable` do not report it.
- **Rolling update.** Each replica applies its own `concurrent` to the shared count, so a caller can reach the higher of two values while both run. Open requests are never cut off. Replicas of beta 14 or earlier refuse `concurrent` with `replicas_hint` above 1: update the image no later than the configuration. A replica that still counts in memory does not see the shared count: until it is gone, a caller can hold up to twice the limit.
- **Memory.** A rate limit tracks at most 65,536 callers. Refilled ones are dropped; when all are active, the one with the most tokens left among 8 picked at random is forgotten. A concurrency limit tracks only callers with a request open.
- **Not limited.** `/.abalone/` paths, requests that match no route, WebSocket messages and session re-checks.

```toml
[[request_limits]]
id = "api-per-client"
key = "client_ip"
requests = 300
per = "60s"
burst = 100

[[request_limits]]
id = "reports-per-user"
key = "user"
concurrent = 3
```

Then, on a route, `request_limits = ["api-per-client", "reports-per-user"]`. Start with `action = "observe"`, read `abalone_request_limited_total{action="observe"}` (endpoints.md §6) on real traffic, then enforce.

## 3. Secrets summary

| Key | Content |
|---|---|
| `session_store.redis_password_file` | Redis ACL password |
| `secrets.*_file` | 32-byte keys |
| `providers.client_secret_file` | OIDC client secret |
| `keys.private_key_file` | Signing keys |
| `upstreams.tls_client_key_file` | mTLS client key |
| `listeners.internal_tls_key_file` | Internal TLS server key |
| `telemetry.error_reporting.dsn_file` | Sentry or GlitchTip DSN |

## 4. Validation rules (`abalone config validate`)

The configuration is refused if any of these holds:

1. Unknown key, wrong type, value out of range, missing required key, or `version` ≠ 1.
2. Duplicate `id` within a table; duplicate application `audience`.
3. A route references an unknown upstream, application or provider.
4. Two routes on the same host with the same path specificity (routing.md §3), or any route path whose upstream-normal form (routing.md §3.1) is equal to or under `/.abalone` (so `/.ABALONE` too).
5. A route on the auth origin's host.
6. `browser` route without `application` or `policy`; `application` on a non-`browser` route; empty policy; `untrusted_content` with `browser`.
7. A route path that is not itself canonical (routing.md §1.3) or a host that is not canonical (§1.2).
8. Upstream `url` with a path, query, fragment or credentials; plaintext `http` without `allow_plaintext` on that upstream or `[development] allow_insecure`; `https` upstream without `tls_ca_file`; client cert without key or the reverse. With `allow_plaintext = true`, also: an `https` `url`; `tls_ca_file`, `tls_server_name`, `tls_client_cert_file` or `tls_client_key_file` on the same upstream; an IP literal outside `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` and `fc00::/7`, except the cloud metadata addresses `fd00:ec2::/32` and `fd20:ce::254` (IPv4-mapped addresses are read as IPv4); a `browser` route on that upstream, whose signed assertion would cross the network unencrypted (threat-model T46). Host names are not resolved here: the address rule applies to them when Abalone connects (§2.10).
9. Key rules: identity-jwt.md §8.4; unreadable or malformed key file; key `alg` mismatch.
10. An application whose algorithm has no `active` key.
11. Claim mapping errors: reserved or duplicate name, missing length limits, `const` value of the wrong type, `roles` source without `roles` map or without provider `groups_claim`.
12. Worst-case assertion header line above `max_assertion_bytes` (identity-jwt.md §9), with the computed size in the message.
13. Secret files (every key of §3, `upstreams.tls_client_key_file` included) with a relative path, missing, unreadable, not a regular file, world-readable, group- or world-writable, empty, over 1 MiB, or with the wrong length (§1), and an error reporting DSN that breaks §2.13. Trusted files (CA, certificate and stylesheet files, §1) with a relative path, missing, unreadable, not a regular file, group- or world-writable, empty or over 1 MiB. Rule 13 also rejects identical decoded key bytes across session encryption (current or previous), session ID derivation and log hashing, including when the files use different encodings. The two encryption slots may overlap during rotation.
14. `replicas_hint = 0`, a `memory` store with `replicas_hint > 1`; Redis URL outside `rediss://host[:port][/[decimal_database]]` or its development `redis://` equivalent (credentials, query and fragment forbidden); plaintext `redis://` without `[development] allow_insecure`.
15. Invalid provider issuer URL, non-HTTPS scheme, credentials, query or fragment; `openid` missing from scopes; forbidden `extra_authorize_params`; `id_token_algorithms` spanning more than one key type (§2.7). With `--online`, also a provider whose discovery document cannot be fetched or would be refused by the gateway (endpoints.md §3.3) **(decision)**: the discovery URL refused (the issuer's host not in `endpoint_hosts`); no response (name resolution, an address that is not public without `allow_private_addresses`, connection, TLS, the 10 s timeout, a body over 256 KiB); a status other than 200 (redirects are not followed); not a discovery document; an `issuer` that is not exactly the configured one; `code_challenge_methods_supported` without `S256`; an endpoint that is not an HTTPS URL, carries credentials or a fragment, is on a host outside `endpoint_hosts` or on a port that is neither the issuer's nor in `endpoint_ports` (every such endpoint is reported, not only the first).
16. `allow_email_domains` on a provider whose discovery does not list `email_verified` among `claims_supported` (checked only with `--online`).
17. `lookup.require_mtls` without `client_ca_file`, without `listeners.internal_tls` or with empty `client_cert_subjects`; `client_ca_file` or `client_cert_subjects` without `require_mtls`; `lookup.enabled` without `listeners.internal_tls`, unless `[development] allow_insecure` (the plain internal listener serves the lookup API only then, lookup-api.md §2); `picture = true` on an application whose route's provider has empty `picture_hosts`; a `client_cert_subjects` entry that is neither an absolute URI nor a DNS name (§2.9.2).
18. **One trust domain per host** (threat-model P4): two routes on one host whose upstreams have different `trust_domain` values.
19. **One trust domain per application** (gate 1 review): two routes naming the same `application` whose upstreams have different `trust_domain` values. Otherwise one upstream could replay its tokens against another.
20. Browser routes on one host must use the same provider and identical logout redirect settings. The logout endpoint belongs to the host, so it cannot distinguish routes by path.
21. **Untrusted content isolation** (owner decision 2026-12-11): a route with `untrusted_content = true` whose host shares its last two labels with the host of any `browser` route or with the auth origin's host (`auth.origin`). A host shares them with itself, so this also refuses untrusted content on a host that carries a `browser` route and on the auth origin's host. Two hosts browsers treat as the same site always share at least their last two labels, so the rule never accepts a same-site pair. It is stricter than browsers, which is accepted: it also refuses hosts under a multi-label public suffix (`a.co.uk` next to `b.co.uk`) or a private-section one (`alice.github.io` next to `bob.github.io`), which browsers treat as different sites; such deployments put untrusted content on a domain of its own. No public suffix list is used. Hosts are compared in lowercase, without the port and without trailing dots: route hosts are already canonical (rule 7: lowercase A-labels, no trailing dot, not an IP address), so IDN hosts are compared as A-labels; the auth origin's host is only lowercased (rule 1), so its trailing dot is dropped here. A single-label host (`intranet`) is compared by its one label, so it shares nothing with `app.intranet`. An IP address (an auth origin on `https://192.0.2.1`) is compared whole, never by its last two octets. The error names the route, both hosts and the shared labels.
22. Upstream `url` whose host is a loopback, link-local or unspecified address (`127.0.0.0/8`, `169.254.0.0/16`, `0.0.0.0/8`, `::1`, `fe80::/10`, `::`), also written as an IPv6 address carrying such an IPv4 address (IPv4-mapped `[::ffff:127.0.0.1]`, IPv4-compatible `[::127.0.0.1]`, IPv4-translated `[::ffff:0:127.0.0.1]`, NAT64 `64:ff9b::/96`, 6to4 `2002::/16`); any address in the local-use NAT64 prefix `64:ff9b:1::/48` (RFC 8215), whose embedded IPv4 address depends on the translator's prefix length and so cannot be checked; a numeric host that is not a canonical dotted quad (`127.1`, `2130706433`, `0`, `0x7f.1`, `017700000001`, `10.0.0.5.`), since the system resolver reads such forms as addresses; an IPv6 literal with a zone identifier; `localhost` or a name under `.localhost`, with or without a trailing dot; or the address of one of Abalone's own listeners, on any port, IPv4-mapped spellings included (wave C review RF-01). Host names are not resolved, so a name of Abalone's own Service or pod, or one that resolves to a loopback address, is not detected; nor is the pod's own address when the listeners bind `0.0.0.0` (wave C review S3; deployment.md §7.1). This rule also holds with `allow_plaintext`: name the application's container on a private network instead of `localhost` (deployment.md §10).
23. Any entry in `trusted_proxies.peer_cidrs`, `cidrs` or `skip_cidrs` with a `/0` prefix or host bits set.
24. A route path on a `lax` upstream that is not in upstream-normal form (routing.md §3.1): it contains an ASCII uppercase letter, an escaped `! $ & ' ( ) * + , = : @` (write the byte itself), or an escaped `İ`, `ı`, `ſ` or Kelvin sign. Escapes of other bytes are in normal form, with uppercase hex digits as canonicalisation writes them (`/caf%C3%A9`). A route path on a `strict` upstream that is not in strict normal form: it contains an escaped `! $ & ' ( ) * + , = : @` (write the byte itself); uppercase letters and other escapes are allowed there.
25. `allow_email_domains` on a `google` provider, `allow_hosted_domains` on a `generic` one, `max_auth_age` on a `google` provider, `groups_claim` on a `google` provider; `allow_subjects` or `deny_subjects` whose `iss` is not the route's provider issuer; with `--online`, `max_auth_age` on a provider whose discovery does not list `auth_time` among `claims_supported` (§2.11.1).
26. `allow_upgrade` on a `public` or `upstream-auth` route whose upstream also serves `browser` routes (warning only, listed for review).
27. A worst-case forwarded request head above the upstream's `max_request_header_bytes`.
28. `stream_max_duration` shorter than `recheck_interval`; `shutdown_grace` of zero.
29. `allow_semicolon` on a route whose upstream has `path_semantics = "strict"`. Abalone selects the route on the path without `;` parameters (routing.md §1.3 step 6), which a strict upstream by definition keeps: with routes `/` and `/static` on one strict upstream, `allow_semicolon` on `/static` would let `/static;x/admin` select `/static`, which may be public, while the upstream matches the segment `static;x` and routes the request to its `/` handler.
30. Request limits (§2.18): a duplicate or unknown `id`; a limit that sets neither a rate (`requests` and `per`) nor `concurrent`, or both; a value out of range; an empty `methods` or a method Abalone does not accept; more than 4 limits on a route, or one named twice; `key = "user"` on a route that is not `browser`. Warnings: a limit no route uses; on a `public` or `upstream-auth` route, a `total` limit without an enforced `client_ip` limit covering its methods with lower concurrency or both a lower refill rate and a smaller burst than the per-replica total. Equal budgets let one caller consume the entire shared allowance.

`config validate` works offline by default. `--online` additionally fetches each provider's discovery document and checks it (rule 15), then checks `claims_supported` for the policies of the routes using that provider (rules 16 and 25). The online checks run only once every offline rule has passed; otherwise the command says they were not run **(decision)**: which provider a route uses, and which issuer a request goes to, are settled only then, and no request is made for a configuration already refused. The fetch and the checks are the gateway's own (the relying party and the outbound client of endpoints.md §3.3: the same URL, TLS roots, hosts, ports, address rule, timeouts, size cap and document checks), without the discovery cache and its retry budgets, so a document that passes is one the gateway accepts. Every online finding is an error naming the provider, as `providers[<id>]` or the key to change (`providers[<id>].endpoint_hosts`, `.endpoint_ports`, `.issuer`); a rule 15 finding ends with the reason the gateway gives the logins it fails (`provider_unavailable`). An unreachable provider is an error too, since the operator asked for the check, and so is an online phase that cannot start (rule 15 at `providers`). A discovery document without `claims_supported`, or whose `claims_supported` is not an array of strings, lists no claim (the gateway itself does not read it). Online findings count in the `errors` of `admin.config_validated` (audit-events.md §3). For each provider whose document passed, the command prints the discovery URL and the host (with the port, when not the default) of the discovery URL and of each endpoint (`authorization_endpoint`, `token_endpoint`, `jwks_uri`, `userinfo_endpoint`, `end_session_endpoint`), then the hosts in use and the `endpoint_hosts` entries none of them uses, so `endpoint_hosts` can be pinned (§2.7). It prints the route table and lists every `public` and `upstream-auth` route, and every route with `cache_control = "upstream"` or `allow_service_worker`, under separate headings so reviewers see them. The last heading lists every upstream reached over plain HTTP, with its `url` and the setting that permits it; `abalone explain` prints the same as `transport: PLAIN HTTP, not encrypted (…)` for a route that uses one.

## 5. Example

A wiki behind Abalone, plus MCP Portal laid out as in ADR 0014.

```toml
version = 1

[listeners]
public = "0.0.0.0:8080"
internal = "0.0.0.0:9090"
internal_tls = "0.0.0.0:9443"
internal_tls_cert_file = "/run/secrets/abalone/internal-tls.pem"
internal_tls_key_file = "/run/secrets/abalone/internal-tls-key.pem"

[trusted_proxies]
# cloudflared pods in the cluster
cidrs = ["10.42.0.0/16"]
client_ip_header = "cf-connecting-ip"

[auth]
origin = "https://auth.example.com"
session_idle_timeout = "2h"
session_absolute_timeout = "24h"

[session_store]
backend = "redis"
replicas_hint = 2
redis_url = "rediss://redis.abalone.svc:6380/0"
redis_username = "abalone"
redis_password_file = "/run/secrets/abalone/redis-password"
redis_ca_file = "/run/secrets/abalone/redis-ca.pem"

[secrets]
session_encryption_key_file = "/run/secrets/abalone/session-key"
sid_key_file = "/run/secrets/abalone/sid-key"
log_hash_key_file = "/run/secrets/abalone/log-hash-key"

[[providers]]
id = "logto"
issuer = "https://logto.example.com/oidc"
endpoint_hosts = ["logto.example.com"]
id_token_algorithms = ["ES384"]
client_id = "abalone-prod"
client_secret_file = "/run/secrets/abalone/logto-client-secret"
groups_claim = "id_token:roles"
fetch_userinfo = true
backchannel_logout = true

[[keys]]
alg = "EdDSA"
state = "active"
private_key_file = "/run/secrets/abalone/keys/ed25519-2026-12.der"

[[keys]]
alg = "ML-DSA-65"
state = "active"
private_key_file = "/run/secrets/abalone/keys/mldsa65-2026-12.der"

# --- Wiki: Ed25519, small token, every employee ---

[[applications]]
id = "wiki"
audience = "https://wiki.example.com"
algorithm = "EdDSA"
roles = { "wiki-editors" = "editor", "staff" = "reader" }

[[applications.claims]]
name = "email"
from = "id_token:email"
type = "string"
max_length = 254

[[applications.claims]]
name = "roles"
from = "roles"
type = "string_array"
max_items = 8
max_item_length = 32

[[upstreams]]
id = "wiki"
url = "https://wiki.wiki.svc:3443"
tls_ca_file = "/run/secrets/abalone/wiki-upstream-ca.pem"
max_request_header_bytes = "48KiB" # node --max-http-header-size=49152; rule 27

[[routes]]
id = "wiki-assets"
host = "wiki.example.com"
path = "/static"
mode = "public"
upstream = "wiki"

[[routes]]
id = "wiki"
host = "wiki.example.com"
path = "/"
mode = "browser"
upstream = "wiki"
application = "wiki"
allow_upgrade = true
policy = { allow_groups = ["staff"] }
response_headers = { X-Content-Type-Options = "nosniff", Referrer-Policy = "no-referrer" }
request_limits = ["wiki-per-user"]

# 600 requests a minute for one user, up to 200 at once, counted per replica.
[[request_limits]]
id = "wiki-per-user"
key = "user"
requests = 600
per = "60s"
burst = 200

# --- MCP Portal: ML-DSA-65, mTLS to the upstream ---

[[applications]]
id = "mcpportal"
audience = "https://mcp.example.com"
algorithm = "ML-DSA-65"

[[applications.claims]]
name = "email"
from = "id_token:email"
type = "string"
max_length = 254

[[applications.claims]]
name = "name"
from = "userinfo:name"
type = "string"
max_length = 128

[applications.lookup]
enabled = true
picture = false
require_mtls = true
client_ca_file = "/run/secrets/abalone/mcpportal-client-ca.pem" # MCP Portal's own client CA (deployment.md §5.1)
client_cert_subjects = ["spiffe://example.com/ns/mcpportal/sa/mcpportal"]

[[upstreams]]
id = "mcpportal"
url = "https://mcpportal.mcpportal.svc:8443"
path_semantics = "strict" # axum: case-sensitive, trailing slash significant
tls_ca_file = "/run/secrets/abalone/internal-ca.pem"
tls_client_cert_file = "/run/secrets/abalone/abalone-client.pem"
tls_client_key_file = "/run/secrets/abalone/abalone-client-key.pem"
http2 = true
max_request_header_bytes = "64KiB" # rule 27: 32 KiB + 7,680 B + 1 KiB must fit

# Human-facing pages: Abalone session required.
[[routes]]
id = "mcpportal-console"
host = "mcp.example.com"
path = "/console"
mode = "browser"
upstream = "mcpportal"
application = "mcpportal"
policy = { allow_any_authenticated = true }

[[routes]]
id = "mcpportal-admin"
host = "mcp.example.com"
path = "/admin"
mode = "browser"
upstream = "mcpportal"
application = "mcpportal"
policy = { allow_groups = ["mcpportal-admins"], max_auth_age = "1h" }

# OAuth consent page for MCP clients: the human approving must be logged in.
[[routes]]
id = "mcpportal-oauth-authorize"
host = "mcp.example.com"
path = "/oauth/authorize"
mode = "browser"
upstream = "mcpportal"
application = "mcpportal"
policy = { allow_any_authenticated = true }

# Machine endpoints: MCP Portal authenticates its own bearer tokens.
[[routes]]
id = "mcpportal-mcp"
host = "mcp.example.com"
path = "/mcp"
mode = "upstream-auth"
upstream = "mcpportal"
request_timeout = "3600s"

[[routes]]
id = "mcpportal-oauth-token"
host = "mcp.example.com"
path = "=/oauth/token"
mode = "upstream-auth"
upstream = "mcpportal"

[[routes]]
id = "mcpportal-oauth-register"
host = "mcp.example.com"
path = "=/oauth/register"
mode = "upstream-auth"
upstream = "mcpportal"

[[routes]]
id = "mcpportal-oauth-revoke"
host = "mcp.example.com"
path = "=/oauth/revoke"
mode = "upstream-auth"
upstream = "mcpportal"

[[routes]]
id = "mcpportal-discovery"
host = "mcp.example.com"
path = "/.well-known"
mode = "upstream-auth"
upstream = "mcpportal"

# `/` redirects to /console inside MCP Portal; keep it behind login.
[[routes]]
id = "mcpportal-root"
host = "mcp.example.com"
path = "=/"
mode = "browser"
upstream = "mcpportal"
application = "mcpportal"
policy = { allow_any_authenticated = true }

[limits]
max_header_bytes = "32KiB"

[telemetry]
deployment = "prod"

[pages]
default_language = "fr"
```

Replace the sample OAuth paths with the exact endpoints of your application (ADR 0014). Requests that match no route receive 404.
