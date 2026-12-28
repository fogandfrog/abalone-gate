# Audit events, v1

The audit stream records decisions about identified principals and changes to Abalone's security state. ADR 0013 records why. Operational logs, metrics and traces are separate and not part of this contract, except the request summaries that feed them (§7).

## 1. Delivery

- One JSON object per line on stdout, always. This is the authoritative record.
- Also exported as OTLP log records when `OTEL_EXPORTER_OTLP_ENDPOINT` is set (§6). Export is best-effort; stdout is complete.
- Audit lines and operational log lines share stdout. Audit lines are distinguished by the `schema` field; operational lines never have one.

## 2. Envelope

Every event has these fields, in this order:

| Field | Type | Meaning |
|---|---|---|
| `schema` | string | `abalone.audit/1` |
| `event` | string | Event type (§3). |
| `time` | string | RFC 3339 UTC with milliseconds, e.g. `2026-12-11T09:14:03.127Z`. |
| `outcome` | string | `success`, `failure` or `denied`. |
| `deployment` | string | `telemetry.deployment`. |
| `issuer` | string | The deployment's JWT `iss` (auth origin). |
| `replica` | string | Pod name (`HOSTNAME`), or empty. |
| `request_id` | string or null | 32 hex characters; null for events not tied to a request (configuration, keys, CLI). |
| `client_ip` | string or null | Client address as determined by routing.md §7. |
| `host` | string or null | Canonical host. |
| `route` | string or null | Route `id`. |
| `principal` | object or null | `{"sub": …, "idp_iss": …, "idp_sub": …}` when the principal is known; `email` added only if `telemetry.log_email = true`. |
| `session` | string or null | Keyed session hash (below). |
| `reason` | string or null | Machine-readable reason code for `failure` and `denied`; null on `success`. |

Plus the event-specific fields of §3, after the envelope.

**Keyed session hash (decision).** `"sh1." || base64url_nopad( first 16 bytes of HMAC-SHA256( log_hash_key, central_session_digest ) )`. Every event about the same central session (or any origin session derived from it) carries the same value, so a session can be followed through the logs without the logs holding anything usable as a credential.

## 3. Event types

| `event` | Outcome(s) | Extra fields | Reason codes |
|---|---|---|---|
| `auth.login.started` | success | `provider`, `reauth` (bool) | |
| `auth.login.succeeded` | success | `provider`, `amr` (array or null), `auth_time`, `backchannel_sid` (bool: whether the ID token carried `sid`, for a provider with `backchannel_logout = true`; null otherwise, security review H2; a logout token naming a `sid` cannot match a session whose ID token had none, endpoints.md §3.4) | |
| `auth.login.failed` | failure | `provider` | `state_mismatch`, `flow_expired`, `flow_replayed`, `provider_mismatch`, `iss_missing`, `iss_mismatch`, `implicit_response`, `provider_error`, `code_exchange_failed`, `id_token_invalid`, `nonce_mismatch`, `stale_authentication`, `userinfo_subject_mismatch`, `required_claim_mismatch`, `identifier_too_long`, `provider_string_invalid`, `provider_unavailable`, `logged_out_during_login` (a back-channel logout for this identity arrived after the provider issued the ID token; endpoints.md §3.3) |
| `auth.signin_hop.completed` | success | `target_origin` | |
| `auth.signin_hop.failed` | failure | `target_origin` (string, or null when the hop failed before its target was known) | `hop_expired`, `hop_unknown`, `hop_revisited`, `state_mismatch`, `code_invalid`, `code_expired`, `code_replayed`, `origin_mismatch`, `provider_mismatch`, `session_invalid` |
| `session.created` | success | `kind` (`central` or `origin`), `idle_timeout_s`, `absolute_expires_at` | |
| `session.expired` | success | `kind`: the session record found expired, `central` for an idle timeout (tracked on the central session) and `origin` for an absolute expiry (found on the origin session record, which carries the central session's `absolute_expiry`) | `idle`, `absolute` |
| `session.revoked` | success | `count` (sessions revoked, central plus derived) | `user_logout`, `admin`, `provider_backchannel`, `provider_backchannel_unmatched_sid` and `provider_backchannel_unmatched_sub` (count 0: a valid back-channel logout token, naming a `sid`, or only a `sub`, matched no session, H2), `subject_changed`, `superseded` (a new login in the same browser, same provider and identity, replaced the central session) |
| `access.denied` | denied | `application`, `policy_rule` (null when no allow rule matched) | `no_allow_rule`, `deny_rule`, `required_claim_missing`, `auth_too_old`, `provider_string_invalid` (a mapped claim holds a provider string refused by identity-jwt.md §9; `policy_rule` is `claims`) |
| `assertion.claim_omitted` | failure | `application`, `claim` | `oversize`, `type_mismatch` |
| `assertion.failed` | failure | `application` | `oversize`, `signing_error` |
| `lookup.served` | success | `application`, `picture` (bool), `client_cert` | |
| `lookup.denied` | denied | `application` (or null), `client_cert` | `invalid_token`, `session_ended`, `lookup_disabled`, `mtls_required` |
| `connection.closed` | success | `application`, `duration_s` | `session_revoked`, `session_expired`, `store_unavailable` (the second re-check in a row that found the session store unavailable, or a re-check still waiting for the store when the next one fell due, configuration.md §2.4). Also emitted when a re-check ends a request still waiting for its response head (configuration.md §2.4) |
| `store.unavailable` | failure | `operation` (`session_read`: loading the session of a request, or re-checking that of a long-lived connection; `login`: a sign-in, hop or logout step), `suppressed` | `timeout` (also a long-lived connection's re-check still waiting for the store when the next one fell due), `connection`, `protocol`, `integrity` (a record failed to open: endpoints.md §7.2; for a revocation index or a session it lists, the revocation failed, §7.1), `replication` (a revocation was applied but `WAIT` reached fewer than `redis_replicas_ack` replicas, configuration.md §2.5), `limit` (a central session already lists 1,000 live derived records, endpoints.md §7.1) |
| `config.loaded` | success | `config_sha256`, `routes` (count), `applications` (count), `binary_version` | |
| `keys.loaded` | success | `keys`: array of `{"kid", "alg", "state"}` | |
| `admin.sessions_listed` | success | `filter` (`all`, `user`, `session`, `provider_session`) | |
| `admin.sessions_revoked` | success or failure | `count` (sessions revoked and confirmed), `filter` | `incomplete` (a revocation failed or the store stopped the walk, so matching sessions may still be valid; the command exits non-zero, red-team RF-02) |
| `admin.keys_status` | success or failure | `keys`: array of `{"kid", "alg", "state"}` as in `keys.loaded`, or null when the keys could not be read (red-team RF-03) | `keys_unreadable` |
| `admin.config_validated` | success or failure | `config_sha256`, `errors` (count; with `--online`, the online findings included, configuration.md §4) | |
| `admin.request_explained` | success or failure | `config_sha256`, `errors` (count; failure when the configuration is refused and nothing was explained). The method and URL explained are not recorded (RF-03). | |

Rules:

- `store.unavailable` is emitted at most once per replica per 10 seconds per `operation`, with a `suppressed` count field for events dropped in between **(decision)**.
- `access.denied` is emitted for every 403. 401, 400, 404 and 429 responses are metrics and operational logs only (README deviation 5).
- Every CLI command writes one `admin.*` event: `sessions list`, `sessions revoke`, `keys status`, `config validate` and `explain` (threat-model T58, red-team RF-03), whenever the configuration and its secret files can be read to describe the deployment (when they cannot, the command fails and its error is the only output). Failures are recorded with outcome `failure`, except a `sessions list` the session store could not answer, which lists nothing and writes no event. `admin.*` events are written by the CLI process to its own stdout; the operator runs it inside the pod so the cluster log pipeline captures it. `principal` is null; the CLI adds `operator` after the event fields: `ABALONE_OPERATOR` if set (free text, for example the operator's name), else null **(decision)**.
- `lookup.*` events (internal listeners) carry the request's own `request_id` and, as `client_ip`, the TCP peer address (internal listeners read no forwarding header); `host`, `route`, `principal` and `session` are null. `client_cert` is the `client_cert_subjects` entry (lookup-api.md §2) that a SAN of the request's client certificate matched, the certificate verified against the `client_ca_file` of the application the token's `aud` names; null without a certificate, on the plain listener, or when no SAN of the certificate is listed. It is always a configured value, never one taken from the certificate alone.
- Events of the authentication routes (`auth.*`, `session.created`, and `session.revoked` on logout) carry the `session` hash and `principal` of the session the step created or ended, when there is one. A rejected back-channel logout token is an operational log line (`warn`), not an audit event: the sender is not an identified principal.

## 4. Forbidden content

These rules apply to **every sink** Abalone writes to: audit events, operational logs, trace spans and their attributes, metric labels, OTLP export, error reports (§8) and error messages **(decision)**. Spans use a fixed schema: method, route id, upstream id, response status, and the canonical path only for requests that matched a route; never the query, the raw target, `url.full`, `url.query`, header values or `user_agent.original`. Metric label values come only from configuration and fixed sets. Dependency crates are capped at `info` level (configuration.md §2.13).

No event, log line, span or label ever contains:

- Cookie values, session identifiers or their unkeyed digests, `sid` values.
- JWTs (Abalone's or the provider's), access tokens, refresh tokens, authorization codes, sign-in codes, PKCE verifiers, `state`, `nonce`, logout tokens.
- Request or response bodies, query strings, full URLs of protected resources, header values other than those listed in the envelope.
- Client secrets, key material, Redis credentials.
- Email addresses, unless `telemetry.log_email = true` (and then only in `principal.email`).

Events are constructed from typed records with exactly the fields above; there is no free-form message or map field. The test suite plants canary values in every forbidden category, runs with `ABALONE_LOG=trace` and OTLP export enabled to a test collector, and fails if any canary appears in captured stdout, OTLP logs, OTLP spans or `/metrics`.

## 5. Example

```json
{"schema":"abalone.audit/1","event":"access.denied","time":"2026-12-11T09:14:03.127Z","outcome":"denied","deployment":"prod","issuer":"https://auth.example.com","replica":"abalone-7c9d5b6f4-x2k8q","request_id":"4f1c2a9e8b7d6c5e4f3a2b1c0d9e8f7a","client_ip":"203.0.113.24","host":"mcp.example.com","route":"mcpportal-admin","principal":{"sub":"u1.Yc8Wq3nZp1Lk7Tx0Hb4Rm2Vf9Sd6Ga5Je3Ou8Ki1Pw","idp_iss":"https://logto.example.com/oidc","idp_sub":"x7k2m9p4q1"},"session":"sh1.q9Lm2Xc7Vb4Nz1Rt8Kp5Wd","reason":"no_allow_rule","application":"mcpportal","policy_rule":null}
```

## 6. OTLP mapping

Each event becomes one OTLP log record:

| OTLP | Value |
|---|---|
| `Timestamp` | `time` |
| `SeverityNumber` / `SeverityText` | 9 / `INFO` for `success`; 13 / `WARN` for `failure` and `denied` |
| `Body` | the event type string |
| `EventName` | the event type string |
| Attributes | `abalone.audit.schema`, `abalone.outcome`, `abalone.reason`, `abalone.route`, `abalone.application`, `abalone.session_hash`, `abalone.principal.sub`, `abalone.principal.idp_iss`, `abalone.principal.idp_sub`, `abalone.request_id`, `client.address`, `server.address` (canonical host), and every event-specific field as `abalone.<field>` |
| Resource | `service.name = abalone`, `service.version`, `service.instance.id` (replica), `deployment.environment.name` (`telemetry.deployment`) |
| Trace context | The request's trace and span IDs when the event is tied to a request: the trace ID is the request ID, the span ID is the first 8 bytes of SHA-256 of the request ID's 16 bytes, so the exported span, the forwarded `traceparent` and the audit records of one request agree |

`principal.email` is exported only if `telemetry.log_email = true`.

### 6.1 Metrics over OTLP

When OTLP export is on, every metric of the internal listener's `GET /metrics` (endpoints.md §6) is also exported over OTLP, from the same recordings: the OTLP metric is named after its Prometheus samples (`abalone_requests_total`, `abalone_request_duration_seconds`, `abalone_store_up`, …), with the same description, the same label names and values as attributes, and, for the request duration histogram, unit `s` and the same bucket bounds. Counters are monotonic sums with cumulative temporality, `abalone_store_up` is a gauge, `abalone_request_duration_seconds` an explicit-bucket histogram. Resource and instrumentation scope are those of the traces and logs (`service.name = abalone`, scope `abalone`). The content rules of §4 apply to the attributes as to the labels. Every label combination is exported as itself, within the bound of configuration.md §2.13, so the OTLP values match `/metrics`. Export interval, endpoint and bounds: configuration.md §2.13.

## 7. Request summaries

Request summaries are operational records, not audit events: they carry no principal and are not written to the audit stream. They feed the request metrics and the request span, under the rules of §4. Every request on the public listener produces **exactly one** summary, reported when the request ends:

- when its response body has been handed to the connection in full (for `HEAD`, 204 and 304, when the response head has): on HTTP/1.1 once its last bytes are in the connection's write buffer, on HTTP/2 once the stream's flow control has accepted its last frame;
- when its upgraded (WebSocket) connection closes, or when the connection closes before its `101` response was written in full;
- when its stream is reset without a response (status 0);
- when the client or the connection goes away first.

A request on an HTTP/2 connection that ends without a known cause (its stream reset by the client, or by hyper as the connection closes) is reported once the cause is known, and at most 1 s after it ended: hyper ends the streams of a connection whose keep-alive `PING` timed out before the connection returns the timeout, which it does only once its `GOAWAY` is written, so the summary waits until the connection task records a cause or ends, or for 1 s, whichever comes first (Codex review CX-F2-03). At most `max_h2_streams` summaries of one connection wait at once; a further one is reported at once. `duration` still ends when the request ended. Residual: when the `GOAWAY` cannot be written within that second (the client stopped reading altogether, so its socket stays full and the connection closes only `limits.idle_timeout` after its last bytes), or beyond that bound, the requests ended by the keep-alive timeout are reported `client_abort`.

Requests on the internal listeners (endpoints.md §6) produce no summary.

| Field | Value |
|---|---|
| `request_id` | The request ID (routing.md §6.2 step 8) |
| `method` | The request method (exported as a fixed set; extension methods as `_OTHER`) |
| `route`, `upstream` | Configuration ids. `route` is the matched route; for a route-stability refusal it is the route the request's own path selected (routing.md §3.1) |
| `canonical_path` | The canonical path, only for requests that matched a route |
| `status` | The status sent, or 0 for a reset |
| `outcome` | What Abalone decided: `forwarded`, `gate`, `endpoint`, `no_route`, `route_unstable`, `bad_request`, `method_not_allowed`, `version_not_supported`, `too_large`, `upstream_error`, `upstream_timeout`, `upgrade_limit`, `request_limited` (configuration.md §2.18), `body_aborted`, `internal` |
| `completion` | How the request ended (below) |
| `duration` | From the request head to the end of the request; on an upgraded connection, until it closes |
| `head_duration` | From the request head to the response head |
| `request_bytes` | Request body bytes read from the client, counted as each frame arrives, so a body refused for `max_body` or cut short counts what was read; on an upgraded connection, bytes from the client to the upstream |
| `response_bytes` | Response body bytes handed to the client connection; on an upgraded connection, bytes from the upstream to the client |
| `reasons` | What Abalone changed in the request without refusing it (`header.dropped`) |

| `completion` | Meaning |
|---|---|
| `complete` | The response body reached its end, or the upgraded connection was closed by one of its two sides |
| `client_abort` | The client reset the stream or closed the connection before the response was complete |
| `upstream_abort` | The upstream failed or closed before the response was complete |
| `timeout` | A limit of time ended it: `request_timeout`, `body_read_timeout`, `stream_max_duration`, `limits.idle_timeout` on the stream or the connection, or the HTTP/2 keep-alive `PING` the client did not acknowledge in time (configuration.md §2.12) |
| `too_large` | The request body went over `max_body` after forwarding began |
| `recheck` | A session re-check closed a streaming response or an upgraded connection, or ended a request still waiting for its response head (status 0) |
| `shutdown` | The shutdown grace period ended (configuration.md §2.12) |

`request_timeout`, `stream_max_duration`, re-checks and shutdown end a response whether or not the client reads it: a response that cannot be sent (HTTP/1.1 socket buffers full, HTTP/2 stream window at zero) is ended when its limit falls due, HTTP/1.1 by closing the connection, HTTP/2 by resetting the stream (`RST_STREAM` `CANCEL`). Its completion is then the limit's (`timeout`, `recheck`, `shutdown`), not `client_abort` (Codex reviews CX-F2-01, CX-FN-02). This includes a response whose last frame the upstream has already sent but HTTP/2 holds for want of the client's window: the response is not complete until that frame is accepted, so its summary waits for it, and a limit that falls due first resets the stream and is the completion reported, never `complete` as well (Codex review CX-F3-02) **(decision)**. `response_bytes` counts that frame all the same. The request body ends with the response, also when the upstream answered early and is not reading it (configuration.md §2.11 `request_timeout`, Codex review CX-F3-01).

Metrics derived from summaries: `abalone_requests_total{route, outcome, status_class}`, `abalone_request_duration_seconds{route}` (observes `head_duration`, so long-lived responses do not distort it), and `abalone_route_unstable_total{route}` for the `route_unstable` outcome. Every label value is a configuration id, `none` or a code from the tables above. The request span runs from the request head to the end of the request.

## 8. Internal errors

An internal error is a bug in Abalone: a panic, or a request that failed closed with 500 on a check that should always hold. Expected failures are not internal errors: refusals, provider timeouts, Redis outages, and assertions refused because the user's claims are too large.

Each one is counted in `abalone_internal_errors_total{code}`. Each source position is also logged at level `error`, and reported when `[telemetry.error_reporting]` is set (configuration.md §2.13), at most once per 60 s; `suppressed` says how many were held back since the last one.

| Log field | Value |
|---|---|
| `message` | `internal error` |
| `code` | From the fixed set below |
| `detail` | A compile-time text. For a panic, its message if that is a literal; a formatted message can hold request data and is withheld |
| `file`, `line` | Source position |
| `suppressed` | Held back since the last one |
| `request_id` | The request, if known. A panic after the response head, or on an internal listener, has none |

| Codes | Where |
|---|---|
| `panic` | Anywhere in the process |
| `proxy.request_id`, `proxy.route_missing`, `proxy.upstream_missing`, `proxy.assertion_misplaced`, `proxy.upgrade_counter`, `proxy.authority`, `proxy.upstream_uri`, `proxy.via_header`, `proxy.response_header` | Forwarding |
| `gate.route_missing`, `gate.session_state`, `gate.application_missing`, `gate.assertion_signing`, `gate.assertion_header`, `gate.decision` | Deciding a request |
| `auth.response` | Abalone's own login and logout endpoints |

Release builds do not print Rust's own panic message on stderr while the gateway runs, for the same reason that formatted messages are withheld; debug builds still do.

A report to Sentry or GlitchTip is one error event with the fields above, the release (`abalone@<version>`), the time and the environment (`telemetry.deployment`). It carries no user, session, client address, host, path or replica name. Panics are grouped by source position, the rest by code.
