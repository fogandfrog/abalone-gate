# 0016. Rate and concurrency limits per route

- Status: accepted
- Date: 2026-12-26
- Amended 2026-12-26: with several replicas, concurrent limits are counted together in Redis. They were refused there before.

## Context

Abalone limits login starts per client address, lookup API calls per application and per `sid`, HTTP/2 control frames, and concurrent WebSocket connections per route and per session. It does not limit ordinary requests to an application. An application that needs this must build it itself or rely on the edge, and the edge sees addresses, not users.

Abalone is well placed to do it. It already resolves the client address behind trusted proxies (routing.md §7), and on `browser` routes it knows the verified user of every request.

Two kinds of limit are needed. A rate protects against many requests. It says little about a slow or costly endpoint, where a few requests at the same time are enough to overload the application.

ADR 0001 warns that every added responsibility enlarges the component that protects every application, so this ADR also says where the addition stops.

## Decision

### Scope

Abalone decides whether a request may enter: who is calling, from where, how often, and how many at once. The last two are new. Abalone still does not change what applications answer, and it does not cache, transform bodies, balance load, retry or run plugins.

### Limits

A limit is a named definition. Routes refer to it by `id`, and a route without a reference has no limit, as today. Each limit is of one kind:

- **Rate** (`requests` and `per`): a token bucket. Each request takes a token.
- **Concurrent** (`concurrent`): a number of slots. Each request holds a slot until it ends.

```toml
[[request_limits]]
id = "api-per-client"
key = "client_ip"      # "client_ip", "user" or "total"
requests = 300         # refill: 300 requests per 60 s
per = "60s"
burst = 100            # bucket size; default: the value of `requests`
methods = ["POST"]     # default: every method
action = "enforce"     # or "observe"; default "enforce"

[[request_limits]]
id = "reports-per-user"
key = "user"
concurrent = 3         # at most 3 requests at the same time

[[routes]]
id = "reports"
# …
request_limits = ["api-per-client", "reports-per-user"]
```

| `key` | Counted per | Allowed on |
|---|---|---|
| `client_ip` | Client address; IPv6 per /64, as for login starts | Every mode |
| `user` | Provider issuer and subject | `browser` |
| `total` | Limit: every caller shares it | Every mode |

- **Counts belong to the limit, not to the route.** Two routes that name the same limit share its budget. Separate budgets need two limits.
- **`observe`** counts what the limit would have refused, but refuses nothing. It is the way to size a limit on real traffic before enforcing it.
- **No key from an unverified credential.** On `upstream-auth` routes Abalone does not check the bearer token, so a caller could send a new value for each request and get a new budget each time. When a `bearer` mode exists (ADR 0014, ADR 0015), its verified principal becomes a `user` key.
- Bounds (*proposed default*): at most 4 limits per route, `requests` and `burst` from 1 to 1,000,000, `per` from 1 s to 1 h, `concurrent` from 1 to 10,000. A longer period is a quota, which is out of scope.

### How long a slot is held

A request holds its slot from the check until it ends, as audit-events.md §7 defines the end: the response body is sent in full, the stream is reset, the client goes away, or a time limit ends it. A streaming response therefore holds its slot until the stream closes. `request_timeout` and `stream_max_duration` bound how long that can be, also when the client stops reading.

A WebSocket upgrade takes a token and a slot like any request, and gives the slot back when its tunnel opens: `max_concurrent_upgrades` limits open tunnels. Exempting every request with upgrade headers would let a client avoid the limit, since the application may answer such a request with an ordinary, long response.

### Order

Limits are checked from the narrowest to the broadest, so one caller cannot spend a shared budget with requests that its own limit refuses (the lesson of review JT-02).

1. `client_ip`: after route matching, before the session is read. It therefore also protects the session store.
2. `user`: once the policy allows the request, before the assertion is issued.
3. `total`: last, right after `user` or, on the other modes, just before forwarding. On `browser` routes, requests without a valid session never reach it.

A request that a later check refuses gives back the slots it already holds, but not the tokens it took.

CORS preflights on `browser` routes carry no identity, so they count towards `client_ip` only. WebSocket messages and session re-checks are not counted. `/.abalone/` paths are handled before route matching and keep their own limits, so a limited user can still log out.

### Replicas

Rates are counted in the memory of each replica, so no request waits for Redis to be counted against one, and a Redis outage does not change them.

**Rate limits** work with any number of replicas and are approximate with several:

- `client_ip` and `user` are not divided by `replicas_hint`. A persistent connection can pin a client to one replica, and division would refuse it below the configured rate. In return, a client spread over N replicas can reach N times the rate.
- `total` is divided by `replicas_hint`, because it protects the application from the sum of the traffic.

`login_starts_per_ip`, the per-`sid` limit and the per-application lookup limit already follow this pattern.

**Concurrent limits** are often small numbers, which cannot be split: 3 per user over 2 replicas would mean either 1 or 6. With `replicas_hint = 1` they are counted in memory, whatever the session store is. Above 1, the replicas count together in the Redis they already share for their sessions (configuration.md §4 rule 14).

### Counting together in Redis

Each caller of a limit has a sorted set in Redis with one slot per open request: a random id, scored with its expiry on Redis's clock, so the clocks of the replicas do not matter.

- **Taking a slot** is one atomic script: drop the expired slots, count the others, add one if there is room. Neighbouring limits, usually `user` and `total`, are asked in one round trip. The script stops at the first enforced limit without room and gives back what it took before it. A check waits for Redis at most `redis_timeout`, and never more than 1 s.
- **Expiry.** A slot expires after 30 s, and the replica renews those of its open requests every 10 s (both *proposed default*, constants). After a failed renewal the replica tries again every second, so a short outage loses nothing. The slots of a crashed replica free themselves within 30 s. The set expires with its last slot. One task per replica renews in batches of 500, whatever the number of requests.
- **Release.** A request that ends drops its slot in memory at once, without waiting. The task then removes it from Redis, in batches. The next request on the same replica carries the pending releases of its caller with it, so it is not refused for the one that just ended. On another replica, a caller may be refused during that round trip. At most 16,384 releases wait; past that, and whenever a release is lost, the slot expires. A replica that shuts down releases its last slots before it exits.
- **An expired slot whose request is still open** (Redis lost its data, the replica was suspended) is put back by the next renewal, even if others took its place meanwhile. The count then exceeds the limit: nothing is cut off, and new requests are refused until enough of them have ended.
- **Redis fails** (an error or a timeout): the replica counts in its own memory at the full limit, and no request is refused because of the failure. It counts the slots it already holds, those taken through Redis included. Requests no longer ask Redis. The task asks again every second (*proposed default*), and before it switches back it puts every open slot in Redis, so requests admitted during the outage stay counted. With N replicas a caller can reach N times the limit meanwhile, and briefly after the recovery, until every replica has put its slots back. The switch is logged once each way. It does not touch `abalone_store_up` nor emit `store.unavailable`: those speak of the session store.
- **Keys** hold the limit's `id` and an HMAC of the limit and the caller, under a subkey of its own (configuration.md §2.6), so a reader of Redis learns no address and no user.

Each replica applies its own configured `concurrent` to the shared count. During a rolling update that changes the number, a caller can reach the higher one while pods with that value run, and requests already open are never cut off. A pod that counts in memory (`replicas_hint = 1`) does not see the shared count, so while such a pod is replaced a caller can briefly hold up to twice the limit. The same happens during a rotation of `session_encryption_key`, because pods with another key use other names. Beta 14 and earlier refuse a configuration with `concurrent` and several replicas: roll out the newer image before that configuration, or both together, and remove `concurrent` before a rollback.

### Memory

Each rate limit holds at most 65,536 buckets per replica (*proposed default*). A refilled bucket is the same as an absent one and is dropped. When the table is full and every bucket is active, Abalone evicts the fullest bucket of a small random sample: forgetting it gives back the fewest tokens, while heavy callers keep their empty bucket.

The login-start limiter makes new addresses share one bucket in that case. This is not reused here: one IPv6 /48 holds 65,536 /64 prefixes, so one client could fill the table and lock every new visitor out of an application.

A concurrent limit keeps an entry only while the caller has a request open, so its size is bounded by the open requests and nothing is ever evicted. In Redis it is bounded the same way, plus slots waiting to expire.

### Refusal

| Limit reached | Status | `Retry-After` |
|---|---|---|
| Rate, any key | 429 | Seconds until the next token, rounded up |
| Concurrent, `client_ip` or `user` | 429 | 5 s (*proposed default*); the time a slot frees up is unknown |
| Concurrent, `total` | 503 | 5 s, as in the JSON 503 answer today (routing.md §5.2) |

- Page or JSON is negotiated as for other errors, and both carry `Retry-After`. The 429 has a new code `request_limited`: the existing `too_many_requests` page speaks of sign-in attempts and stays for those. The 503 uses the existing code `unavailable`.
- 429 and 503 follow `max_concurrent_upgrades`, which answers 429 per session and 503 per route.
- No `RateLimit` or `RateLimit-Policy` response fields while they are an [Internet-Draft](https://datatracker.ietf.org/doc/draft-ietf-httpapi-ratelimit-headers/).
- A new request outcome `request_limited`, and a counter `abalone_request_limited_total{limit, route, action}`. Label values come only from the configuration. There is no audit event, as for every 429 (ADR 0013), and no address or user in a label.

### Validation

`config validate` refuses:

- an unknown or duplicate limit `id`, or a value out of bounds;
- a limit with both `requests` and `concurrent`, or with neither;
- `user` on a route that is not `browser`.

It warns about a limit that no route uses, and about a `total` limit without a stricter enforced `client_ip` limit covering its methods (lower concurrency or both lower rate and smaller burst per replica) on a `public` or `upstream-auth` route, where one anonymous caller could use up the whole budget. `abalone explain` lists the limits of each route.

### Implementation

One token bucket, with the clock passed in, goes into `abalone-core`. The login-start and lookup limiters use its arithmetic and keep their limits and behaviour. The HTTP/2 frame budget stays separate: it charges by frame size and closes connections.

The checks run in the gate. A slot is a guard that frees itself when dropped, like the one for WebSocket upgrades. The gate hands it to `abalone-proxy` with the admission, and the proxy keeps it with the response body until the request ends, without knowing what it counts. The proxy also reports the new outcome. The shared count (`slots.rs` in `abalone-session`) hands out the same guards, so the proxy does not know the difference.

## Consequences

- Applications get basic protection without code, per user where Abalone knows the user.
- Rate limits are approximate across replicas, and every rate starts afresh when a pod restarts. They protect against abuse and overload, and are not suitable for billing or contractual quotas.
- With several replicas, a concurrent limit adds a Redis round trip to each request on its routes: one for `client_ip`, one for `user` and `total` together. A rate limit listed before it on the route refuses a flood without asking Redis. Unlike rates, these limits belong on a few slow routes.
- The Redis user needs more commands than before (deployment.md §4). Without them Abalone counts per replica and says so in its log.
- Users behind one address (an office, a mobile carrier, a hosted client such as an MCP connector) share a `client_ip` budget. On MCP Portal's `/mcp` such a limit could refuse many users at once, so per-client limits stay in MCP Portal (ADR 0014).
- A browser opens several requests at once for one page, and a stream holds its slot while the page is open. A concurrent limit belongs on specific slow routes, not on a whole site.
- A compromised pod in the trusted proxy range can claim any address and use up its budget. The effect lasts only while it keeps sending or keeps requests open (threat-model P13). The address is still never an input to authorization.
- Requests that match no route are not limited. Large floods remain the edge's job.
- Every request on a limited route takes a lock on a shared table. Throughput must stay within 5 % of the same build without limits, with one `client_ip` rate, one `user` rate and one `user` concurrent limit (*proposed default*). The checks alone cost an estimated 0.6 % to 2.8 % (`docs/performance.md`).
- Tests must show that a slot is freed at every way a request can end: complete, client abort, upstream abort, timeout, body over the limit, re-check and shutdown. A leaked slot would refuse a caller until the pod restarts.

These changed with the implementation: ADR 0001 (scope sentence and the list of what Abalone owns), ADR 0004 (limits), configuration.md, routing.md (processing order, §5.3 and §7), endpoints.md §4, audit-events.md §7, the threat model, the security requirements and `ROADMAP.md`.

## Later, if a consumer needs it

- Exempt address ranges for `client_ip`, for monitoring or a known shared address.
- Different limits by group.
- Exact rate limits across replicas, counted in Redis. Unlike concurrent limits, which belong on a few slow routes, this would add a Redis call to every request on a rate-limited route.

## Alternatives considered

- **Limits at the edge only.** Good against floods, and still recommended for them. It cannot limit per user, and each deployment would configure it differently.
- **Limits in each application.** Most precise, and right for business rules. Rejected as the only answer: each application repeats the work, and refused requests still reach it.
- **Counting rates in Redis from the start.** Rejected: it adds latency and a dependency to `public` and `upstream-auth` routes for a precision that abuse protection does not need.
- **Counting concurrent requests in Redis whatever the number of replicas.** Rejected: one replica counts exactly in memory, without a round trip and without a fallback.
- **Concurrent limits per replica when there are several, without a refusal at startup.** Rejected: the real limit would silently be a multiple of the configured one.
- **Refusing requests while Redis fails.** Rejected: the limit protects against overload and is not access control, so an outage must not take down routes that need no session.
- **One key per slot, or a plain counter.** Rejected: counting keys needs a scan, and a counter that misses a release stays too high for ever.
- **A `session` key.** Rejected: a new login gives a new session and a fresh budget. `user` has no such gap.
- **Daily or monthly quotas, costs per request, bot detection, body inspection.** Rejected: these need durable counters, business knowledge or a web application firewall.
