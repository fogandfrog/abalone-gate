# 0004. Route modes and request handling

- Status: accepted
- Date: 2026-12-10
- Amended 2026-12-26: routes can limit the rate and the number of concurrent requests (ADR 0016).
- Amended 2026-12-11: resolved the contract deviations and gate 1 findings. Prefixes match on segment boundaries and `;` is refused unless a route allows it (contract deviation 3). A 401 carries `WWW-Authenticate: Abalone` (deviation 4). A request is refused when a lax upstream would map it to a different route than the one Abalone chose (route stability, routing.md §3.1). On `browser` routes, state-changing requests and WebSocket upgrades must come from the route's own origin (threat-model P3); CORS preflights are forwarded without identity; service worker scripts are refused by default. Caching headers on authenticated responses are rewritten so no shared cache stores them (P5). Upgrades are validated end to end (`Sec-WebSocket-Accept`) on a dedicated connection. Strip lists work by prefix. The pending-login limit is a rate, not a count. The client address is never an input to authorization (P13). Re-check intervals are per route (P11). Conflicting framing is neutralised or rejected, not necessarily rejected.

## Context

A blanket "redirect to login" in front of every path breaks APIs, protocol discovery and machine clients. Some applications (MCP Portal's MCP and OAuth endpoints) authenticate machine callers themselves and must receive those requests untouched apart from header hygiene.

## Decision

### Routes

A route matches on exact host plus a path prefix or exact path, after one canonicalisation step that both the decision and the forwarding use. Requests whose host or path cannot be canonicalised unambiguously (encoded slashes, dot segments, duplicate Host or conflicting `:authority`) are refused with 400. No match: 404 from Abalone. Prefixes match on segment boundaries; the longest matching path wins; ambiguous overlaps are a configuration error. A request that a case-insensitive or slash-folding upstream would read as a path belonging to a different route is refused with 400 (route stability).

Each route has exactly one mode:

| Mode | Abalone authenticates | JWT injected | Use |
|---|---|---|---|
| `public` | No | No | Static assets, health pages, anything deliberately anonymous |
| `browser` | Session cookie, every request | Yes | Human-facing pages and their browser APIs |
| `upstream-auth` | No | No | Endpoints whose application authenticates the caller (MCP Portal `/mcp`, `/token`, discovery, webhooks) |

All modes apply header hygiene and limits. A future `bearer` mode (v2, ADR 0015) will verify machine tokens.

`browser` routes carry an access policy: allowed users, groups, email domains, provider, and optionally a maximum authentication age that forces a fresh login for sensitive routes.

### Unauthenticated requests on `browser` routes

- Top-level navigations (`Sec-Fetch-Mode: navigate`, or `Accept` containing `text/html` when Fetch Metadata is absent): redirect to login.
- Everything else: `401` with `WWW-Authenticate: Abalone` and no HTML. CORS preflights are not authenticated: they carry no credentials and are forwarded without a JWT.
- Authenticated but refused by policy: `403`.
- State-changing requests and WebSocket upgrades whose `Origin` (or `Sec-Fetch-Site`) is not the route's own origin: `403`, whatever the session.

### Reserved paths

`/.abalone/` on every host belongs to Abalone (callback, logout, sign-in hop). A route may not shadow it.

### Header hygiene, on every request

- Remove every client-supplied copy of Abalone's JWT header and of any header configured as an identity header, case-insensitively and including duplicates.
- Remove Abalone's own cookies before forwarding. Other cookies and the `Authorization` header are forwarded unchanged unless the route says otherwise; Abalone never forwards the identity provider's tokens.
- Remove hop-by-hop headers and headers named in `Connection`.
- `Forwarded` / `X-Forwarded-*` / `CF-Connecting-IP` are believed only when the TCP peer is in the configured trusted-proxy address ranges; Abalone then rebuilds `X-Forwarded-For`, `X-Forwarded-Proto` and `X-Forwarded-Host` itself. From any other peer they are removed.
- Requests with conflicting framing are rejected or neutralised by hyper (CL+TE: chunked framing, connection closed after the response); Abalone adds tests to prove it.
- Authenticated responses lose CDN-targeted caching headers and `public`/`s-maxage`, so no shared cache stores them; Abalone's cookies cannot be set by an upstream.

### Limits

Configurable, with conservative defaults: header count and size, body size per route, connection and request timeouts, idle timeouts, concurrent upgraded connections per route and per session, the rate of login starts per client address and a global ceiling on pending logins. Optional limits per route on the rate and the number of concurrent requests, per client address, per user or in total (ADR 0016). The client address is used for limits and audit only, never for authorization.

### Long-lived connections

The JWT is attached to the WebSocket upgrade request only. Abalone re-checks the session of every open upgraded connection or stream at fixed times, every interval from admission, the interval set per route (default 60 s, minimum 10 s), and closes it when the session is revoked or reaches its absolute expiry. While the session store is unreachable the connection survives one re-check and is closed by the second in a row (owner decision 2026-12-10); a re-check still waiting for the store when the next falls due closes it too (configuration.md §2.4). Applications must treat the identity of an upgraded connection as fixed at the handshake.

## Consequences

- Route confusion between decision and forwarding is impossible by construction; the canonicalisation rules still need fuzzing.
- `upstream-auth` makes Abalone transparent for authentication on those paths. It must be used deliberately, and `config validate` lists such routes explicitly.

## Alternatives considered

- **Login redirect for every unauthenticated request.** Rejected: breaks APIs and MCP discovery.
- **Treating `upstream-auth` as `public`.** Rejected: the two must stay distinguishable in configuration and audit, because they mean different things.
