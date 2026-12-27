# 0003. Configuration as files, no administration UI

- Status: accepted
- Date: 2026-12-10
- Amended 2026-12-11: validation also covers trust domains per host and per application, one provider per host, untrusted-content site isolation, route paths in normal form, upstream targets that are not loopback or Abalone itself, and trusted-proxy ranges (configuration.md §4). No configuration key takes a secret value, so inline secrets cannot be expressed (threat-model P16). A restart drains: stop accepting, HTTP/2 `GOAWAY`, finish in-flight requests within `shutdown_grace`, then close long-lived connections.

## Context

An administration console on an authentication gateway is the highest-value target in the system: whoever controls it controls every route. It also needs its own login, CSRF defences and sessions. Configuration in git already provides review, history and rollback.

Some operations cannot be expressed as configuration: revoking a user's sessions during an incident, checking why a request was refused.

## Decision

- All behaviour is defined by one configuration file (format chosen in phase 1, TOML preferred for consistency with MCP Portal) plus secrets mounted from Kubernetes Secrets. Routes are registered by the operator in this file; nothing registers routes at runtime.
- The configuration is validated completely at startup. Any error refuses to start. Validation includes: route conflicts and shadowing of Abalone's reserved paths, upstream URLs, the JWT size budget (ADR 0007), algorithm and key consistency, provider settings.
- Reload is a restart (Kubernetes rolling update). No hot reload in v1. Shutdown drains in-flight requests for a bounded grace period, then closes upgraded connections and streams.
- No administration UI and no administration network API in v1.
- An `abalone` CLI in the same binary, run inside the pod with `kubectl exec` and using the pod's own configuration and session store:
  - `config validate` (also run in CI against the repository's configuration)
  - `explain <method> <url> [--user …]`: which route matches, which rule allows or refuses, and why
  - `sessions list`, `sessions revoke --session … | --user … | --provider-session … | --all` (the Redis store only: the memory store lives inside the gateway process)
  - `keys status`: which signing keys are next, active and retired
- Modules may declare the entry points they want; an operator copies them into the configuration after review. A module cannot claim hostnames, shadow authentication routes or name arbitrary upstream URLs.

## Consequences

- Every change to who can reach what goes through a reviewed commit.
- Incident response depends on cluster access (`kubectl exec`). That is acceptable for the operators concerned and avoids an always-on network administration surface.
- A future console, if ever wanted, is a separate read-only application placed behind Abalone, not part of it.

## Alternatives considered

- **Web console.** Rejected for the reasons above.
- **Hot reload with atomic swap.** Not needed while restarts are cheap; it can be added later without changing the file format.
