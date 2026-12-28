<p align="center">
  <img src="docs/assets/icon.svg" alt="Abalone Gate icon" width="160" height="160">
</p>

# Abalone Gate

[![CI](https://github.com/fogandfrog/abalone-gate/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/fogandfrog/abalone-gate/actions/workflows/ci.yml)
[![Release](https://github.com/fogandfrog/abalone-gate/actions/workflows/release.yml/badge.svg)](https://github.com/fogandfrog/abalone-gate/actions/workflows/release.yml)
[![Minimum Rust version 1.97](https://img.shields.io/badge/Rust-1.97%2B-b7410e?logo=rust)](Cargo.toml)
[![Gateway license](https://img.shields.io/badge/gateway-AGPL--3.0--only-1B5E6B)](LICENSE)
[![Verifier license](https://img.shields.io/badge/verifier-Apache--2.0-1B5E6B)](LICENSE-APACHE)

Abalone Gate is a self-hosted identity-aware reverse proxy written in Rust. It authenticates users through OpenID Connect, checks access policies on every protected request and forwards a short-lived signed identity assertion. Applications verify that assertion and enforce their own business rules.

Fog&Frog maintains Abalone Gate. It supports HTTP, streaming and WebSockets, with per-route rate and concurrency limits.

Use the [Rust library](crates/abalone-verify) or the [local verifier](docs/contracts/verifier-api.md) for PHP, Python and other languages.

**Beta** · [v0.1.0-beta.16](https://github.com/fogandfrog/abalone-gate/releases/tag/v0.1.0-beta.16) · [Verify a release](docs/releases.md) · [Deployment guide](docs/deployment.md) · [Security policy](SECURITY.md)

## Quickstart

Try the browser login flow locally with Git, a C compiler, CMake, Perl and the [pinned Rust toolchain](rust-toolchain.toml). From the repository root on Linux, run

```sh
cargo test --locked -p abalone --test e2e memory_store_end_to_end -- --exact
```

The [test](crates/abalone/tests/e2e.rs) starts the gateway, a local identity provider and an example application on loopback. A simulated browser follows the login redirects. The application verifies the assertion and looks up the identity. A passing run prints `memory_store_end_to_end ... ok`. This uses disposable keys and an in-memory session store. No cloud account, Redis server or real sign-in is required.

To inspect a route without sending traffic, install the OpenSSL CLI and run

```sh
cargo build --locked -p abalone -p abalone-verifier
sh examples/inspect-routes.sh
```

Look for `configuration valid` and `route:     app (upstream-auth)`. This second example uses the [Compose configuration](deploy/compose/abalone.toml), where the application handles login. The script creates temporary keys and removes them on exit. For browser authentication, see the [wiki configuration](docs/contracts/configuration.md#5-example) and [deployment guide](docs/deployment.md).

Read the [security policy](SECURITY.md) before reporting an issue. See [contributing](CONTRIBUTING.md) for development and licensing guidance.

## Performance

In a [staging comparison](docs/performance.md), Abalone Gate beta.10 handled 42,123 requests/s and Pomerium handled 1,755 with 32 persistent connections sharing one warm session. Abalone reused a signed assertion while Pomerium issued one per request. Measure your own session mix and application verification time before sizing a deployment.

## What it does

1. Receives a plain HTTP/1.1 or h2c request from a load balancer or tunnel (TLS ends before Abalone).
2. Matches it to a configured route by host and path. Unknown routes are refused.
3. Applies the route's mode: `public`, `browser` (session required) or `upstream-auth` (the application authenticates the caller itself).
4. For `browser` routes, validates the session on every request and checks the route's access policy.
5. Applies the route's [request limits](#request-limits), if it has any.
6. Removes every client-supplied identity header and Abalone's own cookies, then adds a signed JWT or JWS for that application only.
7. Forwards the request, including streaming and WebSocket traffic, and records an audit event.

Applications are reached over HTTPS, verified against a CA you configure. One exception, off by default: an application on the same machine can be reached over plain HTTP with [`allow_plaintext`](docs/contracts/configuration.md#210-upstreams), on `public` and `upstream-auth` routes and at private addresses only. The [Docker Compose example](docs/deployment.md#10-one-machine-with-docker-compose) uses it.

## Request limits

A route can limit the requests it lets in, so an application gets basic protection without code. Limits are optional and defined in the configuration file:

```toml
[[request_limits]]
id = "api-per-client"
key = "client_ip"      # or "user", or "total" for every caller together
requests = 300         # a rate: 300 requests per minute…
per = "60s"
burst = 100            # …and at most 100 at once after a quiet time

[[request_limits]]
id = "reports-per-user"
key = "user"
concurrent = 3         # at most 3 open requests per user

[[routes]]
id = "reports"
# …
request_limits = ["api-per-client", "reports-per-user"]
```

- A refused request gets 429 with `Retry-After` (503 when a shared concurrency limit is full), as a page or as JSON.
- `action = "observe"` only counts what a limit would refuse. Use it to size a limit on real traffic before enforcing it.
- Rate limits are counted in the memory of each replica and work with any number of them. Concurrency limits are exact across replicas: several replicas count them together in Redis, and each counts alone while Redis is down.

They protect against abuse and overload. They are not quotas for billing, and large floods remain the edge's job. See the [configuration contract](docs/contracts/configuration.md) (§2.18) and [ADR 0016](docs/adr/0016-route-rate-limits.md).

## Principles

- **Small and understandable.** One binary, one configuration file, no administration UI. Matching Pomerium feature by feature is a non-goal.
- **Deny by default.** Unknown routes, unknown hosts, unavailable session storage and invalid configuration all fail closed.
- **Reuse established components.** HTTP parsing (hyper), TLS (rustls), cryptography (aws-lc-rs) and provider ID-token validation (`jsonwebtoken` on aws-lc-rs) come from maintained libraries. Abalone owns routing, policy, sessions, identity assertions, and, as an owner-approved and tested exception, the OIDC flow and the narrow JWS layer for its own tokens (ADR 0011).
- **Identity is never trusted because of where it came from.** Applications verify a signature, not a header's presence.
- **Post-quantum where Abalone controls the cryptography.** Choose a compact JWT with one signature or [General JWS JSON](docs/contracts/identity-jwt.md#general-jws-json) with one to three required signatures. Combine ML-DSA-65 with ES384 or EdDSA for hybrid protection. Session identifiers and stored data use primitives that are already quantum-resistant.

## What it is not

Not an identity provider, not an OAuth authorization server, not a secrets or key manager, not a TLS terminator, not a response cache. See [ADR 0001](docs/adr/0001-scope-and-responsibilities.md).

## Documentation

| Document | Purpose |
|---|---|
| [`docs/adr/`](docs/adr/README.md) | Architecture decisions: what was chosen and why |
| [`docs/security-requirements.md`](docs/security-requirements.md) | Requirements every implementation must meet, and the tests that prove it |
| [`ROADMAP.md`](ROADMAP.md) | Build plan, status, open items and decisions taken during the build |
| [`docs/threat-model.md`](docs/threat-model.md) | Assets, attackers, threats, mitigations and residual risks |
| [`docs/contracts/`](docs/contracts/README.md) | Versioned JWT, configuration, routing, endpoint, lookup API and audit contracts |
| [Logout and page branding](docs/logout.md) | Choose a logout flow, configure landing pages and style browser responses |
| [`docs/dependencies.md`](docs/dependencies.md) | Dependency review and the policy in `deny.toml` |
| [`docs/reviews/`](docs/reviews/) | Design and code reviews and their resolution |

## License

Copyright © Fog&Frog LLC.

The gateway and all other original material in this repository default to the [GNU Affero General Public License v3.0 only](LICENSE) (`AGPL-3.0-only`).

The following components use the [Apache License 2.0](LICENSE-APACHE) (`Apache-2.0`), so applications can integrate the verifier independently of the gateway.

- [Rust verification library](crates/abalone-verify) and [standalone verifier](crates/abalone-verifier)
- [Example upstream application](examples/upstream)
- [Verifier integration scripts](docs/verifier) (PHP, Python and shell files)

Gateway crates used by tests and fixtures retain their AGPL license. See the [third-party notices](THIRD-PARTY-NOTICES.txt) for dependency terms.

## Continuous integration

Changes to main should require an up-to-date PR and a successful **CI complete** check.
PRs run source scans, lint, unit and authentication integration tests and a five-second
smoke test per fuzz target on one runner. Build configuration changes also build and
scan the image and SBOM. Documentation-only changes outside contracts keep the scans.
Merging does not repeat the checks.

Weekly security checks audit dependencies, source code, workflows, secret history
and the newest published stable and beta images and SBOMs. Manual builds and releases run the
full Rust checks, including Rust 1.94. Releases also check PHP and Python clients,
memory tests and one minute per fuzz target. Publication also requires
two matching clean builds and a passing scan of the agreed image and SBOM.
