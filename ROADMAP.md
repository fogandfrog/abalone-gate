# Roadmap

How Abalone Gate v1 gets built. Decisions are in [`docs/adr/`](docs/adr/README.md); requirements and tests in [`docs/security-requirements.md`](docs/security-requirements.md). This file tracks order, gates and status; update the checkboxes as work lands.

## Working method

Security follow-up 2026-12-11: production upstreams require HTTPS with a configured CA (one exception since 2026-12-26: `allow_plaintext`, below); HTTP/2 control frames and resets have per-connection and shared admission budgets; release signing moves to a main-branch dispatch with the signing environment restricted to branch `main` (no tag policy). Regression coverage and the deployment/release contracts describe the new boundaries.

- Work is split into waves. Inside a wave, independent pieces run in parallel, done by subagents and integrated by the lead agent, who checks each result before the next step builds on it.
- Reviewers and red-team agents are independent of the authors: they receive the documents or the code, never the authors' reasoning or conclusions.
- Compiling agents run at most three at a time (build machine limit).
- Nothing is deployed, and no production authentication is replaced, without the owner's approval.

## Wave A: foundations (parallel)

- [x] Threat model: `docs/threat-model.md`
- [x] Contracts: `docs/contracts/` (identity JWT v1, configuration schema, route matching and canonicalisation, lookup API, audit events)
- [x] Dependency review: `docs/dependencies.md` and `deny.toml` (exact versions, maintenance, advisories, licences; aws-lc-rs ML-DSA API, OIDC crate, Redis crate)
- [x] Document [Logto integration checks](docs/logto-check.md) for ADR 0011.
- [x] Transport prototype on hyper: HTTP/1.1, h2c, SSE, WebSocket, cancellation, backpressure (`spikes/transport/`)
- [x] Workspace skeleton, lints, toolchain pin, CI and release workflows

## Wave B: implementation (parallel, red team pipelined)

Status 2026-12-10: tracks 1–5 implemented, merged and red-teamed; every finding fixed.

The lead agent first fixes the core types and the interfaces between crates.

| Track | Scope |
|---|---|
| 1 | Configuration, route table, canonicalisation, policy core, `abalone explain` |
| 2 | Proxy: header hygiene, forwarding, limits, long-lived connection re-checks |
| 3 | Sessions (memory, Redis), OIDC login, cross-origin sign-in hop, static pages |
| 4 | JWT issuance, keys, JWKS, verifier crate, lookup API, example upstream |
| 5 | Audit events, OTLP export, metrics, administration CLI |

Each track writes the tests for its rows of the requirements document. A red-team agent starts on each track as soon as it is complete:

- [x] Request smuggling, framing and routing (tracks 1–2): `docs/reviews/waveb-transport.md`, all fixed
- [x] Header and identity spoofing (tracks 2, 4): transport side in the review above (RT-01, RT-04), token side in the JWT review below
- [x] OIDC and session attacks (track 3): `docs/reviews/waveb-oidc.md`, all fixed
- [x] JWT and key handling (track 4): `docs/reviews/waveb-jwt.md`, all fixed

## Wave C: integration

- [x] Tracks integrated, full test matrix green (fmt, Clippy, the full suite against Redis, MSRV, dependency policy, secrets, Semgrep, zizmor), fuzz targets running on every pull request and weekly
- [x] Track gaps closed: TLS internal listener with per-application client CAs, OTLP metrics, revocation `WAIT` on a leased connection, request summaries at body end, `Expect: 100-continue`, route-stability cost, single seal/open path, deployment guide and manifests, reproducible release build (follow-ups F2–F12 in `docs/reviews/resolution.md`)
- [x] Codex review of each wave C track, all findings fixed
- [x] Final independent review of the integrated gateway: a Claude red-team pass (`docs/reviews/wavec-final.md`), a Codex whole-gateway review and `/security-review`; every finding fixed or documented (resolution table in `wavec-final.md`)
- [x] Verification guide for application developers: `docs/verifying-abalone-tokens.md`
- [ ] Validate a deployment with the target cluster configuration.

## Request limits (ADR 0016)

- [x] Rate and concurrency limits per route: configuration and validation, `abalone explain`, gate checks, metric, slot release for every way a request can end, contracts and threat model (T78, T79)
- [x] Concurrency limits with several replicas, counted together in Redis: atomic takes, expiring slots renewed by their replica, counting per replica while Redis fails (T80)

## Wave D: adoption

- [ ] MCP Portal authentication adapter
- [ ] Staged deployment behind a separate route, with rollback
- [ ] MCP Portal acceptance tests (requirements document) pass through Abalone

## Open items

- **Deployment.** Confirm the authentication hostname, image source and identity provider. Configure an `internal_tls` listener before enabling application lookups.

## Decisions taken during the build (beyond the ADRs)

- Conservative choices in the wave C final fixes: a provider whose ID tokens carry no `sid` is recorded at login, not refused, and an unmatched back-channel `sid` never falls back to revoking every session of the `sub`; failed provider fetches back off up to 60 s (a logout token signed with a newly rotated key can wait that long after forged posts); a request whose upstream takes longer than `recheck_interval` to answer is re-checked while it waits; `stream_max_duration` counts from admission; rule 22 refuses all of `0.0.0.0/8` and every non-canonical numeric host; the OTLP exporter trusts public roots only (a collector with an internal-CA certificate is refused); CORS preflight bodies are still forwarded (dropping them changes routing.md).
- Configuration rule 21 compares the last two labels of each host instead of registrable domains from a vendored Public Suffix List (2026-12-11): stricter than browsers, it needs no list to refresh and no copyleft exception (configuration.md §4 rule 21).
- OIDC: `jsonwebtoken` 12 (aws-lc-rs backend) verifies provider ID tokens; Abalone's own JWS code signs and verifies its tokens; the OIDC flow is hand-written. `openidconnect` rejected (single maintainer, `chrono`, `rsa` advisory, second crypto stack).
- Request limits (2026-12-26): rates stay in each replica's memory, so no request waits for Redis to be counted against one; `concurrent` is counted in Redis with `replicas_hint` above 1, and per replica while Redis fails, since the limit is not access control; `GET` in `methods` does not include `HEAD`; a full table forgets the caller with the most tokens left instead of sharing a bucket as the login-start limiter does (ADR 0016).
- Nested Abalone deferred to v2 (ADR 0010).
- Release signing with a cosign key held as a secret of the `release` environment (2026-12-11), used only by the `sign` job of `release.yml`, which runs no project code; GitHub artifact attestations would need a public repository or Enterprise Cloud. `v*` tag rulesets restrict creation to the Maintain and Admin roles and forbid moving or deleting a tag.
- Identity header budget: provider strings with control characters are refused at login and at emission (reason `provider_string_invalid`), which keeps the escaping factor at 2. The assertion is capped at 16 KiB, header prefix included.
- Request headers containing `_` are dropped (nginx's default), with an opt-in per upstream; trailers dropped unless a route sets `trailers = true`; upstream `Clear-Site-Data` removed unless a route opts in.
- A new login supersedes the browser's previous central session for that provider, even for the same identity (reason `superseded`); other app origins sign in again silently.
- A session store outage keeps an open WebSocket or stream through one failed re-check and closes it on the second in a row (owner, 2026-12-10). Re-checks run on a fixed schedule from admission.
- Upgraded connections are closed without a WebSocket close frame at revocation and shutdown (clients see 1006). WebSockets over HTTP/2 (extended CONNECT) are not in v1.
- Outside development the lookup API is served only on the TLS internal listener (rule 17); `client_cert_subjects` entries match SANs of their own type only.
- `max_connections` bounds the public listener; the internal listeners share a fixed budget of 1,024. The process exits within `shutdown_grace` plus 5 s of the signal.
- Back-channel logout tokens must carry `exp`. `redis_timeout` has a minimum of 400 ms. Secret files are refused when world-readable or group- or world-writable, and when they are not regular files.
- Test files are written under `target/test-files/`, never the system temp directory (Semgrep `temp-dir` rule).
- No plaintext transport outside development (security review 2026-12-11): `redis://` needs `[development] allow_insecure` (rule 14), and an OTLP endpoint must be `https://` unless its host is loopback, a collector in Abalone's own pod; a service mesh or a node-local agent no longer counts as a protected path.
- Exception for applications on the same machine (owner, 2026-12-26): `allow_plaintext` on an upstream permits plain HTTP on `public` and `upstream-auth` routes, to private addresses only, checked at every connection. Redis, OTLP and providers keep the rule above (ADR 0002, threat model R6).

## v2 candidates

- Nested Abalone (ADR 0010), with an optional inbound mutual-TLS listener for the outer → inner link
- Workload identity (Kubernetes service-account and GCP tokens) and API keys (ADR 0015)
- Central issuer for delegated access and `bearer` routes (ADR 0014)
- ML-DSA + Ed25519 composite signatures once standardised (ADR 0009)
- KMS-backed signing keys (ADR 0007)
- A signed lookup API answer, independent of the transport (lookup-api.md §2)

## Validation and releases

The [CI overview](README.md#continuous-integration) describes the pull request, weekly and release checks. The [release workflow](.github/workflows/release.yml) checks the tag against the workspace version and main branch history. Two independent builds must agree before signing. The [verifier workflow](.github/workflows/verifier.yml) exercises the client integrations.
