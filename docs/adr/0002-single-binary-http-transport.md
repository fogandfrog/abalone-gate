# 0002. Single binary on hyper, no TLS termination

- Status: accepted
- Date: 2026-12-10
- Amended 2026-12-26: outbound connections to applications use TLS, required since the security review of 2026-12-11. One exception: an upstream with `allow_plaintext = true`, for an application on the same machine, on `public` and `upstream-auth` routes and at private addresses only.
- Amended 2026-12-11: framing follows the transport prototype: a request with both `Content-Length` and `Transfer-Encoding` is neutralised (chunked framing, connection closed after the response), not rejected; bare LF line endings are accepted by hyper, so the edge in front of Abalone must reject or normalise them; HTTP/1.0 is refused with 505 (routing.md §1.1, gate 1 review). Inbound TLS stays out of scope; whether nested Abalone needs an exception is an open owner decision (ADR 0010).

## Context

Abalone must proxy HTTP/1.1, HTTP/2, streaming responses (SSE) and WebSockets. In every intended deployment it sits behind a load balancer or a Cloudflare tunnel that terminates TLS, so it receives plain HTTP/1.1 or h2c.

The main options were Envoy with Abalone as an `ext_authz` service (Pomerium's structure), Nginx with `auth_request`, Caddy with `forward_auth`, Pingora, or a single Rust binary on hyper.

The classic bypass in split designs is the proxy and the authorization service disagreeing about which route a request belongs to: path normalisation, Host handling, encoded characters. Two components mean two configurations that must agree.

## Decision

- Abalone is one Rust binary. hyper parses HTTP and forwards requests; Axum serves Abalone's own endpoints. Both share the hyper/Tokio stack.
- The authorization decision and the forwarding decision are made by the same code from the same parsed request, using one route table.
- Inbound: plain HTTP/1.1 and h2c with prior knowledge. No inbound TLS, no `Upgrade: h2c`, no HTTP/1.0. Ambiguous framing is never forwarded: hyper either rejects it or neutralises it (CL+TE: chunked framing wins and the connection is closed after the response). Properties hyper does not enforce, such as refusing bare-LF line endings, are required of the edge and verified per supported edge.
- Outbound to applications: TLS, or mutual TLS, verified against a CA configured per upstream, using rustls with the aws-lc-rs provider and hybrid post-quantum key exchange (X25519MLKEM768). Outbound TLS authenticates Abalone to sensitive services and encrypts the internal hop; it is a client role, not TLS termination.
- Plain HTTP to an application is an explicit exception, set per upstream with `allow_plaintext` and off by default. It exists for a single machine that runs the edge, Abalone and the application as containers, where a certificate and a TLS endpoint per application add work without protecting a network. Its limits:
  - Only `public` and `upstream-auth` routes. On a `browser` route the signed assertion would cross in clear and could be replayed (threat model T46).
  - Only private addresses (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7` except the cloud metadata addresses `fd00:ec2::/32` and `fd20:ce::254`), checked on the resolved addresses of every new connection. Abalone dials only addresses it checked, so a changed DNS answer cannot get past the check.
  - `config validate` and `abalone explain` show every such upstream.
  - Abalone cannot check that the traffic stays on one machine. The operator is responsible for that, and HTTPS remains required between machines.
  - `[development] allow_insecure` is not a way to get it: release builds refuse that setting, which also relaxes cookies, Redis and more.
- Forwarding (hop-by-hop headers, upgrades, streaming with backpressure, timeouts, trailers, HTTP/2 to HTTP/1.1 translation) is Abalone code, roughly 1–2k lines, covered by fuzzing and adversarial fixtures. Existing reverse-proxy crates are not used: they are weakly maintained. HTTP parsing is never written by hand.
- The policy core is a pure function from parsed request metadata and session state to a decision. It does not depend on hyper, so the transport could be replaced (for example by Envoy `ext_authz`) without rewriting policy.

## Consequences

- One image, one configuration, one process to upgrade and observe. Integration tests run the whole gateway in-process.
- Abalone owns forwarding correctness. The phase-2 transport spike must prove WebSocket, SSE, h2c and cancellation behaviour before the rest is built on it.
- hyper has a small core team; its very wide use (reqwest, Axum, Tonic, the AWS Rust SDK, Deno, Linkerd's proxy) is the mitigation. Dependency review tracks it.
- Whoever can listen on the private network of an `allow_plaintext` upstream can read and change its requests and responses, including the credentials an `upstream-auth` application receives.
- Without inbound TLS, the trusted-proxy policy (ADR 0004) is what decides whether forwarded headers can be believed.

## Alternatives considered

- **HTTPS to every application, with a small TLS proxy next to those that speak only HTTP.** Still possible, and required between machines. Rejected as the only option: on one machine it adds a component and certificates to renew for each application.
- **Envoy + `ext_authz`.** Strongest maintenance story (CNCF, security team, fuzzing). Rejected for now: two processes, a generated second configuration, a second artifact to keep patched, and its main extra benefit (TLS and edge hardening) is handled in front of Abalone. It remains the fallback if the transport spike fails.
- **Nginx `auth_request`.** Cannot remove arbitrary request headers per decision, proxies to upstreams over HTTP/1.1 only, and its open-source stewardship is unsettled (the freenginx fork; the Kubernetes ingress-nginx controller is being retired).
- **Caddy `forward_auth`.** Workable, but an HTTP subrequest with less control and a smaller security record.
- **Pingora.** Built for Cloudflare's scale, has had request-smuggling and Host-mismatch advisories, and adds a second HTTP stack next to Axum.
