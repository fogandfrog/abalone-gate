# 0014. MCP Portal integration

- Status: accepted
- Date: 2026-12-10
- Amended 2026-12-11: a host serving untrusted content carries no `browser` route and shares its last two labels with no authenticated host and not with the auth origin's host (owner decision 2026-12-11, in place of a registrable-domain check by the Public Suffix List: stricter than browsers, so hosts under `co.uk` or `github.io` are refused together); routes sharing a host or an application must forward to upstreams declared as one trust domain (configuration.md §4 rules 18–21).

## Context

MCP Portal is an example MCP gateway that delegates human authentication to Abalone while retaining its own OAuth authorization server for MCP clients.

MCP Portal has two kinds of caller:

- Humans in a browser, on the console and administration pages.
- Clients acting for a human (for example Claude.ai's MCP connector): the human logs in and consents once, then the client's servers call `/mcp` with a bearer token. This is delegated access, not machine-to-machine.

## Decision

### v1

- **Human login moves to Abalone.** MCP Portal's console, administration pages and OAuth consent page are `browser` routes. MCP Portal trusts Abalone's verified JWT for the human and stops running its own Google login once the migration is complete.
- **MCP Portal keeps issuing MCP tokens.** Its tokens carry MCP Portal-specific authorization (RFC 9396 details, per-client limits, refresh families) that a generic issuer cannot express. Because the consent page is behind Abalone, every token is issued to a human Abalone authenticated.
- **Machine endpoints pass through.** `/mcp`, the token, registration and revocation endpoints and OAuth discovery metadata are `upstream-auth` routes. MCP Portal's own `401` challenges and `WWW-Authenticate` headers reach clients unchanged.
- **Principals stay separate.** A browser identity from Abalone never turns an MCP bearer token into browser-administrator access, and the reverse.
- **CSRF protection stays in MCP Portal.** Proxy authentication does not remove CSRF risk.
- **Identity continuity.** Existing MCP Portal users are keyed by Google subject. If login goes through Logto federated to Google, Abalone's token must let MCP Portal map to the original Google subject (Logto check item 5, ADR 0011), or users, ownership, projects and audit history would be duplicated.
- **Staged migration with rollback.** Abalone is deployed on a staged route first. MCP Portal accepts both its own login and Abalone's JWT during the transition. The old login path is removed only after acceptance tests pass, and redirect loops between the two are tested.
- **Modules.** Module UIs live on their own origins (subdomains of the console's domain when embedded, ADR 0006). Artifact previews use a domain of their own (not just a subdomain: their host shares its last two labels with no authenticated host, so they are cross-site to the console), and Abalone never injects a JWT into routes serving untrusted HTML. Configuration validation enforces both, and refuses a module upstream that shares a host or an application audience with MCP Portal unless declared one trust domain.
- **Privileged operations.** The application checks permission for each sensitive operation independently. An identity assertion alone cannot approve an operation.

### Later

Once a second application needs delegated access, a central issuer (Logto, if it supports MCP client registration) issues those tokens, and Abalone verifies them on `bearer` routes and sends applications the same JWT with an `act` claim naming the client. MCP Portal moves only if the central issuer can express what its tokens need.

## Consequences

- MCP Portal's human login and consent depend on Abalone. Its MCP protocol surface stays its own.
- MCP Portal gains an authentication adapter for Abalone JWTs, using the verifier crate.

## Alternatives considered

- **Abalone as the OAuth authorization server for MCP clients now.** Rejected: large scope increase (ADR 0001), and it would have to replicate MCP Portal's specialised token semantics.
- **Route `/mcp` around Abalone at the ingress.** Workable, but leaves the hostname with two owners. `upstream-auth` keeps one.
