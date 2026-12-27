# Architecture Decision Records

Each ADR records one decision: the context, what was decided, its consequences and the alternatives rejected. ADRs are never deleted; a later ADR supersedes an earlier one and both are updated to link each other.

Status values: `proposed` (written, not yet agreed), `accepted`, `superseded by NNNN`.

While v1 is not implemented, an ADR may be amended in place: the change is recorded as an `Amended YYYY-MM-DD: …` line under its status. A decision reversed outright gets a new, superseding ADR. The gate 1 amendments of 2026-12-11 are listed in [`../reviews/resolution.md`](../reviews/resolution.md).

| ADR | Title | Status |
|---|---|---|
| [0001](0001-scope-and-responsibilities.md) | Scope and responsibilities | accepted |
| [0002](0002-single-binary-http-transport.md) | Single binary on hyper, no TLS termination | accepted |
| [0003](0003-configuration-as-files.md) | Configuration as files, no administration UI | accepted |
| [0004](0004-route-modes.md) | Route modes and request handling | accepted |
| [0005](0005-browser-sessions.md) | Opaque server-side browser sessions | accepted |
| [0006](0006-cross-origin-login.md) | Login across origins through a central auth origin | accepted |
| [0007](0007-downstream-identity-jwt.md) | Downstream identity as a signed JWT | accepted |
| [0008](0008-identity-lookup-api.md) | Identity lookup API | accepted |
| [0009](0009-post-quantum-posture.md) | Post-quantum posture | accepted |
| [0010](0010-nested-abalone.md) | Abalone behind Abalone | deferred to v2 |
| [0011](0011-identity-providers.md) | Identity providers | accepted |
| [0012](0012-user-facing-pages.md) | User-facing pages | accepted |
| [0013](0013-telemetry-and-audit.md) | Telemetry and audit | accepted |
| [0014](0014-mcpportal-integration.md) | MCP Portal integration | accepted |
| [0015](0015-machine-identity-deferred.md) | Machine identity deferred to v2 | accepted |
| [0016](0016-route-rate-limits.md) | Rate and concurrency limits per route | accepted |

Details marked *proposed default* inside an accepted ADR are starting values that the threat model (phase 1) may change.

## Template

```markdown
# NNNN. Title

- Status: proposed
- Date: YYYY-MM-DD

## Context
## Decision
## Consequences
## Alternatives considered
```
