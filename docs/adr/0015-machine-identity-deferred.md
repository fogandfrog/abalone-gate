# 0015. Machine identity deferred to v2

- Status: accepted
- Date: 2026-12-10

## Context

Machine-to-machine access (a client acting for itself, with no human) is not needed immediately. Almost all workloads run in Kubernetes. OAuth client credentials need an authorization server and long-lived client secrets.

## Decision

v1 implements human users only. The configuration format and the JWT's principal-kind claim reserve room for two v2 mechanisms:

1. **Workload identity tokens** (preferred). Kubernetes projected service-account tokens, and GCP-issued ID tokens for GCP workloads. Abalone verifies them like any OIDC issuer's tokens: pinned issuer, published keys, required audience, short lifetime. No secrets to distribute or rotate. A `bearer` route mode accepts them and sends applications the usual JWT with principal kind `workload`. Logto client-credentials tokens fit the same mechanism.
2. **API keys** for callers outside the platform. Defined in configuration with a recognisable prefix for secret scanning, stored as hashes, compared in constant time, restricted to routes, with a mandatory expiry.

## Consequences

- v1 stays smaller.
- v2 reuses the OIDC token-validation code; workload identity is mostly configuration.

## Alternatives considered

- **OAuth client credentials as the primary mechanism.** Needs an authorization server and long-lived secrets; it fits as one issuer among others.
- **Client certificates (mTLS).** Needs inbound TLS at Abalone, which is out of scope.
- **HTTP Message Signatures (RFC 9421).** Strong but few client libraries and error-prone canonicalisation.
