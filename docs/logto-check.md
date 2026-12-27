# Logto integration checks

Use these checks with [ADR 0011](adr/0011-identity-providers.md). Keep tenant metadata, application identifiers, real tokens and secret storage locations in private deployment records.

## Sign-in

- Confirm the discovery document belongs to the application tenant. Match the issuer exactly, including any path. An administration tenant can have different endpoints.
- Register a confidential web application with the exact callback and logout URLs for the deployment. Mount its secret using the configured secret file.
- Verify authorization code flow with S256 PKCE and the configured token endpoint authentication method. Check the ID token signing algorithm against the provider keys and Abalone’s allowlist. An ES384-only tenant needs ES384 explicitly enabled.
- Test both allowed and denied accounts. If registration is open, require an explicit access policy. For a federated login, verify which subject the application receives before migrating existing accounts.

## Logout

Check discovery for `backchannel_logout_supported` and `backchannel_logout_session_supported`. Test logout with a real session in staging. Compare the audit events for login and logout to confirm the provider supplies compatible session identifiers. See the [endpoint contract](contracts/endpoints.md).

## Delegated access

For an MCP integration, check client registration support, resource audiences and the claims distinguishing user grants from client credentials. Keep token issuance and validation in the application for upstream-auth routes. Record the tested provider version privately and repeat the checks after upgrades.
