# Gate 1 review: identity, sessions and cryptography

Reviewer scope: OIDC relying party and cross-origin hop, session model and store, identity JWT contract, lookup API, nested Abalone, own JOSE/OIDC layer, post-quantum claims. Read: README, ADRs 0001–0015, security requirements, all contracts, threat model, Logto check, dependency review, transport findings. Date: 2026-12-11.

## Verdict

Not ready to build. The overall architecture holds up: opaque server-side sessions, `__Host-` cookies per origin, a hop code bound to a cookie on the target origin, a lean JWT with explicit typing and pinned keys. But the contracts leave several security-relevant joints open, and one of them is directly exploitable in the deployment the ADRs plan (Logto and Google side by side). Sessions are not bound to the provider that created them. As a result, any Google account can pass an `allow_any_authenticated` policy that was meant for Logto users. The store protects session values with AEAD, but it leaves the hop and code records unprotected, so the threat model's claim that Redis write access cannot forge sessions is false. In-cluster verifiers are told to fetch the JWKS over plain HTTP. `max_auth_age` has no defined source of truth and is silently satisfied by providers that ignore `prompt=login`. As written, nested Abalone cannot be implemented, because it requires inbound mTLS, which another ADR excludes, and the configuration has no way to trust an outer issuer. Findings 1–6 must be fixed in the contracts before wave B. The rest can be fixed alongside it.

## Findings

### 1. Sessions are not bound to a provider, so one provider's login satisfies another provider's routes. Critical

- **Where:** configuration.md §2.11 (`provider` per route) and §2.11.1 (`allow_any_authenticated`: "Any user who completed login with the route's provider"); endpoints.md §2.1 (the hop record has no provider), §3.1 (hop checks "central session valid", nothing else), §3.2 (where the flow's `provider_id` comes from is not stated); routing.md §5.2; threat model F1 step 4 ("applies no policy yet").
- **Problem:** there is one central session per browser on the auth origin and one origin session per host. Neither the hop record, nor the code, nor the per-request check compares the provider that created the session with the provider of the route being accessed. The hop record does not even say which provider to use for a fresh login, so two implementers will each pick one: the first route's provider, the default provider, or whatever the central session already used.
- **Attack:** the deployment has route A on `wiki.example.com` with `provider = "logto"` and `allow_any_authenticated = true` (employees only, because only employees exist in Logto). It also has route B on `mcp.example.com` with `provider = "google"`, as ADR 0011 and ADR 0014 plan. The attacker opens route B with any free Gmail account. The login succeeds and a central session is created, because no policy is applied at login. The policy on B may then return 403, but that no longer matters. The attacker navigates to `wiki.example.com`. The hop finds a valid central session and mints a code, and an origin session is created. `allow_any_authenticated` is true, so the attacker gets in. The same thing happens within one host when two routes use different providers, because they share one origin session.
- **Change:** record `provider_id` in the central session, the origin session, the hop record and the code record. The hop must ask for the target route's provider. The auth origin must reuse a central session only if it came from that provider; otherwise it must run a new login, and it should keep one central session per provider (or refuse). Every request must check that the session's provider equals the route's provider before evaluating the policy, and refuse with a new login otherwise. Redefine `allow_any_authenticated` as "session created by this route's provider" and test it with two providers. Make `config validate` refuse two different providers on one host unless the origin session is per provider.

### 2. Hop, code and sid-map records are not authenticated in the store, so Redis write access can forge sessions. High

- **Where:** endpoints.md §2.1 (hop record), §3.1 (code record `{code_digest, hop_id, target_origin, central_session_digest, expires}`), §3.2 (only the flow record is marked "encrypted"); lookup-api.md §2 item 3 (store entry mapping `sid` to its central session); ADR 0005 (AEAD only for "the stored value" of sessions); threat model T38 ("values cannot be created or moved", residual "—").
- **Problem:** Redis keys are SHA-256 digests of session identifiers, so an attacker who can read Redis (A5) knows every central session digest. If the code record is stored as plaintext or merely serialised, A5 can write a code record that names any victim's `central_session_digest`. A5 can then write a hop record whose `state_digest` is the hash of a value A5 chose, and redeem the code in their own browser. The result is an origin session linked to the victim's central session, with no session ciphertext ever touched. The `sid` → central-session map allows the same substitution against the lookup API.
- **Attack:** A5 lists the `abalone:` keys and picks a central session. It writes `hop:{H}` = `{target_origin: https://mcp.example.com, return_path: /admin, state_digest: SHA256(T)}` and `code:{SHA256(C)}` = `{hop_id: H, target_origin: …, central_session_digest: victim}`. It sets the cookie `__Host-abalone-hop=T` and requests `/.abalone/callback?code=C&h=H`. It is now the victim on that origin. AEAD over session values gave no protection.
- **Change:** state that every record in the store (session, origin session, flow, hop, code, sid map, lookup cache, picture cache, back-channel `jti`) is AEAD-protected. The associated data must hold the record type, the contract version and the full Redis key, not just "the session digest". Add a test that hand-writes an unauthenticated code record and an unauthenticated hop record, and requires that redemption fails. Update T38 and T42 to cover all record types.

### 3. In-cluster verifiers fetch the JWKS over plain HTTP. High

- **Where:** identity-jwt.md §8.3 (`GET http://<internal listener>/jwks.json`); endpoints.md §6; ADR 0007 context (signatures exist to stop "one compromised workload in the cluster"); threat model A6 (network attacker inside the cluster) and T45.
- **Problem:** the reason for signing is that the network inside the cluster is not trusted. But the recommended source of the verification keys for in-cluster applications is an unauthenticated HTTP endpoint on that same network. The verifier refreshes the JWKS on an unknown `kid` (§10 item 4). An attacker who can answer that one request can therefore add a key.
- **Attack:** A6, or A4 with DNS or Service spoofing (for example by creating a Service in a namespace the application resolves first, or by ARP on a flat CNI), answers `GET /jwks.json` with a JWKS holding its own Ed25519 key. It then sends the application `Abalone-Assertion` tokens signed with that key and a new `kid`. The verifier refetches the JWKS, finds the `kid` and accepts the tokens. Every identity can now be forged against that application, which is exactly the threat the JWT was meant to stop.
- **Change:** serve the internal JWKS only on `internal_tls`, and make the verifier crate require HTTPS with a pinned CA. Better still, make static key pinning the default for in-cluster verifiers: the configuration lists the accepted `kid`s and public keys, and a rotation is a configuration change, which fits ADR 0003. Remove the plain-HTTP JWKS from the contract, or mark it for development only.

### 4. `max_auth_age` has no source of truth and fails open with providers that ignore `prompt=login`. High

- **Where:** identity-jwt.md §3.1 (`auth_time`: "time of the provider login that created the central session"); endpoints.md §3.2 (`prompt=login` plus `max_age=0`) and §3.3 (ID-token checks without `auth_time`); configuration.md §2.11.1 `max_auth_age`; dependencies.md OIDC subset item 5.
- **Problem:** nothing says whether `auth_time` comes from the ID token's `auth_time` claim or from the moment Abalone completed the callback. OIDC Core §3.1.2.1 says that when `max_age` is sent, the ID token must contain `auth_time`, and the RP should check it. The callback checks do not include this. Google does not document `prompt=login` or `max_age` (its `prompt` values are `none`, `consent` and `select_account`), so the provider returns silently from its existing SSO session. An implementation that uses the callback time as `auth_time` then marks a login that is hours old as fresh.
- **Attack:** an attacker steals an origin cookie for `mcp.example.com` (infostealer, T36) and opens `/admin` (`max_auth_age = "1h"`). Abalone redirects to Google with `prompt=login&max_age=0`. Google's session cookie in the victim's browser is not involved, because the attacker uses their own browser. But the same weakness applies when the victim leaves an unlocked machine: Google redirects back without prompting, Abalone records `auth_time = now`, and the admin route treats the step-up as done. The step-up has no effect for every Google route and for any provider that ignores these parameters.
- **Change:** `auth_time` (the JWT claim, the session value and the policy input) must be the ID token's `auth_time`. When re-authentication was requested, the ID token must contain `auth_time` and `auth_time` must be at least the time of the request minus the leeway. Otherwise the login fails with the reason `stale_authentication`. `config validate --online` should refuse `max_auth_age` on a provider whose discovery does not list `auth_time` in `claims_supported`, and the documentation should mark Google as not supporting it. Add tests: a provider that returns an old `auth_time`, and one that omits it.

### 5. Verifier obligations do not bound token lifetime or `iat`, and verification caching outlives key removal. High

- **Where:** identity-jwt.md §10 (items 10–13, and the last paragraph: "may cache a successful verification keyed by the full token string until `exp`"); threat model P10 and T47 (emergency rotation "accepts up to 5 min of verifier lag").
- **Problem:** the verifier checks `exp` and `nbf` but not `exp − iat ≤ 300 s`, `iat ≤ now + leeway`, or `nbf == iat`. A token signed with a stolen key can therefore carry `exp` years in the future. Because verification results may be cached until `exp`, removing the key from the JWKS does not invalidate a forged token that was already verified once. The emergency rotation bound of 5 minutes is therefore false.
- **Attack:** an attacker briefly reads the Secret (A4 with RBAC, T47) and signs `{sub: admin, exp: now+10y}` with the active key. It presents the token once. The operator removes the key; the JWKS refreshes within 5 minutes. The verifier crate still accepts the token from its cache for 10 years, and generic JOSE libraries keep accepting any further copy until it expires.
- **Change:** add obligations: `iat` ≤ now + leeway; `exp − iat` ≤ the application's configured maximum (default 300 s, the contract's ceiling); `nbf` ≤ `exp`. Limit verification caching to min(`exp`, the time the `kid` was last seen in a fresh JWKS), and drop the cache when the `kid` disappears. Add tests for "removed key, cached token" and "lifetime too long".

### 6. Nested Abalone is contradictory and underspecified. High

- **Where:** ADR 0010 ("the link between outer and inner must use mutual TLS"); ADR 0002 ("No inbound TLS"); ADR 0015 ("mTLS needs inbound TLS at Abalone, which is out of scope"); configuration.md (no key for an outer issuer, its JWKS or its algorithm, and no inbound TLS on `public`; only `accept_nested` and `max_nesting_depth`); identity-jwt.md §5 and §3.1 (`sid` is derived from `central_session_digest`, and `auth_time` from the central session, which the inner one does not have); lookup-api.md §2 item 3; threat model T64.
- **Problems:**
  - The replay defence that ADR 0010 makes mandatory, mTLS on the inner Abalone's inbound side, is excluded by two other ADRs, and the configuration has no inbound TLS listener for proxied traffic.
  - The configuration cannot express "trust issuer X with JWKS Y and algorithm Z as an identity source". No route mode or provider type consumes an outer JWT.
  - The inner Abalone has no central session, so its `sid`, its `auth_time`, its token cache key and its lookup API ("the central session behind `sid` still exists") are undefined. Implementers will invent different derivations, and some of them will leak the outer `sid` downstream.
  - The inner Abalone accepts the outer `idp` pair verbatim. If the inner one also has its own providers, a less-trusted outer deployment (ADR 0010's "company-wide gateway") can assert `idp = {iss: <inner's own Logto>, sub: <inner admin>}` and pass `allow_subjects` there.
  - The inner Abalone cannot run a login, so an inner `max_auth_age` can only deny.
- **Change:** write a nested-mode contract before implementation:
  - an `[[outer_issuers]]` table with the issuer, a pinned key or JWKS fetched over TLS, the algorithm, the audience, and an allowlist of `idp.iss` values that this outer deployment may assert;
  - a route mode or provider type that consumes it;
  - inner `sid = HMAC(sid_key, "abalone-sid-nested-v1" || outer_iss || outer_sid || aud)` and `auth_time` copied from the outer token;
  - lookup refused, or answered from the outer token's lifetime;
  - mTLS terminated by the edge in front of the inner Abalone or by an explicitly added inbound TLS listener, which needs an ADR 0002 amendment.

  Until then, mark ADR 0010 as proposed.

### 7. The algorithm allowlist is per issuer, which lets ML-DSA applications be downgraded to Ed25519. Medium

- **Where:** identity-jwt.md §10 item 5 ("in the verifier's configured allowlist for this issuer"); §8.4 (one active key per algorithm, shared by all applications); ADR 0009 ("Everything Abalone signs … can be post-quantum").
- **Problem:** the JWKS of one issuer always contains both an Ed25519 key and an ML-DSA key, so a verifier configured per issuer naturally allows both. An application that opted into ML-DSA but accepts `EdDSA` from the same issuer has no post-quantum protection. Once Ed25519 can be broken, the attacker uses the shared, published Ed25519 key to forge tokens for every application, including the ML-DSA ones.
- **Change:** the allowlist is per audience and contains exactly the application's configured `algorithm`. The verifier crate's configuration takes one algorithm and no list. Require it in the guide for other languages, and test that an `EdDSA` token is refused by an ML-DSA application, with a valid signature, the right `kid` and the right `aud`.

### 8. One audience can be shared across upstreams, so one upstream can replay its tokens against another. Medium

- **Where:** configuration.md §2.9 and §2.11 (a route names `upstream` and `application` independently); §4 (no rule linking them); threat model T44 (only replay across audiences is covered).
- **Problem:** several routes may name the same `application` with different `upstream`s. They all receive tokens with the same `aud`, and those tokens are valid at each of them.
- **Attack:** a module upstream behind `/modules/x` on the MCP Portal host is configured with `application = "mcpportal"`, for convenience. The module captures the user's `Abalone-Assertion` and replays it within 60 s, with header-only access, to `mcpportal.mcpportal.svc` (or calls the lookup API). It acts as the user in the console.
- **Change:** validation rule: each `application` (audience) maps to exactly one upstream, unless the operator explicitly declares them one trust domain (merge this with threat-model P4).

### 9. The mix-up defence was not carried into the contract, and every provider shares one redirect URI. Medium

- **Where:** configuration.md §2.7 ("The redirect URI … is always `<auth.origin>/.abalone/oidc/callback`"); endpoints.md §3.3 (no `iss` check); threat model T23 and P9; logto-check.md item 6 (Logto advertises `authorization_response_iss_parameter_supported: true`).
- **Problem:** RFC 9700 §4.4 names a redirect URI shared by several issuers as the precondition for mix-up attacks. It gives two defences: distinct redirect URIs per issuer, or the RFC 9207 `iss` parameter. Binding the state to a provider alone does not stop the attack: a malicious or compromised provider (A7) sends the user to the honest provider, and Abalone redeems the honest provider's code at the attacker's token endpoint. Threat-model P9 is in none of the contracts or tests.
- **Change:** use `/.abalone/oidc/callback/<provider id>` and check it against the flow's provider. When the provider advertises `authorization_response_iss_parameter_supported`, require `iss` in the response and require it to equal the provider's issuer; when present otherwise, check it. Add both checks to endpoints.md §3.3 and to the hand-written RP subset.

### 10. Email-domain policy trusts the email suffix, including for Google. Medium

- **Where:** configuration.md §2.11.1 `allow_email_domains` (`email_verified` plus the suffix after the last `@`); threat model P8 ("for Google Workspace, domain rules use the `hd` claim, never the email suffix"), not adopted.
- **Problem:** at Google, a consumer account created with `alice@corp.com` has `email_verified = true`, and keeps it after Alice leaves or after `corp.com` changes hands. Only `hd` shows membership of the Workspace domain. For Logto, `email_verified` reflects whatever connector linked the address. No Unicode or trailing-dot normalisation is specified.
- **Attack:** a former employee (or the buyer of a lapsed domain) signs in through Google with a consumer account that carries the domain address, and passes `allow_email_domains = ["corp.com"]`.
- **Change:** for a provider flagged `kind = "google"`, `allow_email_domains` must match `hd`, and validation should refuse the suffix rule there. Otherwise require `email_verified === true` (a boolean, not a string), compare on the ASCII form after IDNA processing, and refuse addresses with more than one `@`. Adopt P8 in the contract and add tests.

### 11. The source of userinfo and groups is ambiguous, and the userinfo `sub` check is optional. Medium

- **Where:** endpoints.md §3.3 (no userinfo step); dependencies.md OIDC subset item 6 ("Optionally call userinfo and check that its `sub` matches"); configuration.md `groups_claim` (no source given); identity-jwt.md §7 `roles`.
- **Problem:** OIDC Core §5.3.2 says that a userinfo response whose `sub` differs from the ID token's must not be used. "Optionally" will be read as optional. `groups_claim` does not say whether it reads from the ID token or from userinfo. At Logto, `roles` and `organizations` can appear in either, depending on scopes and Custom JWT. Two implementations will authorise on different data.
- **Change:** when userinfo is fetched, a `sub` mismatch fails the login. Make `groups_claim` a typed source (`id_token:<n>` or `userinfo:<n>`), as claim mappings already are. Define the merge behaviour as none (no fallback from one source to the other).

### 12. The plan for hand-written OIDC and JOSE contradicts the requirements, and the RP subset is incomplete. Medium

- **Where:** security-requirements.md "Engineering rules" ("cryptographic primitives and OIDC token validation come from reviewed dependencies, never hand-written"); ADR 0011 ("Hand-written protocol code needs explicit justification"); dependencies.md "JOSE / JWT: own narrow layer" and "OIDC relying party".
- **Problem:** the dependency review recommends exactly what the requirements forbid, and neither document has been amended. The RP subset leaves out several items: the RFC 9207 `iss` check (finding 9), `auth_time`/`max_age` (finding 4), handling of the `error` response, refusal of `id_token` in the authorization response, refusal of additional untrusted `aud` values (OIDC Core §3.1.3.7 step 3), and the discovery and JWKS cache lifetime. Its step 2, a "same-origin check" of `jwks_uri` against the issuer, breaks Google: the issuer is `https://accounts.google.com`, the JWKS is at `https://www.googleapis.com/oauth2/v3/certs`, and the token endpoint is at `oauth2.googleapis.com`. The first Google integration will relax the check informally.
- **Change:** amend the security requirements to allow an owned JOSE/RP layer under stated conditions: fuzzing, RFC 7515/7518/8037/9964 vectors, Wycheproof Ed25519, ECDSA and RSA vectors through aws-lc-rs, the OpenID Foundation RP conformance suite (Basic and Config RP profiles) in CI, and an independent review. Replace "same origin" with a per-provider allowlist of endpoint hosts, populated from discovery at `config validate --online` and pinned in configuration. Complete the subset list.

### 13. An attacker-initiated hop and a service worker on an app origin give persistent session theft. Medium

- **Where:** endpoints.md §2.1, §2.3 and §3.1; threat model T30–T32.
- **Problem:** the hop at the auth origin mints a code for any unexpired hop record, whoever created it. That is inherent to silent SSO. The code is bound to the hop cookie, but the hop cookie lives in the attacker's browser when the attacker created the hop. Abalone never sees the code if script on the target origin intercepts the navigation first.
- **Attack:** a one-time XSS on `wiki.example.com` (or a malicious module that owns its origin) registers a service worker scoped to `/`. Later the attacker creates hop H in their own browser and sends the victim a link to `auth.example.com/.abalone/hop?h=H`. The victim's central session mints code C, and the victim's browser navigates to `wiki…/.abalone/callback?code=C&h=H`. The service worker answers that navigation itself and exfiltrates C, so the code is never burnt. The attacker redeems C with its own hop cookie and holds the victim's wiki session for 24 hours, long after the XSS was fixed.
- **Change:** on origins with `browser` routes, refuse requests carrying `Service-Worker: script` unless the route sets `allow_service_worker`. Send `Clear-Site-Data: "storage"` on callback success and on logout. Consider also requiring that a hop is consumed at the auth origin within a few seconds of its creation, as defence in depth. Document the residual risk.

### 14. The session graph and revocation are underspecified. Medium

- **Where:** ADR 0005 and 0006; endpoints.md §2.3, §2.5 and §3.4; routing.md §5.2 ("no valid session on this origin"); threat model P15 (not adopted); logto-check item 4 ("needs the session store to index sessions by provider `sid`").
- **Problems:**
  - Whether each request also validates the central session (P15) is not stated, so index-based cascading deletion remains a valid reading.
  - Where idle time is tracked (origin, central or both) is not stated. One reading lets an origin session outlive an idle central session; the other expires all origins while the user is active on one.
  - The absolute expiry of an origin session created at hour 23 may be reset rather than inherited.
  - Re-authentication (`reauth`) creates a new central session but does not say whether the old one and its derivatives are revoked. Nor does it check that the user who re-authenticated is the same subject, so one browser can hold user A on some origins and user B on others.
  - Back-channel logout and `sessions revoke --user` need indexes from (provider issuer, provider `sid`) and from (provider issuer, `sub`) to central sessions. No such index is specified. Stored in plaintext, they would reveal which user owns which session to a Redis reader, contrary to ADR 0005's "a dump … yields neither". Matching by `sub` must also be scoped to the provider's issuer. The provider's `sid` must not be confused with Abalone's `sid` claim.
- **Change:** adopt P15, so that every request validates origin and central together and the central session is authoritative for idle and absolute expiry. Make the origin session inherit the central session's absolute expiry. On re-authentication, require the same (iss, sub), or else revoke the old central session and its derivatives. Specify keyed-hash indexes (HMAC under a dedicated key) for provider `sid` and (iss, sub). Require `typ: logout+jwt` when the provider sends it, and require `sub` or `sid`, per OIDC Back-Channel Logout §2.4 and §2.6.

### 15. Session AEAD: nonce budget and key reuse. Low

- **Where:** ADR 0005; endpoints.md §2.4 (logout CSRF token = HMAC under `session_encryption_key`); configuration.md §2.6.
- **Problem:** the nonce scheme is not specified. With random 96-bit nonces, AES-GCM is limited to about 2^32 encryptions per key (NIST SP 800-38D). Idle touches (one per minute per session under P7), together with flows, hops, codes and lookup caches, reach that within months for a mid-sized deployment, and rotation is manual. The same 32 bytes also serve as the AES key and as an HMAC key.
- **Change:** specify that per-record keys are derived with HKDF from a random 256-bit salt stored with the record, or else specify AES-256-GCM-SIV. Derive the purpose-specific subkeys (encryption, logout CSRF) with HKDF and distinct labels. Specify the nonce source.

### 16. The size budget contradicts the threat model. Low

- **Where:** identity-jwt.md §9 (counts the token only, default 8,192) against threat model P2 (whole header line, 7,680), which is listed as "kept" in §7's closing paragraph.
- **Change:** adopt P2. Count `Abalone-Assertion: ` plus the token, so that an ML-DSA application with mapped claims does not get a 431 from an nginx sidecar at 8 KB.

### 17. Login endpoints exist on hosts without `browser` routes, and any app origin can end every session. Low

- **Where:** endpoints.md §2 ("*app origin* is any host with at least one route"); §2.5.
- **Problem:** `/.abalone/signin`, `/callback` and `/logout` are served on hosts that carry only `public` or `upstream-auth` routes, including `untrusted_content` artifact hosts. The untrusted HTML there is same-origin with `/.abalone/logout`, passes the `Origin` check, and revokes the user's central session and every origin session. A3 gets a global logout at will, and sessions are created on origins that never needed them.
- **Change:** serve the hop, callback and logout endpoints only on hosts that have at least one `browser` route. Optionally limit the no-body logout on app origins to that origin's session, with global logout only from the auth origin or with the CSRF form.

### 18. ID-token algorithm defaults do not fit Logto. Low

- **Where:** configuration.md §2.7 (`id_token_algorithms` default `["RS256", "ES256"]`); logto-check.md (`ES384` only). The example configuration omits the key.
- **Change:** make the key required, with no default, so that an operator states the provider's algorithm. Fix the example to `["ES384"]`.

### 19. The ML-DSA JOSE reference is stale. Low

- **Where:** dependencies.md watch list ("approved by the IETF, awaiting RFC number"); identity-jwt.md §8.1 (cites "ML-DSA for JOSE and COSE" without a number).
- **Problem:** the specification is RFC 9964 (May 2026). Its `AKP` key type, `pub`/`priv` members, thumbprint members (`alg`, `kty`, `pub`), 32-byte seed-only `priv` and empty context string match the contract. Cite it, and remove the "to be confirmed" in the JOSE layer section.

## Checked and found sound

- `sub` derivation: domain-separated, unkeyed, stable across deployments. The issuer comes from fixed configuration, so the NUL-separator ambiguity cannot be exploited.
- `sid` derivation: HMAC under a dedicated key, per audience, not linkable to the cookie or to the Redis key without `sid_key`.
- Signature and key encodings: 64 B → 86 characters, 3,309 B → 4,412, and 1,952 B → 2,603 are correct.
- RFC 9964 conformance: the `kid` thumbprint members match RFC 9964 and RFC 8037, and ML-DSA uses pure mode with an empty context, as RFC 9964 requires.
- `typ` placement: putting `typ` in the JOSE header rather than in the claims is correct (RFC 8725 §3.11).
- Header and claim checks: `crit`, `jku`, `jwk`, `x5u` and `x5c` are refused; members are closed, duplicates are rejected, and base64url decoding is canonical.
- Key rotation timing: 15 minutes is at least the JWKS `max-age` plus the verifier cache, and covers the token lifetime.
- `EdDSA` rather than `Ed25519` (RFC 9864) is a reasonable interoperability choice when the key is pinned.
- Cookies: `__Host-` prefix, no `Domain`, `SameSite=Lax` justified by the redirects, server-enforced expiry.
- Hop code: bound to the hop id, the target origin and a hash of a cookie on that origin, single-use, burnt on failure, 30 s; this defeats session swapping when the victim initiated the hop.
- OIDC state: compared against a cookie in constant time, flow record single-use, PKCE S256 always sent, 256-bit `state` and `nonce`.
- Return paths are taken server-side from the hop record, and `\`, `//` and encoded dots are rejected by canonicalisation; no open redirect found.
- Logout: a GET only renders a page, and a POST needs a matching `Origin`.
- Upstreams cannot set or clear Abalone's cookies or `Abalone-*` headers.
- Reserved claim names block mapping onto protocol claims, and type and length rules leave no coercion.
- `HS*` and `none` are refused for ID tokens; discovery is fetched only from the configured issuer.
- Lookup API: zero leeway, audience scoped, optional mTLS with a SAN allowlist, SSRF-hardened picture fetch.
- ADR 0009's post-quantum claims for symmetric primitives and identifiers are correct, and R2 (classical ID tokens) is honestly stated.
