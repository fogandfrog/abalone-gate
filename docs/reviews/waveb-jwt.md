# Wave C red team: identity JWT, keys and the lookup API

Scope: `crates/abalone-jwt` (issuance, claim mapping, keys and rotation, JWKS, size budget, provider-string check, lookup service), `crates/abalone-verify` (standalone verifier, strict JSON, JWK parsing), the lookup and JWKS endpoints and key loading in `crates/abalone` (`endpoints.rs`, `lookup_store.rs`, `load.rs`, `app.rs`, `serve.rs`, `main.rs`), the identity token's path to upstreams (`crates/abalone/src/gate.rs`, `crates/abalone-proxy/src/hygiene.rs` and `handler.rs`), `examples/upstream` and `docs/verifying-abalone-tokens.md`. Integration commit 538a7c1, branch `wave-c/jwt-redteam`. Read against `identity-jwt.md`, `lookup-api.md`, `endpoints.md`, `configuration.md`, ADRs 0007, 0008 and 0009, the threat model (§5.6, R6, R8, R9) and the security requirements. OIDC, sessions and transport were reviewed separately (`waveb-oidc.md`, `waveb-transport.md`).

Method: read the contracts, then the code, and attack each rule with a test against the crate API (the lookup service with an in-memory backend, the issuer, the verifier) or end to end against the example application. Every finding has a test that asserts the contract-conforming behaviour and is marked `#[ignore = "red-team: JT-NN …"]` so the suite stays green; each one fails when run:

```
cargo test -p abalone-jwt --test redteam_jwt -- --ignored
cargo test -p abalone-example-upstream --test redteam_upstream -- --ignored
```

Tests named `held_*` in `crates/abalone-verify/tests/redteam_verify.rs` pass and pin attacks on the verifier that the crate's own tests did not cover. No production code was changed.

## Summary

| ID | Severity | Title | Test | Status |
|---|---|---|---|---|
| JT-01 | medium | Lookup answers are trusted without integrity or server authentication | `jt01_lookup_answer_from_an_impersonator_is_trusted`, `jt01_lookup_answer_for_another_session_is_trusted` | fixed, changed contract (listener side with the internal TLS listener work) |
| JT-02 | low | One `sid` drains the application's lookup budget | `jt02_one_sid_drains_the_application_lookup_budget` | fixed |
| JT-03 | low | Provider strings are checked at login only; a claim mapped later is emitted unchecked | `jt03_claim_mapped_after_login_is_emitted_unchecked` | fixed, changed contract |
| JT-04 | low | The verifier and the lookup API refuse tokens that a valid size budget allows | `jt04_token_within_a_valid_budget_is_refused_by_the_verifier` | fixed, changed contract |
| JT-05 | low | The token cache keeps expired tokens until it holds 100 000 sessions | `jt05_token_cache_keeps_expired_tokens` | fixed |
| JT-06 | info | Signing-key loading skips the secret-file checks | `jt06_key_loading_skips_the_secret_file_checks` | fixed, changed contract |
| JT-07 | low | Policy and issuance disagree on required claims: 500 instead of 403 | `jt07_policy_and_issuance_disagree_on_required_claims` | fixed, changed contract |
| JT-I1–I6 | info | See "Informational" | none | I1 documented, kept; I2 documented (with the internal TLS listener); I3 deferred; I4 documented, accepted; I5, I6 documented |
| CX-JWT-01–04 | info–medium | See "Independent cross-check" | see "Resolution" | 01 fixed with JT-06; 02 fixed with JT-04; 03 fixed; 04 with JT-01 |

## Resolution (branch `wave-c/jwt-fix`)

Every `#[ignore = "red-team: JT-NN …"]` was removed: the tests now pass and pin the fixes. JT-03 and JT-04 were adapted to the decided outcomes, JT-01's impersonation test to the explicit transport modes; each keeps its intent. Contract changes are in `docs/contracts/lookup-api.md`, `identity-jwt.md`, `configuration.md`, `audit-events.md`, `docs/verifying-abalone-tokens.md`, `docs/threat-model.md` and `docs/security-requirements.md`, in the same commit as the code.

- **JT-01, fixed (changed contract); listener side with the internal TLS listener work.** Decision: lookup answers get their integrity from the transport, not from a signature. lookup-api.md §2: the lookup API is served on `listeners.internal_tls`; the plain internal listener serves `/v1/identity` and `/v1/identity/picture` only with `[development] allow_insecure` (404 otherwise, as the JWKS); applications must call it over TLS and verify Abalone's certificate against the deployment's internal CA; plaintext lookup is for development only. §3: applications must check that the echoed `aud`, `sub` and `sid` equal their audience and the verified token's, and refuse the answer otherwise. §7: an answer is never cached beyond the earlier of `session_expires_at` and the `exp`, plus leeway, of the latest valid token of its `sid` (each new token extends it; an idle entry is looked up again). `abalone_jwt::lookup::lookup_served_on(plain_internal_listener, allow_insecure)` states the listener rule next to `jwks_served_on`; the internal TLS listener work (`serve.rs`, `endpoints.rs`, another branch) wires it and serves the lookup on TLS, so until that merges the plain listener of this branch still answers lookups. The example application (`examples/upstream`) takes `LookupSettings::Tls { url, ca_pem }` (`ABALONE_LOOKUP_URL`, `ABALONE_LOOKUP_CA_FILE`) or the explicit `LookupSettings::Insecure { url }` (`ABALONE_LOOKUP_INSECURE=1`); its client is hyper-util's with hyper-rustls, TLS 1.3 only on the aws-lc-rs provider as Abalone's outbound client, trusting only the configured CA, `https` only in TLS mode; it refuses an answer whose `ver`, `aud`, `sub` or `sid` does not match, whose `claims` is not an object or that lacks `session_expires_at`, and caches per `sid` under the bound above. configuration.md §2.2 (`internal`, `internal_tls`), §2.9.2 (`enabled`, `client_ca_file`), §2.15 (`allow_insecure`); threat model F6, T50 and new T77; the guide's lookup section. Signed lookup answers (a JWS with its own `typ`, verified like the token, independent of the transport) are a v2 candidate. Tests: both `jt01_…` (the impersonator now faces an application configured for TLS, as plaintext and as a TLS server with a certificate from another CA, and is refused; the insecure mode is the control that shows what TLS prevents; the echo test runs in the insecure mode so that only the echo check stands in the way and covers each field), `end_to_end::verifies_and_looks_up_once_per_sid` (TLS and insecure, both algorithms), `cached_answer_is_bounded_by_the_tokens`, `lookup_settings_are_checked`, `ended_session_is_refused`.
- **JT-02, fixed.** `LookupService::handle` charges the per-`sid` limit first and takes from the application's bucket only for requests that pass it; the limits are unchanged. lookup-api.md §6 states the order. Test: `jt02_…`.
- **JT-03, fixed (changed contract).** The provider-string rule now also runs at emission, on every mapped `id_token:` and `userinfo:` value at any depth, in `abalone_core::claims::check_claim`, the one claim check shared by the policy core, issuance and the lookup API. Decided outcome (deny; never forward an unchecked value): the policy core refuses the session's requests to that application with 403 and `access.denied` reason `provider_string_invalid` (new `DenyReason::ProviderStringInvalid`, `policy_rule` `claims`); issuance refuses the value as well (`JwtError::ProviderStringInvalid`); the lookup API leaves the claim out of its answer, as it does with oversize values. Nothing with a refused character is emitted, so the budget's 2-bytes-per-byte count stays valid. identity-jwt.md §9; audit-events.md (`access.denied` reasons). The gate needed one line (`policy_rule` for the new reason). Tests: `jt03_…` (adapted: the core refuses with `provider_string_invalid`, issuance refuses, a token issued under the old configuration is answered by the lookup API without the value; a clean value is emitted), `policy::tests::claim_refusals_match_issuance`.
- **JT-04 and CX-JWT-02, fixed (changed contract).** Configuration validation caps `max_assertion_bytes` at 16 KiB (`abalone_core::validate::MAX_ASSERTION_BYTES`, rule 1). The header line includes the 19-byte `Abalone-Assertion: ` prefix, so every token Abalone can issue is shorter than `abalone_verify::MAX_TOKEN_BYTES` (16 KiB, unchanged). configuration.md §2.9; identity-jwt.md §9 and §10 item 2; the guide. Test: `jt04_…` (adapted: `config validate` refuses `64KiB`, `17KiB` and `16385B` and accepts `16KiB`; at the cap, a worst-case user with as many 256-byte groups of `"` and `\` as rule 12 allows and a 255-byte `idp.sub` of `\` gets a token within 1 KiB of the cap that the verifier accepts and the lookup API answers).
- **JT-05, fixed.** The issuer's token cache drops expired tokens at the first insertion at least 60 s after its previous sweep (`CACHE_SWEEP_INTERVAL_SECS`), besides the existing sweep when full; the verifier crate's verification cache does the same (`VERIFICATION_CACHE_SWEEP`). Memory now tracks the sessions active within a token lifetime plus a minute. No byte bound was added: with the 16 KiB cap and the sweep, the 100 000-session bound is a ceiling that live traffic alone can reach. identity-jwt.md §6. Tests: `jt05_…`, `verification_cache_drops_expired_entries`.
- **JT-06 and CX-JWT-01, fixed (changed contract).** `read_secret_file` refuses any of the mode bits `0o026` (world-readable, group-writable, world-writable; `REFUSED_SECRET_MODE_BITS`). `LoadedKey::from_file` reads through it, so `serve`, `abalone keys status` and rule 9 apply the absolute-path, regular-file, mode, size and zeroizing checks; `JwtError::KeyFile` carries the `SecretFileError`. configuration.md §1 and rule 13. Tests: `jt06_…` (extended: 0644, 0604, 0620, 0602 and 0402 refused with `Permissions`, 0400, 0600, 0440 and 0640 accepted, a relative path refused), `secret::tests::file_checks`.
- **JT-07, fixed (changed contract).** The policy core decides with the same `check_claim` as issuance (`policy::claims_refusal`; `resolve_claim` now returns what issuance would emit): an `integer` outside the signed 64-bit range is absent, and a required claim over its limits with `on_oversize = "omit"` is missing, so both are 403 `required_claim_missing` before issuance runs. A required claim over its limits with `on_oversize = "reject"` still fails at issuance with 500 `assertion.failed` reason `oversize`, as `reject` says. identity-jwt.md §7. Tests: `jt07_…` (with boundary values), `claim_refusals_match_issuance`, `claim_resolution` (a constant of another type than declared is now absent in the core too).
- **CX-JWT-03, fixed.** A cached verification keeps the token's `nbf`; every hit applies item 10 (`exp`, `nbf`) and the clock part of item 14 (`iat`) again and returns the same error as the uncached path (`Time`, `Lifetime`); a key that left the JWKS still sends the token to the uncached path. identity-jwt.md §10. Test: `cache_hit_rechecks_times_after_clock_steps_back` (a cached token checked after the clock steps back by 31 s and 120 s, and one whose `nbf` precedes `iat`, give the fresh verifier's errors; it serves again once the clock is back).
- **CX-JWT-04, with JT-01.** The internal TLS listener is the internal TLS listener work in another branch.
- **JT-I1, documented, kept.** C1 controls and bidirectional formatting characters are not refused: they occur in legitimate names (Latin-1 misdecoding, right-to-left text), and refusing them would lock real users out. identity-jwt.md §9 says so, and the guide has a section "Claim strings are untrusted text" (escape before logging, isolate for display, decide identity on `sub`).
- **JT-I2, documented.** lookup-api.md §2 and configuration.md §2.9.2 (`client_ca_file`): a client certificate must chain to the `client_ca_file` of the application named by the token's `aud`, not to any configured client CA. The check belongs to the internal TLS listener work.
- **JT-I3, deferred.** The `recorded_sids` memo is in `crates/abalone/src/gate.rs`, which the store-outage work is changing. Suggested: a TTL on memo entries (a few minutes) or rewriting the `sidmap` record when a lookup misses. Impact meanwhile: after a Redis data loss, lookups for affected `sid`s answer `session_ended` until the replica restarts; it fails closed.
- **JT-I4, documented, accepted.** A pre-verification limit keyed by the claimed audience would let anyone spend a legitimate application's budget, and a per-peer limit needs the peer address in the lookup service. The cost is one signature verification per forged call, on listeners reachable only inside the cluster behind the NetworkPolicy of P12. lookup-api.md §6, threat model T51.
- **JT-I5, documented.** identity-jwt.md §10 and the guide: the JWKS is cached for its `max-age`, at least 30 s and at most 10 minutes.
- **JT-I6, documented.** identity-jwt.md §10 and the guide: a cached verification lives until `exp` plus the leeway, and each use re-applies the time checks (CX-JWT-03).

Deferred: the listener side of JT-01 and JT-I2 (internal TLS listener work) and JT-I3 (`gate.rs`). Not run locally: the Rust 1.94 build of `abalone-verify` (the changes there use only APIs stable well before 1.94), `cargo-deny`, `cargo-machete`, Semgrep and fuzzing; CI runs them.

## Findings

### JT-01. Lookup answers are trusted without integrity or server authentication (medium)

**Where:** `crates/abalone/src/serve.rs:92-95` (`listeners.internal_tls` refused), `crates/abalone/src/endpoints.rs:192-193` (every lookup call is `Channel::Plain`), `examples/upstream/src/lib.rs:229-270` (`lookup_identity`: plain TCP, any 200 body accepted, cached by `sid` until the body's own `session_expires_at`, `lib.rs:211`); `docs/verifying-abalone-tokens.md` "Extra profile data".

**Problem.** The lookup API returns authorization data: `claims` holds whatever the application maps, typically a long `groups` list that the token does not carry (lookup-api.md §3; MCP Portal uses it for admin groups). This build can only serve it on the plain-HTTP internal listener, and the answer is an unsigned JSON body. The application authenticates itself to Abalone with the bearer token, but nothing authenticates Abalone to the application or binds the answer to the request. The example application, which the guide points to as the reference, takes any 200 answer from whatever answered at the lookup address, never compares the echoed `aud`, `sub` and `sid` with the token it verified (lookup-api.md §3 says they are echoed "so the application can key its cache"), and caches the claims under the token's `sid` until the `session_expires_at` the answer names.

Anyone who can answer at the lookup address (DNS or Service spoofing, a pod on the path of the plaintext internal hop: A4, A6) therefore grants any user any group, for as long as they like, and receives every bearer token sent to the lookup API (T50 replay for 60 s). The threat model treats exactly this attacker as in scope for the JWKS (T73), which for that reason is never served over plain HTTP outside development; the lookup answer, which carries authorization rather than keys, has no threat item and no mitigation. R6 accepts that the plaintext upstream hop is readable and replayable, not that its authorization data can be rewritten. The identity itself stays unforgeable (the token is still verified), which is why this is medium rather than high.

**Reproduce:** `jt01_lookup_answer_from_an_impersonator_is_trusted` (a hyper server at the lookup address answers with the token's own `sid` and `sub` and `groups: ["staff", "mcpportal-admins"]`, expiring in ten years; the example serves those groups) and `jt01_lookup_answer_for_another_session_is_trusted` (the answer names another `aud`, `sub` and `sid`; the example still serves its groups for this session).

**Suggested fix.** Give the answer integrity that does not depend on the network: sign it as a JWS with the deployment's signing keys (own `typ`, e.g. `abalone-lookup+jwt`, with `aud`, `sub`, `sid`, `iat` and a short `exp`, verified with the same `Verifier` and algorithm as the token), or require TLS with a server certificate the application pins before `lookup.enabled` is accepted outside development, as for the JWKS (identity-jwt.md §8.3). In both cases the example and the guide must check that the echoed `aud`, `sub` and `sid` equal the verified token's, and cap the cache at the minimum of `session_expires_at` and a bounded idle period. Add a threat item next to T73 for lookup-answer forgery.

**Contract:** lookup-api.md §2, §3 and §7; identity-jwt.md §8.3 (the reasoning for JWKS applies); threat model T50, T73, R6; ADR 0008.

**Status:** fixed (changed contract); the listener side lands with the internal TLS listener work (another branch). See "Resolution".

### JT-02. One `sid` drains the application's lookup budget (low)

**Where:** `crates/abalone-jwt/src/lookup.rs:366` (per-application bucket taken) before `lookup.rs:369` (per-`sid` limit checked).

**Problem.** lookup-api.md §6 sets a per-application bucket (50/s, burst 100, divided by `replicas_hint`) and a per-`sid` limit of 10 a minute. The service takes a token from the application's bucket first and checks the `sid` second, so requests that the per-`sid` limit refuses still spend the application's budget. One token replayed in a loop (captured on the plaintext upstream hop, R6, or sent by a buggy retry loop of the application itself) gets its 10 answers, then keeps the application's bucket empty: every other user's first lookup is refused with 429. With the order swapped, the same attacker would need about 300 distinct live `sid`s to hold 50/s.

Severity: the victim is only the application whose token is replayed, tokens expire after 60 s (zero leeway at lookup), and the effect is loss of lookup data, not access; low.

**Reproduce:** `jt02_one_sid_drains_the_application_lookup_budget` (100 calls with one token: 10 × 200, then 429; a second session's first call gets 429 `rate_limited`).

**Suggested fix.** Check the per-`sid` limit before the per-application bucket, and take from the application bucket only for requests that pass it.

**Contract:** lookup-api.md §6; threat model T51.

**Status:** fixed. See "Resolution".

### JT-03. Provider strings are checked at login only; a claim mapped later is emitted unchecked (low)

**Where:** `crates/abalone-oidc/src/endpoints.rs:700` (the only call of `check_provider_strings`, at login, with the applications configured then); `crates/abalone-jwt/src/claims.rs:115-143` (`map_claims` emits stored values as they are), also used by the lookup service.

**Problem.** identity-jwt.md §9 refuses provider strings containing U+0000–U+001F, U+007F, U+2028 or U+2029 "at login", for every claim "that any application maps", and the size budget counts provider strings at 2 bytes per byte because of that refusal. The session record keeps the full ID-token and userinfo claims (`ClaimData`), and sessions outlive configuration changes (absolute timeout up to 30 days, stored in Redis across rolling restarts). When a later configuration maps a claim that no application mapped at login time, existing sessions emit the stored value unchecked, in the token and in lookup answers: raw U+2028 and U+007F (JSON does not escape them) and control characters as `\u00XX` (6 bytes per byte, so the budget assumption no longer holds and the request can fail at runtime with 500 `assertion.failed` `oversize`).

Severity: needs a provider-controlled value (A7, or a user-editable profile field at the provider) and a configuration change while sessions are live; impact is log and display injection at applications that the contract promised to protect, and budget overruns. Low.

**Reproduce:** `jt03_claim_mapped_after_login_is_emitted_unchecked` (a session whose `name` is `"Ada <script>\u007f\u001b[31m"` passes the login check under a configuration that does not map `name`, fails it under one that does; under the new configuration the issued token and the lookup answer both carry the value, U+2028 and U+007F raw).

**Suggested fix.** Check at emission instead of (or in addition to) login: in `map_claims`, treat a provider string containing a refused character as absent (or as `oversize` with the mapping's `on_oversize`), with an `assertion.claim_omitted` reason such as `invalid_string`. Alternatively, store a per-session marker of which claims were checked and re-run `check_provider_strings` for sessions loaded under a newer configuration. Say in identity-jwt.md §9 which one holds.

**Contract:** identity-jwt.md §9 ("Why 2 bytes per byte"); threat model T49.

**Status:** fixed (changed contract): checked again at emission; the policy refuses with 403 `provider_string_invalid`, issuance refuses, the lookup API leaves the value out. See "Resolution".

### JT-04. The verifier and the lookup API refuse tokens that a valid size budget allows (low)

**Where:** `crates/abalone-verify/src/lib.rs:59` (`MAX_TOKEN_BYTES = 16 KiB`) and `lib.rs:468`; `crates/abalone-jwt/src/lookup.rs:213` (`peek_audience` refuses the same size); `crates/abalone-core/src/validate.rs:560-577` (`max_assertion_bytes` accepted up to 64 KiB).

**Problem.** configuration.md §2.9 lets an application raise `max_assertion_bytes` to 64 KiB, and rule 12 accepts any configuration whose worst case fits it. identity-jwt.md §10 sets no size limit for verifiers. The verifier crate refuses every token over 16 KiB as `Malformed`, and Abalone's own lookup API refuses them with 401 `invalid_token`. A configuration that `abalone config validate` accepts therefore produces tokens that the reference verifier, the example application and Abalone's lookup API all refuse, for exactly the users with the most claims (large group lists).

Severity: fails closed, needs an operator to raise the budget above 16 KiB; it is a configuration trap, not a bypass. Low.

**Reproduce:** `jt04_token_within_a_valid_budget_is_refused_by_the_verifier` (budget 64 KiB, 64 groups of 256 bytes; `check_budget` accepts; the issued token is above 16 KiB and within the worst case; the verifier returns `Malformed` and the lookup API 401 `invalid_token`).

**Suggested fix.** Either cap `max_assertion_bytes` at what verifiers accept (16 KiB less the `Abalone-Assertion: ` prefix) and say so in configuration.md §2.9 and identity-jwt.md §10, or raise `MAX_TOKEN_BYTES` to 64 KiB and state the limit in §10. Capping is simpler: header lines above 16 KiB already exceed most upstream servers' default header limits.

**Contract:** configuration.md §2.9 and rule 12; identity-jwt.md §9 and §10.

**Status:** fixed (changed contract): `max_assertion_bytes` capped at 16 KiB. See "Resolution".

### JT-05. The token cache keeps expired tokens until it holds 100 000 sessions (low)

**Where:** `crates/abalone-jwt/src/issue.rs:250-265` (expired entries are pruned only when `cache.len() >= max_sessions`); `issue.rs:169` (`DEFAULT_CACHE_SESSIONS = 100_000`).

**Problem.** identity-jwt.md §6 caches one token per (central session, application). The cache bound counts sessions, and expired tokens are only removed when a new session arrives at a full cache. A replica therefore grows to 100 000 sessions × applications used, whatever the number of live sessions, and stays there: about 0.5 GB per ML-DSA-65 application at roughly 5 KB a token, and up to 6 GB per application at the 64 KiB budget ceiling. Sessions that end without a logout on this replica (browser closed, other replica handled the logout, absolute timeout) are never forgotten. Tokens kept after expiry are useless to an attacker, so the impact is memory pressure and an OOM restart under a pod memory limit after enough distinct sessions, not exposure.

**Reproduce:** `jt05_token_cache_keeps_expired_tokens` (1 000 sessions issued; an hour later 10 new sessions are issued; 1 010 sessions remain cached).

**Suggested fix.** Drop entries whose `exp` has passed on access and in a periodic or amortised sweep (for example, prune a bounded number of entries on each insertion), and bound the cache in bytes as well as in sessions.

**Contract:** identity-jwt.md §6; threat model T51 (denial of service).

**Status:** fixed: expired tokens swept at most once a minute on insertion, in the issuer and in the verifier crate. See "Resolution".

### JT-06. Signing-key loading skips the secret-file checks (info)

**Where:** `crates/abalone-jwt/src/keys.rs:122-123` (`LoadedKey::from_file` uses `std::fs::read`); callers `crates/abalone/src/app.rs:118` (`serve`, after validation) and `crates/abalone/src/main.rs:196` (`abalone keys status`, without validation).

**Problem.** configuration.md §1 says Abalone refuses a secret file that is world-readable or group-writable, and `read_secret_file` (`crates/abalone-core/src/secret.rs:138-173`) also requires an absolute path and a regular file, bounds the size and reads into zeroizing memory. Key loading does none of this: it reads any file at any path, of any size, into a `Vec` that `std::fs::read` may reallocate (leaving unzeroized copies of the private key in freed memory). `serve` is protected because configuration rule 13 runs `read_secret_file` on each key file first, so only a race between validation and loading remains; `abalone keys status` loads keys from a 0644 file without complaint.

Severity: no attacker gain (reading a key needs the access that makes it readable); it is a deviation from a stated rule and from the zeroizing discipline. Info.

**Reproduce:** `jt06_key_loading_skips_the_secret_file_checks` (a 0644 key file under `target/test-files/` that `read_secret_file` refuses; `KeySet::load` loads it).

**Suggested fix.** Read key files with `read_secret_file` in `LoadedKey::from_file` and map its error to `JwtError::KeyFile`.

**Contract:** configuration.md §1 and §2.8; security requirements "Secrets".

**Status:** fixed (changed contract), with CX-JWT-01. See "Resolution".

### JT-07. Policy and issuance disagree on required claims: 500 instead of 403 (low)

**Where:** `crates/abalone-core/src/policy.rs:408-414` and `policy.rs:545-553` (`resolve_claim` accepts any JSON integer, `is_i64() || is_u64()`, and ignores length limits); `crates/abalone-jwt/src/claims.rs:94` (`integer` accepts `is_i64()` only) and `claims.rs:132-138` (a required claim over its limit with `on_oversize = "omit"` is `RequiredClaimMissing`); `crates/abalone/src/gate.rs:348-353` (`RequiredClaimMissing` from issuance is audited as `assertion.failed` reason `signing_error` and answered with 500).

**Problem.** identity-jwt.md §7: a required claim with no value is refused with 403 and `access.denied` reason `required_claim_missing`. The policy core makes that decision with its own resolution, then issuance maps the claims again with different rules. For an `integer` value above `i64::MAX`, and for a required `string` or `string_array` over its declared limits, the core forwards and issuance fails: the user gets a 500 error page instead of 403, and the audit stream records a signing error, which an operator reads as a key problem.

Severity: the request is refused either way; the wrong status and audit reason mislead users and operators, and a user who controls the provider value (a self-editable profile field) can raise `signing_error` events at will. Low.

**Reproduce:** `jt07_policy_and_issuance_disagree_on_required_claims` (`employee_number = u64::MAX`, and `department = "engineering"` with `max_length = 8`: in both cases the core forwards and `map_claims` returns `RequiredClaimMissing`).

**Suggested fix.** Use one resolution for both: have the policy core call the same typed check as `map_claims` (type, integer range, limits), or move the required-claim decision into issuance and have the gate answer `RequiredClaimMissing` with 403 and `access.denied` `required_claim_missing`. State in identity-jwt.md §7 whether an oversize required claim is "missing" (403) or `oversize` (500 with `reject`).

**Contract:** identity-jwt.md §7; audit-events.md (`access.denied`, `assertion.failed`).

**Status:** fixed (changed contract): one claim check for the policy and issuance. See "Resolution".

## Informational

- **JT-I1. U+0085 and bidirectional controls are not refused** (`crates/abalone-jwt/src/provider.rs`, `is_refused_char`). identity-jwt.md §9 lists exactly U+0000–U+001F, U+007F, U+2028, U+2029, and the code matches it. NEL (U+0085) is a line break for some log pipelines and Java consumers, and U+202A–U+202E, U+2066–U+2069 reorder displayed text (an e-mail or name that displays as another). Consider adding C1 controls and the bidi controls to the refused set, or say in the guide that applications must treat claim strings as untrusted display text. **Status:** documented, kept (C1 and bidi characters occur in legitimate names); identity-jwt.md §9 and the guide.
- **JT-I2. `Channel::Tls` carries SANs but not which CA verified them** (`crates/abalone-jwt/src/lookup.rs`). When the TLS internal listener is implemented, its handshake must verify against `lookup.client_ca_file` of the application named by the token's `aud`, not a union of all applications' CAs; otherwise one application's CA can mint a certificate with another application's subject. Today the plain listener is the only one, and `require_mtls` fails closed with 403 `mtls_required`. **Status:** documented in lookup-api.md §2; the check belongs to the internal TLS listener work.
- **JT-I3. The gate's `recorded_sids` memo is never revalidated** (`crates/abalone/src/gate.rs:121-148`). If the `sidmap` record is lost after it was written (Redis without persistence restarted, eviction under a `maxmemory` policy, failover), the replica does not write it again, and the lookup API answers `session_ended` for that `sid` until the replica restarts or the memo reaches 100 000 entries. The guide tells applications to treat `session_ended` as a logout. Consider a TTL on memo entries, or rewriting the record when a lookup misses. **Status:** deferred (`gate.rs` is being changed by the store-outage work); fails closed meanwhile.
- **JT-I4. Lookup calls with an invalid token cost a signature verification before any rate limit** (`crates/abalone-jwt/src/lookup.rs:338-366`). Only the audience is peeked first; an attacker on the internal network sends signed-garbage tokens for a known audience and each one costs an Ed25519 or ML-DSA-65 verification. The cost per call is small (tens of microseconds) and the internal listener is not public; T51's NetworkPolicy template is the right mitigation. Consider a per-peer bucket for 401s. **Status:** documented, accepted (lookup-api.md §6, threat model T51).
- **JT-I5. The verifier raises a JWKS `max-age` below 30 s to 30 s** (`crates/abalone-verify/src/lib.rs:413-416`). identity-jwt.md §10 says verifiers cache the JWKS "for its `max-age` and at most 10 minutes". Abalone serves `max-age=300`, so this only matters for a third-party JWKS; the clamp matches the 30 s refetch limit. Document the lower bound. **Status:** documented (identity-jwt.md §10, the guide).
- **JT-I6. The guide says cached verifications live "until `exp`"; the code keeps them until `exp` plus leeway** (`abalone-verify`). The verifier refuses the token after `exp + leeway` in any case, so the two are equivalent; align the wording of identity-jwt.md §10 and the guide. **Status:** documented (identity-jwt.md §10, the guide).

## Checked and sound

Each of these was attempted against the code; the `held_*` tests and the crates' own tests pin them.

- **Verifier header:** only `typ`, `alg`, `kid` accepted; `typ` exact and case-sensitive; `alg` taken from configuration and required to equal both the header and the key's `alg` (an `EdDSA` token for an ML-DSA-65 audience is refused even when the issuer's Ed25519 key is in the JWKS); `none`, `HS256`, `jku`, `jwk`, `x5u`, `x5c`, `crit`, `b64` refused; `kid` only looked up in pinned keys or the configured JWKS.
- **Encoding:** exactly three segments, canonical base64url without padding, non-canonical trailing bits refused (`held_non_canonical_base64url_signature_is_refused`), leading spaces and empty segments refused, exactly one header value (`HeaderCount` for zero or two).
- **Signatures:** signature length checked per algorithm; Ed25519 `S + L` malleation refused by aws-lc (`held_ed25519_s_plus_l_is_refused`); tampered header, payload or signature refused on both algorithms.
- **Strict JSON:** duplicate member names at any depth, in header and payload, including names spelled with escapes (`aud`; `held_escaped_duplicate_members_are_refused`); invalid UTF-8 and trailing data refused.
- **Claims:** `iss` and `aud` exact strings (no arrays, no prefix match); `ver` = 1; `kind` closed set; numeric times as non-negative integers only (floats, negatives, strings refused); `nbf`, `iat` in the future beyond leeway, `exp` past, `exp − iat` > 300 s, leeway > 30 s at construction, all refused.
- **JWK and JWKS parsing:** private members (`d`, `priv`) refused, `kid` must equal the RFC 7638 thumbprint, duplicate `kid` refused, size and count caps; refetch on unknown `kid` at most once per 30 s; cached verifications under a `kid` dropped when a fresh JWKS lacks it; verification fails closed when the JWKS cannot be refreshed after its cache expires.
- **Issuance:** fixed claims in contract order, mapped claims after them; reserved claim names refused by validation; `sub` and `sid` derivations match the contract (`u1.`/`s1.` prefixes, HMAC under `sid_key` per audience, so `sid` does not link a user across applications); `jti` random 128 bits; token lifetime and reuse after half the lifetime as specified; claim strings escaped by `serde_json`.
- **Size budget:** worst-case arithmetic is tight against real tokens for both algorithms (including the 2-bytes-per-byte provider strings, maximum-length `idp.iss` and `sub`); runtime oversize is refused with 500 and `assertion.failed`.
- **Keys:** PKCS#8 parsed and re-encoded and compared byte for byte (no trailing data, no v2 public-key smuggling, ML-DSA seed-only form); `KeySet` refuses duplicate `kid` and two `active` keys; JWKS lists active, next, retired in that order, public members only, no private material in `Debug` output.
- **JWKS endpoints:** served on the auth origin only with `application/jwk-set+json` and `max-age=300`; the plain internal listener serves it only with `[development] allow_insecure`, which release builds refuse.
- **Lookup service:** token verified with zero leeway on `exp`; audience must name an application with `lookup.enabled` (`lookup_disabled` otherwise); the `sidmap` record binds `sid` to audience and central session, and `sub` is re-derived and compared; revoked, logged-out and expired sessions answer `session_ended`; `require_mtls` on the plain listener answers 403 `mtls_required`; tokens over the size cap and malformed `Authorization` values answer 401 without parsing.
- **Header hygiene for the token:** client `Abalone-Assertion` (any case, `_` spelling after RT-01, `Connection`-nominated) is removed on every route; Abalone inserts exactly one value after hygiene, only on `abalone` routes with an assertion, never on `public` or `upstream-auth` routes or preflights; the `AssertionHeader` and `Assertion` `Debug` output is redacted.
- **Example application:** verifies with pinned keys, one algorithm, exact issuer and audience, and refuses zero or two `Abalone-Assertion` values.

## Not tested

- The MSRV 1.94 build of `abalone-verify`: only the Rust 1.97 image was available.
- Fuzzing of `strict_json`, the JWK parser and the token parser: no nightly toolchain or `cargo-fuzz` locally.
- `cargo-deny`, `cargo-machete`, Semgrep, gitleaks: not available locally (the runner's `cargo audit` ran clean).
- mTLS on the lookup API end to end: `listeners.internal_tls` is not implemented in this build.
- Real Redis behaviour for `sidmap` records (eviction, failover; JT-I3): reasoned from the code only.

## Independent cross-check (Codex)

A second reviewer (OpenAI Codex, read-only static review of commit `538a7c1`, no access to the findings above) covered the same scope. It found no high-severity issue and no signature-verification bypass. Its findings, mapped to this report:

| Id | Severity | Finding | Relation |
|---|---|---|---|
| CX-JWT-01 | medium | The secret-file check rejects world-readable and group-writable files but accepts **world-writable** ones (`crates/abalone-core/src/secret.rs`, mask `0o004 \| 0o020`), and `LoadedKey::from_file` reads keys without the check: a local principal could replace a signing key before a restart. The contract (`cfg` §1) omits the world-writable case too. | Extends JT-06: reject `mode & 0o022` as well as world-read, and load keys through the checked reader. |
| CX-JWT-02 | medium | A valid configuration (`max_assertion_bytes` up to 64 KiB) produces tokens that `abalone-verify` and the lookup API refuse (16 KiB ceiling). | Same as JT-04; Codex rates it medium because it is a deterministic authentication failure for users with large claims. |
| CX-JWT-03 | low | A verifier cache hit checks only key availability and `exp`: after a backward clock step, a token that is not yet valid (`nbf`, future `iat`) is accepted from the cache while a fresh verifier refuses it (`crates/abalone-verify/src/lib.rs` cache path versus `check_claims`). | New. Keep the temporal claims in the cache entry and recheck `nbf`, `iat` and `exp` on every hit. |
| CX-JWT-04 | info | The internal TLS listener and lookup mTLS cannot be enabled (`serve` refuses `internal_tls`; endpoints always pass `Channel::Plain`). | Part of JT-01; the listener is wave C work. |

Codex also flagged, as unconfirmed, that the lookup API verifies the token's signature before any rate limit is charged (same as JT-I4), and that the transport guarantees of an application's `JwksFetcher` are outside the crate.

**Status:** CX-JWT-01 fixed with JT-06, CX-JWT-02 fixed with JT-04, CX-JWT-03 fixed (test `cache_hit_rechecks_times_after_clock_steps_back`), CX-JWT-04 with JT-01. See "Resolution".
