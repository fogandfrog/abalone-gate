# Gate 1 resolution

Resolution, on 2026-12-11, of every item from the two gate 1 reviews ([`gate1-identity.md`](gate1-identity.md), [`gate1-http-ops.md`](gate1-http-ops.md)), the threat model's proposals and missing requirements ([`../threat-model.md`](../threat-model.md) §7–§8), the contracts' deviations from the ADRs ([`../contracts/README.md`](../contracts/README.md)), and three owner decisions taken in conversation. ADRs were amended in place, each with an `Amended 2026-12-11` line under its status; ADR 0010 went back to `proposed`. No ADR was superseded.

Resolution values: **fixed** (applied as recommended or with an equivalent change), **partly fixed** (part applied, the rest rejected, deferred or waiting for the owner, as stated), **rejected** (not applied, with the reason), **owner decision** (listed under "Needs the owner").

Totals: 86 items: 78 fixed, 7 partly fixed, 1 rejected. Three of the partly fixed items (I6, H5, M23) wait on owner decisions O1–O3.

Abbreviations: `cfg` = `docs/contracts/configuration.md`, `rt` = `routing.md`, `ep` = `endpoints.md`, `jwt` = `identity-jwt.md`, `lk` = `lookup-api.md`, `au` = `audit-events.md`, `SR` = `docs/security-requirements.md`, `TM` = `docs/threat-model.md`.

## Owner decisions from the conversation

| Id | Decision | Resolution | What changed and where |
|---|---|---|---|
| OD1 | OIDC library split: provider tokens through `jsonwebtoken` 12 (aws-lc-rs only), own JWS layer for Abalone's tokens, own OIDC flow | fixed | ADR 0011 (decision text and amendment); SR "Engineering rules" (the "never hand-written" rule now names the exception and its seven conditions); `dependencies.md` "JOSE / JWT" and "OIDC relying party" (crate pin, feature set checked in the 12.0.0 manifest, completed RP subset), "Decisions taken by the owner"; `deny.toml` bans `ed25519-dalek`, `p256`, `p384` (with `rsa` already) so `rust_crypto` cannot slip in; `ep` §3.3, §3.4 name `jsonwebtoken` for ID and logout tokens; README principles. |
| OD2 | ML-DSA JOSE spec is RFC 9964 | fixed | `jwt` §2, §8.1, §8.2; ADR 0007 algorithm table; ADR 0009; `dependencies.md` JOSE section (AKP members, seed-only `priv`, thumbprint members) and watch list entry removed. |
| OD3 | Transport findings: CL+TE neutralised, bare LF accepted | fixed | `rt` §6.2 step 1 and vector 55 ("rejected or neutralised", close required); SR framing test and new "Edge requirements" section; TM T1 updated, T71 (bare-LF desync) added; ADR 0002 and ADR 0004 amended. |

## Identity review (`gate1-identity.md`)

| Id | Title | Resolution | What changed and where |
|---|---|---|---|
| I1 | Sessions not bound to a provider | fixed | Provider recorded in hop, code, flow, central and origin records (`ep` §2.1, §3.1, §3.2, §7.1); one central session per provider, cookie `__Host-abalone-central-<id>` (`ep` §5); one provider per host (`cfg` §2.11, §4 rule 20); per-request provider check (`rt` §5.2); `allow_any_authenticated` redefined (`cfg` §2.11.1); ADR 0006 amended; TM T72; SR provider-binding test. |
| I2 | Hop, code and sid-map records unauthenticated in the store | fixed | `ep` §7.2: every record type sealed, AD = record type and full store key, unsealed records treated as absent; `lk` §2 item 3, §5; ADR 0005 amended; TM T38, T42; SR store-contents test with hand-written records. |
| I3 | In-cluster JWKS over plain HTTP | fixed | `jwt` §8.3 (no plain-HTTP JWKS outside development; pinned keys are the verifier default; HTTPS with pinned CA otherwise); `ep` §6; `cfg` §2.2, §2.15; ADR 0007, ADR 0008 amended; TM T73. |
| I4 | `max_auth_age` has no source of truth | fixed | `auth_time` = ID token's `auth_time` (`jwt` §3.1); `stale_authentication` failure (`ep` §3.3, `au` §3); `max_auth_age` refused on Google and, online, on providers without `auth_time` in `claims_supported` (`cfg` §2.11.1, §4 rule 25); hop checks provider-asserted `auth_time` (`ep` §3.1); SR tests. |
| I5 | Verifier does not bound lifetime or `iat`; cache outlives key removal | fixed | `jwt` §10 item 14 and the caching paragraph; emergency rotation bound restated (`jwt` §8.4); ADR 0007 amended; TM T47; SR "removed key, cached token" and lifetime tests. |
| I6 | Nested Abalone contradictory and underspecified | partly fixed, owner decision O3 | Settled parts written: `cfg` §2.16 `[[outer_issuers]]` (pinned keys, single algorithm, audience, `allowed_idp_issuers`) and `mode = "nested"`; `jwt` §11 (inner `sid` derivation, `auth_time` copied, `chain`, lookup refused). The outer → inner authentication (mTLS vs ADR 0002) is O3. ADR 0010 returned to `proposed`; ADR index; TM T64, F8; SR nested section. Nested mode is out of wave B. |
| I7 | Per-issuer algorithm allowlist allows ML-DSA → Ed25519 downgrade | fixed | `jwt` §10 item 5 (one algorithm per audience); `cfg` §2.9; ADR 0007, ADR 0009 amended; TM T45; SR test with a validly signed `EdDSA` token at an ML-DSA application. |
| I8 | One audience shared across upstreams | fixed | `trust_domain` on upstreams (`cfg` §2.10) and rule 19 (one trust domain per application), merged with P4; ADR 0014 amended; TM T18. |
| I9 | Mix-up defence missing; shared redirect URI | fixed | `/.abalone/oidc/callback/<provider id>` (`ep` §3.2, §3.3; `cfg` §2.7); RFC 9207 `iss` required when advertised, checked when present; ADR 0011 amended; TM T23; SR mix-up tests. |
| I10 | Email-domain policy trusts the suffix, including for Google | fixed | Provider `kind` (`cfg` §2.7); `allow_hosted_domains` (`hd`) for Google, `allow_email_domains` refused there; boolean `email_verified`, single `@`, IDNA ASCII comparison (`cfg` §2.11.1, §4 rule 25); ADR 0011 amended; TM T25. |
| I11 | Userinfo and groups source ambiguous; userinfo `sub` check optional | fixed | Mismatch fails the login (`ep` §3.3, `cfg` §2.7 `fetch_userinfo`); `groups_claim` typed `id_token:`/`userinfo:`, no fallback (`cfg` §2.7, example); `au` reason `userinfo_subject_mismatch`. |
| I12 | Hand-written OIDC/JOSE contradicts the requirements; RP subset incomplete | fixed | SR exception with conditions (OD1); per-provider `endpoint_hosts` replaces the same-origin JWKS rule (`cfg` §2.7, `ep` §3.3); RP subset completed in `dependencies.md` (iss, `auth_time`, `error`, implicit-response refusal, extra audiences, discovery and JWKS cache lifetimes). |
| I13 | Attacker-initiated hop plus service worker gives persistent session theft | partly fixed | Adopted: `Service-Worker: script` refused on app origins unless `allow_service_worker` (`rt` §5.1, `cfg` §2.11); `Clear-Site-Data: "cache", "storage"` on logout (`ep` §2.5); hop first visit within 30 s, single visit (`ep` §3.1); residual documented (`ep` §2.3, TM T74). Rejected: `Clear-Site-Data: "storage"` on every callback success, because it would wipe every application's local storage and IndexedDB at each new origin session (drafts, offline data); with service workers refused by default it adds little. |
| I14 | Session graph and revocation underspecified | fixed | `ep` §7.3: P15 adopted, central record authoritative for idle and absolute expiry, origin inherits absolute expiry, idle touch once per 60 s; re-authentication by another subject revokes the previous central session (`ep` §3.3); keyed indexes for provider `sid` and (`iss`, `sub`) (`ep` §7.1); back-channel `typ: logout+jwt`, `sub` or `sid` required, issuer-scoped (`ep` §3.4); ADR 0005, ADR 0006 amended. |
| I15 | AEAD nonce budget and key reuse | fixed | Per-record HKDF key with a random 32-byte salt, random 96-bit nonce (`ep` §7.2); HKDF subkeys with distinct labels for store, CSRF and index (`cfg` §2.6); CSRF token uses its subkey (`ep` §2.4); `dependencies.md` primitives table. |
| I16 | Size budget contradicts P2 | fixed | Whole header line, default 7,680 (`jwt` §9); key renamed `max_assertion_bytes` (`cfg` §2.9, §4 rule 12); ADR 0007 amended; TM T49. |
| I17 | Login endpoints on hosts without `browser` routes | fixed | App origin redefined; `/.abalone/` is 404 on other hosts (`ep` intro, `rt` §4, vector 92); ADR 0012 amended. Global logout from app origins kept: with this rule and untrusted-content isolation (H2), only app origins can call it. |
| I18 | ID-token algorithm default does not fit Logto | fixed | `id_token_algorithms` required, no default (`cfg` §2.7); example uses `["ES384"]`. |
| I19 | ML-DSA JOSE reference stale | fixed | See OD2. |

## HTTP and operations review (`gate1-http-ops.md`)

| Id | Title | Resolution | What changed and where |
|---|---|---|---|
| H1 | Route bypass when the upstream interprets paths differently | fixed | Route-stability rule (`rt` §3.1), one-directional: refuse when the upstream-normal form (lowercase, no trailing slash, no `;` parameters) selects another route; route paths must be in normal form on lax upstreams (`cfg` §4 rule 24); opt-out `path_semantics = "strict"` (`cfg` §2.10). `;` parameters stripped before dot-segment checks and matching (`rt` §1.3 step 6); encoded `;` refused; double encoding checked on the output (step 5); shortest-form UTF-8 required (step 4). Vectors 6, 18, 20 changed; 61–69 added. The review's alternative (validation-only nesting rule) not needed. |
| H2 | `untrusted_content` isolation is per route | fixed | `cfg` §4 rule 21 (no `browser` route on the host, not the auth origin, different registrable domain by the Public Suffix List); rule 18 (P4); ADR 0014 amended; TM T19. |
| H3 | No Origin or Fetch Metadata enforcement | fixed | `rt` §5.4 (P3) and §6.4; `allowed_origins` (`cfg` §2.11); vectors 76–79; ADR 0004 amended; TM T17. |
| H4 | Authenticated responses cacheable by Cloudflare | fixed | `rt` §6.3 step 4: CDN-targeted headers removed, `public`/`s-maxage` removed, `private` added, also for `upstream-auth` responses to requests with `Authorization`; opt-out `cache_control = "upstream"` listed by validation; SR "Edge requirements" forbids edge-TTL overrides; vectors 83–84; TM T16. |
| H5 | Release signing key exposed | partly fixed, owner decisions O1, O2 | `.github/workflows/release.yml` rewritten: `verify` (tag = crate version, commit on `main`, green CI), `build` ×2 (no secrets), `reproducible`, `publish` (skopeo by digest, no project code), `sign` (environment `release`, no checkout, cosign only, SBOM attestation, moves `:latest` after signing), `release` (`gh release create`, third-party release action removed). The workflow implements the automated signing checks. The signing method (stored key vs KMS vs keyless) is O1; creating the environment and ruleset is O2. TM T76. |
| H6 | Framing contract contradicts the prototype; bare LF and HTTP/1.0 | partly fixed | Vector 55 and SR "rejected or neutralised, connection closed"; bare-LF edge requirement and TM T71; HTTP/1.0 refused with 505 (`rt` §1.1, vector 75); h2c from cloudflared recommended (SR "Edge requirements"). Not done here: making the spike test assert the close, because `spikes/` was out of scope for this pass (follow-up F1). |
| H7 | Upstream 101 not validated | fixed | `rt` §6.4: `Sec-WebSocket-Accept` checked, dedicated never-pooled connection, 502 otherwise; `cfg` §4 rule 26; vector 80; TM T75. |
| H8 | Trusted-proxy model conflates peers and skipped hops; login cap is a DoS lever | fixed | `skip_cidrs` (`cfg` §2.3, `rt` §7); all-skipped list is 400, never the leftmost; `/0` and host-bit CIDRs refused (`cfg` §4 rule 23); missing proto header 400; concurrent cap replaced by a per-address token bucket plus a global ceiling (`cfg` §2.12); vectors 89–91; TM T9. P1 not adopted (see P1). |
| H9 | Content rules bind audit only | fixed | `au` §4 applies to every sink, fixed span schema, labels from configuration; dependency logs capped at `info` (`cfg` §2.13); `ep` §6 metrics; canary at trace level with OTLP (`au` §4, SR "Telemetry"); ADR 0013 amended; TM T61. |
| H10 | Strip lists miss common headers | fixed | Prefix-based lists (`rt` §6.1, §6.2 step 3) including `x-forwarded-*`, `x-original-*`, `x-envoy-*`, `x-appengine-*`, `cf-access-*`, `cf-connecting-*`, `x-webauth-*`, `tailscale-user-*`; vectors 85–86; SR generated-list test. |
| H11 | Readiness depends on Redis; drain and keep-alive unspecified | fixed | `/readyz` no longer checks the store (`ep` §6); `shutdown_grace` and the drain sequence (`cfg` §2.12, ADR 0003 amended); edge keep-alive rule (`ep` §6, SR "Edge requirements"). |
| H12 | Limits schema incomplete | fixed | `max_concurrent_upgrades`, `body_read_timeout`, `stream_max_duration`, `streaming` and the definition of a streaming response, `max_body` overflow after forwarding (`cfg` §2.11); `max_header_bytes` range 8–64 KiB (`cfg` §2.12); `max_request_header_bytes` per upstream with rule 27 (`cfg` §2.10). `Expect: 100-continue` handling is a follow-up (F6). |
| H13 | Duplicate and malformed Abalone cookies | fixed | Duplicates make the request unauthenticated and the cookie is cleared (`rt` §6.2 step 5, `ep` §5); nameless and whitespace variants filtered both ways (`rt` §6.3 step 3); script limitation recorded (TM T14); vectors 87–88. |
| H14 | CORS preflights; wording divergence | fixed | Preflights forwarded without JWT, never 401 (`rt` §5.1, vector 81); "contains `text/html`" in both `rt` §5.1 and ADR 0004 (amended). |
| H15 | Host and authority edge cases | fixed | Compare after normalisation, `Host` without `:authority` on HTTP/2 is 400, malformed ports 400 (`rt` §1.2); vectors 70–74. |
| H16 | Configuration validation gaps | fixed | `defaultMode: 0400` documented, IEC units only (`cfg` §1); loopback, link-local and own-listener upstreams refused (rule 22); per-route `recheck_interval` (`cfg` §2.11, P11); P4 rule 18. |
| H17 | CI and dependency-policy weaknesses | fixed | Tools pinned: cargo-deny 0.22.3, cargo-machete 0.10.1, cargo-nextest 0.9.152, cargo-fuzz 0.13.2, cargo-cyclonedx 0.5.10, musl-tools 1.2.4-2; docs-only skip limited to `docs/**` (`ci.yml`); `all-features = true` and `reqwest` banned (`deny.toml`); Dependabot `rust-toolchain` ecosystem (`dependabot.yml`); reproducibility job and OCI image with `rewrite-timestamp` and `SOURCE_DATE_EPOCH`; SBOM attested with `cosign attest` (`release.yml`); zizmor in CI now at `--min-severity low`. |
| H18 | Session endpoints on hosts that need none | fixed | See I17. |

## Threat model proposals (`threat-model.md` §7)

| Id | Title | Resolution | What changed and where |
|---|---|---|---|
| P1 | Pending login state in an encrypted cookie | rejected | Pending state stays in the store, now sealed like every record (`ep` §7.2), which closes T42. Reasons: the hop record is created on an app origin and read on the auth origin, so a cookie cannot carry it (it would have to travel in the URL); single use still needs a store write at the callback; and the write load it removes is bounded instead by the per-address login-start rate and the global pending ceiling (`cfg` §2.12, H8). ADR 0005 amendment records this. |
| P2 | Budget on the whole header line, 7,680 | fixed | See I16. |
| P3 | Origin enforcement on `browser` routes | fixed | See H3. |
| P4 | One trust domain per host | fixed | `cfg` §2.10 `trust_domain`, §4 rule 18. |
| P5 | `Cache-Control: private` on `browser` routes | fixed (with change) | See H4: rewriting `Cache-Control` and removing CDN-targeted headers is stronger than adding `private`. `Vary: Cookie` was not added: once `private` is present no shared cache stores the response, and `Vary: Cookie` would only reduce private-cache efficiency. |
| P6 | Response filtering | fixed | Already in `rt` §6.3; extended by H13. |
| P7 | Idle touch at most once per 60 s | fixed | `ep` §7.3. |
| P8 | Verified email; Google uses `hd` | fixed | See I10. |
| P9 | Mix-up defence | fixed | See I9. |
| P10 | JWKS caching and emergency rotation | fixed | `jwt` §8.3 (max-age 300), §8.4 emergency rotation, §10 caching tied to key presence. |
| P11 | Per-route re-check interval | fixed | `cfg` §2.11 `recheck_interval`, §2.4 default; `rt` §6.4; ADR 0004 amended. |
| P12 | NetworkPolicy template; outbound TLS recommendation | partly fixed | Requirement added (SR "Edge requirements"); the template itself is a deliverable (follow-up F9). |
| P13 | Client IP never an authorization input | fixed | `rt` §7; ADR 0004 amended. |
| P14 | Absolute URLs from configured origins only | fixed | `ep` intro; SR test. |
| P15 | Validate origin and central session on every request | fixed | `ep` §7.3, `rt` §5.2; ADR 0005 amended; TM T33. |
| P16 | Refuse inline secrets | fixed | `cfg` §1 (no schema key takes a secret value; test that every secret key ends in `_file`); TM T60. |
| P17 | Logout requires `Origin` | fixed | `ep` §2.5; ADR 0012 amended. |

## Missing requirements (`threat-model.md` §8)

All added to `SR`; section named.

| Id | Requirement | Resolution | Where in SR |
|---|---|---|---|
| M1 | Outbound requests: no foreign redirects, no private addresses | fixed | Login and sessions (also `ep` §3.3) |
| M2 | HTTP/2 abuse fixtures | fixed | Routing and headers |
| M3 | Per-route connection caps | fixed | Routing and headers, limits |
| M4 | h2c invalid header bytes refused | fixed | Routing and headers |
| M5 | Error bodies never echo request data | fixed | Routing and headers |
| M6 | Response filtering | fixed | Routing and headers |
| M7 | Cache headers | fixed | Routing and headers |
| M8 | Origin enforcement | fixed | Routing and headers |
| M9 | Validation: trust domain, untrusted content, inline secrets | fixed | Routing and headers, configuration validation |
| M10 | Mix-up and RFC 9207 | fixed | Login and sessions |
| M11 | Verified email; Google `hd` | fixed | Login and sessions |
| M12 | Each malformed ID-token class | fixed | Login and sessions |
| M13 | Hop target origins; callback headers | fixed | Login and sessions |
| M14 | Absolute URLs not from headers | fixed | Routing and headers |
| M15 | Redis contents and record sealing | fixed | Login and sessions, store contents |
| M16 | Absolute expiry under concurrent touches | fixed | Login and sessions |
| M17 | Central revocation ends derived sessions | fixed | Login and sessions |
| M18 | Emergency rotation; JWKS during rolling update | fixed | Identity JWT |
| M19 | Size budget on the header line | fixed | Identity JWT |
| M20 | Lookup rate limits and picture hosts | fixed | Identity JWT |
| M21 | Logout `Origin`; page headers | fixed | Login and sessions |
| M22 | CLI actions audited | fixed | Telemetry |
| M23 | Nested Abalone tests | partly fixed | Nested Abalone section, conditional on O3 |
| M24 | NetworkPolicy template and its verification | partly fixed | Edge requirements; template is F9 |

## Contract deviations from ADRs (`contracts/README.md`)

| Id | Deviation | Resolution | What changed and where |
|---|---|---|---|
| D1 | ADR 0007 lists `typ` as a claim | fixed | ADR 0007 claims list and amendment. |
| D2 | ADR 0008 picture-host allowlist | fixed | ADR 0008 decision and amendment. |
| D3 | ADR 0004 segment-boundary prefixes and `;` | fixed | ADR 0004 routes paragraph and amendment. |
| D4 | ADR 0004 `WWW-Authenticate: Abalone` | fixed | ADR 0004 unauthenticated-requests list and amendment. |
| D5 | ADR 0013 only 403 audited | fixed | ADR 0013 audit-events list and amendment. |

`contracts/README.md` now marks the section as resolved.

## Checks run

- `zizmor --offline --min-severity low .github/` (1.33.1): no findings (7 suppressed by zizmor's own defaults; the one informational finding, the third-party release action, was removed).
- gitleaks 8.30.1 with `.gitleaks.toml` over the changed files: no leaks; without the config, only the known `sid` formula line is flagged, as before.
- Workflow YAML parses. Not run here: `cargo deny check` with `all-features = true` and the new bans (cargo-deny is not installed in this environment; CI's `lint` job runs it), and the release workflow itself (needs a tag; see F2, F3).

## Needs the owner

| Id | Question | Options | Recommendation |
|---|---|---|---|
| O1 | How are releases signed? | (a) Stored cosign key in the `release` environment, no transparency log (implemented now). Simple; the key is exportable by anyone who can edit the environment, and a stolen key's signatures are undetectable. (b) Cloud KMS key (`--key gcpkms://…`) in a dedicated GCP project, reached from the `sign` job by Workload Identity Federation bound to the `release` environment. Key never exportable; use is logged by Cloud Audit Logs. (c) Keyless Sigstore (Fulcio + public Rekor). No key at all, but every release writes the repository and workflow identity to a public log, which a private repository may not want. (d) GitHub artifact attestations. Needs GitHub Enterprise Cloud for private repositories. | (b). It removes the exportable key while keeping the release private. **Decided 2026-12-11: (b).** `release.yml` signs with `gcpkms://` through Workload Identity Federation; this historical KMS design was subsequently replaced by a stored cosign key. |
| O2 | One-time repository setup (actions only the owner can take) | Create the `release` environment with a required reviewer and tag rule `v*`, move `COSIGN_PRIVATE_KEY` and `COSIGN_PASSWORD` into it (delete any repository-level copies), and add a `v*` tag ruleset restricted to maintainers. With a single maintainer the reviewer is you: decide whether self-approval is acceptable or a second Fog&Frog person is added. | Do it before the first tag. Accept self-approval for now: the gate's value is that a pushed tag alone cannot sign. |
| O3 | Nested Abalone: how is the outer → inner link authenticated? ADR 0010 requires mTLS; ADR 0002 excludes inbound TLS. | (a) Add an optional inbound TLS listener used only by `nested` routes, client certificate required (amends ADR 0002, adds a rustls server path). (b) Rely on a service mesh's mTLS (Istio, Linkerd) plus NetworkPolicy; Abalone checks nothing itself. (c) No transport binding: rely on `aud`, the 60 s lifetime and NetworkPolicy, accepting replay within the lifetime as a residual risk. (d) Defer nested mode to v2. | (d) now, (a) when a real nested deployment exists. No current consumer needs nesting, and (a) is the only option where Abalone enforces the defence itself. ADR 0010 stays `proposed` until decided. **Decided 2026-12-11: (d), nested mode deferred to v2; ADR 0010 marked deferred.** |

## Follow-ups for wave B

Implementation notes that do not belong in a contract.

- **F1** Transport spike: make the CL+TE test assert that the connection is closed after the response, not only that at most one request was forwarded; carry the same assertion into track 2's framing fixtures. (Not done here: `spikes/` was out of scope.)
- **F2** Reproducibility gate: it is blocking. Before the first real tag, build twice on clean runners (a `workflow_dispatch` copy of the `build` job, or two local clean containers) and fix any difference (aws-lc-sys's cmake build is the likely source of embedded paths) so the first release is not blocked. **Done (wave C):** two clean local builds with the release command gave identical binaries; without path remapping the binary embedded the cargo registry path 643 times. `release.yml` now remaps the cargo home, rustup home and workspace, sets `CARGO_INCREMENTAL=0` and `AWS_LC_SYS_USE_SYSTEM=0`, and refuses a binary that still embeds a build path; the workflow's two-build comparison remains the per-release gate.
- **F3** Release workflow first run: confirm `skopeo` (preinstalled on `ubuntu-24.04` runners) keeps the digest with `--preserve-digests` from the OCI archive, that `trivy image --input` reads the OCI archive, and that cosign v3 (installer v4.1.4) still accepts `--tlog-upload=false`; if not, use its signing-config equivalent. **Checked from upstream documentation and source, workflow fixed, first run pending (wave C):** `trivy image --input` cannot read an OCI archive (Trivy now scans the unpacked layout); `skopeo --preserve-digests` keeps the digest only for an archive holding one image (BuildKit attestations turned off, the manifest count checked, pushed and built digests compared); cosign 3.1.5 refuses `--tlog-upload=false` with its default signing config (an explicit signing config without a transparency log is used, with Sigstore bundles instead of the ignored `--output-signature`). The first beta release exercised this workflow successfully.
- **F4** New dependencies to review with the same method as `dependencies.md`: a Public Suffix List crate for `cfg` §4 rule 21 (validation only, with a pinned list snapshot) and an IDNA crate for `allow_email_domains` (`idna`, Unicode-3.0 licence already allowed). **Closed 2026-12-10**: `publicsuffix` 2.3.0 (with `psl-types` 2.0.11) parses a vendored snapshot of the list, both sections included (`crates/abalone-core/data/public_suffix_list.dat`, upstream commit `46320cb2`, 2026-12-08), and rule 21 compares registrable domains; `idna` 1.1.0 (already in the graph through `url`) converts configured and asserted email domains by UTS #46. Reviews and the choice against `psl` in `dependencies.md` "Public Suffix List"; `cfg` §2.11.1 and §4 rule 21. The list's MPL-2.0 licence waits on an owner decision (same section).
- **F5** `jsonwebtoken` usage: build one `Validation` per provider with exactly the configured algorithms, `aud` = `client_id`, `iss` = issuer, 30 s leeway, `required_spec_claims` including `exp`, `iat`, `iss`, `aud`, `sub`; decode with `DecodingKey::from_jwk` from the provider JWKS entry whose `kid` matches; reject a JWK whose own `alg` (if present) differs from the header's; check `nonce`, `azp`, `auth_time` and logout-token fields on the decoded struct with `deny_unknown_fields` off but typed fields. **Closed 2026-12-10**: done as written in `abalone-oidc` `rp.rs`, plus: `iat` and a single-string `iss` checked by Abalone (`jsonwebtoken` ignores the first and accepts an array for the second); one key type per provider (`cfg` §4 rule 15, since `jsonwebtoken` refuses a `Validation` spanning key types); JWK `use` and `key_ops` checked; a token without `kid` only with a one-key JWKS; logout-token fields typed. `ep` §3.3 and §3.4 rewritten to match the code; a test per rule in `rp.rs` and `tests/flows.rs`.
- **F6** (done) `Expect: 100-continue`: answer it from Abalone only after the route, session, origin and policy decisions, never forward the header, and add a test; also define behaviour for `Expect` values other than `100-continue` (417). Wave C: routing.md §5.3, vectors 105–109.
- **F7** (done) Route stability costs a second route-table lookup per request; precompute per host whether any route pair can differ under normalisation and skip the second lookup on hosts where none can. Wave C: routing.md §3.1 "Cost", with a property test of equivalence with the full rule.
- **F8** Login-start rate limiter: per-replica in-memory buckets keyed by client address, bounded (LRU, for example 100,000 entries); the global pending ceiling is enforced by counting live hop and flow records per replica, not by a Redis scan.
- **F9** NetworkPolicy template (P12) and the deployment guide: per-edge keep-alive values, the bare-LF and CL+TE edge checks, CDN rule guidance, Secret `defaultMode`, `shutdown_grace` against `terminationGracePeriodSeconds`. **Done (wave C):** [`../deployment.md`](../deployment.md) and the manifests in `deploy/kubernetes/`; the edge checks are a procedure whose results are recorded per edge at deployment. Finding: cloudflared's `http2Origin` requires an HTTPS origin, so h2c from cloudflared (H6, SR "Edge requirements") is not available with Abalone's plain public listener; cloudflared deployments rely on the bare-LF and CL+TE checks.
- **F10** The proposed manual OpenID conformance procedure and release prerequisite were removed at the owner’s instruction on 2026-12-11. They do not gate releases.
- **F11** Store sealing: one `seal(type, key, plaintext)` / `open(type, key, value)` pair used by both backends, so the in-memory backend cannot drift from Redis; integrity failures counted per type. (Done in wave C: backends store only sealed bytes and every read goes through one open path in `abalone-session`, which counts open and decode failures per record type; a suite test run on both backends tampers with one record of each type and requires exactly one count under it; the counter is exported on `/metrics` and over OTLP.)
- **F12** Google provider defaults: check the `endpoint_hosts` list in `cfg` §2.7 against Google's live discovery document with `config validate --online` when the Google provider is first configured. **Closed 2026-12-10**: Google's live discovery document, checked by the lead on 2026-12-10, has issuer `https://accounts.google.com`, `authorization_endpoint` `https://accounts.google.com/o/oauth2/v2/auth`, `token_endpoint` `https://oauth2.googleapis.com/token`, `userinfo_endpoint` `https://openidconnect.googleapis.com/v1/userinfo`, `jwks_uri` `https://www.googleapis.com/oauth2/v3/certs`, no `end_session_endpoint`, and `id_token_signing_alg_values_supported` `["RS256"]`. That matches the four hosts in `cfg` §2.7, `id_token_algorithms = ["RS256"]` and `kind = "google"` having no end-session. The code has no Google defaults; the policy test fixture now lists the four hosts.
