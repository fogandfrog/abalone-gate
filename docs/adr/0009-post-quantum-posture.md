# 0009. Post-quantum posture

- Status: accepted
- Date: 2026-12-10
- Amended 2026-12-11: ML-DSA for JOSE is RFC 9964 (`AKP` keys, seed-only private keys, empty context).

## Context

2026 research cut the estimated quantum cost of breaking 256-bit elliptic curves substantially (roughly 1,200 logical qubits in published estimates for secp256k1, Curve25519 and P-256). No classical break exists and no quantum computer able to run these attacks exists yet, but the margin is shrinking. The risk differs by use: encrypted traffic can be recorded now and decrypted later; a signature only needs to resist forgery while it is valid.

## Decision

| Link or artefact | Treatment |
|---|---|
| User ↔ load balancer / Cloudflare | Outside Abalone. Operators enable hybrid X25519MLKEM768 key exchange there (on by default at Cloudflare for current browsers). Certificates stay classical: browsers do not accept post-quantum certificates yet. |
| Session cookie and store | 256-bit random identifiers, SHA-256, AES-256-GCM: already quantum-resistant. No signatures involved. |
| Identity JWT to applications | Ed25519 by default; ML-DSA-65 per application as the post-quantum option (ADR 0007). |
| Abalone → application | Optional outbound TLS with hybrid X25519MLKEM768 (ADR 0002). |
| Abalone → identity provider | rustls with hybrid X25519MLKEM768 where the provider supports it. |
| Identity provider's ID-token signature | Classical (RSA or ECDSA at Logto and Google). Outside Abalone's control. |

ML-DSA is implemented with aws-lc-rs, the same library that provides rustls's cryptography, and encoded in JOSE as RFC 9964 specifies. Verifiers of an ML-DSA application accept only ML-DSA for it, so the shared Ed25519 key cannot be used to downgrade it. The ML-DSA + Ed25519 composite is not used until its IETF specification is a standard; the per-application algorithm setting allows adding it later.

## Consequences

- Everything Abalone signs or stores can be post-quantum. The login itself remains classical until identity providers change, and so does server authentication in TLS.
- ML-DSA-65 adds about 4.5 KB per request on the internal network. Measured cost at realistic traffic is negligible in bandwidth and latency; header size limits are the constraint, handled by the size budget.
- Few JOSE libraries verify ML-DSA yet; Abalone's verifier crate covers Rust applications.

## Alternatives considered

- **ML-DSA-44.** Smaller (2,420 B signature) at a lower security category. ML-DSA-65 fits the budget, so it is preferred.
- **FN-DSA (Falcon).** Much smaller signatures, but not finalised, hard to implement safely and not available in aws-lc-rs.
- **Composite ML-DSA + Ed25519 now.** Protects against an unforeseen ML-DSA weakness, but is not yet a standard.
