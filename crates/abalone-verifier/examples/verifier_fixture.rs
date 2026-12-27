//! Test-only gateway signer. Writes ephemeral vectors in a caller-provided private directory.
use abalone_core::{
    config::{Application, KeyState, SigningAlg},
    policy::{
        ClaimData, Principal, PrincipalKind, ProviderIdentity, SessionDigest, SessionView, UnixTime,
    },
    secret::Key32,
};
use abalone_jwt::{HEADER_LINE_PREFIX, KeySet, LoadedKey, build_assertion, derive_subject};
use aws_lc_rs::signature::{ML_DSA_65_SIGNING, PqdsaKeyPair};
use serde_json::json;
use std::{
    fs,
    time::{SystemTime, UNIX_EPOCH},
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let der = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING)
        .map_err(|_| "generation")?
        .to_pkcs8v1()
        .map_err(|_| "encoding")?;
    let raw = std::env::var("ABALONE_ALGORITHM").unwrap_or_else(|_| "ML-DSA-65".to_owned());
    let selected = if raw.starts_with('[') {
        serde_json::from_str(&raw)?
    } else {
        json!(raw)
    };
    let format = std::env::var("ABALONE_FORMAT").ok();
    let app: Application = serde_json::from_value(json!({
    "id":"wiki","audience":"https://wiki.example.com","algorithm":selected,"format":format,"max_assertion_bytes":"16KiB","token_lifetime":"300s","claims":[{"name":"groups","from":"id_token:groups","type":"string_array","max_items":64,"max_item_length":256}]
    }))?;
    let mut signing = vec![LoadedKey::from_pkcs8(
        SigningAlg::MlDsa65,
        KeyState::Active,
        der.as_ref(),
    )?];
    if app.algorithm.components().contains(&SigningAlg::Es384) {
        let ec = aws_lc_rs::signature::EcdsaKeyPair::generate_pkcs8(
            &aws_lc_rs::signature::ECDSA_P384_SHA384_FIXED_SIGNING,
            &aws_lc_rs::rand::SystemRandom::new(),
        )
        .map_err(|_| "ES384")?;
        signing.push(LoadedKey::from_pkcs8(
            SigningAlg::Es384,
            KeyState::Active,
            ec.as_ref(),
        )?);
    }
    if app.algorithm.components().contains(&SigningAlg::EdDSA) {
        let ed = aws_lc_rs::signature::Ed25519KeyPair::generate_pkcs8v1(
            &aws_lc_rs::rand::SystemRandom::new(),
        )
        .map_err(|_| "EdDSA")?;
        signing.push(LoadedKey::from_pkcs8(
            SigningAlg::EdDSA,
            KeyState::Active,
            ed.as_ref(),
        )?);
    }
    let keys = KeySet::new(signing)?;
    fs::write("jwks", keys.jwks_json()?)?;
    let idp = ProviderIdentity {
        iss: "https://idp.example.com".into(),
        sub: "fixture".into(),
    };
    let mut s = SessionView {
        central: SessionDigest([1; 32]),
        provider: serde_json::from_value(json!("logto"))?,
        principal: Principal {
            sub: derive_subject(&idp),
            idp,
            kind: PrincipalKind::User,
        },
        auth_time: UnixTime(now.saturating_sub(3600)),
        auth_time_asserted: true,
        groups: vec![],
        claims: ClaimData {
            id_token: Default::default(),
            userinfo: None,
        },
        absolute_expiry: UnixTime(now.saturating_add(3600)),
    };
    let sign = |a: &Application, s: &SessionView, t| {
        build_assertion(
            &keys,
            "https://auth.example.com",
            &Key32::new([7; 32]),
            a,
            s,
            UnixTime(t),
        )
    };
    if app.algorithm.components().len() > 1 {
        let mut single = app.clone();
        single.algorithm = SigningAlg::MlDsa65;
        single.format = Some(abalone_core::config::AssertionFormat::Jwt);
        fs::write("downgrade", sign(&single, &s, now)?.compact)?;
    }
    fs::write("valid", sign(&app, &s, now)?.compact)?;
    fs::write("expired", sign(&app, &s, now.saturating_sub(600))?.compact)?;
    for i in 2u8..66 {
        s.central = SessionDigest([i; 32]);
        fs::write(format!("session-{i}"), sign(&app, &s, now)?.compact)?;
    }
    s.central = SessionDigest([1; 32]);
    let mut lo = 0usize;
    let mut hi = 14000usize;
    while hi.saturating_sub(lo) > 1 {
        let n = lo.midpoint(hi);
        let groups: Vec<_> = "a"
            .repeat(n)
            .as_bytes()
            .chunks(250)
            .enumerate()
            .map(|(i, b)| format!("{i}{}", "a".repeat(b.len())))
            .collect();
        s.claims.id_token.insert("groups".into(), json!(groups));
        if let Ok(a) = sign(&app, &s, now) {
            lo = n;
            fs::write("maximum", a.compact)?;
        } else {
            hi = n;
        }
    }
    let len = fs::metadata("maximum")?
        .len()
        .saturating_add(u64::try_from(HEADER_LINE_PREFIX.len())?);
    if !(16372..=16384).contains(&len) {
        return Err("maximum vector out of range".into());
    }

    Ok(())
}
