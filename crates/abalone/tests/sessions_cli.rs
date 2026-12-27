//! `abalone sessions list|revoke` through the binary, against Redis. The command builds its
//! own runtime, so calling the library from an async test cannot find defects in that setup.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use abalone_core::config;
use abalone_core::policy::{ClaimData, ProviderIdentity, UnixTime};
use abalone_core::secret::SecretBytes;
use abalone_core::units::Id;
use abalone_session::CentralRecord;

const ISS: &str = "https://idp.example.com";

/// A configuration for `store` with its own secrets and key prefix, so that `--all` reaches
/// no other test's sessions.
fn config_file(name: &str, store: &str) -> PathBuf {
    use aws_lc_rs::rand::{SecureRandom, SystemRandom};
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/test-files")
        .join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut key = [0; 32];
    for file in ["session-key", "sid-key", "log-hash-key"] {
        SystemRandom::new().fill(&mut key).unwrap();
        let path = dir.join(file);
        std::fs::write(&path, key).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
    }
    let prefix = abalone::load::hex(&key[..8]);
    let dir_name = dir.display();
    let path = dir.join("abalone.toml");
    std::fs::write(
        &path,
        format!(
            "version = 1\n[auth]\norigin = \"https://auth.example.com\"\n\
             [session_store]\nbackend = \"redis\"\nkey_prefix = \"cli-{prefix}:\"\n{store}\n\
             [secrets]\nsession_encryption_key_file = \"{dir_name}/session-key\"\n\
             sid_key_file = \"{dir_name}/sid-key\"\nlog_hash_key_file = \"{dir_name}/log-hash-key\"\n\
             [development]\nallow_insecure = true\n"
        ),
    )
    .unwrap();
    path
}

/// Runs `abalone sessions` with `args`; (exit code, stdout and stderr).
fn run(config: &Path, args: &[&str]) -> (Option<i32>, String) {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_abalone"))
        .arg("--config")
        .arg(config)
        .arg("sessions")
        .args(args)
        .env_remove("ABALONE_OPERATOR")
        .env_remove("OTEL_EXPORTER_OTLP_ENDPOINT")
        .output()
        .unwrap();
    let text = [out.stdout, out.stderr].map(|b| String::from_utf8_lossy(&b).into_owned());
    (out.status.code(), text.concat())
}

fn succeeds(config: &Path, args: &[&str], want: &str) -> String {
    let (code, out) = run(config, args);
    assert_eq!(code, Some(0), "{args:?}: {out}");
    assert!(out.contains(want), "{args:?}: {out}");
    out
}

fn central(sub: &str, t: UnixTime) -> CentralRecord {
    CentralRecord {
        provider: Id::from_str("logto").unwrap(),
        identity: ProviderIdentity {
            iss: ISS.into(),
            sub: sub.into(),
        },
        provider_sid: Some(format!("sid-{sub}")),
        auth_time: t,
        auth_time_asserted: true,
        claims: ClaimData {
            id_token: serde_json::Map::new(),
            userinfo: None,
        },
        groups: Vec::new(),
        id_token: SecretBytes::new(b"id".to_vec()),
        created_at: t,
        last_seen: t,
        absolute_expiry: UnixTime(t.0.saturating_add(3_600)),
    }
}

/// Lists and revokes with every selector, on an empty store and on one with sessions.
async fn list_and_revoke(name: &str, store: &str) {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let path = config_file(name, store);
    let c = config::parse(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let secrets = abalone::load::secrets(&c).unwrap();
    let sessions =
        abalone::load::sessions(&c, &secrets, abalone::load::backend(&c).unwrap()).unwrap();

    succeeds(&path, &["list"], "\n0 session(s)\n");
    succeeds(&path, &["revoke", "--all"], "0 session(s) revoked\n");

    for sub in ["alice", "bob", "carol", "dave"] {
        let record = central(sub, UnixTime::now());
        sessions.create_central(record).await.unwrap();
    }
    let out = succeeds(&path, &["list"], "\n4 session(s)\n");
    let alice = out
        .lines()
        .find(|l| l.starts_with("sh1.") && l.contains("\talice\t"))
        .and_then(|l| l.split('\t').next())
        .unwrap();
    let one = "1 session(s) revoked\n";
    succeeds(&path, &["revoke", "--session", alice], one);
    succeeds(&path, &["revoke", "--user", ISS, "bob"], one);
    succeeds(
        &path,
        &["revoke", "--provider-session", ISS, "sid-carol"],
        one,
    );
    let out = succeeds(&path, &["list"], "\n1 session(s)\n");
    assert!(out.contains("\tdave\t"), "{out}");
    succeeds(&path, &["revoke", "--all"], one);
    succeeds(&path, &["list"], "\n0 session(s)\n");
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

#[tokio::test]
async fn list_and_revoke_on_redis() {
    let Ok(url) = std::env::var("ABALONE_TEST_REDIS_URL") else {
        return;
    };
    let store = format!("redis_url = \"{url}\"\nredis_replicas_ack = 0");
    list_and_revoke("sessions-cli", &store).await;
}

#[tokio::test]
#[ignore = "requires ABALONE_TEST_REDIS_TLS_PRIMARY (host:port), ABALONE_TEST_REDIS_CA_FILE and one TLS replica"]
async fn list_and_revoke_on_redis_tls_replication() {
    let primary = std::env::var("ABALONE_TEST_REDIS_TLS_PRIMARY").unwrap();
    let ca = std::env::var("ABALONE_TEST_REDIS_CA_FILE").unwrap();
    let store = format!(
        "redis_url = \"rediss://{primary}\"\nredis_ca_file = \"{ca}\"\nredis_replicas_ack = 1"
    );
    list_and_revoke("sessions-cli-tls", &store).await;
}

/// Needs no Redis: with the store down, each command reports it and exits 1, without a panic
/// (exit 101).
#[test]
fn an_unavailable_store_is_reported() {
    // Nothing listens on port 1.
    let path = config_file("sessions-cli-down", "redis_url = \"rediss://127.0.0.1:1\"");
    for args in [
        &["list"][..],
        &["revoke", "--all"],
        &["revoke", "--session", "sh1.unknown"],
        &["revoke", "--user", ISS, "alice"],
        &["revoke", "--provider-session", ISS, "sid"],
    ] {
        let (code, out) = run(&path, args);
        assert_eq!(code, Some(1), "{args:?}: {out}");
        assert!(out.contains("session store: "), "{args:?}: {out}");
        assert!(!out.contains("panicked"), "{args:?}: {out}");
    }
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}
