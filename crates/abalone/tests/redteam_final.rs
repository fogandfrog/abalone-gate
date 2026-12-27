//! Wave C final red-team pass (docs/reviews/wavec-final.md). Each test demonstrated one
//! finding and failed until the defect was fixed (it was marked
//! `#[ignore = "red-team: <id> <title>"]` until then). All three are fixed.
#![allow(
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Mutex;
use std::time::Duration;

use abalone::admin::{self, SCAN_LIMIT, Selector};
use abalone::rules::JwtRules;
use abalone_core::config;
use abalone_core::policy::{ClaimData, ProviderIdentity, UnixTime};
use abalone_core::secret::{Key32, SecretBytes};
use abalone_core::units::Id;
use abalone_core::validate::{ValidationOptions, check_with};
use abalone_session::{
    Backend, CentralRecord, Sealed, Sealer, Sessions, StoreError, StoreKey, StoreKeys,
};
use abalone_telemetry::{Capture, Level, SinkContext, Telemetry};

/// The example configuration of configuration.md §5, as `main.rs` tests read it.
fn example_config() -> String {
    let doc = include_str!("../../../docs/contracts/configuration.md");
    let section = doc.split("## 5. Example").nth(1).unwrap();
    let start = section.find("```toml\n").unwrap() + "```toml\n".len();
    let end = section[start..].find("```").unwrap();
    section[start..start + end].to_owned()
}

/// Rule 22 issues reported for the `wiki` upstream when its URL is `url`.
fn rule_22_for_wiki_upstream(url: &str) -> Vec<String> {
    let original = "url = \"https://wiki.wiki.svc:3443\"";
    let text = example_config();
    assert!(text.contains(original), "the example changed");
    let text = text.replace(original, &format!("url = \"{url}\""));
    let c = config::parse(&text).unwrap_or_else(|e| panic!("{url}: {e}"));
    let opts = ValidationOptions {
        read_files: false,
        ..ValidationOptions::default()
    };
    check_with(&c, opts, &JwtRules)
        .issues
        .iter()
        .filter(|i| i.rule == 22 && i.at == "upstreams[wiki].url")
        .map(ToString::to_string)
        .collect()
}

/// RF-01. Rule 22 (configuration.md §4) refuses an upstream whose host is a loopback,
/// link-local or unspecified address. It compares only the canonical spellings: an
/// IPv4-mapped IPv6 literal, or an IPv4 address in a shorthand the system resolver reads
/// (`127.1`, `0`, a 32-bit decimal), passes validation and still names that address.
/// hyper-util's connector hands a host that is not a strict IP literal to `getaddrinfo`,
/// which accepts the `inet_aton` forms; the resolutions are checked first, so the test
/// fails only on the validation gap.
#[tokio::test]
async fn rf01_rule_22_misses_mapped_and_shorthand_loopback_addresses() {
    // Control: the canonical spelling is refused.
    assert!(
        !rule_22_for_wiki_upstream("http://127.0.0.1:3000").is_empty(),
        "rule 22 no longer refuses 127.0.0.1: the control is wrong"
    );
    // Evidence: what the connector would dial.
    for (host, want) in [
        ("127.1", Ipv4Addr::LOCALHOST),
        ("2130706433", Ipv4Addr::LOCALHOST),
        ("0", Ipv4Addr::UNSPECIFIED),
    ] {
        let got: Vec<IpAddr> = tokio::net::lookup_host((host, 3000))
            .await
            .unwrap_or_else(|e| panic!("{host} does not resolve here: {e}"))
            .map(|a| a.ip())
            .collect();
        assert!(
            got.contains(&IpAddr::V4(want)),
            "{host} resolved to {got:?}"
        );
    }
    assert_eq!(
        "::ffff:169.254.169.254"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .to_ipv4_mapped(),
        Some(Ipv4Addr::new(169, 254, 169, 254))
    );
    let missed: Vec<&str> = [
        "http://[::ffff:127.0.0.1]:3000",
        "http://[::ffff:169.254.169.254]:80",
        "http://127.1:3000",
        "http://2130706433:3000",
        "http://0:3000",
        // Also refused since the fix: octal and hexadecimal forms, IPv4-compatible and
        // NAT64 literals, zone identifiers and a trailing dot.
        "http://0x7f.1:3000",
        "http://017700000001:3000",
        "http://[::127.0.0.1]:3000",
        "http://[64:ff9b::a9fe:a9fe]:80",
        "http://[fe80::1%251]:3000",
        "http://127.0.0.1.:3000",
        "http://localhost.:3000",
    ]
    .into_iter()
    .filter(|url| rule_22_for_wiki_upstream(url).is_empty())
    .collect();
    assert!(
        missed.is_empty(),
        "rule 22 accepts upstreams that name loopback, link-local or unspecified \
         addresses: {missed:?}"
    );
}

/// A plain map with the scan contract of the real backends (at most `limit` keys). The
/// memory backend sweeps its whole map on every operation once it holds more than 4,096
/// entries, which makes `SCAN_LIMIT + 1` sessions too slow to create in a test; TTLs are
/// ignored here, as every record of the test outlives it.
#[derive(Default)]
struct FlatBackend(Mutex<HashMap<Vec<u8>, Sealed>>);

impl FlatBackend {
    fn map(&self) -> std::sync::MutexGuard<'_, HashMap<Vec<u8>, Sealed>> {
        self.0.lock().unwrap()
    }
}

impl Backend for FlatBackend {
    async fn put(&self, key: &StoreKey, value: Sealed, _: Duration) -> Result<(), StoreError> {
        self.map().insert(key.0.clone(), value);
        Ok(())
    }

    async fn put_if_absent(
        &self,
        key: &StoreKey,
        value: Sealed,
        _: Duration,
    ) -> Result<bool, StoreError> {
        let mut map = self.map();
        if map.contains_key(&key.0) {
            return Ok(false);
        }
        map.insert(key.0.clone(), value);
        Ok(true)
    }

    async fn get_many(&self, keys: &[StoreKey]) -> Result<Vec<Option<Sealed>>, StoreError> {
        let map = self.map();
        Ok(keys.iter().map(|k| map.get(&k.0).cloned()).collect())
    }

    async fn take_many(&self, keys: &[StoreKey]) -> Result<Vec<Option<Sealed>>, StoreError> {
        let mut map = self.map();
        Ok(keys.iter().map(|k| map.remove(&k.0)).collect())
    }

    async fn compare_and_set(
        &self,
        key: &StoreKey,
        expected: &Sealed,
        new: Sealed,
        _: Duration,
    ) -> Result<bool, StoreError> {
        let mut map = self.map();
        match map.get_mut(&key.0) {
            Some(v) if v == expected => {
                *v = new;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    async fn delete_many(&self, keys: &[StoreKey]) -> Result<(), StoreError> {
        let mut map = self.map();
        for k in keys {
            map.remove(&k.0);
        }
        Ok(())
    }

    async fn scan_prefix(&self, prefix: &[u8], limit: usize) -> Result<Vec<StoreKey>, StoreError> {
        Ok(self
            .map()
            .keys()
            .filter(|k| k.starts_with(prefix))
            .take(limit)
            .map(|k| StoreKey(k.clone()))
            .collect())
    }

    async fn wait_replicated(&self, _: u32, _: Duration) -> Result<(), StoreError> {
        Ok(())
    }
}

fn central(i: usize, t: UnixTime) -> CentralRecord {
    CentralRecord {
        provider: Id::from_str("logto").unwrap(),
        identity: ProviderIdentity {
            iss: "https://idp.example.com".into(),
            sub: format!("user-{i}"),
        },
        provider_sid: None,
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
        absolute_expiry: UnixTime(t.0 + 3_600),
    }
}

/// RF-02. `sessions revoke --all` reads at most `SCAN_LIMIT` central sessions and revokes
/// those. With more live sessions, the rest stay valid, yet the command succeeds and says
/// only "N session(s) revoked": unlike `sessions list`, it never says it stopped early
/// (admin.rs: "past it, the output says it was truncated"). An operator ending every
/// session after an incident is told it is done while sessions remain. The test creates
/// `SCAN_LIMIT + 1` live sessions: a scan returns at most `SCAN_LIMIT` keys, so one is left
/// whatever the iteration order.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rf02_revoke_all_stops_silently_at_the_scan_limit() {
    let sealer = Sealer::new(StoreKeys::derive(&Key32::new([0x42; 32]), None).unwrap());
    let sessions = Sessions::new(FlatBackend::default(), sealer);
    let now = UnixTime::now();
    for i in 0..=SCAN_LIMIT {
        sessions.create_central(central(i, now)).await.unwrap();
    }
    let telemetry = Telemetry::new(
        SinkContext {
            deployment: "redteam".into(),
            issuer: "https://auth.example.com".into(),
            replica: String::new(),
            log_email: false,
            operator: None,
        },
        &Key32::new([0x43; 32]),
        Level::Info,
        Box::new(Capture::default()),
        None,
    );
    let out = admin::revoke(&sessions, &telemetry, &Selector::All)
        .await
        .unwrap();
    let left = sessions
        .list_central(usize::MAX, UnixTime::now())
        .await
        .unwrap()
        .len();
    assert!(
        left == 0 || out.contains("stopped after"),
        "`sessions revoke --all` answered {out:?} and left {left} live central session(s)"
    );
}

fn test_dir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/test-files")
        .join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// The configuration.md §5 example with its `/run/secrets/abalone/` files written under
/// `dir` (as the `main.rs` tests do): real signing keys, 32 random bytes for every other
/// secret, all mode 0400.
fn example_with_files(dir: &Path) -> String {
    use aws_lc_rs::rand::{SecureRandom, SystemRandom};
    use aws_lc_rs::signature::{Ed25519KeyPair, ML_DSA_65_SIGNING, PqdsaKeyPair};

    let toml = example_config();
    let rng = SystemRandom::new();
    let prefix = "/run/secrets/abalone/";
    let mut rest = toml.as_str();
    while let Some(i) = rest.find(prefix) {
        let tail = &rest[i + prefix.len()..];
        let name = &tail[..tail.find('"').unwrap()];
        let path = dir.join(name);
        if !path.exists() {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            let content = if name.contains("ed25519") {
                Ed25519KeyPair::generate_pkcs8v1(&rng)
                    .unwrap()
                    .as_ref()
                    .to_vec()
            } else if name.contains("mldsa65") {
                PqdsaKeyPair::generate(&ML_DSA_65_SIGNING)
                    .unwrap()
                    .to_pkcs8v1()
                    .unwrap()
                    .as_ref()
                    .to_vec()
            } else {
                let mut b = vec![0; 32];
                rng.fill(&mut b).unwrap();
                b
            };
            std::fs::write(&path, content).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        }
        rest = tail;
    }
    toml.replace(prefix, &format!("{}/", dir.display()))
}

/// Runs the `abalone` binary; (success, stdout).
fn cli(config: &Path, args: &[&str]) -> (bool, String) {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_abalone"))
        .arg("--config")
        .arg(config)
        .args(args)
        .env_remove("ABALONE_OPERATOR")
        .env_remove("OTEL_EXPORTER_OTLP_ENDPOINT")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr);
    (out.status.success(), format!("{stdout}{stderr}"))
}

/// configuration.md §1: a configuration file writable by group or others is refused, by
/// `config validate` and every other command that loads it.
#[test]
fn writable_config_file_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let dir = test_dir("cfg-mode");
    let path = dir.join("abalone.toml");
    std::fs::write(&path, example_with_files(&dir)).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let (ok, out) = cli(&path, &["config", "validate"]);
    assert!(ok, "{out}");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
    let (ok, out) = cli(&path, &["config", "validate"]);
    assert!(!ok, "{out}");
    assert!(out.contains("writable"), "{out}");
}

#[test]
fn missing_session_key_preserves_cli_audit_events() {
    let dir = test_dir("audit-missing-session-key");
    let path = dir.join("abalone.toml");
    std::fs::write(&path, example_with_files(&dir)).unwrap();
    std::fs::remove_file(dir.join("session-key")).unwrap();

    let (ok, out) = cli(&path, &["config", "validate"]);
    assert!(!ok);
    assert!(out.contains("error (rule 13) secrets.session_encryption_key_file"));
    assert!(out.lines().any(|line| {
        line.contains("\"event\":\"admin.config_validated\"")
            && line.contains("\"outcome\":\"failure\"")
    }));

    let (ok, out) = cli(&path, &["keys", "status"]);
    assert!(ok);
    assert!(out.contains("\"event\":\"admin.keys_status\""));
    let _ = std::fs::remove_dir_all(&dir);
}

/// RF-03. security-requirements.md (Telemetry) and threat-model T58: "Every CLI action
/// emits an audit event". `config validate` and `sessions list|revoke` do; `keys status`,
/// which reads the private signing keys, and `explain` write no `admin.*` event.
#[test]
fn rf03_every_cli_action_emits_an_audit_event() {
    let dir = test_dir("rf03");
    let path = dir.join("abalone.toml");
    let toml = example_with_files(&dir);
    std::fs::write(&path, &toml).unwrap();
    // Control: the CLI's audit events reach stdout.
    let (ok, out) = cli(&path, &["config", "validate"]);
    assert!(ok, "{out}");
    assert!(
        out.contains("\"event\":\"admin.config_validated\""),
        "the control is wrong: {out}"
    );
    // `--online` counts its findings in the event (configuration.md §4). A provider at a
    // non-public address is refused before any connection, so no network is needed.
    let online = dir.join("online.toml");
    std::fs::write(
        &online,
        toml.replace("https://logto.example.com/oidc", "https://192.0.2.1/oidc")
            .replace(
                "endpoint_hosts = [\"logto.example.com\"]",
                "endpoint_hosts = [\"192.0.2.1\"]",
            ),
    )
    .unwrap();
    let (ok, out) = cli(&online, &["config", "validate", "--online"]);
    assert!(!ok, "{out}");
    let event = out
        .lines()
        .find(|l| l.contains("\"event\":\"admin.config_validated\""))
        .unwrap_or_else(|| panic!("no admin.config_validated: {out}"));
    assert!(event.contains("\"errors\":1"), "{event}");
    assert!(
        out.contains("error (rule 15) providers[logto]: discovery"),
        "{out}"
    );
    let mut silent = Vec::new();
    for args in [
        &["keys", "status"][..],
        &["explain", "https://wiki.example.com/"][..],
    ] {
        let (ok, out) = cli(&path, args);
        assert!(ok, "{args:?}: {out}");
        if !out.contains("\"event\":\"admin.") {
            silent.push(args.join(" "));
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        silent.is_empty(),
        "CLI actions without an audit event: {silent:?}"
    );
}

#[test]
fn invalid_auth_origin_is_redacted_in_validation_audit() {
    let dir = test_dir("audit-origin");
    let path = dir.join("abalone.toml");
    let toml = example_with_files(&dir);
    for origin in [
        "https://auth.example.com",
        "https://AUTH.example.com:8443",
        "https://[2001:db8::1]:8443",
        "https://user:marker@auth.example.com",
        "https://auth.example.com?key=marker",
        "https://auth.example.com#marker",
        "https://auth.example.com/marker",
        "https://auth.example.com\\\\marker",
    ] {
        let valid = !origin.contains("marker");
        std::fs::write(&path, toml.replace("https://auth.example.com", origin)).unwrap();
        let (ok, out) = cli(&path, &["config", "validate"]);
        assert_eq!(ok, valid, "{origin}");
        assert!(!out.contains("marker"));
        let event = out
            .lines()
            .find(|line| line.contains("\"event\":\"admin.config_validated\""))
            .unwrap();
        let issuer = if valid { origin } else { "[redacted]" };
        assert!(event.contains(&format!("\"issuer\":\"{issuer}\"")));
        if !valid {
            assert!(event.contains("\"outcome\":\"failure\""));
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn startup_and_validation_keep_rejected_credentials_out_of_logs() {
    let dir = test_dir("rejected-config");
    let path = dir.join("abalone.toml");
    std::fs::write(&path, "version = 1\nclient_secret = \"sensitive-marker\"\n").unwrap();
    for args in [&["serve"][..], &["config", "validate"], &["keys", "status"]] {
        let (ok, out) = cli(&path, args);
        assert!(!ok);
        assert!(!out.contains("sensitive-marker"));
        assert!(out.contains("line 2, column 1"), "{out}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn explain_omits_sensitive_url_components_from_cli_output() {
    let dir = test_dir("explain-url");
    let path = dir.join("abalone.toml");
    std::fs::write(&path, example_with_files(&dir)).unwrap();
    for url in [
        "https://wiki.example.com/?token=marker",
        "https://wiki.example.com/.abalone/callback?code=marker",
        "https://user:marker@wiki.example.com/",
    ] {
        let (ok, output) = cli(&path, &["explain", url]);
        assert!(ok);
        assert!(output.contains("request:   GET"));
        assert!(!output.contains("marker"));
    }
    let _ = std::fs::remove_dir_all(&dir);
}
