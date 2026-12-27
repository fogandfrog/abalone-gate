//! Abalone Gate and its administration CLI (ADR 0003). The administration commands
//! run inside the pod (`kubectl exec`) and write `admin.*` audit events to stdout.

use std::path::{Path, PathBuf};

use abalone::admin::{self, Selector};
use abalone::load::Secrets;
use abalone::outbound::ProviderClient;
use abalone::serve;
use abalone_core::config::{Config, StoreBackend};
use abalone_core::explain;
use abalone_core::policy::Core;
use abalone_core::validate::{Report, ValidationOptions, check_with, validate_with};
use abalone_jwt::KeySet;
use abalone_telemetry::{Envelope, Event, Stdout, Telemetry};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};

use abalone::rules::JwtRules;

#[derive(Debug, Parser)]
#[command(
    name = "abalone",
    version,
    about = "Abalone Gate: authenticating reverse proxy"
)]
struct Cli {
    /// Configuration file.
    #[arg(
        long,
        global = true,
        env = "ABALONE_CONFIG",
        default_value = "/etc/abalone/abalone.toml"
    )]
    config: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the gateway.
    Serve,
    /// Configuration commands.
    #[command(subcommand)]
    Config(ConfigCommand),
    /// Show how a request would be routed and decided, without sending it.
    Explain(ExplainArgs),
    /// Session administration.
    #[command(subcommand)]
    Sessions(SessionsCommand),
    /// Signing key administration.
    #[command(subcommand)]
    Keys(KeysCommand),
}

#[derive(Debug, Subcommand)]
enum ConfigCommand {
    /// Validate the configuration (configuration.md §4) and print the route table.
    Validate {
        /// Also fetch each provider's discovery document.
        #[arg(long)]
        online: bool,
    },
}

#[derive(Debug, Args)]
struct ExplainArgs {
    /// Request method.
    #[arg(long, default_value = "GET")]
    method: String,
    /// Full URL, e.g. https://app.example.com/api/x.
    url: String,
}

#[derive(Debug, Subcommand)]
enum SessionsCommand {
    /// List sessions (keyed hashes only, never identifiers).
    List(SessionFilter),
    /// Revoke sessions.
    Revoke(SessionFilter),
}

#[derive(Debug, Args)]
#[group(required = false, multiple = false)]
struct SessionFilter {
    /// Provider issuer and subject, as `<iss> <sub>`.
    #[arg(long, num_args = 2, value_names = ["ISS", "SUB"])]
    user: Option<Vec<String>>,
    /// A keyed session hash (`sh1.…`) from the audit log.
    #[arg(long)]
    session: Option<String>,
    /// Provider issuer and the provider's session id (`sid`), as `<iss> <sid>`: a
    /// back-channel logout by hand.
    #[arg(long, num_args = 2, value_names = ["ISS", "SID"])]
    provider_session: Option<Vec<String>>,
    /// Every session.
    #[arg(long)]
    all: bool,
}

#[derive(Debug, Subcommand)]
enum KeysCommand {
    /// Show each key's kid, algorithm and state, and the rotation waiting times.
    Status,
}

impl SessionFilter {
    /// `None` when no filter was given.
    fn selector(self) -> Option<Selector> {
        let pair = |v: Vec<String>| -> Option<(String, String)> {
            let mut it = v.into_iter();
            Some((it.next()?, it.next()?))
        };
        if self.all {
            Some(Selector::All)
        } else if let Some(h) = self.session {
            Some(Selector::Session(h))
        } else if let Some((iss, sub)) = self.user.and_then(pair) {
            Some(Selector::User { iss, sub })
        } else if let Some((iss, sid)) = self.provider_session.and_then(pair) {
            Some(Selector::ProviderSession { iss, sid })
        } else {
            None
        }
    }
}

fn operator() -> Option<String> {
    std::env::var("ABALONE_OPERATOR")
        .ok()
        .filter(|s| !s.is_empty())
}

/// A sink for CLI audit events (`admin.*`).
fn cli_telemetry(c: &Config, secrets: &Secrets) -> Telemetry {
    serve::telemetry(c, secrets, operator(), Box::new(Stdout), None)
}

fn runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("cannot start the runtime: {}", e.kind()))
}

/// `abalone sessions list|revoke`: against the configured store. The memory store lives
/// inside the gateway process, so it cannot be administered from another one.
fn sessions_command(path: &Path, cmd: SessionsCommand) -> (String, ExitCode) {
    let run = || -> Result<String, String> {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let (revoke, filter) = match cmd {
            SessionsCommand::List(f) => (false, f),
            SessionsCommand::Revoke(f) => (true, f),
        };
        let sel = match (filter.selector(), revoke) {
            (Some(s), _) => s,
            (None, false) => Selector::All,
            (None, true) => {
                return Err(
                    "sessions revoke needs --all, --user, --session or --provider-session".into(),
                );
            }
        };
        let c = abalone::load::load(path)?.config;
        if c.session_store.backend == StoreBackend::Memory {
            return Err(
                "session_store.backend is \"memory\": sessions exist only inside the gateway \
                 process and cannot be administered from the CLI"
                    .into(),
            );
        }
        let secrets = abalone::load::secrets(&c)?;
        let telemetry = cli_telemetry(&c, &secrets);
        let rt = runtime()?;
        rt.block_on(async {
            // The Redis client spawns its connection task when it is built, so the
            // backend must be created inside the runtime.
            let backend = abalone::load::backend(&c)?;
            let sessions = abalone::load::sessions(&c, &secrets, backend)?;
            if revoke {
                admin::revoke(&sessions, &telemetry, &sel).await
            } else {
                admin::list(&sessions, &telemetry, &sel).await
            }
        })
    };
    match run() {
        Ok(out) => (out, ExitCode::SUCCESS),
        Err(e) => (format!("abalone: {e}\n"), ExitCode::FAILURE),
    }
}

/// `abalone keys status`. It reads the private key files, so it writes `admin.keys_status`
/// with the keys it read, or a failure when they could not be loaded (red-team RF-03).
fn keys_status(path: &Path) -> (String, ExitCode) {
    let run = || -> Result<String, String> {
        let c = abalone::load::load(path)?.config;
        let keys = KeySet::load(&c.keys).map_err(|e| format!("keys: {e}"));
        let read = keys.as_ref().ok().map(abalone::app::key_infos);
        audit_cli(path, |_| Event::AdminKeysStatus { keys: read });
        Ok(admin::keys_status(&c, &keys?))
    };
    match run() {
        Ok(out) => (out, ExitCode::SUCCESS),
        Err(e) => (format!("abalone: {e}\n"), ExitCode::FAILURE),
    }
}

/// Writes a CLI audit event (`admin.*`, audit-events.md §3), when the configuration and
/// its log hash key can be read; `event` gets the configuration's SHA-256.
fn audit_cli(path: &Path, event: impl FnOnce(String) -> Event) {
    let Ok(loaded) = abalone::load::load(path) else {
        return;
    };
    let path = &loaded.config.secrets.log_hash_key_file.0;
    let Ok(log_key) = abalone_core::secret::read_key32(path) else {
        return;
    };
    serve::telemetry_with_log_key(&loaded.config, &log_key, operator(), Box::new(Stdout), None)
        .audit(Envelope::default(), event(loaded.sha256));
}

/// `admin.config_validated`.
fn audit_validated(path: &Path, errors: u32) {
    audit_cli(path, |config_sha256| Event::AdminConfigValidated {
        config_sha256,
        errors,
    });
}

fn serve_command(path: &Path) -> ExitCode {
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => return emit_err(&format!("cannot start the runtime: {}", e.kind())),
    };
    let served = rt.block_on(serve::run(path));
    // `serve::run` returns by the shutdown deadline (configuration.md §2.12): wait for
    // nothing more. Dropping the runtime would wait for every blocking task, such as an
    // OTLP metrics export still waiting for a collector that does not answer.
    rt.shutdown_background();
    match served {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => emit_err(&e),
    }
}

fn emit_err(e: &str) -> ExitCode {
    #[allow(clippy::print_stderr)] // The CLI is the one place allowed to write to the terminal.
    {
        eprintln!("abalone: {e}");
    }
    ExitCode::FAILURE
}

/// The online phase of `config validate --online` ([`online_phase`]; tests inject another
/// client): adds its findings to the report and returns its summary.
type OnlinePhase<'a> = &'a dyn Fn(&Config, &mut Report) -> Result<String, String>;

/// [`abalone::online::check`] with the gateway's provider client.
fn online_phase(c: &Config, report: &mut Report) -> Result<String, String> {
    let client = ProviderClient::new()?;
    let rt = runtime()?;
    let summary = rt.block_on(abalone::online::check(c, &client, report));
    // Each request ended within the client's 10 s; a name lookup it gave up on may still
    // be running on a blocking thread, which dropping the runtime would wait for.
    rt.shutdown_background();
    Ok(summary)
}

/// `abalone config validate`: every finding, then the route table and the review lists.
fn config_validate(path: &Path, online: bool) -> (String, ExitCode) {
    let phase: OnlinePhase<'_> = &online_phase;
    validate_command(path, online.then_some(phase))
}

/// [`config_validate`] with the online phase given. It runs only once the offline rules
/// passed (configuration.md §4); its findings count in `admin.config_validated`.
fn validate_command(path: &Path, online: Option<OnlinePhase<'_>>) -> (String, ExitCode) {
    let c = match abalone::load::load(path) {
        Ok(loaded) => loaded.config,
        Err(e) => return (format!("{e}\n"), ExitCode::FAILURE),
    };
    let mut report = check_with(&c, ValidationOptions::default(), &JwtRules);
    let mut summary = String::new();
    if let Some(phase) = online {
        if report.errors().next().is_some() {
            summary.push_str("online checks not run: the offline rules failed\n");
        } else {
            match phase(&c, &mut report) {
                Ok(s) => summary = s,
                Err(e) => report.error(
                    abalone::online::DISCOVERY_RULE,
                    "providers",
                    format!("online checks could not run: {e}"),
                ),
            }
        }
    }
    audit_validated(
        path,
        u32::try_from(report.errors().count()).unwrap_or(u32::MAX),
    );
    let mut out = String::new();
    for issue in &report.issues {
        out.push_str(&format!("{issue}\n"));
    }
    out.push_str(&summary);
    if report.errors().next().is_some() {
        out.push_str(&format!("{report}\n"));
        return (out, ExitCode::FAILURE);
    }
    out.push_str("configuration valid\n");
    out.push_str(&explain::route_table(&c));
    (out, ExitCode::SUCCESS)
}

/// `abalone explain`: needs a valid configuration, like the gateway. Writes
/// `admin.request_explained` (red-team RF-03); the method and URL, operator input, are not
/// recorded.
fn explain_request(path: &Path, method: &str, url: &str) -> (String, ExitCode) {
    let c = match abalone::load::load(path) {
        Ok(loaded) => loaded.config,
        Err(e) => return (format!("{e}\n"), ExitCode::FAILURE),
    };
    let audit = |errors| {
        audit_cli(path, |config_sha256| Event::AdminRequestExplained {
            config_sha256,
            errors,
        });
    };
    match validate_with(c, ValidationOptions::default(), &JwtRules) {
        Ok(valid) => {
            let core = Core::new(valid);
            let explained = explain::explain(&core, method, url).to_string();
            audit(0);
            (explained, ExitCode::SUCCESS)
        }
        Err(report) => {
            audit(u32::try_from(report.errors().count()).unwrap_or(u32::MAX));
            let mut out = String::new();
            for issue in report.errors() {
                out.push_str(&format!("{issue}\n"));
            }
            out.push_str(&format!("{report}\n"));
            (out, ExitCode::FAILURE)
        }
    }
}

fn emit((text, code): (String, ExitCode)) -> ExitCode {
    #[allow(clippy::print_stdout)] // The CLI is the one place allowed to write to the terminal.
    {
        print!("{text}");
    }
    code
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Serve => serve_command(&cli.config),
        Command::Config(ConfigCommand::Validate { online }) => {
            emit(config_validate(&cli.config, online))
        }
        Command::Explain(args) => emit(explain_request(&cli.config, &args.method, &args.url)),
        Command::Sessions(cmd) => emit(sessions_command(&cli.config, cmd)),
        Command::Keys(KeysCommand::Status) => emit(keys_status(&cli.config)),
    }
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::*;

    #[test]
    fn cli_is_well_formed() {
        Cli::command().debug_assert();
    }

    #[test]
    fn parses_commands() {
        for argv in [
            &["abalone", "serve"][..],
            &["abalone", "config", "validate", "--online"],
            &[
                "abalone",
                "explain",
                "--method",
                "POST",
                "https://app.example.com/api",
            ],
            &["abalone", "sessions", "list", "--all"],
            &[
                "abalone",
                "sessions",
                "revoke",
                "--user",
                "https://logto.example.com/oidc",
                "x7k2",
            ],
            &["abalone", "keys", "status"],
            &[
                "abalone",
                "sessions",
                "revoke",
                "--provider-session",
                "https://logto.example.com/oidc",
                "psid",
            ],
        ] {
            Cli::try_parse_from(argv).unwrap();
        }
        assert!(
            Cli::try_parse_from([
                "abalone",
                "sessions",
                "revoke",
                "--all",
                "--session",
                "sh1.x"
            ])
            .is_err()
        );
    }

    #[test]
    fn validate_and_explain_report_errors() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/test-files")
            .join(format!("cli-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("abalone.toml");
        let (out, code) = config_validate(&path, false);
        assert_eq!(code, ExitCode::FAILURE);
        assert!(out.contains("cannot read"), "{out}");
        std::fs::write(&path, "version = 2\ntypo = \"sensitive-marker\"\n").unwrap();
        let (out, code) = config_validate(&path, false);
        assert_eq!(code, ExitCode::FAILURE);
        assert!(out.contains("line 2, column 1"), "{out}");
        assert!(!out.contains("sensitive-marker"));
        std::fs::write(
            &path,
            "version = 2\n[auth]\norigin = \"https://auth.example.com\"\n[session_store]\nbackend = \"memory\"\n\
             [secrets]\nsession_encryption_key_file = \"/nonexistent/a\"\nsid_key_file = \"/nonexistent/b\"\n\
             log_hash_key_file = \"/nonexistent/c\"\n",
        )
        .unwrap();
        let (out, code) = config_validate(&path, false);
        assert_eq!(code, ExitCode::FAILURE);
        assert!(out.contains("error (rule 1) version"), "{out}");
        assert!(
            out.contains("error (rule 13) secrets.sid_key_file"),
            "{out}"
        );
        let (out, code) = explain_request(&path, "GET", "https://app.example.com/");
        assert_eq!(code, ExitCode::FAILURE);
        assert!(out.contains("configuration refused"), "{out}");
    }

    fn test_dir(name: &str) -> PathBuf {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/test-files")
            .join(format!("{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// The configuration.md §5 example, with its `/run/secrets/abalone/` files written under
    /// `dir`: real signing keys, 32 random bytes for every other secret, all mode 0400.
    #[allow(clippy::arithmetic_side_effects)] // Offsets within the document.
    fn example_with_files(dir: &Path) -> String {
        use std::os::unix::fs::PermissionsExt;

        use aws_lc_rs::rand::{SecureRandom, SystemRandom};
        use aws_lc_rs::signature::{Ed25519KeyPair, ML_DSA_65_SIGNING, PqdsaKeyPair};

        let doc = include_str!("../../../docs/contracts/configuration.md");
        let section = doc.split("## 5. Example").nth(1).unwrap();
        let start = section.find("```toml\n").unwrap() + "```toml\n".len();
        let end = section[start..].find("```").unwrap();
        let toml = &section[start..start + end];
        let rng = SystemRandom::new();
        let prefix = "/run/secrets/abalone/";
        let mut rest = toml;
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

    #[test]
    fn admin_commands() {
        let dir = test_dir("admin");
        let path = dir.join("abalone.toml");
        let toml = example_with_files(&dir);
        std::fs::write(&path, &toml).unwrap();
        let (out, code) = keys_status(&path);
        assert_eq!(code, ExitCode::SUCCESS, "{out}");
        assert!(out.contains("\tEdDSA\tactive"), "{out}");
        assert!(out.contains("\tML-DSA-65\tactive"), "{out}");
        assert!(out.contains("at least 15 minutes"), "{out}");
        // No key material in the output: only kids (43 characters) and names.
        assert!(out.lines().all(|l| l.len() < 120), "{out}");

        let revoke = |args: &[&str]| {
            let mut argv = vec!["abalone", "sessions", "revoke"];
            argv.extend_from_slice(args);
            match Cli::try_parse_from(argv).unwrap().command {
                Command::Sessions(cmd) => sessions_command(&path, cmd),
                _ => panic!("not a sessions command"),
            }
        };
        let (out, code) = revoke(&[]);
        assert_eq!(code, ExitCode::FAILURE);
        assert!(out.contains("needs --all"), "{out}");
        // The memory store lives in the gateway process.
        std::fs::write(
            &path,
            toml.replace("backend = \"redis\"", "backend = \"memory\""),
        )
        .unwrap();
        let (out, code) = revoke(&["--all"]);
        assert_eq!(code, ExitCode::FAILURE);
        assert!(out.contains("\"memory\""), "{out}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotation_requires_distinct_key_material_across_files() {
        let dir = test_dir("rotation");
        let path = dir.join("abalone.toml");
        let toml = example_with_files(&dir);
        let next_dir = dir.join("rotation");
        example_with_files(&next_dir);
        let key = "keys/ed25519-2026-12.der";
        let next = next_dir.join(key);
        let rotating = format!(
            "{toml}\n[[keys]]\nalg = \"EdDSA\"\nstate = \"next\"\nprivate_key_file = \"{}\"\n",
            next.display()
        );
        std::fs::write(&path, rotating).unwrap();
        let (out, code) = config_validate(&path, false);
        assert_eq!(code, ExitCode::SUCCESS, "{out}");

        // Keep both paths and states unchanged, but reuse the active key's bytes.
        std::fs::remove_file(&next).unwrap();
        std::fs::copy(dir.join(key), next).unwrap();
        let (out, code) = config_validate(&path, false);
        assert_eq!(code, ExitCode::FAILURE);
        assert!(
            out.contains("error (rule 9) keys: two keys with the same kid"),
            "{out}"
        );
        let (out, code) = keys_status(&path);
        assert_eq!(code, ExitCode::FAILURE);
        assert!(out.contains("two keys with the same kid"), "{out}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn example_config_validates_end_to_end() {
        let dir = test_dir("example");
        let path = dir.join("abalone.toml");
        let toml = example_with_files(&dir);
        std::fs::write(&path, &toml).unwrap();
        let (out, code) = config_validate(&path, false);
        assert_eq!(code, ExitCode::SUCCESS, "{out}");
        assert!(out.contains("configuration valid"), "{out}");
        let (out, code) = explain_request(&path, "GET", "https://wiki.example.com/");
        assert_eq!(code, ExitCode::SUCCESS, "{out}");

        // Rule 12: a budget the worst case does not fit, with the computed figure.
        let small = toml
            .replace(
                "[[applications]]\nid = \"wiki\"",
                "[[applications]]\nid = \"wiki\"\nmax_assertion_bytes = \"1KiB\"",
            )
            .replace(
                "[[applications]]\nid = \"mcpportal\"",
                "[[applications]]\nid = \"mcpportal\"\nmax_assertion_bytes = \"1KiB\"",
            );
        assert_ne!(small, toml);
        std::fs::write(&path, &small).unwrap();
        let (out, code) = config_validate(&path, false);
        assert_eq!(code, ExitCode::FAILURE);
        assert!(
            out.contains("error (rule 12) applications[wiki].max_assertion_bytes: worst-case"),
            "{out}"
        );
        assert!(
            out.contains("error (rule 12) applications[mcpportal].max_assertion_bytes"),
            "{out}"
        );
        eprintln!("{out}");

        // Rule 9: a key file of the wrong algorithm.
        let ed = toml
            .lines()
            .find(|l| l.contains("ed25519-2026-12.der"))
            .unwrap()
            .to_owned();
        let swapped = toml.replace(&ed, &ed.replace("ed25519-2026-12", "mldsa65-2026-12"));
        std::fs::write(&path, &swapped).unwrap();
        let (out, code) = config_validate(&path, false);
        assert_eq!(code, ExitCode::FAILURE);
        assert!(
            out.contains("error (rule 9) keys[0].private_key_file"),
            "{out}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `deploy/compose/abalone.toml` passes every rule of a release build, and its one
    /// plaintext upstream is shown. Nothing of the example but the secret paths changes.
    #[test]
    fn compose_example_validates() {
        use std::os::unix::fs::PermissionsExt;

        let dir = test_dir("compose");
        for (i, name) in (1u8..).zip(["session-key", "sid-key", "log-hash-key"]) {
            let file = dir.join(name);
            std::fs::write(&file, [i; 32]).unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o400)).unwrap();
        }
        let path = dir.join("abalone.toml");
        let toml = include_str!("../../../deploy/compose/abalone.toml")
            .replace("/run/secrets/", &format!("{}/", dir.display()));
        std::fs::write(&path, toml).unwrap();
        let c = abalone::load::load(&path).unwrap().config;
        let release = ValidationOptions {
            debug_build: false,
            read_files: true,
        };
        let report = check_with(&c, release, &JwtRules);
        assert!(report.issues.is_empty(), "{report:#?}");

        let (out, code) = config_validate(&path, false);
        assert_eq!(code, ExitCode::SUCCESS, "{out}");
        assert!(
            out.contains(
                "not encrypted:\n  app http://app:3000 (allow_plaintext, private addresses only)\n"
            ),
            "{out}"
        );
        let (out, code) = explain_request(&path, "GET", "https://app.example.com/");
        assert_eq!(code, ExitCode::SUCCESS, "{out}");
        assert!(
            out.contains("transport: PLAIN HTTP, not encrypted"),
            "{out}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A provider serving `doc` as its discovery document at the example's issuer.
    #[derive(Clone)]
    struct Serves(serde_json::Value);

    impl abalone_oidc::HttpClient for Serves {
        async fn send(
            &self,
            _: &abalone_core::config::Provider,
            request: http::Request<bytes::Bytes>,
        ) -> Result<http::Response<bytes::Bytes>, abalone_oidc::OidcError> {
            assert_eq!(
                request.uri().to_string(),
                "https://logto.example.com/oidc/.well-known/openid-configuration"
            );
            Ok(http::Response::new(bytes::Bytes::from(self.0.to_string())))
        }
    }

    /// The example's provider, listing `claims` in `claims_supported`.
    fn logto(claims: &[&str]) -> serde_json::Value {
        let base = "https://logto.example.com/oidc";
        serde_json::json!({
            "issuer": base,
            "authorization_endpoint": format!("{base}/auth"),
            "token_endpoint": format!("{base}/token"),
            "jwks_uri": format!("{base}/jwks"),
            "userinfo_endpoint": format!("{base}/me"),
            "end_session_endpoint": format!("{base}/session/end"),
            "code_challenge_methods_supported": ["S256"],
            "claims_supported": claims,
        })
    }

    /// The online phase with a provider serving `doc`.
    fn serving(doc: serde_json::Value) -> impl Fn(&Config, &mut Report) -> Result<String, String> {
        move |c, r| Ok(runtime()?.block_on(abalone::online::check(c, &Serves(doc.clone()), r)))
    }

    /// `config validate --online`: the online phase runs after the offline rules pass, its
    /// summary comes before the verdict and leaves the rest of the output as it was, and
    /// its findings refuse the configuration.
    #[test]
    fn online_validation() {
        let dir = test_dir("online");
        let path = dir.join("abalone.toml");
        let toml = example_with_files(&dir);
        std::fs::write(&path, &toml).unwrap();
        let (offline, code) = config_validate(&path, false);
        assert_eq!(code, ExitCode::SUCCESS, "{offline}");

        let ok = serving(logto(&["sub", "email", "email_verified", "auth_time"]));
        let (out, code) = validate_command(&path, Some(&ok));
        assert_eq!(code, ExitCode::SUCCESS, "{out}");
        let start = out.find("Provider discovery (--online):\n").unwrap();
        let end = out.find("configuration valid\n").unwrap();
        let summary = &out[start..end];
        assert!(
            summary.starts_with(
                "Provider discovery (--online):\n  providers[logto]: https://logto.example.com/oidc/.well-known/openid-configuration fetched and validated\n"
            ),
            "{out}"
        );
        assert!(
            summary.ends_with("    hosts in use: [\"logto.example.com\"]\n"),
            "{out}"
        );
        assert_eq!(format!("{}{}", &out[..start], &out[end..]), offline);

        // Rule 25: `mcpportal-admin` sets `max_auth_age`.
        let no_auth_time = serving(logto(&["sub", "email_verified"]));
        let (out, code) = validate_command(&path, Some(&no_auth_time));
        assert_eq!(code, ExitCode::FAILURE, "{out}");
        assert!(
            out.contains(
                "error (rule 25) providers[logto]: discovery https://logto.example.com/oidc/.well-known/openid-configuration: its claims_supported does not list auth_time, which max_auth_age needs (routes[mcpportal-admin])\n"
            ),
            "{out}"
        );
        assert!(
            out.ends_with("configuration refused: 1 error(s)\n"),
            "{out}"
        );
        assert!(!out.contains("Route table"), "{out}");

        // The online phase could not run: an error, not a pass.
        let broken =
            |_: &Config, _: &mut Report| -> Result<String, String> { Err("no runtime".to_owned()) };
        let (out, code) = validate_command(&path, Some(&broken));
        assert_eq!(code, ExitCode::FAILURE, "{out}");
        assert!(
            out.contains("error (rule 15) providers: online checks could not run: no runtime\n"),
            "{out}"
        );

        // A configuration the offline rules refuse is not checked online.
        std::fs::write(&path, toml.replace("version = 1", "version = 2")).unwrap();
        let never = |_: &Config, _: &mut Report| -> Result<String, String> {
            panic!("the online phase ran on a refused configuration")
        };
        let (out, code) = validate_command(&path, Some(&never));
        assert_eq!(code, ExitCode::FAILURE, "{out}");
        assert!(
            out.contains("online checks not run: the offline rules failed\nconfiguration refused: 1 error(s)\n"),
            "{out}"
        );

        for issuer in [
            "https://user:marker@idp.example",
            "https://idp.example/?marker",
        ] {
            std::fs::write(
                &path,
                toml.replace("https://logto.example.com/oidc", issuer),
            )
            .unwrap();
            let (out, code) = validate_command(&path, Some(&never));
            assert_eq!(code, ExitCode::FAILURE);
            assert!(out.contains("error (rule 15) providers[logto].issuer"));
            assert!(!out.contains("marker"));
        }

        // The gateway's own client: a provider at a non-public address is refused before
        // any connection is made (no network needed), as the gateway would refuse it.
        let private = toml
            .replace("https://logto.example.com/oidc", "https://192.0.2.1/oidc")
            .replace(
                "endpoint_hosts = [\"logto.example.com\"]",
                "endpoint_hosts = [\"192.0.2.1\"]",
            );
        assert_ne!(private, toml);
        std::fs::write(&path, &private).unwrap();
        let (out, code) = config_validate(&path, true);
        assert_eq!(code, ExitCode::FAILURE, "{out}");
        assert!(
            out.contains(
                "error (rule 15) providers[logto]: discovery https://192.0.2.1/oidc/.well-known/openid-configuration: no response ("
            ),
            "{out}"
        );
        assert!(
            out.ends_with("configuration refused: 1 error(s)\n"),
            "{out}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
