//! `abalone serve`: load, validate, build, listen, drain on SIGTERM or SIGINT.

use std::future::Future;
use std::path::Path;
use std::sync::Arc;

use abalone_core::dsn::Dsn;
use abalone_core::validate::{ValidationOptions, origin_host, validate_with};
use abalone_telemetry::{
    Exporter, Level, LineWriter, LogValue, Reporter, SinkContext, Stdout, Telemetry,
    install_panic_hook,
};
use tokio::net::TcpListener;

use crate::app::{self, announce};
use crate::load::{self, Secrets};
use crate::outbound::{GuardedClient, ProviderClient};
use crate::rules::JwtRules;

/// The operational log level: `ABALONE_LOG` if set and valid, else `telemetry.log_level`.
#[must_use]
pub fn log_level(c: &abalone_core::config::Config) -> Level {
    use abalone_core::config::LogLevel;
    if let Some(l) = std::env::var("ABALONE_LOG")
        .ok()
        .and_then(|v| Level::parse(&v))
    {
        return l;
    }
    match c.telemetry.log_level {
        LogLevel::Trace => Level::Trace,
        LogLevel::Debug => Level::Debug,
        LogLevel::Info => Level::Info,
        LogLevel::Warn => Level::Warn,
        LogLevel::Error => Level::Error,
    }
}

/// The audit and log sink for this process. `operator` is set for CLI commands only.
#[must_use]
pub fn telemetry(
    c: &abalone_core::config::Config,
    secrets: &Secrets,
    operator: Option<String>,
    writer: Box<dyn LineWriter>,
    exporter: Option<Box<dyn Exporter>>,
) -> Telemetry {
    telemetry_with_log_key(c, &secrets.log_hash_key, operator, writer, exporter)
}

/// CLI validation can fail on session keys and must still be audited.
#[must_use]
pub fn telemetry_with_log_key(
    c: &abalone_core::config::Config,
    log_hash_key: &abalone_core::secret::Key32,
    operator: Option<String>,
    writer: Box<dyn LineWriter>,
    exporter: Option<Box<dyn Exporter>>,
) -> Telemetry {
    Telemetry::new(
        SinkContext {
            deployment: c.telemetry.deployment.clone(),
            // CLI validation failures also emit events using the unvalidated config.
            issuer: if origin_host(&c.auth.origin).is_some() {
                c.auth.origin.clone()
            } else {
                "[redacted]".to_owned()
            },
            replica: std::env::var("HOSTNAME").unwrap_or_default(),
            log_email: c.telemetry.log_email,
            operator,
        },
        log_hash_key,
        log_level(c),
        writer,
        exporter,
    )
}

/// Installs the SIGTERM and SIGINT handlers now (not when first polled); the future
/// resolves on either.
fn termination() -> impl Future<Output = ()> + Send {
    use tokio::signal::unix::{SignalKind, signal};
    let handlers = (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
    );
    async move {
        match handlers {
            (Ok(mut term), Ok(mut int)) => {
                tokio::select! {
                    _ = term.recv() => {}
                    _ = int.recv() => {}
                }
            }
            // Without signal handlers the process can only be killed; serve anyway.
            _ => std::future::pending().await,
        }
    }
}

/// Runs the gateway until SIGTERM or SIGINT, then drains (configuration.md §2.12). Errors
/// are startup errors, printed by `main`.
pub async fn run(path: &Path) -> Result<(), String> {
    // Before anything opens a TLS connection (providers, picture hosts, Redis over TLS).
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let loaded = load::load(path)?;
    let validated =
        validate_with(loaded.config, ValidationOptions::default(), &JwtRules).map_err(|r| {
            let mut s = String::new();
            for i in r.errors() {
                s.push_str(&format!("{i}\n"));
            }
            s.push_str(&r.to_string());
            s
        })?;
    let c = validated.config();
    let secrets = load::secrets(c)?;
    let telemetry = {
        let mut t = telemetry(c, &secrets, None, Box::new(Stdout), None);
        let bounds = abalone_telemetry::otlp::SeriesBounds::from_config(c);
        if let Some(x) =
            abalone_telemetry::otlp::from_env(t.context(), &bounds, c.development.allow_insecure)?
        {
            t = telemetry(c, &secrets, None, Box::new(Stdout), Some(Box::new(x)));
        }
        if let Some(e) = &c.telemetry.error_reporting {
            let dsn = Dsn::read(&e.dsn_file.0, c.development.allow_insecure).map_err(|m| {
                let path = e.dsn_file.0.display();
                format!("telemetry.error_reporting.dsn_file ({path}): {m}")
            })?;
            t = t.with_reporter(Reporter::new(&dsn, &c.telemetry.deployment)?);
        }
        Arc::new(t)
    };
    install_panic_hook(&telemetry, || {
        abalone_proxy::current_request().map(|r| r.hex())
    });
    let backend = load::backend(c)?;
    let public_addr = c.listeners.public;
    let internal_addr = c.listeners.internal;
    let internal_tls_addr = c.listeners.internal_tls;
    let allow_insecure = c.development.allow_insecure;
    let gateway = app::build(
        validated,
        secrets,
        backend,
        ProviderClient::new()?,
        GuardedClient::new(false)?,
        Arc::clone(&telemetry),
    )?;
    announce(
        &telemetry,
        &gateway.shared.core,
        &loaded.sha256,
        &gateway.keys,
    );
    // From here a signal drains instead of killing the process: handlers first, so one
    // that arrives while the listeners start is not lost.
    let shutdown = termination();
    let public = TcpListener::bind(public_addr)
        .await
        .map_err(|e| format!("listeners.public ({public_addr}): {}", e.kind()))?;
    let internal = TcpListener::bind(internal_addr)
        .await
        .map_err(|e| format!("listeners.internal ({internal_addr}): {}", e.kind()))?;
    let internal_tls = match internal_tls_addr {
        Some(a) => Some(
            TcpListener::bind(a)
                .await
                .map_err(|e| format!("listeners.internal_tls ({a}): {}", e.kind()))?,
        ),
        None => None,
    };
    let mut fields = vec![
        ("public", LogValue::Config(public_addr.to_string())),
        ("internal", LogValue::Config(internal_addr.to_string())),
    ];
    if let Some(a) = internal_tls_addr {
        fields.push(("internal_tls", LogValue::Config(a.to_string())));
    }
    fields.push(("allow_insecure", LogValue::Bool(allow_insecure)));
    telemetry.log(Level::Info, "listening", &fields);
    gateway
        .serve_with_tls(public, internal, internal_tls, shutdown)
        .await;
    Ok(())
}
