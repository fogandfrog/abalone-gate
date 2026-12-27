//! Wiring: from a validated configuration and its secrets to a running gateway.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use abalone_core::policy::Core;
use abalone_core::request_limit::{RequestLimits, SharedSlots};
use abalone_core::secret::{SecretBytes, read_secret_file};
use abalone_core::validate::ValidatedConfig;
use abalone_jwt::lookup::LookupService;
use abalone_jwt::{KeySet, TokenIssuer};
use abalone_oidc::endpoints::{AuthService, CookieLifetimes, Origins, ProviderEntry};
use abalone_oidc::limits::LoginLimits;
use abalone_oidc::pages::Pages;
use abalone_oidc::{HttpClient, RelyingParty};
use abalone_proxy::Proxy;
use abalone_session::{Backend, RedisSlots, StoreError};
use abalone_telemetry::{Event, KeyInfo, Level, LogValue, Telemetry};
use aws_lc_rs::hmac;
use bytes::Bytes;
use tokio::net::TcpListener;
use tokio::sync::watch;

use crate::endpoints::AbaloneEndpoints;
use crate::gate::{AbaloneGate, Shared};
use crate::internal_tls::InternalTls;
use crate::load::{self, Secrets};
use crate::lookup_store::StoreLookup;
use crate::observer::TelemetryObserver;
use crate::picture::Fetch;

/// After `shutdown_grace`, the most a draining process takes to close the connections
/// left, stop the internal listeners and flush telemetry: it exits within
/// `shutdown_grace` plus this after SIGTERM or SIGINT (configuration.md §2.12).
pub const SHUTDOWN_CLEANUP: Duration = Duration::from_secs(5);

/// The end of the cleanup budget, kept for what follows the telemetry flush: dropping the
/// gateway, stopping the runtime and exiting.
const EXIT_RESERVE: Duration = Duration::from_millis(250);

/// The most the shutdown waits for Redis to free the last slots of concurrent limits.
const SLOT_RELEASE: Duration = Duration::from_secs(1);

// The proxy's close wait and the exit reserve come out of the cleanup budget.
const _: () = assert!(
    abalone_proxy::CLOSE_WAIT
        .as_millis()
        .saturating_add(EXIT_RESERVE.as_millis())
        .saturating_add(SLOT_RELEASE.as_millis())
        < SHUTDOWN_CLEANUP.as_millis()
);

/// The proxy type of a built gateway.
pub type GatewayProxy<B, C, F> = Proxy<AbaloneGate<B, C>, AbaloneEndpoints<B, C, F>>;

fn asset(path: Option<&std::path::Path>, name: &str, limit: u64) -> Result<Option<Bytes>, String> {
    let Some(path) = path else { return Ok(None) };
    // A trusted file (configuration.md §1): not writable by others, at most 1 MiB.
    let data = abalone_core::secret::read_trusted_file(path)
        .map_err(|e| format!("pages.{name} ({}): {e}", path.display()))?;
    if u64::try_from(data.len()).unwrap_or(u64::MAX) > limit {
        return Err(format!("pages.{name} exceeds {limit} bytes"));
    }
    Ok(Some(Bytes::from(data)))
}

/// A built gateway, ready to serve.
pub struct Gateway<B: Backend, C: HttpClient, F: Fetch> {
    pub proxy: GatewayProxy<B, C, F>,
    pub shared: Arc<Shared<B, C>>,
    pub keys: Arc<KeySet>,
    pub draining: Arc<AtomicBool>,
    /// The internal TLS listener's TLS server, with `listeners.internal_tls`.
    pub internal_tls: Option<InternalTls>,
    /// Concurrent request limits counted with the other replicas (ADR 0016).
    pub shared_slots: Option<Arc<RedisSlots>>,
}

impl<B: Backend, C: HttpClient, F: Fetch> std::fmt::Debug for Gateway<B, C, F> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Gateway").finish_non_exhaustive()
    }
}

/// Builds every component. `client` reaches the identity providers, `fetcher` the picture
/// hosts; production passes [`crate::outbound`] clients, tests in-process fakes.
pub fn build<B: Backend, C: HttpClient + Clone, F: Fetch>(
    validated: ValidatedConfig,
    secrets: Secrets,
    backend: B,
    client: C,
    fetcher: F,
    telemetry: Arc<Telemetry>,
) -> Result<Gateway<B, C, F>, String> {
    let core = Arc::new(Core::new(validated));
    let c = core.config().config();
    let auth_origin = c.auth.origin.trim_end_matches('/').to_owned();
    let sessions = load::sessions(c, &secrets, backend)?;
    // abalone_store_integrity_failures_total{type}, on /metrics and over OTLP.
    let integrity = sessions.sealer().shared_integrity_failures();
    telemetry
        .metrics()
        .set_integrity_source(Arc::new(move || integrity.totals()));
    let logout_csrf_key = load::logout_csrf_key(&secrets)?;
    let limits_log = Arc::clone(&telemetry);
    let request_limits = RequestLimits::from_config(c);
    let shared_slots = load::shared_slots(
        c,
        &secrets,
        &request_limits,
        sessions.backend(),
        Box::new(move |failed| log_limits(&limits_log, failed)),
    )?;
    let request_limits = match &shared_slots {
        Some(slots) => {
            let shared: Arc<dyn SharedSlots> = Arc::<RedisSlots>::clone(slots);
            request_limits.shared_through(shared)
        }
        None => request_limits,
    };
    let Secrets { sid_key, .. } = secrets;

    let mut providers = BTreeMap::new();
    for p in &c.providers {
        let secret = read_secret_file(&p.client_secret_file.0).map_err(|e| {
            format!(
                "providers[{}].client_secret_file ({}): {e}",
                p.id,
                p.client_secret_file.0.display()
            )
        })?;
        // The file's trailing newline is not part of the secret.
        let trimmed = secret
            .expose()
            .strip_suffix(b"\n")
            .unwrap_or(secret.expose())
            .to_vec();
        providers.insert(
            p.id.clone(),
            ProviderEntry {
                rp: RelyingParty::new(p.clone(), &auth_origin, client.clone()),
                client_secret: SecretBytes::new(trimmed),
            },
        );
    }
    let stylesheet = asset(c.pages.stylesheet_file.as_deref(), "stylesheet_file", 65536)?;
    let logo = asset(c.pages.logo_file.as_deref(), "logo_file", 262144)?;
    if logo
        .as_ref()
        .is_some_and(|data| !data.starts_with(b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR"))
    {
        return Err("pages.logo_file requires a PNG image".to_owned());
    }
    let origins = Origins::from_config(c);
    let auth_host = origins.auth_host.clone();
    let auth = Arc::new(
        AuthService::new(
            Arc::clone(&sessions),
            providers,
            origins,
            Pages::from_config(&c.pages, stylesheet, logo),
            logout_csrf_key,
            CookieLifetimes {
                signin_hop_ttl: c.auth.signin_hop_ttl.get().as_secs(),
                login_flow_ttl: c.auth.login_flow_ttl.get().as_secs(),
            },
            Arc::from(c.applications.clone()),
        )
        .with_login_limits(LoginLimits::from_config(c)),
    );

    let keys = Arc::new(KeySet::load(&c.keys).map_err(|e| format!("keys: {e}"))?);
    let jwks = Bytes::from(keys.jwks_json().map_err(|e| format!("keys: {e}"))?);
    let issuer = Arc::new(TokenIssuer::new(
        Arc::clone(&keys),
        auth_origin.clone(),
        sid_key,
    ));
    let lookup = LookupService::new(
        &auth_origin,
        &c.applications,
        &keys,
        c.session_store.replicas_hint,
        StoreLookup::new(c, Arc::clone(&sessions), fetcher),
        Instant::now(),
    )
    .map_err(|e| format!("lookup: {e}"))?;
    let internal_tls = InternalTls::from_config(c)?;

    let mut limit_key = [0u8; 32];
    aws_lc_rs::rand::fill(&mut limit_key).map_err(|_| "random generator failed".to_owned())?;
    let shared = Arc::new(Shared {
        core: Arc::clone(&core),
        auth,
        sessions,
        issuer,
        telemetry: Arc::clone(&telemetry),
        auth_host,
        limit_key: hmac::Key::new(hmac::HMAC_SHA256, &limit_key),
        request_limits,
        recorded_sids: Mutex::new(Default::default()),
    });
    let draining = Arc::new(AtomicBool::new(false));
    let endpoints = AbaloneEndpoints {
        shared: Arc::clone(&shared),
        lookup,
        jwks,
        allow_insecure: c.development.allow_insecure,
        draining: Arc::clone(&draining),
        internal_tls: internal_tls.clone(),
    };
    let proxy = Proxy::new(
        core,
        Arc::new(AbaloneGate(Arc::clone(&shared))),
        Arc::new(endpoints),
        Arc::new(TelemetryObserver::new(telemetry)),
    )
    .map_err(|e| format!("upstreams: {e}"))?;
    Ok(Gateway {
        proxy,
        shared,
        keys,
        draining,
        internal_tls,
        shared_slots,
    })
}

/// Concurrent request limits are counted alone, or with the other replicas again. The
/// session store has its own gauge and audit event, which this leaves alone.
fn log_limits(t: &Telemetry, failed: Option<StoreError>) {
    match failed {
        Some(e) => t.log(
            Level::Warn,
            "Redis failed: concurrent request limits are counted per replica",
            &[(
                "reason",
                LogValue::Str(e.audit_reason().unwrap_or("protocol")),
            )],
        ),
        None => t.log(
            Level::Info,
            "concurrent request limits are counted across replicas again",
            &[],
        ),
    }
}

/// `keys.loaded`: every key's `kid`, algorithm and state.
#[must_use]
pub fn key_infos(keys: &KeySet) -> Vec<KeyInfo> {
    keys.status()
        .into_iter()
        .map(|(kid, alg, state)| KeyInfo {
            kid: kid.0,
            alg: alg.jose_name(),
            state: match state {
                abalone_core::config::KeyState::Next => "next",
                abalone_core::config::KeyState::Active => "active",
                abalone_core::config::KeyState::Retired => "retired",
            },
        })
        .collect()
}

/// `config.loaded` and `keys.loaded` (audit-events.md §3).
pub fn announce(t: &Telemetry, core: &Core, config_sha256: &str, keys: &KeySet) {
    let c = core.config().config();
    t.audit(
        abalone_telemetry::Envelope::default(),
        Event::ConfigLoaded {
            config_sha256: config_sha256.to_owned(),
            routes: u32::try_from(c.routes.len()).unwrap_or(u32::MAX),
            applications: u32::try_from(c.applications.len()).unwrap_or(u32::MAX),
            binary_version: env!("CARGO_PKG_VERSION"),
        },
    );
    t.audit(
        abalone_telemetry::Envelope::default(),
        Event::KeysLoaded {
            keys: key_infos(keys),
        },
    );
}

impl<B: Backend, C: HttpClient, F: Fetch> Gateway<B, C, F> {
    /// Serves both listeners until `shutdown` completes, then drains (configuration.md
    /// §2.12): readiness turns 503 `draining`, the public listener stops accepting, sends
    /// `GOAWAY` and lets in-flight requests finish for `shutdown_grace`, then closes what
    /// is left; the internal listener stays up until the public one is done.
    pub async fn serve(
        &self,
        public: TcpListener,
        internal: TcpListener,
        shutdown: impl Future<Output = ()> + Send,
    ) {
        self.serve_with_tls(public, internal, None, shutdown).await;
    }

    /// [`Self::serve`], plus the internal TLS listener on `internal_tls` (configuration.md
    /// §2.2), which stops with the internal listener. A TLS listener without
    /// `listeners.internal_tls` in the configuration is closed, never served in plain.
    pub async fn serve_with_tls(
        &self,
        public: TcpListener,
        internal: TcpListener,
        internal_tls: Option<TcpListener>,
        shutdown: impl Future<Output = ()> + Send,
    ) {
        let t = Arc::clone(&self.shared.telemetry);
        let (public_tx, mut public_rx) = watch::channel(false);
        let (internal_tx, internal_rx) = watch::channel(false);
        let public_proxy = self.proxy.clone();
        let internal_proxy = self.proxy.clone();
        let public_task = tokio::spawn(async move {
            public_proxy
                .serve_public(public, async move {
                    let _ = public_rx.wait_for(|v| *v).await;
                })
                .await;
        });
        let mut rx = internal_rx.clone();
        let internal_task = tokio::spawn(async move {
            internal_proxy
                .serve_internal(internal, async move {
                    let _ = rx.wait_for(|v| *v).await;
                })
                .await;
        });
        let tls_task = match (internal_tls, self.internal_tls.clone()) {
            (Some(listener), Some(tls)) => {
                let proxy = self.proxy.clone();
                let mut rx = internal_rx;
                Some(tokio::spawn(async move {
                    proxy
                        .serve_internal_with(
                            listener,
                            move |stream| {
                                let tls = tls.clone();
                                async move { tls.accept(stream).await }
                            },
                            async move {
                                let _ = rx.wait_for(|v| *v).await;
                            },
                        )
                        .await;
                }))
            }
            _ => None,
        };
        shutdown.await;
        // One deadline from the signal (configuration.md §2.12): drain for up to
        // `shutdown_grace`, then close what is left, stop the internal listeners and flush
        // telemetry within `SHUTDOWN_CLEANUP`.
        let grace = self
            .shared
            .core
            .config()
            .config()
            .limits
            .shutdown_grace
            .get();
        let now = Instant::now();
        let flush_by = now
            .checked_add(
                grace
                    .saturating_add(SHUTDOWN_CLEANUP)
                    .saturating_sub(EXIT_RESERVE),
            )
            .unwrap_or(now);
        t.log(Level::Info, "shutting down", &[]);
        self.draining.store(true, Ordering::Relaxed);
        // The public listener drains for `shutdown_grace`, then closes the connections
        // left on every listener (they share the shutdown phase) within `CLOSE_WAIT`.
        public_tx.send_replace(true);
        let _ = public_task.await;
        if let Some(slots) = &self.shared_slots {
            // Every request has ended: free its slot now rather than when it expires.
            let _ = tokio::time::timeout(SLOT_RELEASE, slots.close()).await;
        }
        internal_tx.send_replace(true);
        let _ = internal_task.await;
        if let Some(task) = tls_task {
            let _ = task.await;
        }
        t.log(
            Level::Info,
            "stopped",
            &[("graceful", LogValue::Bool(true))],
        );
        // Whatever the drain left of the budget, and never more than the budget itself.
        let flush = flush_by
            .saturating_duration_since(Instant::now())
            .min(SHUTDOWN_CLEANUP.saturating_sub(EXIT_RESERVE));
        t.shutdown(flush).await;
    }
}
