//! Listeners, connections and shutdown.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use abalone_core::config::ExternalScheme;
use abalone_core::policy::Core;
use http::{Request, Response, Version};
use hyper::body::Incoming;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;

use crate::body;
use crate::client_ip::TrustPolicy;
use crate::conn::{ClosedBy, ConnState, WatchedIo};
use crate::handler::{self, read_endpoint_body};
use crate::hygiene::{self, NameRule};
use crate::observe::{InternalPeer, Observer, RequestId};
use crate::report::ClientBody;
use crate::settings::{self, Limits, RouteRt};
use crate::upstream::{UpstreamBuildError, UpstreamRt};
use crate::watchdog::StreamExec;
use crate::{Endpoints, Gate, ProxyError, plain_response};

/// After `shutdown_grace`, how long upgraded connections get to close themselves. Part
/// of the binary's shutdown cleanup budget (configuration.md §2.12 `shutdown_grace`).
pub const CLOSE_WAIT: Duration = Duration::from_secs(1);

/// Connections the two internal listeners (plain and TLS) hold at once, together
/// (configuration.md §2.12, endpoints.md §6). A budget of their own: public load cannot
/// starve health probes and lookups, nor the internal listeners the public one.
pub const INTERNAL_MAX_CONNECTIONS: usize = 1024;

/// Shutdown phase, shared with long-lived streams.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Phase {
    Running,
    /// Not accepting; `GOAWAY` sent; in-flight requests finishing.
    Draining,
    /// Grace period over: upgraded connections and streams close.
    Closing,
}

/// Error building the proxy from a validated configuration.
#[derive(Debug, thiserror::Error)]
pub enum BuildError {
    #[error(transparent)]
    Upstream(#[from] UpstreamBuildError),
}

pub(crate) struct Inner<G, E> {
    pub core: Arc<Core>,
    pub gate: Arc<G>,
    pub endpoints: Arc<E>,
    pub observer: Arc<dyn Observer>,
    pub limits: Limits,
    pub trust: TrustPolicy,
    pub routes: Vec<Option<RouteRt>>,
    pub upstreams: Vec<UpstreamRt>,
    /// [`hygiene::request_rules`]: the built-in lists and the configured `proto_header`.
    pub builtin_rules: Vec<NameRule>,
    pub auth_host: Option<String>,
    pub external_port: u16,
    pub external_scheme: &'static str,
    pub phase: watch::Sender<Phase>,
    /// The public listener's connections (`limits.max_connections`).
    pub public_permits: Arc<Semaphore>,
    /// The internal listeners' connections, plain and TLS together
    /// ([`INTERNAL_MAX_CONNECTIONS`]).
    pub internal_permits: Arc<Semaphore>,
    pub public_frame_budget: Arc<crate::frame_limit::FrameBudget>,
    pub internal_frame_budget: Arc<crate::frame_limit::FrameBudget>,
}

/// The transport: one per process, serving the public and internal listeners.
pub struct Proxy<G, E> {
    inner: Arc<Inner<G, E>>,
}

impl<G, E> Clone for Proxy<G, E> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<G, E> std::fmt::Debug for Proxy<G, E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Proxy")
            .field("routes", &self.inner.routes.len())
            .field("upstreams", &self.inner.upstreams)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy)]
enum Listener {
    Public,
    Internal,
}

impl<G: Gate, E: Endpoints> Proxy<G, E> {
    /// Builds the transport: upstream clients (reading their CA and client certificate
    /// files), per-route limits, the trust policy.
    pub fn new(
        core: Arc<Core>,
        gate: Arc<G>,
        endpoints: Arc<E>,
        observer: Arc<dyn Observer>,
    ) -> Result<Self, BuildError> {
        let c = core.config().config();
        let upstreams = c
            .upstreams
            .iter()
            .map(UpstreamRt::build)
            .collect::<Result<Vec<_>, _>>()?;
        let ids: Vec<_> = c.upstreams.iter().map(|u| u.id.clone()).collect();
        let limits = Limits::from_config(c);
        let trust = settings::trust_policy(c);
        let builtin_rules = hygiene::request_rules(&trust.proto_header);
        let inner = Inner {
            public_frame_budget: crate::frame_limit::FrameBudget::new(),
            internal_frame_budget: crate::frame_limit::FrameBudget::new(),
            public_permits: Arc::new(Semaphore::new(limits.max_connections)),
            internal_permits: Arc::new(Semaphore::new(INTERNAL_MAX_CONNECTIONS)),
            limits,
            trust,
            routes: RouteRt::from_config(c, &ids),
            upstreams,
            builtin_rules,
            auth_host: settings::auth_origin_host(c),
            external_port: c.listeners.external_port,
            external_scheme: match c.listeners.external_scheme {
                ExternalScheme::Https => "https",
                ExternalScheme::Http => "http",
            },
            phase: watch::Sender::new(Phase::Running),
            core,
            gate,
            endpoints,
            observer,
        };
        Ok(Self {
            inner: Arc::new(inner),
        })
    }

    /// The policy core this transport routes with.
    #[must_use]
    pub fn core(&self) -> &Arc<Core> {
        &self.inner.core
    }

    /// Serves the public listener until `shutdown` completes, then drains: stops
    /// accepting, sends HTTP/2 `GOAWAY` and lets in-flight requests finish for up to
    /// `limits.shutdown_grace`, then closes upgraded connections, streams and whatever is
    /// left (configuration.md §2.12).
    pub async fn serve_public(
        &self,
        listener: TcpListener,
        shutdown: impl Future<Output = ()> + Send,
    ) {
        self.run(
            listener,
            shutdown,
            Listener::Public,
            |inner, stream, peer| {
                serve_connection(inner, stream, peer, Listener::Public, None::<()>)
            },
        )
        .await;
    }

    /// Serves the internal listener (endpoints.md §6) until `shutdown` completes.
    pub async fn serve_internal(
        &self,
        listener: TcpListener,
        shutdown: impl Future<Output = ()> + Send,
    ) {
        self.run(
            listener,
            shutdown,
            Listener::Internal,
            |inner, stream, peer| {
                serve_connection(inner, stream, peer, Listener::Internal, None::<()>)
            },
        )
        .await;
    }

    /// Serves the internal endpoints behind a handshake the caller owns: the binary's
    /// internal TLS listener (configuration.md §2.2). `handshake` receives each accepted
    /// connection and returns the stream to serve and a value inserted into the
    /// extensions of every request on it (the client certificate), or `None` to drop the
    /// connection. A handshake that has not finished within `limits.header_read_timeout`
    /// drops the connection. Shutdown as for [`Self::serve_internal`].
    pub async fn serve_internal_with<H, F, S, X>(
        &self,
        listener: TcpListener,
        handshake: H,
        shutdown: impl Future<Output = ()> + Send,
    ) where
        H: Fn(TcpStream) -> F + Send + Sync + 'static,
        F: Future<Output = Option<(S, X)>> + Send + 'static,
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        X: Clone + Send + Sync + 'static,
    {
        let limit = self.inner.limits.header_read_timeout;
        self.run(
            listener,
            shutdown,
            Listener::Internal,
            |inner, stream, peer| {
                let done = handshake(stream);
                async move {
                    if let Ok(Some((io, ext))) = tokio::time::timeout(limit, done).await {
                        serve_connection(inner, io, peer, Listener::Internal, Some(ext)).await;
                    }
                }
            },
        )
        .await;
    }

    /// The accept loop. `connect` turns each accepted connection into the task serving
    /// it, which holds one permit until it ends: of `max_connections` on the public
    /// listener, of the budget both internal listeners share on an internal one.
    async fn run<C, F>(
        &self,
        listener: TcpListener,
        shutdown: impl Future<Output = ()> + Send,
        kind: Listener,
        connect: C,
    ) where
        C: Fn(Arc<Inner<G, E>>, TcpStream, SocketAddr) -> F,
        F: Future<Output = ()> + Send + 'static,
    {
        let limits = &self.inner.limits;
        // Beyond the budget, new connections wait in the kernel's accept queue.
        let permits = match kind {
            Listener::Public => Arc::clone(&self.inner.public_permits),
            Listener::Internal => Arc::clone(&self.inner.internal_permits),
        };
        let mut tasks = JoinSet::new();
        let mut shutdown = std::pin::pin!(shutdown);
        loop {
            let permit = tokio::select! {
                p = Arc::clone(&permits).acquire_owned() => p,
                () = &mut shutdown => break,
            };
            let Ok(permit) = permit else { break };
            let accepted = tokio::select! {
                a = listener.accept() => a,
                () = &mut shutdown => break,
            };
            let (stream, peer) = match accepted {
                Ok(a) => a,
                Err(_) => {
                    // EMFILE and friends: back off instead of spinning.
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                }
            };
            let _ = stream.set_nodelay(true);
            while tasks.try_join_next().is_some() {}
            let served = connect(Arc::clone(&self.inner), stream, peer);
            tasks.spawn(async move {
                served.await;
                drop(permit);
            });
        }
        // Stop accepting: new connections are refused rather than left in the backlog.
        drop(listener);
        if matches!(kind, Listener::Internal) {
            tasks.abort_all();
            while tasks.join_next().await.is_some() {}
            return;
        }
        self.inner.phase.send_replace(Phase::Draining);
        let _ = tokio::time::timeout(limits.shutdown_grace, async {
            while tasks.join_next().await.is_some() {}
        })
        .await;
        self.inner.phase.send_replace(Phase::Closing);
        // Connections return at once on `Closing`; tunnels and streams close themselves
        // (and report why) as soon as they see it. Whatever is still there is aborted.
        let _ = tokio::time::timeout(CLOSE_WAIT, async {
            while tasks.join_next().await.is_some() {}
        })
        .await;
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }
}

/// How long a client has to acknowledge an HTTP/2 keep-alive `PING` (hyper's default),
/// or `idle_timeout` if shorter.
const KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(20);

/// Each HTTP/2 stream runs in a task of its own with the watch of its response's bound
/// ([`StreamExec`], watchdog.rs).
fn builder(limits: &Limits) -> auto::Builder<StreamExec> {
    let mut b = auto::Builder::new(StreamExec);
    b.http1()
        .timer(TokioTimer::new())
        // hyper's own head timeout also runs on idle keep-alive connections; Abalone's
        // watchdog (conn.rs) applies `header_read_timeout` to the head only.
        .header_read_timeout(None)
        .max_headers(limits.max_headers)
        // Bounds the request head: over it, hyper answers 431 and closes.
        .max_buf_size(limits.max_header_bytes)
        .keep_alive(true)
        .half_close(false);
    // HTTP/2 limits (configuration.md §2.12, threat-model T7). Not called, and never to be:
    // `enable_connect_protocol`, so `SETTINGS_ENABLE_CONNECT_PROTOCOL` is never advertised
    // and RFC 8441 extended `CONNECT` is refused by h2 (routing.md §1.1).
    b.http2()
        .timer(TokioTimer::new())
        .max_concurrent_streams(limits.max_h2_streams)
        // Also bounds a header block's `CONTINUATION` frames (h2 allows
        // max(5, 1.25 × list size ÷ frame size) of them).
        .max_header_list_size(u32::try_from(limits.max_header_bytes).unwrap_or(u32::MAX))
        // Rapid reset (CVE-2023-44487) and locally reset streams: h2's defaults, explicit.
        .max_pending_accept_reset_streams(Some(20))
        .max_local_error_reset_streams(Some(1024))
        // A client that sent no request head, body data or `PING` acknowledgement for
        // `idle_timeout` gets a `PING`; no acknowledgement in time closes the connection,
        // so a vanished client does not keep long-lived streams open.
        .keep_alive_interval(limits.idle_timeout)
        .keep_alive_timeout(KEEP_ALIVE_TIMEOUT.min(limits.idle_timeout));
    b
}

/// Boxed so the future's `Send` bound is checked once, concretely.
type ServiceFuture =
    std::pin::Pin<Box<dyn Future<Output = Result<Response<ClientBody>, handler::Reset>> + Send>>;

/// Serves one accepted connection. `ext`, when present, is inserted into the extensions of
/// every request on it (the internal TLS listener's client certificate).
async fn serve_connection<G, E, S, X>(
    inner: Arc<Inner<G, E>>,
    stream: S,
    peer: SocketAddr,
    kind: Listener,
    ext: Option<X>,
) where
    G: Gate,
    E: Endpoints,
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    X: Clone + Send + Sync + 'static,
{
    // At most one held report per stream the connection may carry at once.
    let state = ConnState::new(usize::try_from(inner.limits.max_h2_streams).unwrap_or(usize::MAX));
    // However this task ends, the reports still held run last, with the cause recorded
    // below (CX-F2-03).
    let _reports = state.reports_guard();
    // However this task ends, a tunnel registered for an upgrade that hyper never handed
    // over is dropped after the connection, with the cause recorded below.
    let _tunnel = state.tunnel_guard();
    let io = TokioIo::new(WatchedIo::new(
        stream,
        Arc::clone(&state),
        Arc::clone(match kind {
            Listener::Public => &inner.public_frame_budget,
            Listener::Internal => &inner.internal_frame_budget,
        }),
    ));
    let svc_inner = Arc::clone(&inner);
    let svc_state = Arc::clone(&state);
    let svc = hyper::service::service_fn(move |req: Request<Incoming>| {
        let inner = Arc::clone(&svc_inner);
        let state = Arc::clone(&svc_state);
        let ext = ext.clone();
        let fut: ServiceFuture = Box::pin(async move {
            match kind {
                Listener::Public => handler::handle(inner, req, peer, state).await,
                Listener::Internal => internal(inner, req, peer, state, ext).await,
            }
        });
        fut
    });
    let builder = builder(&inner.limits);
    let conn = builder.serve_connection_with_upgrades(io, svc);
    let mut conn = std::pin::pin!(conn);
    let mut phase = inner.phase.subscribe();
    let (head, idle) = (inner.limits.header_read_timeout, inner.limits.idle_timeout);
    let mut draining = false;
    // When the next held report is due; reset by `poll_release`.
    let mut release = std::pin::pin!(tokio::time::sleep(Duration::ZERO));
    loop {
        tokio::select! {
            // Fenced: a keep-alive timeout is recorded before the requests it ends report.
            _ = state.fenced(conn.as_mut()) => {
                // An accepted upgrade: the tunnel runs here, holding the connection's
                // `max_connections` permit and tracked by the listener (RT-05).
                if let Some(tunnel) = state.take_tunnel() {
                    tunnel.await;
                }
                return;
            }
            _ = state.expired(head, idle) => {
                state.set_closed_by(ClosedBy::Timeout);
                return;
            }
            // The bound of the HTTP/1.1 response being sent fired, also if hyper is not
            // polling its body (the client does not read): closing the connection is the
            // only way to end it (watchdog.rs, CX-F2-01, CX-FN-02). Its summary reports
            // why.
            _ = state.watch().fired() => {
                return;
            }
            // Never ready: runs the held reports of aborted requests when due (CX-F2-03).
            () = std::future::poll_fn(|cx| {
                state.poll_release(cx, release.as_mut());
                std::task::Poll::Pending
            }) => {}
            changed = phase.changed() => {
                if changed.is_err() {
                    return;
                }
                let now = *phase.borrow_and_update();
                match now {
                    Phase::Draining if !draining => {
                        draining = true;
                        conn.as_mut().graceful_shutdown();
                    }
                    Phase::Closing => {
                        state.set_closed_by(ClosedBy::Shutdown);
                        return;
                    }
                    _ => {}
                }
            }
        }
    }
}

/// The internal listener: health, readiness, metrics, lookup API (endpoints.md §6),
/// served by [`Endpoints::internal`] after framing checks.
async fn internal<G: Gate, E: Endpoints, X: Clone + Send + Sync + 'static>(
    inner: Arc<Inner<G, E>>,
    mut req: Request<Incoming>,
    peer: SocketAddr,
    state: Arc<ConnState>,
    ext: Option<X>,
) -> Result<Response<ClientBody>, handler::Reset> {
    let active = state.request_started();
    if let Some(x) = ext {
        req.extensions_mut().insert(x);
    }
    // For the endpoints' audit events (lookup API). Without a request ID (the generator
    // failed) the events carry none; health checks must not fail for it.
    if let Some(id) = RequestId::generate() {
        req.extensions_mut().insert(id);
    }
    req.extensions_mut()
        .insert(InternalPeer(crate::client_ip::normalise(peer.ip())));
    let version = req.version();
    let resp = if version != Version::HTTP_11 && version != Version::HTTP_2 {
        plain_response(ProxyError::VersionNotSupported).map(body::full)
    } else if req.headers().len() > inner.limits.max_headers {
        plain_response(ProxyError::HeadersTooLarge).map(body::full)
    } else {
        let (parts, body) = req.into_parts();
        match read_endpoint_body(body).await {
            Ok(b) => inner.endpoints.internal(parts, b).await.map(body::full),
            Err(e) => plain_response(e).map(body::full),
        }
    };
    Ok(resp.map(|b| ClientBody::new(b, None, false, None, Some(active))))
}

#[cfg(test)]
mod tests;
