//! Transport prototype for Abalone (ADR 0002): a hyper-based reverse proxy with a
//! policy hook. Not production code: no route table, no X-Forwarded-* handling.

use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::header::{self, HeaderName, HeaderValue};
use http::uri::Authority;
use http::{HeaderMap, Request, Response, StatusCode, Uri, Version};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub type ProxyBody = UnsyncBoxBody<Bytes, BoxError>;

#[derive(Clone, Debug)]
pub struct Config {
    pub upstream: Authority,
    pub header_read_timeout: Duration,
    pub connect_timeout: Duration,
    pub response_timeout: Duration,
    pub upgrade_idle_timeout: Duration,
    /// hyper's HTTP/1 read buffer; also bounds the request head. hyper panics below 8192.
    pub max_header_bytes: usize,
    pub identity_headers: Vec<HeaderName>,
}

pub enum Decision {
    Allow {
        add_headers: HeaderMap,
        revocation: Option<watch::Receiver<bool>>,
    },
    Deny(Response<ProxyBody>),
}

/// The policy hook. It sees the request after hop-by-hop and identity headers are
/// removed, and before anything is forwarded.
pub trait Policy: Send + Sync + 'static {
    fn decide(&self, parts: &http::request::Parts) -> Decision;
}

pub struct Proxy<P> {
    cfg: Config,
    policy: P,
    client: Client<HttpConnector, Incoming>,
}

const KEEP_ALIVE: HeaderName = HeaderName::from_static("keep-alive");
const PROXY_CONNECTION: HeaderName = HeaderName::from_static("proxy-connection");

impl<P: Policy> Proxy<P> {
    pub fn new(cfg: Config, policy: P) -> Arc<Self> {
        let mut connector = HttpConnector::new();
        connector.set_connect_timeout(Some(cfg.connect_timeout));
        connector.set_nodelay(true);
        connector.enforce_http(true);
        let client = Client::builder(TokioExecutor::new())
            .pool_idle_timeout(Duration::from_secs(30))
            .pool_timer(TokioTimer::new())
            .build(connector);
        Arc::new(Self {
            cfg,
            policy,
            client,
        })
    }

    pub async fn handle(&self, mut req: Request<Incoming>) -> Response<ProxyBody> {
        let host = match request_host(&req) {
            Some(h) => h,
            None => return status(StatusCode::BAD_REQUEST),
        };
        let version = req.version();
        let is_upgrade = version == Version::HTTP_11
            && connection_tokens(req.headers()).contains(&header::UPGRADE)
            && req.headers().contains_key(header::UPGRADE);

        // Must be taken before into_parts: the OnUpgrade lives in the extensions.
        let client_upgrade = is_upgrade.then(|| hyper::upgrade::on(&mut req));
        let (mut parts, body) = req.into_parts();

        strip_hop_by_hop(&mut parts.headers, is_upgrade);
        for name in &self.cfg.identity_headers {
            parts.headers.remove(name);
        }
        if version == Version::HTTP_2 {
            join_cookies(&mut parts.headers);
        }

        let (add_headers, revocation) = match self.policy.decide(&parts) {
            Decision::Deny(resp) => return resp,
            Decision::Allow {
                add_headers,
                revocation,
            } => (add_headers, revocation),
        };
        for name in add_headers.keys() {
            parts.headers.remove(name);
        }
        for (name, value) in add_headers.iter() {
            parts.headers.append(name.clone(), value.clone());
        }

        let path = parts
            .uri
            .path_and_query()
            .map(|p| p.as_str())
            .unwrap_or("/");
        parts.uri = match Uri::builder()
            .scheme("http")
            .authority(self.cfg.upstream.clone())
            .path_and_query(path)
            .build()
        {
            Ok(u) => u,
            Err(_) => return status(StatusCode::BAD_REQUEST),
        };
        parts.version = Version::HTTP_11;
        parts.headers.insert(header::HOST, host);

        let sent = self.client.request(Request::from_parts(parts, body));
        let resp = match tokio::time::timeout(self.cfg.response_timeout, sent).await {
            Err(_) => return status(StatusCode::GATEWAY_TIMEOUT),
            Ok(Err(_)) => return status(StatusCode::BAD_GATEWAY),
            Ok(Ok(resp)) => resp,
        };

        if let Some(client_upgrade) = client_upgrade
            && resp.status() == StatusCode::SWITCHING_PROTOCOLS {
                let mut resp = resp;
                let upstream_upgrade = hyper::upgrade::on(&mut resp);
                let (mut rparts, _) = resp.into_parts();
                strip_hop_by_hop(&mut rparts.headers, true);
                let idle = self.cfg.upgrade_idle_timeout;
                tokio::spawn(async move {
                    if let (Ok(c), Ok(u)) = (client_upgrade.await, upstream_upgrade.await) {
                        tunnel(TokioIo::new(c), TokioIo::new(u), idle, revocation).await;
                    }
                });
                return Response::from_parts(rparts, empty());
            }

        let (mut rparts, rbody) = resp.into_parts();
        strip_hop_by_hop(&mut rparts.headers, false);
        let rbody: ProxyBody = rbody.map_err(|e| Box::new(e) as BoxError).boxed_unsync();
        let rbody = match revocation {
            Some(rx) => Revocable {
                inner: rbody,
                revoked: Box::pin(revoked(rx)),
            }
            .boxed_unsync(),
            None => rbody,
        };
        Response::from_parts(rparts, rbody)
    }
}

pub async fn serve<P: Policy>(listener: TcpListener, proxy: Arc<Proxy<P>>) {
    loop {
        let Ok((stream, _peer)) = listener.accept().await else {
            continue;
        };
        let proxy = proxy.clone();
        tokio::spawn(async move {
            let mut builder = auto::Builder::new(TokioExecutor::new());
            builder
                .http1()
                .timer(TokioTimer::new())
                .header_read_timeout(proxy.cfg.header_read_timeout)
                .max_buf_size(proxy.cfg.max_header_bytes.max(8192));
            builder
                .http2()
                .timer(TokioTimer::new())
                .max_header_list_size(proxy.cfg.max_header_bytes as u32);
            let svc = hyper::service::service_fn(move |req| {
                let proxy = proxy.clone();
                async move { Ok::<_, Infallible>(proxy.handle(req).await) }
            });
            let _ = builder
                .serve_connection_with_upgrades(TokioIo::new(stream), svc)
                .await;
        });
    }
}

/// Host for the upstream request. HTTP/2 uses :authority; HTTP/1.1 uses Host. Two Host
/// headers, or a Host that disagrees with the request-target authority, is refused.
fn request_host<B>(req: &Request<B>) -> Option<HeaderValue> {
    let mut hosts = req.headers().get_all(header::HOST).iter();
    let host = hosts.next();
    if hosts.next().is_some() {
        return None;
    }
    let host = host.and_then(|h| h.to_str().ok());
    let authority = req.uri().authority().map(|a| a.as_str());
    let chosen = match (host, authority) {
        (Some(h), Some(a)) if !h.eq_ignore_ascii_case(a) => return None,
        (_, Some(a)) => a,
        (Some(h), None) => h,
        (None, None) => return None,
    };
    let parsed: Authority = chosen.parse().ok()?;
    if parsed.as_str().contains('@') {
        return None;
    }
    HeaderValue::from_str(parsed.as_str()).ok()
}

fn connection_tokens(headers: &HeaderMap) -> Vec<HeaderName> {
    headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|t| HeaderName::from_bytes(t.trim().as_bytes()).ok())
        .collect()
}

/// Removes RFC 9110 §7.6.1 connection-specific headers and every header the
/// Connection header nominates. Keeps Upgrade/Connection only for an upgrade.
pub fn strip_hop_by_hop(headers: &mut HeaderMap, keep_upgrade: bool) {
    let upgrade = keep_upgrade
        .then(|| headers.get(header::UPGRADE).cloned())
        .flatten();
    for name in connection_tokens(headers) {
        headers.remove(name);
    }
    for name in [
        header::CONNECTION,
        KEEP_ALIVE,
        PROXY_CONNECTION,
        header::PROXY_AUTHENTICATE,
        header::PROXY_AUTHORIZATION,
        header::TE,
        header::TRAILER,
        header::TRANSFER_ENCODING,
        header::UPGRADE,
    ] {
        headers.remove(name);
    }
    if let Some(upgrade) = upgrade {
        headers.insert(header::UPGRADE, upgrade);
        headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
    }
}

/// HTTP/2 lets a client split Cookie into several fields; HTTP/1.1 needs one
/// (RFC 9113 §8.2.3).
fn join_cookies(headers: &mut HeaderMap) {
    let parts: Vec<String> = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok().map(str::to_owned))
        .collect();
    if parts.len() > 1
        && let Ok(v) = HeaderValue::from_str(&parts.join("; ")) {
            headers.insert(header::COOKIE, v);
        }
}

async fn revoked(mut rx: watch::Receiver<bool>) {
    loop {
        if *rx.borrow_and_update() {
            return;
        }
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// Response body that fails as soon as the session is revoked; hyper then aborts
/// the stream (HTTP/1.1: closes the connection; HTTP/2: RST_STREAM).
struct Revocable {
    inner: ProxyBody,
    revoked: Pin<Box<dyn Future<Output = ()> + Send>>,
}

impl Body for Revocable {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        if self.revoked.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Some(Err("session revoked".into())));
        }
        Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// Bidirectional copy for an upgraded connection, ended by idle timeout, revocation,
/// an error on either side, or both sides closing.
async fn tunnel<A, B>(a: A, b: B, idle: Duration, revocation: Option<watch::Receiver<bool>>)
where
    A: AsyncRead + AsyncWrite + Unpin + Send,
    B: AsyncRead + AsyncWrite + Unpin + Send,
{
    let start = Instant::now();
    let last = Arc::new(AtomicU64::new(0));
    let (ar, aw) = tokio::io::split(a);
    let (br, bw) = tokio::io::split(b);
    let copy = async {
        let _ = tokio::try_join!(
            pump(ar, bw, last.clone(), start),
            pump(br, aw, last.clone(), start)
        );
    };
    let watchdog = async {
        loop {
            tokio::time::sleep(idle / 4).await;
            let since = start.elapsed() - Duration::from_millis(last.load(Ordering::Relaxed));
            if since >= idle {
                return;
            }
        }
    };
    let revoked_fut = async {
        match revocation {
            Some(rx) => revoked(rx).await,
            None => std::future::pending().await,
        }
    };
    tokio::select! {
        _ = copy => {}
        _ = watchdog => {}
        _ = revoked_fut => {}
    }
}

async fn pump<R, W>(mut r: R, mut w: W, last: Arc<AtomicU64>, start: Instant) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let n = r.read(&mut buf).await?;
        if n == 0 {
            w.shutdown().await?;
            return Ok(());
        }
        w.write_all(&buf[..n]).await?;
        last.store(start.elapsed().as_millis() as u64, Ordering::Relaxed);
    }
}

pub fn status(code: StatusCode) -> Response<ProxyBody> {
    let mut resp = Response::new(empty());
    *resp.status_mut() = code;
    resp
}

pub fn empty() -> ProxyBody {
    Empty::<Bytes>::new()
        .map_err(|e: Infallible| -> BoxError { match e {} })
        .boxed_unsync()
}

pub fn full(b: impl Into<Bytes>) -> ProxyBody {
    Full::new(b.into())
        .map_err(|e: Infallible| -> BoxError { match e {} })
        .boxed_unsync()
}
