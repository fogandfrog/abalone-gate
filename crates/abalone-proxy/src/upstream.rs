//! Upstream clients (configuration.md §2.10): a pooled hyper-util client per upstream,
//! plain HTTP or rustls (aws-lc-rs, TLS 1.3 only, X25519MLKEM768 preferred), and dedicated
//! HTTP/1.1 connections for WebSocket upgrades (routing.md §6.4).
//!
//! Every connector dials the configured upstream address whatever the request URI says:
//! the URI's authority is only what the upstream sees as `:authority`/`Host` (the
//! canonical host under `preserve_host`), never where Abalone connects. For an upstream
//! with `allow_plaintext`, it dials private addresses only (rule 8, ADR 0002): the check
//! sits in the resolver, so the addresses checked are the ones connected to.
//!
//! The pooled clients spawn their tasks through [`UpstreamExec`], which drops the task
//! sending a request body to an HTTP/2 upstream when the request's response bound ends
//! the request (Codex review CX-F3-01).

use std::cell::Cell;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use abalone_core::addr::is_private_network;
use abalone_core::config::Upstream;
use abalone_core::secret::{SecretFileError, read_secret_file};
use abalone_core::units::Id;
use bytes::Bytes;
use http::Uri;
use http::uri::{Authority, Scheme};
use http_body_util::combinators::UnsyncBoxBody;
use hyper::body::Incoming;
use hyper_rustls::{FixedServerNameResolver, HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::connect::dns::{GaiResolver, Name};
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio::net::TcpStream;
use tower::Service;

use crate::body::RequestProgress;

pub(crate) type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub(crate) type ProxyBody = UnsyncBoxBody<Bytes, BoxError>;

/// A task an upstream client spawns (hyper-util's `BoxSendFuture`).
type Spawned = Pin<Box<dyn Future<Output = ()> + Send>>;

thread_local! {
    /// Whether a task spawned through [`UpstreamExec`] is being polled on this thread.
    static POLLING: Cell<bool> = const { Cell::new(false) };
    /// The request whose body that poll polled last ([`upload_polled`]), taken by the next
    /// task spawned in the same poll.
    static POLLED: Cell<Option<Arc<RequestProgress>>> = const { Cell::new(None) };
}

/// A request body ([`crate::body::RequestBody`]) is being polled. hyper's HTTP/2 client
/// polls a request body once in its connection task and, if the body is not done,
/// spawns the task that sends the rest of it ([`UpstreamExec`]) in that same poll: that
/// task is the one sending this request's body.
pub(crate) fn upload_polled(progress: &Arc<RequestProgress>) {
    if POLLING.try_with(Cell::get).unwrap_or(false) {
        let previous = POLLED
            .try_with(|p| p.replace(Some(Arc::clone(progress))))
            .ok()
            .flatten();
        drop(previous);
    }
}

/// Marks a poll of a task spawned through [`UpstreamExec`] while it lives; a request body
/// polled in it and not taken by a task spawned in it is forgotten when it ends.
struct Polling {
    was: bool,
}

impl Polling {
    fn enter() -> Self {
        let was = POLLING.try_with(|p| p.replace(true)).unwrap_or(false);
        let stale = POLLED.try_with(Cell::take).ok().flatten();
        drop(stale);
        Self { was }
    }
}

impl Drop for Polling {
    fn drop(&mut self) {
        let _ = POLLING.try_with(|p| p.set(self.was));
        let left = POLLED.try_with(Cell::take).ok().flatten();
        drop(left);
    }
}

/// The executor of the pooled upstream clients: a Tokio task per future, as with
/// hyper-util's `TokioExecutor`, except for the task that sends a request body to an
/// HTTP/2 upstream, which is dropped when the request's response bound ends the request
/// (Codex review CX-F3-01).
///
/// hyper's HTTP/2 client sends a request body from a task of its own, which waits for
/// upload capacity with a chunk of the body in hand before it polls the body again. An
/// upstream that answers early and withholds that capacity would keep the task, the chunk,
/// the client's request body and both streams after the response's bound ended the
/// response. That task is recognised as it is spawned ([`upload_polled`]) and dropped when
/// [`RequestProgress::end_response`] wakes it: the chunk and the client's body go with it,
/// and h2 resets the upstream stream (`RST_STREAM` `CANCEL`) once the response's half is
/// gone too. When the body was done in that first poll, the task spawned next is the
/// request's task waiting for its response head: dropping it ends only what the bound
/// already ended.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct UpstreamExec;

impl hyper::rt::Executor<Spawned> for UpstreamExec {
    fn execute(&self, fut: Spawned) {
        let upload = POLLED.try_with(Cell::take).ok().flatten();
        tokio::spawn(UpstreamTask {
            fut: Some(fut),
            upload,
        });
    }
}

/// A task spawned through [`UpstreamExec`].
struct UpstreamTask {
    fut: Option<Spawned>,
    /// The request whose body this task sends, if it sends one.
    upload: Option<Arc<RequestProgress>>,
}

impl Future for UpstreamTask {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if let Some(progress) = &self.upload
            && progress.poll_ended(cx).is_ready()
        {
            // The response's bound ended the request: hyper's task goes, with the
            // upstream stream and the client's request body.
            self.fut = None;
            self.upload = None;
            return Poll::Ready(());
        }
        let Some(fut) = self.fut.as_mut() else {
            return Poll::Ready(());
        };
        let polled = {
            let _polling = Polling::enter();
            fut.as_mut().poll(cx)
        };
        if polled.is_ready() {
            self.fut = None;
            self.upload = None;
        }
        polled
    }
}

/// Error building an upstream client (unreadable CA or client certificate files).
#[derive(Debug, thiserror::Error)]
pub enum UpstreamBuildError {
    #[error("upstream {id}: invalid url")]
    Url { id: Id },
    #[error("upstream {id}: cannot read {what}")]
    File { id: Id, what: &'static str },
    /// A secret file refused by the checks of configuration.md §1 (the reason never
    /// carries content).
    #[error("upstream {id}: {what}: {reason}")]
    Secret {
        id: Id,
        what: &'static str,
        reason: SecretFileError,
    },
    #[error("upstream {id}: TLS configuration refused")]
    Tls { id: Id },
}

/// A connection to an upstream with `allow_plaintext` that was not opened: none of its
/// addresses is private. The client gets the 502 of any failed connection.
#[derive(Clone, Copy, Debug, thiserror::Error)]
#[error("plaintext upstream at {address}, which is not a private address")]
pub(crate) struct AddressRefused {
    /// The first address refused.
    pub address: IpAddr,
}

impl AddressRefused {
    /// The refusal behind a failed request, if that is why it failed.
    pub fn find(error: &BoxError) -> Option<Self> {
        let mut next: Option<&(dyn std::error::Error + 'static)> = Some(error.as_ref());
        while let Some(e) = next {
            if let Some(refused) = e.downcast_ref::<Self>() {
                return Some(*refused);
            }
            next = e.source();
        }
        None
    }
}

/// Keeps the private addresses of a DNS answer, IPv4-mapped ones as IPv4, and fails if
/// there is none.
fn private_only(
    answer: impl Iterator<Item = SocketAddr>,
) -> Result<Vec<SocketAddr>, AddressRefused> {
    let (kept, refused): (Vec<_>, Vec<_>) = answer
        .map(|a| SocketAddr::new(a.ip().to_canonical(), a.port()))
        .partition(|a| is_private_network(a.ip()));
    match refused.first() {
        Some(a) if kept.is_empty() => Err(AddressRefused { address: a.ip() }),
        _ => Ok(kept),
    }
}

/// The system resolver, keeping only private addresses for a plaintext upstream. IP
/// literals never reach it: [`FixedConnector`] checks those.
#[derive(Clone, Debug)]
struct UpstreamResolver {
    inner: GaiResolver,
    private_only: bool,
}

impl Service<Name> for UpstreamResolver {
    type Response = std::vec::IntoIter<SocketAddr>;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, BoxError>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), BoxError>> {
        self.inner.poll_ready(cx).map_err(Into::into)
    }

    fn call(&mut self, name: Name) -> Self::Future {
        let answer = self.inner.call(name);
        let filter = self.private_only;
        Box::pin(async move {
            let answer = answer.await?;
            let addrs = if filter {
                private_only(answer)?
            } else {
                answer.collect()
            };
            Ok(addrs.into_iter())
        })
    }
}

/// Dials one fixed address, ignoring the request URI.
#[derive(Clone, Debug)]
pub(crate) struct FixedConnector {
    inner: HttpConnector<UpstreamResolver>,
    target: Uri,
    /// Set when `target` is an IP literal that a plaintext upstream may not have.
    refused: Option<AddressRefused>,
}

impl Service<Uri> for FixedConnector {
    type Response = TokioIo<TcpStream>;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, BoxError>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), BoxError>> {
        self.inner.poll_ready(cx).map_err(Into::into)
    }

    fn call(&mut self, _uri: Uri) -> Self::Future {
        if let Some(refused) = self.refused {
            return Box::pin(std::future::ready(Err(refused.into())));
        }
        let fut = self.inner.call(self.target.clone());
        Box::pin(async move { fut.await.map_err(Into::into) })
    }
}

type HttpsFixed = HttpsConnector<FixedConnector>;

enum Pool {
    Plain(Client<FixedConnector, ProxyBody>),
    Tls(Client<HttpsFixed, ProxyBody>),
}

/// Transport for one dedicated upgrade connection.
#[derive(Clone)]
enum Dialer {
    Plain(FixedConnector),
    Tls(HttpsFixed),
}

/// One upstream's runtime.
pub(crate) struct UpstreamRt {
    pub id: Id,
    pub scheme: Scheme,
    /// The upstream's own host and port, the `Host` without `preserve_host`.
    pub authority: Authority,
    pub http2: bool,
    /// `allow_plaintext`: never sent an assertion.
    pub allow_plaintext: bool,
    pub response_header_timeout: Duration,
    pool: Pool,
    dialer: Dialer,
}

impl std::fmt::Debug for UpstreamRt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpstreamRt").field("id", &self.id).finish()
    }
}

/// Reads a PEM file of certificates.
fn read_certs(
    path: &Path,
    id: &Id,
    what: &'static str,
) -> Result<Vec<CertificateDer<'static>>, UpstreamBuildError> {
    let err = || UpstreamBuildError::File {
        id: id.clone(),
        what,
    };
    let pem = abalone_core::secret::read_trusted_file(path).map_err(|_| err())?;
    let certs: Vec<_> = CertificateDer::pem_slice_iter(&pem)
        .collect::<Result<_, _>>()
        .map_err(|_| err())?;
    if certs.is_empty() {
        return Err(err());
    }
    Ok(certs)
}

/// The rustls client configuration: aws-lc-rs, TLS 1.3 only, the configured CA only.
/// ALPN is left empty: hyper-rustls sets it from the enabled protocols (and panics if it
/// is already set).
fn tls_config(u: &Upstream) -> Result<rustls::ClientConfig, UpstreamBuildError> {
    let id = &u.id;
    let tls_err = || UpstreamBuildError::Tls { id: id.clone() };
    let ca = u.tls_ca_file.as_deref().ok_or_else(tls_err)?;
    let mut roots = rustls::RootCertStore::empty();
    for cert in read_certs(ca, id, "tls_ca_file")? {
        roots.add(cert).map_err(|_| tls_err())?;
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| tls_err())?
        .with_root_certificates(roots);
    let config = match (&u.tls_client_cert_file, &u.tls_client_key_file) {
        (Some(cert), Some(key)) => {
            let chain = read_certs(cert, id, "tls_client_cert_file")?;
            // A secret file: read with the checks of configuration.md §1 and rule 13 into
            // zeroizing memory, then parsed (security review N2).
            let pem = read_secret_file(&key.0).map_err(|reason| UpstreamBuildError::Secret {
                id: id.clone(),
                what: "tls_client_key_file",
                reason,
            })?;
            let key = PrivateKeyDer::from_pem_slice(pem.expose()).map_err(|_| {
                UpstreamBuildError::File {
                    id: id.clone(),
                    what: "tls_client_key_file",
                }
            })?;
            builder
                .with_client_auth_cert(chain, key)
                .map_err(|_| tls_err())?
        }
        (None, None) => builder.with_no_client_auth(),
        _ => return Err(tls_err()),
    };
    Ok(config)
}

impl UpstreamRt {
    pub fn build(u: &Upstream) -> Result<Self, UpstreamBuildError> {
        let url_err = || UpstreamBuildError::Url { id: u.id.clone() };
        let base: Uri = u.url.parse().map_err(|_| url_err())?;
        let scheme = base.scheme().cloned().ok_or_else(url_err)?;
        let authority = base.authority().cloned().ok_or_else(url_err)?;
        let tls = scheme == Scheme::HTTPS;
        if !tls && scheme != Scheme::HTTP {
            return Err(url_err());
        }
        // The plain connector dials `http://host:port`; TLS is layered by hyper-rustls.
        let port = authority.port_u16().unwrap_or(if tls { 443 } else { 80 });
        let target: Uri = format!("http://{}:{port}/", authority.host())
            .parse()
            .map_err(|_| url_err())?;
        let mut http = HttpConnector::new_with_resolver(UpstreamResolver {
            inner: GaiResolver::new(),
            private_only: u.allow_plaintext,
        });
        http.set_connect_timeout(Some(u.connect_timeout.get()));
        http.set_nodelay(true);
        http.enforce_http(false);
        let host = authority
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']');
        let refused = match host.parse::<IpAddr>() {
            Ok(address) if u.allow_plaintext && !is_private_network(address) => {
                Some(AddressRefused { address })
            }
            _ => None,
        };
        let fixed = FixedConnector {
            inner: http,
            target,
            refused,
        };
        let name = u.tls_server_name.clone().unwrap_or_else(|| host.to_owned());
        let server_name =
            ServerName::try_from(name).map_err(|_| UpstreamBuildError::Tls { id: u.id.clone() })?;

        let mut builder = Client::builder(UpstreamExec);
        builder
            .pool_idle_timeout(u.pool_idle_timeout.get())
            .pool_max_idle_per_host(usize::try_from(u.max_idle_connections).unwrap_or(usize::MAX))
            .pool_timer(TokioTimer::new())
            .timer(TokioTimer::new())
            // Abalone sets `Host` itself, from the canonical host or the upstream.
            .set_host(false)
            .http2_only(u.http2);

        let (pool, dialer) = if tls {
            let pooled = HttpsConnectorBuilder::new()
                .with_tls_config(tls_config(u)?)
                .https_only()
                .with_server_name_resolver(FixedServerNameResolver::new(server_name.clone()));
            let pooled = if u.http2 {
                pooled.enable_http2().wrap_connector(fixed.clone())
            } else {
                pooled.enable_http1().wrap_connector(fixed.clone())
            };
            let dedicated = HttpsConnectorBuilder::new()
                .with_tls_config(tls_config(u)?)
                .https_only()
                .with_server_name_resolver(FixedServerNameResolver::new(server_name))
                .enable_http1()
                .wrap_connector(fixed);
            (Pool::Tls(builder.build(pooled)), Dialer::Tls(dedicated))
        } else {
            (
                Pool::Plain(builder.build(fixed.clone())),
                Dialer::Plain(fixed),
            )
        };
        Ok(Self {
            id: u.id.clone(),
            scheme,
            authority,
            http2: u.http2,
            allow_plaintext: u.allow_plaintext,
            response_header_timeout: u.response_header_timeout.get(),
            pool,
            dialer,
        })
    }

    /// Sends a request through the pool.
    pub async fn send(
        &self,
        req: http::Request<ProxyBody>,
    ) -> Result<http::Response<Incoming>, BoxError> {
        match &self.pool {
            Pool::Plain(c) => c.request(req).await.map_err(Into::into),
            Pool::Tls(c) => c.request(req).await.map_err(Into::into),
        }
    }

    /// Sends a request on a new HTTP/1.1 connection with upgrades enabled; the connection
    /// is never pooled (routing.md §6.4). `connect_timeout` is applied by the connector.
    pub async fn send_dedicated(
        &self,
        req: http::Request<ProxyBody>,
    ) -> Result<http::Response<Incoming>, BoxError> {
        let uri = req.uri().clone();
        match self.dialer.clone() {
            Dialer::Plain(mut d) => {
                std::future::poll_fn(|cx| d.poll_ready(cx)).await?;
                let io = d.call(uri).await?;
                handshake_and_send(io, req).await
            }
            Dialer::Tls(mut d) => {
                std::future::poll_fn(|cx| d.poll_ready(cx)).await?;
                let io = d.call(uri).await?;
                handshake_and_send(io, req).await
            }
        }
    }
}

async fn handshake_and_send<I>(
    io: I,
    mut req: http::Request<ProxyBody>,
) -> Result<http::Response<Incoming>, BoxError>
where
    I: hyper::rt::Read + hyper::rt::Write + Send + Unpin + 'static,
{
    let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
        .handshake(io)
        .await?;
    tokio::spawn(async move {
        // Ends when the upgraded tunnel or the response finishes.
        let _ = conn.with_upgrades().await;
    });
    // HTTP/1.1 sends origin-form.
    let origin = req
        .uri()
        .path_and_query()
        .map_or("/", |p| p.as_str())
        .parse::<Uri>()?;
    *req.uri_mut() = origin;
    Ok(sender.send_request(req).await?)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    use super::*;

    /// The `mcpportal` upstream of the configuration.md §5 example (mutual TLS), with its
    /// CA, client certificate and key written under `target/test-files/` and the key file
    /// given `key_mode`.
    #[allow(clippy::arithmetic_side_effects)] // Offsets within the document.
    fn mtls_upstream(key_mode: u32) -> Upstream {
        let doc = include_str!("../../../docs/contracts/configuration.md");
        let section = doc.split("## 5. Example").nth(1).unwrap();
        let start = section.find("```toml\n").unwrap() + "```toml\n".len();
        let end = section[start..].find("```").unwrap();
        let config = abalone_core::config::parse(&section[start..start + end]).unwrap();
        let mut u = config
            .upstreams
            .into_iter()
            .find(|u| u.tls_client_key_file.is_some())
            .unwrap();

        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
            "../../target/test-files/upstream-client-key-{}-{key_mode:o}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["abalone.test".to_owned()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let write = |name: &str, content: &str, mode: u32| -> PathBuf {
            let path = dir.join(name);
            let _ = std::fs::remove_file(&path);
            std::fs::write(&path, content).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            path
        };
        u.tls_ca_file = Some(write("ca.pem", &cert.pem(), 0o644));
        u.tls_client_cert_file = Some(write("client.pem", &cert.pem(), 0o644));
        u.tls_client_key_file = Some(abalone_core::config::SecretFile(write(
            "client-key.pem",
            &key.serialize_pem(),
            key_mode,
        )));
        u
    }

    /// A mixed DNS answer keeps its private addresses, as they will be dialed; one
    /// without any is refused, and names the first.
    #[test]
    fn dns_answers_are_filtered() {
        let filter = |answer: &[&str]| {
            private_only(
                answer
                    .iter()
                    .map(|a| SocketAddr::new(a.parse().unwrap(), 0)),
            )
            .map(|kept| kept.iter().map(|a| a.ip().to_string()).collect::<Vec<_>>())
            .map_err(|e| e.address.to_string())
        };
        assert_eq!(
            filter(&["8.8.8.8", "10.0.0.5", "127.0.0.1", "fd00::5", "::1"]),
            Ok(vec!["10.0.0.5".to_owned(), "fd00::5".to_owned()])
        );
        assert_eq!(
            filter(&["::ffff:172.18.0.2", "::ffff:169.254.169.254"]),
            Ok(vec!["172.18.0.2".to_owned()])
        );
        assert_eq!(
            filter(&["169.254.169.254", "8.8.8.8"]),
            Err("169.254.169.254".to_owned())
        );
        assert_eq!(filter(&[]), Ok(vec![]));
    }

    /// Security review N2: the upstream mTLS client key goes through the secret-file
    /// checks every other secret gets; a world-readable or group-writable key is refused.
    #[test]
    fn client_key_is_read_as_a_secret_file() {
        assert!(tls_config(&mtls_upstream(0o600)).is_ok());
        assert!(tls_config(&mtls_upstream(0o440)).is_ok());
        for mode in [0o644, 0o620, 0o602] {
            match tls_config(&mtls_upstream(mode)) {
                Err(UpstreamBuildError::Secret {
                    what: "tls_client_key_file",
                    reason: SecretFileError::Permissions(m),
                    ..
                }) => assert_eq!(m, mode),
                other => panic!("{mode:o}: {other:?}"),
            }
        }
    }
}
