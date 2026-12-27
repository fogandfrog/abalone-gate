//! Outbound HTTPS to identity providers and picture hosts (endpoints.md §3.3, lookup-api.md
//! §5): hyper + rustls (aws-lc-rs provider, Mozilla roots), HTTPS only, hosts from an
//! allowlist, no redirects followed by the client, every resolved address public unless
//! the provider allows private ones, 5 s to connect, 10 s in all, bodies capped at
//! 256 KiB.
//!
//! The address check sits in the DNS resolver, so the address that is checked is the one
//! connected to (no second lookup to rebind). IP-literal hosts skip the resolver and are
//! checked before the request is sent.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use abalone_core::config::Provider;
use abalone_oidc::{HttpClient, OidcError};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::connect::dns::Name;
use hyper_util::rt::TokioExecutor;

/// Connect timeout (endpoints.md §3.3).
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Whole-request timeout.
pub const TOTAL_TIMEOUT: Duration = Duration::from_secs(10);
/// Response body cap.
pub const MAX_BODY: usize = 256 * 1024;

fn v4_public(a: Ipv4Addr) -> bool {
    let [o0, o1, o2, _] = a.octets();
    !(a.is_unspecified()
        || a.is_loopback()
        || a.is_private()
        || a.is_link_local() // 169.254/16: cloud metadata services
        || a.is_broadcast()
        || a.is_multicast()
        || a.is_documentation()
        || o0 == 0
        || (o0 == 100 && (o1 & 0xc0) == 64) // 100.64/10, CGNAT
        || (o0 == 192 && o1 == 0 && o2 == 0) // 192.0.0/24, IETF assignments
        || (o0 == 192 && o1 == 88 && o2 == 99) // 192.88.99/24, 6to4 relay anycast (RFC 7526)
        || (o0 == 198 && (o1 & 0xfe) == 18) // 198.18/15, benchmarking
        || o0 >= 240) // 240/4, reserved
}

fn v6_public(a: Ipv6Addr) -> bool {
    if a.is_unspecified() || a.is_loopback() || a.is_multicast() {
        return false;
    }
    // Mapped, compatible, translated, NAT64 and 6to4 addresses: the same reading as
    // configuration rule 22 (wave C review RF-01).
    if let Some(v4) = abalone_core::addr::embedded_ipv4(a) {
        return v4_public(v4);
    }
    // 64:ff9b:1::/48, local-use NAT64 (RFC 8215): where the IPv4 address sits depends on
    // the translator's prefix length, so the whole prefix is refused.
    if abalone_core::addr::is_nat64_local_use(a) {
        return false;
    }
    let [s0, s1, s2, s3, ..] = a.segments();
    !((s0 & 0xfe00) == 0xfc00 // fc00::/7, unique local (and fd00:ec2::254 metadata)
        || (s0 & 0xffc0) == 0xfe80 // fe80::/10, link local
        || (s0 & 0xffc0) == 0xfec0 // fec0::/10, deprecated site local
        || (s0 == 0x2001 && s1 == 0x0db8) // documentation
        || (s0 == 0x0100 && s1 == 0 && s2 == 0 && s3 == 0) // 100::/64, discard-only (RFC 6666)
        || (s0 == 0x2001 && s1 == 0)) // 2001::/32, Teredo: hides an IPv4 address
}

/// A public unicast address: not loopback, private, link-local, unique-local, CGNAT,
/// metadata, multicast, documentation or reserved (endpoints.md §3.3, lookup-api.md §5).
#[must_use]
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => v4_public(a),
        IpAddr::V6(a) => v6_public(a),
    }
}

/// The DNS resolver: refuses the whole name if any address is not public (unless allowed).
#[derive(Clone, Copy, Debug)]
pub struct GuardedResolver {
    pub allow_private: bool,
}

type ResolveFuture =
    Pin<Box<dyn Future<Output = Result<std::vec::IntoIter<SocketAddr>, std::io::Error>> + Send>>;

impl tower::Service<Name> for GuardedResolver {
    type Response = std::vec::IntoIter<SocketAddr>;
    type Error = std::io::Error;
    type Future = ResolveFuture;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, name: Name) -> Self::Future {
        let allow_private = self.allow_private;
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> =
                tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
            if addrs.is_empty() {
                return Err(std::io::Error::other("no address"));
            }
            if !allow_private && addrs.iter().any(|a| !is_public(a.ip())) {
                return Err(std::io::Error::other("address not public"));
            }
            Ok(addrs.into_iter())
        })
    }
}

type Https = HttpsConnector<HttpConnector<GuardedResolver>>;

/// An HTTPS client whose resolver applies the address rule.
#[derive(Clone, Debug)]
pub struct GuardedClient {
    client: Client<Https, Full<Bytes>>,
    allow_private: bool,
    total_timeout: Duration,
}

/// Why an outbound request failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutboundError {
    /// Refused before sending: scheme, userinfo, host not allowlisted, address.
    Refused,
    /// Connect, TLS, protocol or timeout.
    Failed,
    /// Body over [`MAX_BODY`].
    TooLarge,
}

/// Mozilla's roots (webpki-roots), as every outbound TLS connection trusts.
#[must_use]
pub fn mozilla_roots() -> rustls::RootCertStore {
    rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    }
}

impl GuardedClient {
    /// A client; `allow_private` lifts the address rule (an in-cluster provider).
    pub fn new(allow_private: bool) -> Result<Self, String> {
        Self::with(
            allow_private,
            mozilla_roots(),
            CONNECT_TIMEOUT,
            TOTAL_TIMEOUT,
        )
    }

    /// A client trusting `roots`, with the given timeouts (tests shorten them). TLS 1.3
    /// only, aws-lc-rs provider (hybrid post-quantum key exchange first).
    pub fn with(
        allow_private: bool,
        roots: rustls::RootCertStore,
        connect_timeout: Duration,
        total_timeout: Duration,
    ) -> Result<Self, String> {
        let mut http = HttpConnector::new_with_resolver(GuardedResolver { allow_private });
        http.enforce_http(false);
        http.set_connect_timeout(Some(connect_timeout));
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("TLS client: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
        let https = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(tls)
            .https_only()
            .enable_http1()
            .wrap_connector(http);
        Ok(Self {
            client: Client::builder(TokioExecutor::new()).build(https),
            allow_private,
            total_timeout,
        })
    }

    /// Sends `request` if its URL is `https`, without userinfo, to a host in `hosts`
    /// (case-insensitive) and, for an IP literal, a public address unless allowed. The
    /// response is returned whatever its status: redirects are not followed.
    pub async fn send(
        &self,
        hosts: &[String],
        request: http::Request<Bytes>,
    ) -> Result<http::Response<Bytes>, OutboundError> {
        let uri = request.uri();
        let Some(authority) = uri.authority() else {
            return Err(OutboundError::Refused);
        };
        let host = authority
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']');
        if uri.scheme_str() != Some("https")
            || authority.as_str().contains('@')
            || !hosts.iter().any(|h| h.eq_ignore_ascii_case(host))
        {
            return Err(OutboundError::Refused);
        }
        if let Ok(ip) = host.parse::<IpAddr>()
            && !self.allow_private
            && !is_public(ip)
        {
            return Err(OutboundError::Refused);
        }
        let call = async {
            let resp = self
                .client
                .request(request.map(Full::new))
                .await
                .map_err(|_| OutboundError::Failed)?;
            let (parts, body) = resp.into_parts();
            let body = Limited::new(body, MAX_BODY)
                .collect()
                .await
                .map_err(|e| {
                    if e.is::<http_body_util::LengthLimitError>() {
                        OutboundError::TooLarge
                    } else {
                        OutboundError::Failed
                    }
                })?
                .to_bytes();
            Ok(http::Response::from_parts(parts, body))
        };
        tokio::time::timeout(self.total_timeout, call)
            .await
            .map_err(|_| OutboundError::Failed)?
    }
}

/// The production OIDC [`HttpClient`] (endpoints.md §3.3): one guarded client for public
/// providers, one for providers with `allow_private_addresses`. Ports are checked by
/// abalone-oidc against the issuer's port and `endpoint_ports` before a request is made.
#[derive(Clone, Debug)]
pub struct ProviderClient {
    public: GuardedClient,
    private: GuardedClient,
}

impl ProviderClient {
    pub fn new() -> Result<Self, String> {
        Ok(Self {
            public: GuardedClient::new(false)?,
            private: GuardedClient::new(true)?,
        })
    }
}

impl HttpClient for ProviderClient {
    async fn send(
        &self,
        provider: &Provider,
        request: http::Request<Bytes>,
    ) -> Result<http::Response<Bytes>, OidcError> {
        let client = if provider.allow_private_addresses {
            &self.private
        } else {
            &self.public
        };
        client
            .send(&provider.endpoint_hosts, request)
            .await
            .map_err(|_| OidcError::ProviderUnavailable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_rule() {
        for a in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "255.255.255.255",
            "224.0.0.1",
            "192.0.2.1",
            "198.18.0.1",
            "240.0.0.1",
            "::1",
            "::",
            "fd00:ec2::254",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "64:ff9b::a9fe:a9fe",
            "2002:7f00:1::1",
            "::ffff:0:7f00:1",
            "::ffff:0:a9fe:a9fe",
            "::ffff:0:a00:1",
            "64:ff9b:1::a9fe:a9fe",
            "64:ff9b:1:a9fe:a9:fe00::",
            "64:ff9b:1::808:808",
            "100::1",
            "100::ffff:ffff:ffff:ffff",
            "192.88.99.1",
            "2002:c058:6301::1",
            "2001:db8::1",
            "2001:0:4136:e378::1",
            "ff02::1",
        ] {
            assert!(!is_public(a.parse().unwrap()), "{a} must be refused");
        }
        for a in [
            "8.8.8.8",
            "1.1.1.1",
            "2606:4700:4700::1111",
            "::ffff:8.8.8.8",
            "::ffff:0:808:808",
            "64:ff9b::808:808",
            "100:0:0:1::1",
            "192.88.98.1",
            "192.88.100.1",
        ] {
            assert!(is_public(a.parse().unwrap()), "{a} is public");
        }
    }

    #[tokio::test]
    async fn refuses_before_connecting() {
        let c = GuardedClient::new(false).unwrap();
        let hosts = vec!["idp.example.com".to_owned(), "127.0.0.1".to_owned()];
        let req = |u: &str| http::Request::get(u).body(Bytes::new()).unwrap();
        for url in [
            "http://idp.example.com/x",
            "https://other.example.com/x",
            "https://user@idp.example.com/x",
            "https://127.0.0.1/x",
        ] {
            assert_eq!(
                c.send(&hosts, req(url)).await.unwrap_err(),
                OutboundError::Refused,
                "{url}"
            );
        }
        // `localhost` resolves to loopback: refused by the resolver, never connected.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let hosts = vec!["localhost".to_owned()];
        let url = format!("https://localhost:{port}/x");
        assert_eq!(
            c.send(&hosts, req(&url)).await.unwrap_err(),
            OutboundError::Failed
        );
        let accepted = tokio::time::timeout(Duration::from_millis(200), listener.accept()).await;
        assert!(
            accepted.is_err(),
            "no connection may reach a loopback address"
        );
        // With private addresses allowed, the same request does connect.
        let c = GuardedClient::new(true).unwrap();
        let send = tokio::spawn(async move { c.send(&hosts, req(&url)).await });
        let accepted = tokio::time::timeout(Duration::from_secs(5), listener.accept()).await;
        assert!(accepted.is_ok());
        send.abort();
    }
}
