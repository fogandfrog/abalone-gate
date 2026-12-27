//! The outbound client to identity providers and picture hosts against local TLS
//! listeners: every refusal of endpoints.md §3.3 (HTTPS only, allowlisted hosts, no
//! redirects followed, the address rule, TLS 1.3 only, timeouts, the 256 KiB cap).
//!
//! Certificates are generated at test time with rcgen (committed test keys trip secret
//! scanners).
#![allow(
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use abalone::outbound::{
    CONNECT_TIMEOUT, GuardedClient, MAX_BODY, OutboundError, ProviderClient, TOTAL_TIMEOUT,
};
use abalone_core::config::Provider;
use abalone_oidc::{HttpClient as _, OidcError};
use bytes::Bytes;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

/// A CA and a `localhost` server certificate, once per test process: `ca.pem`,
/// `server.pem` and `server-key.pem` in the returned directory.
fn pki() -> &'static Path {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        use rcgen::{
            BasicConstraints, CertificateParams, DistinguishedName, DnType,
            ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType,
        };
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
            "../../target/test-files/outbound-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let named = |cn: &str| {
            let mut p = CertificateParams::default();
            let mut dn = DistinguishedName::new();
            dn.push(DnType::CommonName, cn);
            p.distinguished_name = dn;
            p
        };
        let key = || KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca = named("test-ca");
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_key = key();
        std::fs::write(dir.join("ca.pem"), ca.self_signed(&ca_key).unwrap().pem()).unwrap();
        let issuer = Issuer::new(ca, ca_key);
        let mut server = named("localhost");
        server.subject_alt_names = vec![SanType::DnsName("localhost".try_into().unwrap())];
        server.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        server.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let server_key = key();
        let cert = server.signed_by(&server_key, &issuer).unwrap();
        std::fs::write(dir.join("server.pem"), cert.pem()).unwrap();
        std::fs::write(dir.join("server-key.pem"), server_key.serialize_pem()).unwrap();
        dir
    })
}

fn roots() -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_file_iter(pki().join("ca.pem")).unwrap() {
        roots.add(c.unwrap()).unwrap();
    }
    roots
}

/// A TLS 1.3 server on a std thread. Paths:
/// `/redirect` answers 302 to `/target`; `/big` sends one byte over the cap; `/exact`
/// exactly the cap; `/stall` sends the head and never the body; anything else 200 `ok`.
struct Server {
    addr: SocketAddr,
    requests: Arc<AtomicUsize>,
}

fn server() -> Server {
    let dir = pki();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(dir.join("server.pem"))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let key = PrivateKeyDer::from_pem_file(dir.join("server-key.pem")).unwrap();
    let config = Arc::new(
        rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .unwrap(),
    );
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let requests = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&requests);
    std::thread::spawn(move || {
        for s in listener.incoming() {
            let Ok(s) = s else { return };
            let config = Arc::clone(&config);
            let count = Arc::clone(&count);
            std::thread::spawn(move || {
                let conn = rustls::ServerConnection::new(config).unwrap();
                let mut tls = rustls::StreamOwned::new(conn, s);
                let mut head = Vec::new();
                let mut b = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    match tls.read(&mut b) {
                        Ok(1) => head.push(b[0]),
                        _ => return,
                    }
                }
                count.fetch_add(1, Ordering::SeqCst);
                let head = String::from_utf8_lossy(&head).into_owned();
                let path = head.split(' ').nth(1).unwrap_or("/").to_owned();
                let respond = |tls: &mut rustls::StreamOwned<_, _>,
                               status: &str,
                               extra: &str,
                               body: &[u8]| {
                    let h = format!(
                        "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n{extra}\r\n",
                        body.len()
                    );
                    let _ = tls.write_all(h.as_bytes());
                    let _ = tls.write_all(body);
                    let _ = tls.flush();
                };
                match path.as_str() {
                    "/redirect" => respond(
                        &mut tls,
                        "302 Found",
                        &format!("location: https://localhost:{}/target\r\n", addr.port()),
                        b"",
                    ),
                    "/big" => respond(&mut tls, "200 OK", "", &vec![b'x'; MAX_BODY + 1]),
                    "/exact" => respond(&mut tls, "200 OK", "", &vec![b'x'; MAX_BODY]),
                    "/stall" => {
                        let _ = tls.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\n");
                        let _ = tls.flush();
                        std::thread::sleep(Duration::from_secs(5));
                    }
                    _ => respond(&mut tls, "200 OK", "", b"ok"),
                }
            });
        }
    });
    Server { addr, requests }
}

fn get(url: &str) -> http::Request<Bytes> {
    http::Request::get(url).body(Bytes::new()).unwrap()
}

fn localhost() -> Vec<String> {
    vec!["localhost".to_owned()]
}

/// A client trusting the test CA, private addresses allowed (the servers are on loopback),
/// with short timeouts.
fn client() -> GuardedClient {
    GuardedClient::with(
        true,
        roots(),
        Duration::from_millis(500),
        Duration::from_millis(800),
    )
    .unwrap()
}

#[test]
fn production_limits() {
    assert_eq!(CONNECT_TIMEOUT, Duration::from_secs(5));
    assert_eq!(TOTAL_TIMEOUT, Duration::from_secs(10));
    assert_eq!(MAX_BODY, 256 * 1024);
}

#[tokio::test]
async fn reaches_an_allowed_tls13_server() {
    let s = server();
    let r = client()
        .send(
            &localhost(),
            get(&format!("https://localhost:{}/", s.addr.port())),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(&r.body()[..], b"ok");
}

#[tokio::test]
async fn refused_before_sending() {
    let s = server();
    let port = s.addr.port();
    let c = client();
    for (hosts, url) in [
        // Not HTTPS.
        (localhost(), format!("http://localhost:{port}/")),
        // Host not in endpoint_hosts.
        (
            vec!["idp.test".to_owned()],
            format!("https://localhost:{port}/"),
        ),
        // Userinfo.
        (localhost(), format!("https://u@localhost:{port}/")),
    ] {
        assert_eq!(
            c.send(&hosts, get(&url)).await.unwrap_err(),
            OutboundError::Refused,
            "{url}"
        );
    }
    assert_eq!(s.requests.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn private_addresses_refused_unless_allowed() {
    let s = server();
    let port = s.addr.port();
    let strict = GuardedClient::with(
        false,
        roots(),
        Duration::from_millis(500),
        Duration::from_secs(2),
    )
    .unwrap();
    // IP literals of every refused range: refused before any connection.
    for ip in [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.0.1",
        "169.254.169.254",
        "100.64.0.1",
        "[::1]",
        "[fe80::1]",
        "[fd00::1]",
        "[fd00:ec2::254]",
        "[::ffff:127.0.0.1]",
    ] {
        let host = ip.trim_start_matches('[').trim_end_matches(']').to_owned();
        assert_eq!(
            strict
                .send(&[host], get(&format!("https://{ip}:{port}/")))
                .await
                .unwrap_err(),
            OutboundError::Refused,
            "{ip}"
        );
    }
    // A name resolving to loopback: refused by the resolver, the server never sees it.
    assert_eq!(
        strict
            .send(&localhost(), get(&format!("https://localhost:{port}/")))
            .await
            .unwrap_err(),
        OutboundError::Failed
    );
    assert_eq!(s.requests.load(Ordering::SeqCst), 0);
    // Allowed (`allow_private_addresses`): the same request goes through.
    let r = client()
        .send(&localhost(), get(&format!("https://localhost:{port}/")))
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(s.requests.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn provider_client_applies_the_provider_settings() {
    let s = server();
    let port = s.addr.port();
    let provider = |allow_private: bool| -> Provider {
        toml::from_str(&format!(
            "id = \"p\"\nissuer = \"https://localhost:{port}\"\nendpoint_hosts = [\"localhost\"]\n\
             client_id = \"c\"\nclient_secret_file = \"/dev/null\"\nid_token_algorithms = [\"ES256\"]\n\
             allow_private_addresses = {allow_private}\n"
        ))
        .unwrap()
    };
    let c = ProviderClient::new().unwrap();
    let url = format!("https://localhost:{port}/");
    // Loopback without allow_private_addresses: never connected.
    assert_eq!(
        c.send(&provider(false), get(&url)).await.unwrap_err(),
        OidcError::ProviderUnavailable
    );
    // A host outside endpoint_hosts.
    assert_eq!(
        c.send(&provider(true), get("https://other.test/"))
            .await
            .unwrap_err(),
        OidcError::ProviderUnavailable
    );
    // Allowed, but the test CA is not a Mozilla root: the handshake fails.
    assert_eq!(
        c.send(&provider(true), get(&url)).await.unwrap_err(),
        OidcError::ProviderUnavailable
    );
    assert_eq!(s.requests.load(Ordering::SeqCst), 0);
}

/// TLS 1.2 is refused. The production graph builds rustls without TLS 1.2; the tests
/// enable it (dev-dependency feature) only to run a TLS 1.2-only server.
#[tokio::test]
async fn tls12_refused() {
    let dir = pki();
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(dir.join("server.pem"))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let key = PrivateKeyDer::from_pem_file(dir.join("server-key.pem")).unwrap();
    let config = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .unwrap(),
    );
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handshakes = Arc::new(AtomicUsize::new(0));
    let done = Arc::clone(&handshakes);
    std::thread::spawn(move || {
        for s in listener.incoming() {
            let Ok(mut s) = s else { return };
            let mut conn = rustls::ServerConnection::new(Arc::clone(&config)).unwrap();
            if conn.complete_io(&mut s).is_ok() && !conn.is_handshaking() {
                done.fetch_add(1, Ordering::SeqCst);
            }
        }
    });
    let r = client()
        .send(&localhost(), get(&format!("https://localhost:{port}/")))
        .await;
    assert_eq!(r.unwrap_err(), OutboundError::Failed);
    assert_eq!(handshakes.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn redirects_not_followed() {
    let s = server();
    let r = client()
        .send(
            &localhost(),
            get(&format!("https://localhost:{}/redirect", s.addr.port())),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), 302);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        s.requests.load(Ordering::SeqCst),
        1,
        "the target was not fetched"
    );
}

#[tokio::test]
async fn body_cap() {
    let s = server();
    let port = s.addr.port();
    let r = client()
        .send(
            &localhost(),
            get(&format!("https://localhost:{port}/exact")),
        )
        .await
        .unwrap();
    assert_eq!(r.body().len(), MAX_BODY);
    assert_eq!(
        client()
            .send(&localhost(), get(&format!("https://localhost:{port}/big")))
            .await
            .unwrap_err(),
        OutboundError::TooLarge
    );
}

#[tokio::test]
async fn timeouts() {
    // A server that sends the head and stalls: the total timeout ends the request.
    let s = server();
    let started = std::time::Instant::now();
    assert_eq!(
        client()
            .send(
                &localhost(),
                get(&format!("https://localhost:{}/stall", s.addr.port()))
            )
            .await
            .unwrap_err(),
        OutboundError::Failed
    );
    assert!(started.elapsed() < Duration::from_secs(3));
    // A listener that accepts TCP and never speaks TLS: same.
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let _keep = std::thread::spawn(move || {
        let held: Vec<_> = l.incoming().take(1).collect();
        std::thread::sleep(Duration::from_secs(5));
        drop(held);
    });
    let started = std::time::Instant::now();
    assert_eq!(
        client()
            .send(&localhost(), get(&format!("https://localhost:{port}/")))
            .await
            .unwrap_err(),
        OutboundError::Failed
    );
    assert!(started.elapsed() < Duration::from_secs(3));
}
