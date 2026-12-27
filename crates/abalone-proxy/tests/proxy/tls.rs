//! TLS to upstreams: TLS 1.3 only, X25519MLKEM768 by default, CA pinning, server name,
//! client certificates.
//!
//! Certificates are generated at test time with rcgen (committing private keys, even test
//! ones, trips the secret scanners).

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, SanType,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

use crate::harness::*;

fn named(cn: &str) -> CertificateParams {
    let mut p = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, cn);
    p.distinguished_name = dn;
    p
}

fn key() -> KeyPair {
    KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap()
}

/// CA, server and client certificates, generated once per test process: `test-ca.pem`,
/// `other-ca.pem`, `upstream.pem` (`upstream.test`, issued by `test-ca`), `client.pem`
/// (`client.test`, issued by `test-ca`) and their `-key.pem` files.
fn pki() -> &'static Path {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
            "../../target/test-files/proxy-tls-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut issuers = Vec::new();
        for ca in ["test-ca", "other-ca"] {
            let mut p = named(ca);
            p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
            let k = key();
            std::fs::write(
                dir.join(format!("{ca}.pem")),
                p.self_signed(&k).unwrap().pem(),
            )
            .unwrap();
            issuers.push(Issuer::new(p, k));
        }
        for (name, san, eku) in [
            (
                "upstream",
                "upstream.test",
                ExtendedKeyUsagePurpose::ServerAuth,
            ),
            ("client", "client.test", ExtendedKeyUsagePurpose::ClientAuth),
        ] {
            let mut p = named(name);
            p.subject_alt_names = vec![SanType::DnsName(san.try_into().unwrap())];
            p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            p.extended_key_usages = vec![eku];
            let k = key();
            let cert = p.signed_by(&k, &issuers[0]).unwrap();
            std::fs::write(dir.join(format!("{name}.pem")), cert.pem()).unwrap();
            std::fs::write(dir.join(format!("{name}-key.pem")), k.serialize_pem()).unwrap();
        }
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            dir.join("client-key.pem"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        dir
    })
}

/// A TLS 1.3 upstream on a std thread: answers each connection with what it negotiated.
fn spawn_tls_upstream(require_client_cert: bool) -> std::net::SocketAddr {
    let dir = pki();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let chain: Vec<CertificateDer<'static>> =
        CertificateDer::pem_file_iter(dir.join("upstream.pem"))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
    let key = PrivateKeyDer::from_pem_file(dir.join("upstream-key.pem")).unwrap();
    let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap();
    let builder = if require_client_cert {
        let mut roots = rustls::RootCertStore::empty();
        for c in CertificateDer::pem_file_iter(dir.join("test-ca.pem")).unwrap() {
            roots.add(c.unwrap()).unwrap();
        }
        builder.with_client_cert_verifier(
            rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .unwrap(),
        )
    } else {
        builder.with_no_client_auth()
    };
    let mut config = builder.with_single_cert(chain, key).unwrap();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let config = Arc::new(config);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in listener.incoming() {
            let Ok(s) = s else { return };
            let config = config.clone();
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
                let c = &tls.conn;
                let info = format!(
                    "version={:?} group={:?} client_cert={} alpn={:?}",
                    c.protocol_version(),
                    c.negotiated_key_exchange_group().map(|g| g.name()),
                    c.peer_certificates().is_some_and(|p| !p.is_empty()),
                    c.alpn_protocol()
                        .map(|a| String::from_utf8_lossy(a).into_owned()),
                );
                let resp = format!(
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{info}",
                    info.len()
                );
                let _ = tls.write_all(resp.as_bytes());
                tls.conn.send_close_notify();
                let _ = tls.flush();
            });
        }
    });
    addr
}

fn route(addr: std::net::SocketAddr, ca: &str, name: &str, client_cert: bool) -> String {
    let dir = pki().canonicalize().unwrap();
    let d = dir.display();
    let client = if client_cert {
        format!(
            "tls_client_cert_file = \"{d}/client.pem\"\ntls_client_key_file = \"{d}/client-key.pem\"\n"
        )
    } else {
        String::new()
    };
    format!(
        "[[upstreams]]\nid = \"tls\"\nurl = \"https://{addr}\"\ntls_ca_file = \"{d}/{ca}.pem\"\ntls_server_name = \"{name}\"\nconnect_timeout = \"1s\"\n{client}\n\
         [[routes]]\nid = \"tls\"\nhost = \"tls.example.com\"\npath = \"/\"\nmode = \"public\"\nupstream = \"tls\"\n"
    )
}

async fn fetch(extra: String) -> (http::StatusCode, String) {
    let env = Env::start(Options::default().extra(&extra)).await;
    env.get_text("tls.example.com", "/", &[]).await
}

#[tokio::test]
async fn tls13_with_hybrid_key_exchange() {
    let addr = spawn_tls_upstream(false);
    let (s, t) = fetch(route(addr, "test-ca", "upstream.test", false)).await;
    assert_eq!(s, 200, "{t}");
    assert!(t.contains("version=Some(TLSv1_3)"), "{t}");
    assert!(t.contains("group=Some(X25519MLKEM768)"), "{t}");
    // hyper-rustls offers no ALPN for HTTP/1.1-only upstreams (HTTP/1.1 by default).
    assert!(t.contains("alpn=None"), "{t}");
    assert!(t.contains("client_cert=false"), "{t}");
}

#[tokio::test]
async fn wrong_ca_or_name_is_502() {
    let addr = spawn_tls_upstream(false);
    let (s, _) = fetch(route(addr, "other-ca", "upstream.test", false)).await;
    assert_eq!(s, 502);
    let (s, _) = fetch(route(addr, "test-ca", "other.test", false)).await;
    assert_eq!(s, 502);
}

#[tokio::test]
async fn client_certificate() {
    let addr = spawn_tls_upstream(true);
    let (s, _) = fetch(route(addr, "test-ca", "upstream.test", false)).await;
    assert_eq!(s, 502);
    let (s, t) = fetch(route(addr, "test-ca", "upstream.test", true)).await;
    assert_eq!(s, 200, "{t}");
    assert!(t.contains("client_cert=true"), "{t}");
}
