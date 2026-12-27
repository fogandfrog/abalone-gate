//! Shared by the example's tests: a test PKI made with the `openssl` command, as in the
//! proxy's and the outbound client's TLS tests (no certificate generator is a workspace
//! dependency, and committed test keys trip secret scanners), and a TLS 1.3 server on std
//! threads standing for Abalone's internal TLS listener.

// Each test crate uses part of this module.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::arithmetic_side_effects
)]

use std::fmt::Write as _;
use std::future::Future;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::process::Command;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll, Waker};

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

fn openssl(dir: &Path, args: &[&str]) {
    let out = Command::new("openssl")
        .args(args)
        .current_dir(dir)
        .output()
        .expect("these tests need the openssl command");
    assert!(
        out.status.success(),
        "openssl {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The deployment's internal CA, which the application trusts.
pub const INTERNAL: &str = "internal";
/// A CA the application does not trust.
pub const ROGUE: &str = "rogue";

/// Two CAs, each with a server certificate for `127.0.0.1` and `localhost`. Made once per
/// test process, under target/test-files (never the system temp directory).
fn pki() -> &'static Path {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
            "../../target/test-files/example-upstream-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("server.ext"),
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n\
             extendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1,DNS:localhost\n",
        )
        .unwrap();
        let ec = [
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
        ];
        for name in [INTERNAL, ROGUE] {
            let ca_key = format!("{name}-ca-key.pem");
            let ca = format!("{name}-ca.pem");
            let key = format!("{name}-server-key.pem");
            let csr = format!("{name}-server.csr");
            let cert = format!("{name}-server.pem");
            let subject = format!("/CN={name}-ca");
            let mut a = vec!["req", "-x509"];
            a.extend(ec);
            a.extend([
                "-keyout",
                &ca_key,
                "-out",
                &ca,
                "-days",
                "3650",
                "-subj",
                &subject,
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "keyUsage=critical,keyCertSign,cRLSign",
            ]);
            openssl(&dir, &a);
            let mut a = vec!["req"];
            a.extend(ec);
            a.extend(["-keyout", &key, "-out", &csr, "-subj", "/CN=localhost"]);
            openssl(&dir, &a);
            openssl(
                &dir,
                &[
                    "x509",
                    "-req",
                    "-in",
                    &csr,
                    "-CA",
                    &ca,
                    "-CAkey",
                    &ca_key,
                    "-CAcreateserial",
                    "-out",
                    &cert,
                    "-days",
                    "3650",
                    "-extfile",
                    "server.ext",
                ],
            );
        }
        dir
    })
}

/// The PEM certificate of the CA `name` ([`INTERNAL`] or [`ROGUE`]).
pub fn ca_pem(name: &str) -> Vec<u8> {
    std::fs::read(pki().join(format!("{name}-ca.pem"))).unwrap()
}

/// A request head, as the server read it.
#[derive(Debug)]
pub struct Head {
    pub method: String,
    pub path: String,
    /// Lowercased names, values as sent.
    pub headers: Vec<(String, Vec<u8>)>,
}

/// A response: status, headers, body.
pub type Answer = (u16, Vec<(String, String)>, Vec<u8>);

fn parse_head(raw: &[u8]) -> Head {
    let text = String::from_utf8_lossy(raw);
    let mut lines = text.split("\r\n");
    let mut first = lines.next().unwrap_or_default().split(' ');
    let method = first.next().unwrap_or_default().to_owned();
    let path = first.next().unwrap_or_default().to_owned();
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.trim().to_ascii_lowercase(), v.trim().as_bytes().to_vec()))
        .collect();
    Head {
        method,
        path,
        headers,
    }
}

/// A TLS 1.3 server on std threads, presenting the server certificate of the CA `ca`;
/// `answer` builds each response. One request per connection.
pub fn tls_server(
    ca: &str,
    answer: impl Fn(&Head) -> Answer + Send + Sync + 'static,
) -> SocketAddr {
    let dir = pki();
    let chain: Vec<CertificateDer<'static>> =
        CertificateDer::pem_file_iter(dir.join(format!("{ca}-server.pem")))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
    let key = PrivateKeyDer::from_pem_file(dir.join(format!("{ca}-server-key.pem"))).unwrap();
    let config = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .unwrap(),
    );
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let answer = Arc::new(answer);
    std::thread::spawn(move || {
        for s in listener.incoming() {
            let Ok(s) = s else { return };
            let config = Arc::clone(&config);
            let answer = Arc::clone(&answer);
            std::thread::spawn(move || {
                let conn = rustls::ServerConnection::new(config).unwrap();
                let mut tls = rustls::StreamOwned::new(conn, s);
                let mut head = Vec::new();
                let mut b = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    match tls.read(&mut b) {
                        Ok(1) => head.extend_from_slice(&b),
                        // Handshake refused by the client, or connection closed.
                        _ => return,
                    }
                }
                let (status, headers, body) = answer(&parse_head(&head));
                let mut out = format!(
                    "HTTP/1.1 {status} R\r\ncontent-length: {}\r\nconnection: close\r\n",
                    body.len()
                );
                for (name, value) in headers {
                    let _ = write!(out, "{name}: {value}\r\n");
                }
                out.push_str("\r\n");
                let _ = tls.write_all(out.as_bytes());
                let _ = tls.write_all(&body);
                tls.conn.send_close_notify();
                let _ = tls.flush();
            });
        }
    });
    addr
}

/// Polls a future that never waits on I/O or timers (the lookup service with an
/// in-memory backend) to completion on the calling thread.
pub fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}
