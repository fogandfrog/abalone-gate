//! The real binary: `abalone serve` drains on SIGTERM and on SIGINT (configuration.md
//! §2.12): readiness turns to 503 `draining`, an in-flight request completes, and the
//! process exits with status 0 within `shutdown_grace` plus the cleanup budget, also with a
//! request still in flight or a collector that does not answer. The internal TLS listener is
//! configured too: the binary serves it and stops it with the others.
#![allow(
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::io::Read as _;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use rustls::pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const SHUTDOWN_GRACE: Duration = Duration::from_secs(10);

fn test_dir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/test-files")
        .join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn free_addr() -> SocketAddr {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

/// A CA and a `localhost` server certificate for the internal TLS listener: the CA, the
/// certificate in PEM and its key in PEM.
fn server_pki() -> (CertificateDer<'static>, String, String) {
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
        IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType,
    };
    let named = |cn: &str| {
        let mut p = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, cn);
        p.distinguished_name = dn;
        p
    };
    let key = || KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ca = named("internal CA");
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_key = key();
    let ca_cert = ca.self_signed(&ca_key).unwrap().der().clone();
    let issuer = Issuer::new(ca, ca_key);
    let mut server = named("localhost");
    server.subject_alt_names = vec![SanType::DnsName("localhost".try_into().unwrap())];
    server.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    server.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let server_key = key();
    let cert = server.signed_by(&server_key, &issuer).unwrap();
    (ca_cert, cert.pem(), server_key.serialize_pem())
}

/// `GET /healthz` on the internal TLS listener: the status line, `None` if refused.
async fn tls_healthz(tls: SocketAddr, ca: &CertificateDer<'static>) -> Option<String> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca.clone()).unwrap();
    let config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let tcp = TcpStream::connect(tls).await.ok()?;
    let mut s = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .ok()?;
    s.write_all(b"GET /healthz HTTP/1.1\r\nhost: internal\r\nconnection: close\r\n\r\n")
        .await
        .ok()?;
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut buf)).await;
    let text = String::from_utf8_lossy(&buf).into_owned();
    text.lines().next().map(str::to_owned)
}

struct Running {
    child: Child,
    public: SocketAddr,
    internal: SocketAddr,
    tls: SocketAddr,
    /// The CA of the internal TLS listener's certificate.
    server_ca: CertificateDer<'static>,
    dir: PathBuf,
}

impl Running {
    /// Starts `abalone serve` on a minimal configuration.
    fn start(name: &str) -> Self {
        Self::start_with(name, SHUTDOWN_GRACE, &[])
    }

    /// [`Self::start`] with `shutdown_grace` set to `grace` and the environment variables
    /// `env` (no other `OTEL_` or `ABALONE_` variable is passed on).
    fn start_with(name: &str, grace: Duration, env: &[(&str, String)]) -> Self {
        let dir = test_dir(name);
        for f in ["session-key", "sid-key", "log-hash-key"] {
            let mut k = [0u8; 32];
            aws_lc_rs::rand::fill(&mut k).unwrap();
            let p = dir.join(f);
            std::fs::write(&p, k).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o400)).unwrap();
        }
        let (public, internal, tls) = (free_addr(), free_addr(), free_addr());
        let (server_ca, chain, key) = server_pki();
        std::fs::write(dir.join("internal-tls.pem"), chain).unwrap();
        let p = dir.join("internal-tls-key.pem");
        std::fs::write(&p, key).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o400)).unwrap();
        let d = dir.display();
        let config = format!(
            r#"version = 1
[listeners]
public = "{public}"
internal = "{internal}"
internal_tls = "{tls}"
internal_tls_cert_file = "{d}/internal-tls.pem"
internal_tls_key_file = "{d}/internal-tls-key.pem"
[auth]
origin = "https://auth.test"
[session_store]
backend = "memory"
[secrets]
session_encryption_key_file = "{d}/session-key"
sid_key_file = "{d}/sid-key"
log_hash_key_file = "{d}/log-hash-key"
[limits]
shutdown_grace = "{}ms"
"#,
            grace.as_millis()
        );
        let path = dir.join("abalone.toml");
        std::fs::write(&path, config).unwrap();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_abalone"));
        cmd.arg("--config").arg(&path).arg("serve");
        for (k, _) in std::env::vars_os() {
            let name = k.to_string_lossy();
            if name.starts_with("OTEL_") || name.starts_with("ABALONE_") {
                cmd.env_remove(&k);
            }
        }
        for (k, v) in env {
            cmd.env(k, v);
        }
        let child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        Self {
            child,
            public,
            internal,
            tls,
            server_ca,
            dir,
        }
    }

    /// Panics with the process's error output if it has exited.
    fn alive(&mut self) {
        if let Some(status) = self.child.try_wait().unwrap() {
            let mut err = String::new();
            if let Some(mut e) = self.child.stderr.take() {
                let _ = e.read_to_string(&mut err);
            }
            panic!("abalone exited early ({status}): {err}");
        }
    }

    fn signal(&self, name: &str) {
        let status = Command::new("kill")
            .arg(format!("-{name}"))
            .arg(self.child.id().to_string())
            .status()
            .unwrap();
        assert!(status.success(), "kill -{name}");
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// `GET /readyz` on the internal listener: (status, body), `None` if refused.
async fn readyz(internal: SocketAddr) -> Option<(u16, String)> {
    let mut s = TcpStream::connect(internal).await.ok()?;
    s.write_all(b"GET /readyz HTTP/1.1\r\nhost: internal\r\nconnection: close\r\n\r\n")
        .await
        .ok()?;
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut buf))
        .await
        .ok()?
        .ok()?;
    let text = String::from_utf8_lossy(&buf).into_owned();
    let status = text.get(9..12)?.parse().ok()?;
    let body = text.split_once("\r\n\r\n")?.1.to_owned();
    Some((status, body))
}

async fn drains_on(signal: &str) {
    let mut p = Running::start(&format!("signals-{}", signal.to_lowercase()));
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        p.alive();
        if readyz(p.internal).await == Some((200, "ready".into())) {
            break;
        }
        assert!(Instant::now() < deadline, "never ready");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        tls_healthz(p.tls, &p.server_ca).await.as_deref(),
        Some("HTTP/1.1 200 OK"),
        "internal TLS listener"
    );

    // A request in flight: its body is incomplete, so the endpoint is still reading it.
    let mut req = TcpStream::connect(p.public).await.unwrap();
    req.write_all(
        b"POST /.abalone/logout HTTP/1.1\r\nhost: auth.test\r\n\
          content-type: application/x-www-form-urlencoded\r\ncontent-length: 10\r\n\r\nabc",
    )
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;

    p.signal(signal);
    let signalled = Instant::now();
    // Readiness turns to draining while the request is in flight.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if readyz(p.internal).await == Some((503, "draining".into())) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "readiness never turned to draining"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // New connections to the public listener are refused. Readiness turns first, then the
    // accept loop wakes and closes the socket: allow it a moment.
    let deadline = Instant::now() + Duration::from_secs(2);
    while TcpStream::connect(p.public).await.is_ok() {
        assert!(
            Instant::now() < deadline,
            "the public listener still accepts while draining"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // The in-flight request completes, then the process exits 0.
    req.write_all(b"defghij").await.unwrap();
    let mut resp = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), req.read_to_end(&mut resp))
        .await
        .expect("the in-flight request completes")
        .unwrap();
    assert!(
        resp.starts_with(b"HTTP/1.1 "),
        "{}",
        String::from_utf8_lossy(&resp)
    );
    let status = loop {
        if let Some(s) = p.child.try_wait().unwrap() {
            break s;
        }
        assert!(
            signalled.elapsed() < SHUTDOWN_GRACE,
            "still running after shutdown_grace"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert_eq!(status.code(), Some(0), "{status}");
    assert!(
        TcpStream::connect(p.tls).await.is_err(),
        "TLS listener left"
    );
}

#[tokio::test]
async fn sigterm_drains_and_exits_zero() {
    drains_on("TERM").await;
}

#[tokio::test]
async fn sigint_drains_and_exits_zero() {
    drains_on("INT").await;
}

/// Waits until `p` answers readiness.
async fn ready(p: &mut Running) {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        p.alive();
        if readyz(p.internal).await == Some((200, "ready".into())) {
            return;
        }
        assert!(Instant::now() < deadline, "never ready");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Waits for `p` to exit; its status and the time since `since`. Panics after `limit`.
async fn exit_of(p: &mut Running, since: Instant, limit: Duration) -> (ExitStatus, Duration) {
    loop {
        if let Some(s) = p.child.try_wait().unwrap() {
            return (s, since.elapsed());
        }
        assert!(
            since.elapsed() < limit,
            "still running {:?} after the signal",
            since.elapsed()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// A request still in flight when `shutdown_grace` ends: the process closes it and
/// exits within `shutdown_grace` plus the cleanup budget, `abalone::app::SHUTDOWN_CLEANUP`
/// (configuration.md §2.12; wave C review, CX-RT-04). With `stalled_collector`, the
/// OTLP endpoint accepts connections and never answers, so flushing telemetry takes all
/// of the budget it is given.
async fn exits_by_the_deadline(name: &str, stalled_collector: bool) {
    let grace = Duration::from_secs(2);
    // Holds the collector's connections open, unanswered, for the whole test.
    let collector = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let collector_addr = collector.local_addr().unwrap();
    let held = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((s, _)) = collector.accept().await {
            held.push(s);
        }
    });
    let env = if stalled_collector {
        vec![(
            "OTEL_EXPORTER_OTLP_ENDPOINT",
            format!("http://{collector_addr}"),
        )]
    } else {
        Vec::new()
    };
    let mut p = Running::start_with(name, grace, &env);
    ready(&mut p).await;

    // A request whose body never completes: the endpoint waits for it for 30 s.
    let mut req = TcpStream::connect(p.public).await.unwrap();
    req.write_all(
        b"POST /.abalone/logout HTTP/1.1\r\nhost: auth.test\r\n\
          content-type: application/x-www-form-urlencoded\r\ncontent-length: 10\r\n\r\nabc",
    )
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;

    p.signal("TERM");
    let signalled = Instant::now();
    // The bound, and 2 s of margin for a slow runner to notice the exit.
    let bound = grace + abalone::app::SHUTDOWN_CLEANUP;
    let (status, elapsed) = exit_of(&mut p, signalled, bound + Duration::from_secs(2)).await;
    assert_eq!(status.code(), Some(0), "{status}");
    // The request had all of the grace period.
    assert!(
        elapsed >= grace - Duration::from_millis(200),
        "exited after {elapsed:?}, before shutdown_grace"
    );
    // Closed without a response.
    let mut resp = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), req.read_to_end(&mut resp)).await;
    assert!(
        !resp.starts_with(b"HTTP/1.1 2"),
        "{}",
        String::from_utf8_lossy(&resp)
    );
    held.abort();
}

#[tokio::test]
async fn request_past_the_grace_period_does_not_delay_exit() {
    exits_by_the_deadline("signals-past-grace", false).await;
}

#[tokio::test]
async fn stalled_collector_does_not_delay_exit() {
    exits_by_the_deadline("signals-stalled-collector", true).await;
}
