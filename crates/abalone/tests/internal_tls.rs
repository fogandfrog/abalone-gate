//! The internal TLS listener (configuration.md §2.2, lookup-api.md §2, endpoints.md §6):
//! TLS 1.3 only with hybrid post-quantum key exchange, client certificates verified per
//! application at the lookup API, the JWKS served without `allow_insecure`. Certificates
//! are generated with rcgen; the gateway is built as `abalone serve` builds it.
#![allow(
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::too_many_lines
)]

use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use abalone::app::{self, Gateway};
use abalone::backend::AnyBackend;
use abalone::outbound::{GuardedClient, ProviderClient};
use abalone::rules::JwtRules;
use abalone_core::config;
use abalone_core::policy::{ClaimData, ProviderIdentity, UnixTime};
use abalone_core::secret::SecretBytes;
use abalone_core::validate::{Severity, ValidatedConfig, ValidationOptions, check_with};
use abalone_jwt::Issuer as _;
use abalone_session::{CentralRecord, SidMapRecord};
use abalone_telemetry::{Capture, LineWriter};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
    GeneralSubtree, IsCa, Issuer, KeyPair, KeyUsagePurpose, NameConstraints, SanType,
    date_time_ymd,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::TlsConnector;

const SERVER_NAME: &str = "abalone-internal.test";
const AGENT_SAN: &str = "spiffe://example.test/ns/agent/sa/agent";
/// The DNS name entry `agent` also lists.
const AGENT_DNS: &str = "agent.apps.test";
const OTHER_SAN: &str = "spiffe://example.test/ns/other/sa/other";

// ------------------------------------------------------------------------ certificates

fn test_dir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/test-files")
        .join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write(dir: &Path, name: &str, content: &[u8], mode: u32) -> String {
    let p = dir.join(name);
    std::fs::write(&p, content).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
    p.display().to_string()
}

fn key() -> KeyPair {
    KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap()
}

fn named(cn: &str) -> CertificateParams {
    let mut p = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, cn);
    p.distinguished_name = dn;
    p
}

/// A CA: its issuer and its certificate in PEM.
fn ca(cn: &str) -> (Issuer<'static, KeyPair>, String) {
    let mut p = named(cn);
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let k = key();
    let pem = p.self_signed(&k).unwrap().pem();
    (Issuer::new(p, k), pem)
}

/// An intermediate CA issued by `issuer` whose name constraints permit only DNS names
/// under `dns`: its issuer and its certificate.
fn dns_constrained_intermediate(
    issuer: &Issuer<'_, KeyPair>,
    dns: &str,
) -> (Issuer<'static, KeyPair>, CertificateDer<'static>) {
    let mut p = named("DNS-constrained intermediate");
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    p.use_authority_key_identifier_extension = true;
    p.name_constraints = Some(NameConstraints {
        permitted_subtrees: vec![GeneralSubtree::DnsName(dns.to_owned())],
        excluded_subtrees: Vec::new(),
    });
    let k = key();
    let der = p.signed_by(&k, issuer).unwrap().der().clone();
    (Issuer::new(p, k), der)
}

/// A certificate issued by `issuer`: its chain (the certificate alone) and its key in PEM.
fn leaf(
    issuer: &Issuer<'_, KeyPair>,
    san: SanType,
    usage: ExtendedKeyUsagePurpose,
    expired: bool,
) -> Client {
    let mut p = named("leaf");
    p.subject_alt_names = vec![san];
    p.extended_key_usages = vec![usage];
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    p.use_authority_key_identifier_extension = true;
    if expired {
        p.not_before = date_time_ymd(2020, 1, 1);
        p.not_after = date_time_ymd(2021, 1, 1);
    }
    let k = key();
    let cert = p.signed_by(&k, issuer).unwrap();
    (vec![cert.der().clone()], k.serialize_pem())
}

/// `client` with `intermediate` appended to its chain.
fn via(mut client: Client, intermediate: &CertificateDer<'static>) -> Client {
    client.0.push(intermediate.clone());
    client
}

fn uri(s: &str) -> SanType {
    SanType::URI(s.try_into().unwrap())
}

fn dns(s: &str) -> SanType {
    SanType::DnsName(s.try_into().unwrap())
}

/// A client certificate chain, end entity first, and its key.
type Client = (Vec<CertificateDer<'static>>, String);

struct Pki {
    server_ca: CertificateDer<'static>,
    /// Issued by the `agent` application's CA, with its listed subject.
    agent: Client,
    /// Issued by the `agent` application's CA, with its listed DNS name as a DNS SAN.
    agent_dns: Client,
    /// Issued by the `agent` application's CA, with its listed DNS name as a URI SAN and
    /// no DNS SAN.
    agent_uri_as_dns: Client,
    /// Issued by the `agent` application's CA, with its listed URI as a DNS SAN.
    agent_dns_as_uri: Client,
    /// Issued by an intermediate of the `agent` application's CA whose name constraints
    /// permit only DNS names under `partner.test`, with the listed URI as a URI SAN (URI
    /// SANs are not constrained by DNS name constraints).
    constrained_uri: Client,
    /// As `constrained_uri`, with `agent`'s DNS name as a URI SAN and no DNS SAN.
    constrained_uri_as_dns: Client,
    /// As `constrained_uri`, with `agent`'s DNS name as a DNS SAN, which the name
    /// constraints forbid.
    constrained_dns: Client,
    /// Issued by the `agent` application's CA, with a subject it does not list.
    agent_unlisted: Client,
    /// Expired, otherwise as `agent`.
    agent_expired: Client,
    /// Issued by the `other` application's CA.
    other: Client,
    /// Issued by the `other` application's CA with the subject `agent` lists.
    other_as_agent: Client,
    /// Issued by a CA no application configures.
    stranger: Client,
}

// ------------------------------------------------------------------------ environment

struct SharedCapture(Arc<Capture>);

impl LineWriter for SharedCapture {
    fn write_line(&self, line: &str) -> bool {
        self.0.write_line(line)
    }
}

const CONFIG: &str = r#"
version = 1
[listeners]
internal_tls = "127.0.0.1:9443"
internal_tls_cert_file = "{DIR}/server.pem"
internal_tls_key_file = "{DIR}/server-key.pem"
[auth]
origin = "https://auth.test"
[session_store]
backend = "memory"
[secrets]
session_encryption_key_file = "{DIR}/session-key"
sid_key_file = "{DIR}/sid-key"
log_hash_key_file = "{DIR}/log-hash-key"

[[providers]]
id = "idp-a"
issuer = "https://idp-a.test"
endpoint_hosts = ["idp-a.test"]
client_id = "client-1"
client_secret_file = "{DIR}/client-secret"
id_token_algorithms = ["ES384"]

[[keys]]
alg = "EdDSA"
state = "active"
private_key_file = "{DIR}/ed25519.der"

[[applications]]
id = "agent"
audience = "https://agent.test"
algorithm = "EdDSA"
[applications.lookup]
enabled = true
require_mtls = true
client_ca_file = "{DIR}/agent-ca.pem"
client_cert_subjects = ["spiffe://example.test/ns/agent/sa/agent", "agent.apps.test"]

[[applications]]
id = "other"
audience = "https://other.test"
algorithm = "EdDSA"
[applications.lookup]
enabled = true
require_mtls = true
client_ca_file = "{DIR}/other-ca.pem"
client_cert_subjects = ["spiffe://example.test/ns/other/sa/other"]

[[applications]]
id = "plain"
audience = "https://plain.test"
algorithm = "EdDSA"
[applications.lookup]
enabled = true

[[upstreams]]
id = "u"
url = "http://127.0.0.1:9"
max_request_header_bytes = "64KiB"

[[routes]]
id = "agent"
host = "agent.test"
path = "/"
mode = "browser"
upstream = "u"
application = "agent"
policy = { allow_any_authenticated = true }

[[routes]]
id = "other"
host = "other.test"
path = "/"
mode = "browser"
upstream = "u"
application = "other"
policy = { allow_any_authenticated = true }

[[routes]]
id = "plain"
host = "plain.test"
path = "/"
mode = "browser"
upstream = "u"
application = "plain"
policy = { allow_any_authenticated = true }
"#;

struct Env {
    internal: SocketAddr,
    tls: SocketAddr,
    gateway: Arc<Gateway<AnyBackend, ProviderClient, GuardedClient>>,
    audit: Arc<Capture>,
    pki: Pki,
    stop: Option<oneshot::Sender<()>>,
    served: Option<tokio::task::JoinHandle<()>>,
    dir: PathBuf,
}

impl Env {
    async fn start(name: &str) -> Self {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let dir = test_dir(name);
        for f in ["session-key", "sid-key", "log-hash-key", "client-secret"] {
            let mut k = [0u8; 32];
            aws_lc_rs::rand::fill(&mut k).unwrap();
            write(&dir, f, &k, 0o400);
        }
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let ed = aws_lc_rs::signature::Ed25519KeyPair::generate_pkcs8v1(&rng).unwrap();
        write(&dir, "ed25519.der", ed.as_ref(), 0o400);

        let (server_ca, server_ca_pem) = ca("internal server CA");
        let (server_cert, server_key) = leaf(
            &server_ca,
            dns(SERVER_NAME),
            ExtendedKeyUsagePurpose::ServerAuth,
            false,
        );
        let server_pem = pem_of(&server_cert[0]);
        write(&dir, "server.pem", server_pem.as_bytes(), 0o644);
        write(&dir, "server-key.pem", server_key.as_bytes(), 0o400);
        let (agent_ca, agent_ca_pem) = ca("agent CA");
        let (other_ca, other_ca_pem) = ca("other CA");
        let (stranger_ca, _) = ca("stranger CA");
        write(&dir, "agent-ca.pem", agent_ca_pem.as_bytes(), 0o644);
        write(&dir, "other-ca.pem", other_ca_pem.as_bytes(), 0o644);
        let client = ExtendedKeyUsagePurpose::ClientAuth;
        let (partner, partner_der) = dns_constrained_intermediate(&agent_ca, "partner.test");
        let constrained = |san| via(leaf(&partner, san, client.clone(), false), &partner_der);
        let pki = Pki {
            server_ca: CertificateDer::from_pem_slice(server_ca_pem.as_bytes()).unwrap(),
            agent: leaf(&agent_ca, uri(AGENT_SAN), client.clone(), false),
            agent_dns: leaf(&agent_ca, dns(AGENT_DNS), client.clone(), false),
            agent_uri_as_dns: leaf(&agent_ca, uri(AGENT_DNS), client.clone(), false),
            agent_dns_as_uri: leaf(&agent_ca, dns(AGENT_SAN), client.clone(), false),
            constrained_uri: constrained(uri(AGENT_SAN)),
            constrained_uri_as_dns: constrained(uri(AGENT_DNS)),
            constrained_dns: constrained(dns(AGENT_DNS)),
            agent_unlisted: leaf(
                &agent_ca,
                uri("spiffe://example.test/ns/agent/sa/intruder"),
                client.clone(),
                false,
            ),
            agent_expired: leaf(&agent_ca, uri(AGENT_SAN), client.clone(), true),
            other: leaf(&other_ca, uri(OTHER_SAN), client.clone(), false),
            other_as_agent: leaf(&other_ca, uri(AGENT_SAN), client.clone(), false),
            stranger: leaf(&stranger_ca, uri(AGENT_SAN), client, false),
        };

        let text = CONFIG.replace("{DIR}", &dir.display().to_string());
        let c = config::parse(&text).unwrap_or_else(|e| panic!("{e}\n{text}"));
        // The fixture uses a loopback, plaintext upstream (rules 22 and 8).
        // Keep allow_insecure off: these tests exercise production lookup/TLS rules.
        let report = check_with(&c, ValidationOptions::default(), &JwtRules);
        let unexpected: Vec<String> = report
            .issues
            .iter()
            .filter(|i| {
                i.severity == Severity::Error
                    && i.rule != 22
                    && !(i.rule == 8 && i.at == "upstreams[u].url")
            })
            .map(ToString::to_string)
            .collect();
        assert!(unexpected.is_empty(), "{unexpected:#?}");
        let validated = ValidatedConfig::assume_valid(c);
        let secrets = abalone::load::secrets(validated.config()).unwrap();
        let backend = abalone::load::backend(validated.config()).unwrap();
        let audit = Arc::new(Capture::default());
        let telemetry = Arc::new(abalone::serve::telemetry(
            validated.config(),
            &secrets,
            None,
            Box::new(SharedCapture(Arc::clone(&audit))),
            None,
        ));
        let gateway = Arc::new(
            app::build(
                validated,
                secrets,
                backend,
                ProviderClient::new().unwrap(),
                GuardedClient::new(false).unwrap(),
                telemetry,
            )
            .unwrap(),
        );
        let public_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let internal_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tls_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let internal = internal_l.local_addr().unwrap();
        let tls = tls_l.local_addr().unwrap();
        let (stop, rx) = oneshot::channel::<()>();
        let g = Arc::clone(&gateway);
        let served = tokio::spawn(async move {
            g.serve_with_tls(public_l, internal_l, Some(tls_l), async {
                let _ = rx.await;
            })
            .await;
        });
        Self {
            internal,
            tls,
            gateway,
            audit,
            pki,
            stop: Some(stop),
            served: Some(served),
            dir,
        }
    }

    async fn stop(mut self) {
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(());
        }
        if let Some(h) = self.served.take() {
            tokio::time::timeout(Duration::from_secs(40), h)
                .await
                .expect("drains")
                .unwrap();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }

    /// A fresh session and a token for application `app` naming it (a new session per
    /// call keeps each request under the per-`sid` lookup limit).
    async fn token(&self, app: &str) -> String {
        let s = &self.gateway.shared;
        let now = UnixTime::now();
        let mut id_token = serde_json::Map::new();
        id_token.insert("sub".into(), "alice".into());
        let record = CentralRecord {
            provider: "idp-a".parse().unwrap(),
            identity: ProviderIdentity {
                iss: "https://idp-a.test".into(),
                sub: "alice".into(),
            },
            provider_sid: None,
            auth_time: now,
            auth_time_asserted: true,
            claims: ClaimData {
                id_token,
                userinfo: None,
            },
            groups: Vec::new(),
            id_token: SecretBytes::new(b"id-token".to_vec()),
            created_at: now,
            last_seen: now,
            absolute_expiry: s.sessions.central_absolute_expiry(now),
        };
        let id = s.sessions.create_central(record.clone()).await.unwrap();
        let digest = id.digest();
        let view = abalone::lookup_store::view_of(digest, record);
        let c = s.core.config().config();
        let application = c
            .applications
            .iter()
            .find(|a| a.id.as_str() == app)
            .unwrap();
        let assertion = s.issuer.issue(application, &view, now).unwrap();
        s.sessions
            .record_sid(
                SidMapRecord {
                    sid: assertion.sid.clone(),
                    central: digest,
                    audience: application.audience.clone(),
                    expires: view.absolute_expiry,
                },
                now,
            )
            .await
            .unwrap();
        assertion.compact
    }

    fn denied(&self) -> Vec<Value> {
        self.audit
            .audit()
            .into_iter()
            .filter(|v| v["event"] == "lookup.denied")
            .collect()
    }
}

fn pem_of(der: &CertificateDer<'_>) -> String {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD.encode(der.as_ref());
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

// ------------------------------------------------------------------------ clients

fn client_config(pki: &Pki, client: Option<&Client>) -> rustls::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(pki.server_ca.clone()).unwrap();
    let b = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots);
    match client {
        Some((chain, key)) => b
            .with_client_auth_cert(
                chain.clone(),
                PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap(),
            )
            .unwrap(),
        None => b.with_no_client_auth(),
    }
}

/// One HTTP/1.1 request over `io`; `Err` when the connection fails before a response.
async fn http1<S>(io: S, path: &str, token: Option<&str>) -> Result<(u16, Bytes), String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io))
        .await
        .map_err(|e| e.to_string())?;
    tokio::spawn(conn);
    let mut b = http::Request::builder()
        .method("GET")
        .uri(path)
        .header("host", "abalone-internal");
    if let Some(t) = token {
        b = b.header("authorization", format!("Bearer {t}"));
    }
    let resp = tokio::time::timeout(
        Duration::from_secs(5),
        tx.send_request(b.body(Full::new(Bytes::new())).unwrap()),
    )
    .await
    .map_err(|_| "timeout".to_owned())?
    .map_err(|e| e.to_string())?;
    let status = resp.status().as_u16();
    let body = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| e.to_string())?
        .to_bytes();
    Ok((status, body))
}

/// A request on the internal TLS listener, presenting `client` if any.
async fn over_tls(
    env: &Env,
    client: Option<&Client>,
    path: &str,
    token: Option<&str>,
) -> Result<(u16, Bytes), String> {
    let connector = TlsConnector::from(Arc::new(client_config(&env.pki, client)));
    let tcp = TcpStream::connect(env.tls).await.unwrap();
    let name = ServerName::try_from(SERVER_NAME).unwrap();
    let tls = connector
        .connect(name, tcp)
        .await
        .map_err(|e| e.to_string())?;
    http1(tls, path, token).await
}

/// A request on the plain internal listener.
async fn over_plain(env: &Env, path: &str, token: Option<&str>) -> (u16, Bytes) {
    let tcp = TcpStream::connect(env.internal).await.unwrap();
    http1(tcp, path, token).await.unwrap()
}

fn error_of(body: &Bytes) -> String {
    let v: Value = serde_json::from_slice(body).unwrap_or_default();
    v["error"].as_str().unwrap_or_default().to_owned()
}

// ------------------------------------------------------------------------ tests

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn internal_tls_listener() {
    let env = Env::start("internal-tls").await;
    let pki = &env.pki;
    let identity = abalone_jwt::lookup::IDENTITY_PATH;

    // TLS 1.3 with the hybrid post-quantum group, no client certificate needed for the
    // health and JWKS endpoints.
    {
        let connector = TlsConnector::from(Arc::new(client_config(pki, None)));
        let tcp = TcpStream::connect(env.tls).await.unwrap();
        let tls = connector
            .connect(ServerName::try_from(SERVER_NAME).unwrap(), tcp)
            .await
            .unwrap();
        let (_, conn) = tls.get_ref();
        assert_eq!(
            conn.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        assert_eq!(
            conn.negotiated_key_exchange_group().map(|g| g.name()),
            Some(rustls::NamedGroup::X25519MLKEM768)
        );
        let (status, body) = http1(tls, "/healthz", None).await.unwrap();
        assert_eq!((status, &body[..]), (200, &b"ok"[..]));
    }
    let (status, body) = over_tls(&env, None, "/jwks.json", None).await.unwrap();
    assert_eq!(status, 200);
    let jwks: Value = serde_json::from_slice(&body).unwrap();
    assert!(!jwks["keys"].as_array().unwrap().is_empty(), "{jwks}");
    // The plain listener does not serve the JWKS without `allow_insecure`.
    assert_eq!(over_plain(&env, "/jwks.json", None).await.0, 404);

    // Lookup with the application's client certificate: served.
    let t = env.token("agent").await;
    let (status, body) = over_tls(&env, Some(&pki.agent), identity, Some(&t))
        .await
        .unwrap();
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let v: Value = serde_json::from_slice(&body).unwrap();
    assert!(v["sub"].as_str().unwrap().starts_with("u1."), "{v}");
    // The scheme is case-insensitive here as in the lookup service.
    {
        let connector = TlsConnector::from(Arc::new(client_config(pki, Some(&pki.agent))));
        let tcp = TcpStream::connect(env.tls).await.unwrap();
        let tls = connector
            .connect(ServerName::try_from(SERVER_NAME).unwrap(), tcp)
            .await
            .unwrap();
        let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .unwrap();
        tokio::spawn(conn);
        let t = env.token("agent").await;
        let req = http::Request::builder()
            .uri(identity)
            .header("host", "abalone-internal")
            .header("authorization", format!("bearer {t}"))
            .body(Full::new(Bytes::new()))
            .unwrap();
        assert_eq!(tx.send_request(req).await.unwrap().status(), 200);
    }

    // Without a client certificate on TLS: `mtls_required`. The plain listener serves no
    // lookup outside development (lookup-api.md §2): 404.
    let t = env.token("agent").await;
    let (status, body) = over_tls(&env, None, identity, Some(&t)).await.unwrap();
    assert_eq!((status, error_of(&body)), (403, "mtls_required".into()));
    let t = env.token("agent").await;
    assert_eq!(over_plain(&env, identity, Some(&t)).await.0, 404);

    // A certificate from the right CA whose subject the application does not list.
    let t = env.token("agent").await;
    let (status, body) = over_tls(&env, Some(&pki.agent_unlisted), identity, Some(&t))
        .await
        .unwrap();
    assert_eq!((status, error_of(&body)), (403, "mtls_required".into()));

    // Another application's certificate: valid for that application only.
    let t = env.token("agent").await;
    let (status, body) = over_tls(&env, Some(&pki.other), identity, Some(&t))
        .await
        .unwrap();
    assert_eq!((status, error_of(&body)), (403, "mtls_required".into()));
    // Even with the subject the first application lists: the CA must be its own.
    let t = env.token("agent").await;
    let (status, body) = over_tls(&env, Some(&pki.other_as_agent), identity, Some(&t))
        .await
        .unwrap();
    assert_eq!((status, error_of(&body)), (403, "mtls_required".into()));
    let t = env.token("other").await;
    let (status, body) = over_tls(&env, Some(&pki.other), identity, Some(&t))
        .await
        .unwrap();
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));

    // A certificate from a CA no application configures, or an expired one: the
    // handshake fails, so no request is answered.
    let t = env.token("agent").await;
    let r = over_tls(&env, Some(&pki.stranger), identity, Some(&t)).await;
    assert!(r.is_err(), "unknown CA answered: {r:?}");
    let t = env.token("agent").await;
    let r = over_tls(&env, Some(&pki.agent_expired), identity, Some(&t)).await;
    assert!(r.is_err(), "expired certificate answered: {r:?}");

    // An application without `require_mtls`: served on TLS with or without a certificate,
    // never on the plain listener outside development.
    let t = env.token("plain").await;
    assert_eq!(
        over_tls(&env, None, identity, Some(&t)).await.unwrap().0,
        200
    );
    let t = env.token("plain").await;
    assert_eq!(over_plain(&env, identity, Some(&t)).await.0, 404);

    // Audit: the refusals name the application and `mtls_required`.
    let denied = env.denied();
    assert!(!denied.is_empty());
    assert!(
        denied
            .iter()
            .all(|v| v["reason"] == "mtls_required" && v["application"] == "agent"),
        "{denied:#?}"
    );
    // Every lookup event carries its request context: a request ID of its own, the TCP
    // peer, and the listed subject of the verified client certificate, if any. None of
    // the refused ones had a listed subject verified against `agent`'s CA.
    let lookups: Vec<Value> = env
        .audit
        .audit()
        .into_iter()
        .filter(|v| v["event"] == "lookup.served" || v["event"] == "lookup.denied")
        .collect();
    let mut ids = std::collections::HashSet::new();
    for v in &lookups {
        let id = v["request_id"].as_str().unwrap();
        assert!(
            id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()),
            "{v}"
        );
        assert!(ids.insert(id.to_owned()), "request id reused: {v}");
        assert_eq!(v["client_ip"], "127.0.0.1", "{v}");
        assert_eq!(v["host"], Value::Null, "{v}");
    }
    assert!(
        denied.iter().all(|v| v["client_cert"] == Value::Null),
        "{denied:#?}"
    );
    let served_by = |app: &str| -> Vec<Value> {
        lookups
            .iter()
            .filter(|v| v["event"] == "lookup.served" && v["application"] == app)
            .map(|v| v["client_cert"].clone())
            .collect()
    };
    assert_eq!(
        served_by("agent"),
        vec![Value::from("spiffe://example.test/ns/agent/sa/agent"); 2]
    );
    assert_eq!(
        served_by("other"),
        vec![Value::from("spiffe://example.test/ns/other/sa/other")]
    );
    assert_eq!(served_by("plain"), vec![Value::Null]);

    // Plain HTTP to the TLS port gets no HTTP response.
    let mut tcp = TcpStream::connect(env.tls).await.unwrap();
    tcp.write_all(b"GET /healthz HTTP/1.1\r\nhost: abalone-internal\r\n\r\n")
        .await
        .unwrap();
    let mut got = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), tcp.read_to_end(&mut got)).await;
    assert!(
        !got.starts_with(b"HTTP/"),
        "{}",
        String::from_utf8_lossy(&got)
    );

    // A TLS 1.2 client is refused.
    let mut roots = rustls::RootCertStore::empty();
    roots.add(pki.server_ca.clone()).unwrap();
    let tls12 = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS12])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let tcp = TcpStream::connect(env.tls).await.unwrap();
    let r = TlsConnector::from(Arc::new(tls12))
        .connect(ServerName::try_from(SERVER_NAME).unwrap(), tcp)
        .await;
    assert!(r.is_err(), "TLS 1.2 accepted");

    // Shutdown stops the TLS listener with the internal one.
    let tls_addr = env.tls;
    env.stop().await;
    assert!(TcpStream::connect(tls_addr).await.is_err());
}

/// A SAN satisfies only a `client_cert_subjects` entry of its own type (configuration.md
/// §2.9.2; wave C review, CX-RT-01): a URI SAN spelled like a listed DNS name does not, even
/// from an intermediate whose DNS name constraints let it issue any URI SAN.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_certificate_sans_keep_their_type() {
    /// An identity lookup for `agent`, presenting `client`.
    async fn lookup(env: &Env, client: &Client) -> Result<(u16, Bytes), String> {
        let t = env.token("agent").await;
        over_tls(
            env,
            Some(client),
            abalone_jwt::lookup::IDENTITY_PATH,
            Some(&t),
        )
        .await
    }
    let env = Env::start("internal-tls-sans").await;
    let pki = &env.pki;

    // The listed DNS name as a DNS SAN, the listed URI as a URI SAN through the
    // constrained intermediate (DNS constraints do not apply to URI SANs): served.
    for (name, client) in [
        ("agent_dns", &pki.agent_dns),
        ("constrained_uri", &pki.constrained_uri),
    ] {
        let (status, body) = lookup(&env, client).await.unwrap();
        assert_eq!(status, 200, "{name}: {}", String::from_utf8_lossy(&body));
    }
    // Each listed name under the other type: refused, from the application's CA and from
    // the constrained intermediate alike.
    for (name, client) in [
        ("agent_uri_as_dns", &pki.agent_uri_as_dns),
        ("agent_dns_as_uri", &pki.agent_dns_as_uri),
        ("constrained_uri_as_dns", &pki.constrained_uri_as_dns),
    ] {
        let (status, body) = lookup(&env, client).await.unwrap();
        assert_eq!(
            (status, error_of(&body)),
            (403, "mtls_required".into()),
            "{name}"
        );
    }
    // The constraints themselves hold: the listed DNS name as a DNS SAN from the
    // intermediate fails the handshake.
    let r = lookup(&env, &pki.constrained_dns).await;
    assert!(r.is_err(), "name constraints not enforced: {r:?}");
    let denied = env.denied();
    assert_eq!(denied.len(), 3, "{denied:#?}");
    env.stop().await;
}

/// Both internal listeners draw on one connection budget, `INTERNAL_MAX_CONNECTIONS`
/// (configuration.md §2.12, endpoints.md §6; wave C review, CX-RT-03): connections held
/// open on the TLS listener leave the plain one short, and closing them frees room there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn internal_listeners_share_one_connection_budget() {
    let env = Env::start("internal-tls-budget").await;
    let half = abalone_proxy::INTERNAL_MAX_CONNECTIONS / 2;
    // Connections that send nothing: each holds a permit until `header_read_timeout`
    // (10 s), well past the end of this test's waits.
    let mut tls_held = Vec::with_capacity(half);
    for _ in 0..half {
        tls_held.push(TcpStream::connect(env.tls).await.unwrap());
    }
    let mut plain_held = Vec::with_capacity(half);
    for _ in 0..half {
        plain_held.push(TcpStream::connect(env.internal).await.unwrap());
    }
    // The budget is spent: a health check on the plain listener waits in the accept
    // queue. With a budget per listener it would be answered at once.
    let mut probe = TcpStream::connect(env.internal).await.unwrap();
    probe
        .write_all(b"GET /healthz HTTP/1.1\r\nhost: internal\r\nconnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    let early = tokio::time::timeout(Duration::from_secs(1), probe.read_to_end(&mut buf)).await;
    assert!(
        early.is_err() && buf.is_empty(),
        "answered with the budget spent: {}",
        String::from_utf8_lossy(&buf)
    );
    // Closing the TLS connections frees permits for the plain listener.
    drop(tls_held);
    tokio::time::timeout(Duration::from_secs(5), probe.read_to_end(&mut buf))
        .await
        .expect("answered once the TLS connections closed")
        .unwrap();
    assert!(
        buf.starts_with(b"HTTP/1.1 200"),
        "{}",
        String::from_utf8_lossy(&buf)
    );
    drop(plain_held);
    env.stop().await;
}
