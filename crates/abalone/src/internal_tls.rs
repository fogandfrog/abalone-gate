//! The internal TLS listener (configuration.md §2.2, lookup-api.md §2): the internal
//! endpoints over TLS 1.3, with client certificates verified against the applications'
//! `client_ca_file`.
//!
//! The handshake accepts a connection without a client certificate, and one whose
//! certificate chains to any application's CA; a certificate that chains to none of them,
//! or has expired, fails the handshake. At the lookup API the certificate is verified a
//! second time against the CA of the application the token names, so a certificate from
//! another application's CA names no subject (lookup answers `mtls_required`).

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use abalone_core::config::Config;
use abalone_core::san::San;
use abalone_core::secret::read_secret_file;
use rustls::RootCertStore;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, UnixTime};
use rustls::server::danger::ClientCertVerifier;
use rustls::server::{NoServerSessionStorage, WebPkiClientVerifier};
use tokio::net::TcpStream;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

/// What a connection on the internal TLS listener presented; inserted into the extensions
/// of every request on it (its absence means the plain internal listener).
#[derive(Clone, Debug)]
pub struct TlsPeer {
    /// The client certificate chain, end entity first; empty without one.
    pub certs: Arc<[CertificateDer<'static>]>,
}

/// The listener's TLS server and the per-application client certificate verifiers.
#[derive(Clone)]
pub struct InternalTls {
    acceptor: TlsAcceptor,
    /// Application audience → a verifier over that application's `client_ca_file` only.
    clients: Arc<HashMap<String, Arc<dyn ClientCertVerifier>>>,
}

impl std::fmt::Debug for InternalTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InternalTls").finish_non_exhaustive()
    }
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    // The same provider as outbound TLS: hybrid post-quantum key exchange first.
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

fn read_certs(path: &Path, what: &str) -> Result<Vec<CertificateDer<'static>>, String> {
    let pem = abalone_core::secret::read_trusted_file(path)
        .map_err(|e| format!("{what} ({}): {e}", path.display()))?;
    let err = || format!("{what} ({}): not a PEM certificate file", path.display());
    let certs: Vec<_> = CertificateDer::pem_slice_iter(&pem)
        .collect::<Result<_, _>>()
        .map_err(|_| err())?;
    if certs.is_empty() {
        return Err(err());
    }
    Ok(certs)
}

fn roots(path: &Path, what: &str) -> Result<RootCertStore, String> {
    let mut roots = RootCertStore::empty();
    for cert in read_certs(path, what)? {
        roots
            .add(cert)
            .map_err(|e| format!("{what} ({}): {e}", path.display()))?;
    }
    Ok(roots)
}

fn verifier(roots: RootCertStore, what: &str) -> Result<Arc<dyn ClientCertVerifier>, String> {
    WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider())
        .allow_unauthenticated()
        .build()
        .map_err(|e| format!("{what}: {e}"))
}

impl InternalTls {
    /// Reads the listener's certificate chain and key and every application's
    /// `client_ca_file`. `None` without `listeners.internal_tls`.
    pub fn from_config(c: &Config) -> Result<Option<Self>, String> {
        let l = &c.listeners;
        if l.internal_tls.is_none() {
            return Ok(None);
        }
        let (Some(cert_file), Some(key_file)) =
            (&l.internal_tls_cert_file, &l.internal_tls_key_file)
        else {
            return Err(
                "listeners.internal_tls needs internal_tls_cert_file and internal_tls_key_file"
                    .to_owned(),
            );
        };
        let chain = read_certs(cert_file, "listeners.internal_tls_cert_file")?;
        let key_err = |e: String| {
            format!(
                "listeners.internal_tls_key_file ({}): {e}",
                key_file.0.display()
            )
        };
        let key_pem = read_secret_file(&key_file.0).map_err(|e| key_err(e.to_string()))?;
        let key = PrivateKeyDer::from_pem_slice(key_pem.expose())
            .map_err(|_| key_err("not a PEM private key".to_owned()))?;

        let mut all = RootCertStore::empty();
        let mut clients = HashMap::new();
        for a in &c.applications {
            let Some(ca) = &a.lookup.client_ca_file else {
                continue;
            };
            let what = format!("applications[{}].lookup.client_ca_file", a.id);
            let app_roots = roots(ca, &what)?;
            all.roots.extend(app_roots.roots.iter().cloned());
            clients.insert(a.audience.clone(), verifier(app_roots, &what)?);
        }
        let builder = rustls::ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| format!("listeners.internal_tls: {e}"))?;
        let builder = if all.is_empty() {
            builder.with_no_client_auth()
        } else {
            builder.with_client_cert_verifier(verifier(all, "client_ca_file")?)
        };
        let mut config = builder
            .with_single_cert(chain, key)
            .map_err(|e| format!("listeners.internal_tls_cert_file: {e}"))?;
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        // No resumption: every connection presents (and has verified) its certificate.
        config.session_storage = Arc::new(NoServerSessionStorage {});
        config.send_tls13_tickets = 0;
        Ok(Some(Self {
            acceptor: TlsAcceptor::from(Arc::new(config)),
            clients: Arc::new(clients),
        }))
    }

    /// The TLS handshake of one accepted connection; `None` when it fails.
    pub async fn accept(&self, stream: TcpStream) -> Option<(TlsStream<TcpStream>, TlsPeer)> {
        let tls = self.acceptor.accept(stream).await.ok()?;
        let certs: Arc<[CertificateDer<'static>]> = match tls.get_ref().1.peer_certificates() {
            Some(c) => Arc::from(c.to_vec()),
            None => Arc::from(Vec::new()),
        };
        Some((tls, TlsPeer { certs }))
    }

    /// The SANs of `peer`'s certificate when it chains to the `client_ca_file` of the
    /// application whose audience is `audience`; empty otherwise. Each keeps its type
    /// (configuration.md §2.9.2): URI SANs that are absolute URIs and DNS SANs that are DNS
    /// names; any other is left out (webpki checks only that a URI SAN is UTF-8, so a
    /// certificate whose DNS name constraints allowed it could otherwise present a URI SAN
    /// `admin.example.com` as if it were that DNS name).
    #[must_use]
    pub fn client_sans(&self, audience: &str, peer: &TlsPeer) -> Vec<San> {
        let Some(verifier) = self.clients.get(audience) else {
            return Vec::new();
        };
        let Some((end_entity, intermediates)) = peer.certs.split_first() else {
            return Vec::new();
        };
        if verifier
            .verify_client_cert(end_entity, intermediates, UnixTime::now())
            .is_err()
        {
            return Vec::new();
        }
        let Ok(cert) = webpki::EndEntityCert::try_from(end_entity) else {
            return Vec::new();
        };
        cert.valid_uri_names()
            .filter_map(San::uri)
            .chain(cert.valid_dns_names().filter_map(San::dns))
            .collect()
    }
}
