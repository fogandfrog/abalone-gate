use super::*;
use http_body_util::{BodyExt, Empty, Limited};
use hyper::{
    HeaderMap, Request, Uri,
    body::{Bytes, Incoming},
};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::TokioExecutor,
};
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};

pub struct Endpoint {
    uri: Uri,
    client: Client<HttpsConnector<HttpConnector>, Empty<Bytes>>,
    pub trust: Vec<u8>,
}
impl Endpoint {
    pub fn new(
        url: &str,
        ca: Option<&PathBuf>,
        mtls: Option<(&PathBuf, &PathBuf)>,
    ) -> Result<Self> {
        let uri = url.parse::<Uri>().map_err(|_| Unavailable)?;
        if uri.scheme_str() != Some("https") || uri.host().is_none() || url.contains(['#', '@']) {
            return Err(Unavailable);
        }
        let trust = match ca {
            Some(p) => fs::read(p)?,
            None => [
                "/etc/ssl/certs/ca-certificates.crt",
                "/etc/ssl/cert.pem",
                "/etc/pki/tls/certs/ca-bundle.crt",
            ]
            .iter()
            .find_map(|p| fs::read(p).ok())
            .ok_or(Unavailable)?,
        };
        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(&trust) {
            roots
                .add(cert.map_err(|_| Unavailable)?)
                .map_err(|_| Unavailable)?;
        }
        if roots.is_empty() {
            return Err(Unavailable);
        }
        let cfg = ClientConfig::builder_with_provider(
            rustls::crypto::aws_lc_rs::default_provider().into(),
        )
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| Unavailable)?
        .with_root_certificates(roots);
        let cfg = if let Some((cert, key)) = mtls {
            let chain = CertificateDer::pem_slice_iter(&fs::read(cert)?)
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|_| Unavailable)?;
            let key = PrivateKeyDer::from_pem_file(key).map_err(|_| Unavailable)?;
            cfg.with_client_auth_cert(chain, key)
                .map_err(|_| Unavailable)?
        } else {
            cfg.with_no_client_auth()
        };
        let connector = HttpsConnectorBuilder::new()
            .with_tls_config(cfg)
            .https_only()
            .enable_http1()
            .build();
        Ok(Self {
            uri,
            client: Client::builder(TokioExecutor::new()).build(connector),
            trust,
        })
    }
    pub async fn get(&self, token: Option<&str>, limit: usize) -> Result<(HeaderMap, Bytes)> {
        timeout(Duration::from_secs(2), async {
            let mut req = Request::get(self.uri.clone());
            if let Some(t) = token {
                req = req.header(
                    "authorization",
                    abalone_verify::lookup_authorization(t.as_bytes()),
                );
            }
            let res = self
                .client
                .request(req.body(Empty::new()).map_err(|_| Unavailable)?)
                .await
                .map_err(|_| Unavailable)?;
            match res.status().as_u16() {
                200 => {}
                401 if token.is_some() => return Err(Invalid),
                _ => return Err(Unavailable),
            }
            let (parts, body) = res.into_parts();
            Ok((parts.headers, read(body, limit).await?))
        })
        .await
        .map_err(|_| Unavailable)?
    }
}
pub async fn read(body: Incoming, limit: usize) -> Result<Bytes> {
    Ok(Limited::new(body, limit)
        .collect()
        .await
        .map_err(|_| Unavailable)?
        .to_bytes())
}
