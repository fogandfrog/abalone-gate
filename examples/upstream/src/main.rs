//! Runs the example upstream application.
//!
//! ```text
//! ABALONE_ISSUER=https://auth.example.com \
//! ABALONE_AUDIENCE=https://wiki.example.com \
//! ABALONE_ALGORITHM=EdDSA \
//! ABALONE_JWKS_FILE=/etc/wiki/abalone-jwks.json \
//! ABALONE_LOOKUP_URL=https://abalone-internal.auth.svc:8443 \
//! ABALONE_LOOKUP_CA_FILE=/etc/wiki/abalone-internal-ca.pem \
//! LISTEN=0.0.0.0:8080 \
//! abalone-example-upstream
//! ```
//!
//! The lookup API is reached over TLS, its certificate verified against the internal CA
//! in `ABALONE_LOOKUP_CA_FILE`. For local development against Abalone's plain internal
//! listener (served only with `[development] allow_insecure`), set
//! `ABALONE_LOOKUP_URL=http://…` and `ABALONE_LOOKUP_INSECURE=1`. Without
//! `ABALONE_LOOKUP_URL` the lookup API is not used.

use std::error::Error;
use std::sync::Arc;

use abalone_example_upstream::{App, LookupSettings, Settings, keys_from_jwks};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;

fn var(name: &str) -> Result<String, String> {
    std::env::var(name).map_err(|_| format!("{name} is not set"))
}

fn lookup_settings() -> Result<Option<LookupSettings>, Box<dyn Error>> {
    let Ok(url) = std::env::var("ABALONE_LOOKUP_URL") else {
        return Ok(None);
    };
    if std::env::var("ABALONE_LOOKUP_INSECURE").is_ok_and(|v| v == "1") {
        return Ok(Some(LookupSettings::Insecure { url }));
    }
    let ca_file = var("ABALONE_LOOKUP_CA_FILE")?;
    let ca_pem = std::fs::read(&ca_file).map_err(|e| format!("{ca_file}: {e}"))?;
    Ok(Some(LookupSettings::Tls { url, ca_pem }))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let raw = var("ABALONE_ALGORITHM")?;
    let names = if raw.trim_start().starts_with('[') {
        serde_json::from_str(&raw)?
    } else {
        serde_json::Value::String(raw)
    };
    let explicit = std::env::var_os("ABALONE_FORMAT")
        .map(|s| s.into_string().map_err(|_| "invalid format"))
        .transpose()?;
    let (algorithm, format) = abalone_verify::Algorithm::configured(&names, explicit.as_deref())?;
    let jwks = std::fs::read_to_string(var("ABALONE_JWKS_FILE")?)?;
    let app = Arc::new(App::with_format(
        Settings {
            issuer: var("ABALONE_ISSUER")?,
            audience: var("ABALONE_AUDIENCE")?,
            algorithm,
            keys: keys_from_jwks(&jwks, algorithm)?,
            lookup: lookup_settings()?,
        },
        format,
    )?);
    let listen = std::env::var("LISTEN").unwrap_or_else(|_| "127.0.0.1:8080".to_owned());
    let listener = TcpListener::bind(&listen).await?;
    loop {
        let (stream, _) = listener.accept().await?;
        let app = Arc::clone(&app);
        tokio::spawn(async move {
            let service = service_fn(move |req| {
                let app = Arc::clone(&app);
                async move { Ok::<_, std::convert::Infallible>(app.handle(req).await) }
            });
            // A failed connection concerns only that client.
            let _ = http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
    }
}
