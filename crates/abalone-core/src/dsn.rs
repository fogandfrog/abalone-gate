//! The error reporting DSN (configuration.md §2.13): the address and public key that Sentry
//! and GlitchTip give a project, `https://<key>@<host>[:port][/<prefix>]/<project id>`.
//! It is read from a secret file; no error quotes it.

use std::fmt;
use std::net::IpAddr;
use std::path::Path;

use crate::secret::{SecretString, read_secret_file};

/// A parsed DSN.
#[derive(Clone)]
pub struct Dsn {
    endpoint: String,
    key: SecretString,
}

impl fmt::Debug for Dsn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Dsn").finish_non_exhaustive()
    }
}

const SHAPE: &str = "not a DSN of the form https://<key>@<host>/<project id>";

impl Dsn {
    /// Parses a DSN. `https://` only, or `http://` to a loopback host, unless
    /// `allow_insecure`: the rule of the OTLP endpoints.
    pub fn parse(text: &str, allow_insecure: bool) -> Result<Self, &'static str> {
        if text.contains(['?', '#']) {
            return Err("a DSN has no query or fragment");
        }
        let (scheme, rest) = text.split_once("://").ok_or(SHAPE)?;
        let (authority, path) = rest.split_once('/').ok_or(SHAPE)?;
        let (key, host) = authority.split_once('@').ok_or(SHAPE)?;
        if key.contains(':') {
            return Err("the DSN carries a secret key (<key>:<secret>@); use the one without");
        }
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err(SHAPE);
        }
        let (prefix, project) = path.rsplit_once('/').unwrap_or(("", path));
        if project.is_empty() || !project.bytes().all(|b| b.is_ascii_digit()) {
            return Err(SHAPE);
        }
        let scheme = scheme.to_ascii_lowercase();
        let slash = if prefix.is_empty() { "" } else { "/" };
        let endpoint = format!("{scheme}://{host}{slash}{prefix}/api/{project}/envelope/");
        let uri: http::Uri = endpoint.parse().map_err(|_| SHAPE)?;
        if uri.authority().is_none_or(|a| a.as_str().contains('@')) {
            return Err(SHAPE);
        }
        let loopback = uri.host().is_some_and(|h| {
            h.eq_ignore_ascii_case("localhost")
                || h.trim_start_matches('[')
                    .trim_end_matches(']')
                    .parse::<IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
        });
        match scheme.as_str() {
            "https" => {}
            "http" if loopback || allow_insecure => {}
            _ => {
                return Err(
                    "the DSN must be https://, or http:// to a loopback host (localhost, 127.0.0.0/8, ::1)",
                );
            }
        }
        Ok(Self {
            endpoint,
            key: SecretString::new(key.to_owned()),
        })
    }

    /// Reads a DSN from a secret file (configuration.md §1). Surrounding whitespace is
    /// ignored.
    pub fn read(path: &Path, allow_insecure: bool) -> Result<Self, String> {
        let bytes = read_secret_file(path).map_err(|e| e.to_string())?;
        let text = std::str::from_utf8(bytes.expose()).map_err(|_| "not UTF-8".to_owned())?;
        Self::parse(text.trim(), allow_insecure).map_err(str::to_owned)
    }

    /// The URL error reports are posted to. Holds no key.
    #[must_use]
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// The project's public key.
    #[must_use]
    pub fn key(&self) -> &SecretString {
        &self.key
    }
}

#[cfg(test)]
mod tests {
    use super::Dsn;

    #[test]
    fn endpoints() {
        for (dsn, endpoint) in [
            (
                "https://abc123@errors.example.com/7",
                "https://errors.example.com/api/7/envelope/",
            ),
            (
                "HTTPS://a-b@errors.example.com:8443/glitchtip/7",
                "https://errors.example.com:8443/glitchtip/api/7/envelope/",
            ),
            (
                "http://abc@127.0.0.1:8000/1",
                "http://127.0.0.1:8000/api/1/envelope/",
            ),
            ("http://abc@[::1]/1", "http://[::1]/api/1/envelope/"),
        ] {
            let d = Dsn::parse(dsn, false).unwrap();
            assert_eq!(d.endpoint(), endpoint);
            assert!(!format!("{d:?}").contains("abc"));
        }
    }

    #[test]
    fn refused() {
        for dsn in [
            "",
            "https://errors.example.com/7",
            "https://@errors.example.com/7",
            "https://abc@errors.example.com",
            "https://abc@errors.example.com/",
            "https://abc@errors.example.com/seven",
            "https://abc:secret@errors.example.com/7",
            "https://abc@x@errors.example.com/7",
            "https://abc@/7",
            "https://abc@errors.example.com/7?x=1",
            "https://abc@errors.example.com/7#x",
            "https://abc@errors.example.com/a b/7",
            "http://abc@errors.example.com/7",
            "http://abc@localhost.example.com/7",
            "ftp://abc@localhost/7",
        ] {
            assert!(Dsn::parse(dsn, false).is_err(), "{dsn} must be refused");
        }
        assert!(Dsn::parse("http://abc@glitchtip.svc/7", true).is_ok());
        assert!(Dsn::parse("ftp://abc@localhost/7", true).is_err());
    }
}
