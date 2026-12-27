//! Profile picture fetching for the lookup API (lookup-api.md §5): the URL is `https`,
//! without userinfo or a non-default port, on a host in the provider's `picture_hosts`;
//! every resolved address is public ([`crate::outbound`]); redirects are followed at most
//! twice and only to such URLs; the response is an image of an accepted type, checked by
//! magic bytes, of at most 256 KiB. A fetch that served no picture is remembered for a
//! while ([`Failures`]), so that it is not repeated on every lookup.

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Mutex, PoisonError};

use abalone_core::policy::UnixTime;
use abalone_jwt::lookup::{MAX_PICTURE_BYTES, PictureError, sniff_picture};
use bytes::Bytes;
use http::header::{CONTENT_TYPE, LOCATION};

use crate::outbound::{GuardedClient, OutboundError};

/// Redirects followed at most.
pub const MAX_REDIRECTS: usize = 2;

/// Accepted `Content-Type` values (parameters ignored).
const IMAGE_TYPES: [&str; 4] = ["image/png", "image/jpeg", "image/webp", "image/gif"];

/// Whether `url` may be fetched: `https`, no userinfo, default port, host allowlisted.
#[must_use]
pub fn allowed_url(url: &url::Url, hosts: &[String]) -> bool {
    url.scheme() == "https"
        && url.username().is_empty()
        && url.password().is_none()
        && url.port().is_none()
        && url
            .host_str()
            .is_some_and(|h| hosts.iter().any(|a| a.eq_ignore_ascii_case(h)))
}

/// One GET, without following redirects.
pub trait Fetch: Send + Sync + 'static {
    fn get(
        &self,
        hosts: &[String],
        url: &url::Url,
    ) -> impl Future<Output = Result<http::Response<Bytes>, OutboundError>> + Send;
}

impl Fetch for GuardedClient {
    async fn get(
        &self,
        hosts: &[String],
        url: &url::Url,
    ) -> Result<http::Response<Bytes>, OutboundError> {
        let req = http::Request::get(url.as_str())
            .header(http::header::ACCEPT, "image/*")
            .body(Bytes::new())
            .map_err(|_| OutboundError::Refused)?;
        self.send(hosts, req).await
    }
}

/// Fetches the picture at `url`. `Ok(None)`: no acceptable picture (404 `no_picture`);
/// `Err(Provider)`: the host could not be reached or failed (502).
pub async fn fetch<F: Fetch>(
    f: &F,
    url: &str,
    hosts: &[String],
) -> Result<Option<Vec<u8>>, PictureError> {
    let Ok(mut current) = url::Url::parse(url) else {
        return Ok(None);
    };
    for _ in 0..=MAX_REDIRECTS {
        if !allowed_url(&current, hosts) {
            return Ok(None);
        }
        let resp = match f.get(hosts, &current).await {
            Ok(r) => r,
            Err(OutboundError::Refused | OutboundError::TooLarge) => return Ok(None),
            Err(OutboundError::Failed) => return Err(PictureError::Provider),
        };
        let status = resp.status();
        if status.is_redirection() {
            let Some(next) = resp
                .headers()
                .get(LOCATION)
                .and_then(|l| l.to_str().ok())
                .and_then(|l| current.join(l).ok())
            else {
                return Ok(None);
            };
            current = next;
            continue;
        }
        if status.is_server_error() {
            return Err(PictureError::Provider);
        }
        if status != http::StatusCode::OK {
            return Ok(None);
        }
        let declared = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            .map(|v| v.trim().to_ascii_lowercase());
        let body = resp.into_body();
        if body.len() > MAX_PICTURE_BYTES {
            return Ok(None);
        }
        let sniffed = sniff_picture(&body);
        return Ok(match (declared, sniffed) {
            (Some(d), Some(s)) if d == s && IMAGE_TYPES.contains(&s) => Some(body.to_vec()),
            _ => None,
        });
    }
    Ok(None)
}

/// How long a refused fetch (`Ok(None)`: not an accepted image, too large, a status other
/// than 200 or a redirect, a URL or redirect outside the rules) is remembered, in seconds.
pub const REFUSED_TTL_S: u64 = 600;
/// How long a failed fetch (`Err(Provider)`: unreachable, timeout, 5xx) is remembered, in
/// seconds.
pub const FAILED_TTL_S: u64 = 60;
/// Most fetch failures remembered by one replica.
pub const MAX_FAILURES: usize = 10_000;

/// The outcome of a fetch that served no picture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Failure {
    /// `Ok(None)`.
    Refused,
    /// `Err(PictureError::Provider)`.
    Provider,
}

/// Recent fetches that served no picture, per provider and URL (lookup-api.md §5): a
/// lookup within [`REFUSED_TTL_S`] or [`FAILED_TTL_S`] of one gets the same answer without
/// a new fetch. Keyed by a SHA-256 of the provider and URL, so an entry has a fixed size;
/// at most [`MAX_FAILURES`] entries, expired ones dropped first when full, and nothing is
/// added while it stays full.
#[derive(Debug, Default)]
pub struct Failures {
    map: Mutex<HashMap<[u8; 32], (UnixTime, Failure)>>,
}

impl Failures {
    fn key(provider: &str, url: &str) -> [u8; 32] {
        let mut ctx = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
        ctx.update(provider.as_bytes());
        ctx.update(b"\0");
        ctx.update(url.as_bytes());
        let mut out = [0u8; 32];
        out.copy_from_slice(ctx.finish().as_ref());
        out
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<[u8; 32], (UnixTime, Failure)>> {
        self.map.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The remembered answer for `url` of `provider`, if a fetch of it failed recently.
    #[must_use]
    pub fn get(
        &self,
        provider: &str,
        url: &str,
        now: UnixTime,
    ) -> Option<Result<Option<Vec<u8>>, PictureError>> {
        let key = Self::key(provider, url);
        let mut map = self.lock();
        match map.get(&key) {
            Some((until, failure)) if *until > now => Some(match failure {
                Failure::Refused => Ok(None),
                Failure::Provider => Err(PictureError::Provider),
            }),
            Some(_) => {
                map.remove(&key);
                None
            }
            None => None,
        }
    }

    /// Records the outcome of a fetch of `url` for `provider`: a failure is remembered, a
    /// picture forgets any earlier failure.
    pub fn record(
        &self,
        provider: &str,
        url: &str,
        outcome: &Result<Option<Vec<u8>>, PictureError>,
        now: UnixTime,
    ) {
        let key = Self::key(provider, url);
        let (failure, ttl) = match outcome {
            Ok(Some(_)) => {
                self.lock().remove(&key);
                return;
            }
            Ok(None) => (Failure::Refused, REFUSED_TTL_S),
            Err(PictureError::Provider) => (Failure::Provider, FAILED_TTL_S),
            // Not an answer of the picture host.
            Err(PictureError::Unavailable) => return,
        };
        let mut map = self.lock();
        if !map.contains_key(&key) && map.len() >= MAX_FAILURES {
            map.retain(|_, (until, _)| *until > now);
            if map.len() >= MAX_FAILURES {
                return;
            }
        }
        map.insert(key, (UnixTime(now.0.saturating_add(ttl)), failure));
    }

    /// Entries held, expired or not.
    #[must_use]
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    /// Whether no entry is held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use super::*;

    const PNG: &[u8] = b"\x89PNG\r\n\x1a\nrest";

    type Answer = (u16, Vec<(&'static str, String)>, Vec<u8>);

    /// Answers from a table and records what was asked.
    #[derive(Default)]
    struct Fake {
        routes: HashMap<String, Answer>,
        asked: Mutex<Vec<String>>,
    }

    impl Fake {
        fn at(
            mut self,
            url: &str,
            status: u16,
            headers: &[(&'static str, &str)],
            body: &[u8],
        ) -> Self {
            self.routes.insert(
                url.into(),
                (
                    status,
                    headers.iter().map(|(k, v)| (*k, (*v).to_owned())).collect(),
                    body.to_vec(),
                ),
            );
            self
        }
    }

    impl Fetch for Fake {
        async fn get(
            &self,
            _hosts: &[String],
            url: &url::Url,
        ) -> Result<http::Response<Bytes>, OutboundError> {
            self.asked.lock().unwrap().push(url.to_string());
            let Some((status, headers, body)) = self.routes.get(url.as_str()) else {
                return Err(OutboundError::Failed);
            };
            let mut b = http::Response::builder().status(*status);
            for (k, v) in headers {
                b = b.header(*k, v);
            }
            Ok(b.body(Bytes::from(body.clone())).unwrap())
        }
    }

    fn hosts() -> Vec<String> {
        vec!["pics.example.com".into(), "cdn.example.com".into()]
    }

    #[tokio::test]
    async fn serves_an_allowlisted_image() {
        let f = Fake::default().at(
            "https://pics.example.com/a.png",
            200,
            &[("content-type", "image/png")],
            PNG,
        );
        let got = fetch(&f, "https://pics.example.com/a.png", &hosts()).await;
        assert_eq!(got, Ok(Some(PNG.to_vec())));
    }

    #[tokio::test]
    async fn refuses_urls_outside_the_rules_without_fetching() {
        let f = Fake::default();
        for url in [
            "http://pics.example.com/a.png",
            "https://evil.example.com/a.png",
            "https://u:p@pics.example.com/a.png",
            "https://pics.example.com:8443/a.png",
            "https://169.254.169.254/latest",
            "not a url",
        ] {
            assert_eq!(fetch(&f, url, &hosts()).await, Ok(None), "{url}");
        }
        assert!(f.asked.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn redirects_at_most_twice_and_only_to_allowlisted_hosts() {
        let f = Fake::default()
            .at(
                "https://pics.example.com/1",
                302,
                &[("location", "https://cdn.example.com/2")],
                b"",
            )
            .at("https://cdn.example.com/2", 301, &[("location", "/3")], b"")
            .at(
                "https://cdn.example.com/3",
                200,
                &[("content-type", "image/png")],
                PNG,
            );
        assert_eq!(
            fetch(&f, "https://pics.example.com/1", &hosts()).await,
            Ok(Some(PNG.to_vec()))
        );
        let f = Fake::default()
            .at(
                "https://pics.example.com/1",
                302,
                &[("location", "/2")],
                b"",
            )
            .at(
                "https://pics.example.com/2",
                302,
                &[("location", "/3")],
                b"",
            )
            .at(
                "https://pics.example.com/3",
                302,
                &[("location", "/4")],
                b"",
            )
            .at(
                "https://pics.example.com/4",
                200,
                &[("content-type", "image/png")],
                PNG,
            );
        assert_eq!(
            fetch(&f, "https://pics.example.com/1", &hosts()).await,
            Ok(None)
        );
        assert_eq!(
            f.asked.lock().unwrap().len(),
            3,
            "three requests, two redirects"
        );
        let f = Fake::default().at(
            "https://pics.example.com/1",
            302,
            &[("location", "https://metadata.internal/")],
            b"",
        );
        assert_eq!(
            fetch(&f, "https://pics.example.com/1", &hosts()).await,
            Ok(None)
        );
        assert_eq!(f.asked.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn checks_type_by_magic_bytes() {
        let f = Fake::default()
            .at(
                "https://pics.example.com/svg",
                200,
                &[("content-type", "image/png")],
                b"<svg/>",
            )
            .at(
                "https://pics.example.com/lie",
                200,
                &[("content-type", "image/gif")],
                PNG,
            )
            .at(
                "https://pics.example.com/html",
                200,
                &[("content-type", "text/html")],
                PNG,
            )
            .at("https://pics.example.com/err", 503, &[], b"");
        for u in ["svg", "lie", "html"] {
            let url = format!("https://pics.example.com/{u}");
            assert_eq!(fetch(&f, &url, &hosts()).await, Ok(None), "{u}");
        }
        assert_eq!(
            fetch(&f, "https://pics.example.com/err", &hosts()).await,
            Err(PictureError::Provider)
        );
        assert_eq!(
            fetch(&f, "https://pics.example.com/unreachable", &hosts()).await,
            Err(PictureError::Provider)
        );
    }

    #[test]
    fn failures_are_remembered_for_their_ttl() {
        let f = Failures::default();
        let t = UnixTime(1_000);
        let (p, u) = ("idp", "https://pics.example.com/a.png");
        assert_eq!(f.get(p, u, t), None);
        f.record(p, u, &Ok(None), t);
        assert_eq!(f.get(p, u, t), Some(Ok(None)));
        assert_eq!(
            f.get(p, u, UnixTime(t.0 + REFUSED_TTL_S - 1)),
            Some(Ok(None))
        );
        assert_eq!(f.get(p, u, UnixTime(t.0 + REFUSED_TTL_S)), None);
        assert!(f.is_empty(), "an expired entry is dropped when read");
        // Another provider's URL is another entry.
        f.record(p, u, &Err(PictureError::Provider), t);
        assert_eq!(f.get("other", u, t), None);
        assert_eq!(
            f.get(p, u, UnixTime(t.0 + FAILED_TTL_S - 1)),
            Some(Err(PictureError::Provider))
        );
        assert_eq!(f.get(p, u, UnixTime(t.0 + FAILED_TTL_S)), None);
        // A store failure is not the host's answer; a picture forgets the failure.
        f.record(p, u, &Err(PictureError::Unavailable), t);
        assert_eq!(f.get(p, u, t), None);
        f.record(p, u, &Ok(None), t);
        f.record(p, u, &Ok(Some(PNG.to_vec())), t);
        assert_eq!(f.get(p, u, t), None);
        assert!(f.is_empty());
    }

    #[test]
    fn failures_are_bounded() {
        let f = Failures::default();
        let t = UnixTime(1_000);
        for i in 0..MAX_FAILURES {
            f.record("idp", &format!("https://p/{i}"), &Ok(None), t);
        }
        assert_eq!(f.len(), MAX_FAILURES);
        // Full of live entries: nothing more is added.
        f.record("idp", "https://p/new", &Ok(None), t);
        assert_eq!(f.len(), MAX_FAILURES);
        assert_eq!(f.get("idp", "https://p/new", t), None);
        assert_eq!(f.get("idp", "https://p/0", t), Some(Ok(None)));
        // Once they have expired, they make room.
        let later = UnixTime(t.0 + REFUSED_TTL_S);
        f.record("idp", "https://p/new", &Ok(None), later);
        assert_eq!(f.len(), 1);
        assert_eq!(f.get("idp", "https://p/new", later), Some(Ok(None)));
    }
}
