//! Session-bound logout tokens for applications with their own sign-out UI.

use super::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    #[serde(default = "default_lifetime")]
    expires_in: u64,
    redirect_uri: Option<String>,
}

const fn default_lifetime() -> u64 {
    300
}

fn json(status: StatusCode, value: serde_json::Value) -> Handled {
    Handled::new(
        Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::CACHE_CONTROL, "no-store")
            .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
            .body(Bytes::from(value.to_string()))
            .unwrap_or_else(|_| status_only(StatusCode::INTERNAL_SERVER_ERROR)),
    )
}

fn error(status: StatusCode, code: &'static str) -> Handled {
    json(status, serde_json::json!({"error": code}))
}

pub(super) enum Rejection {
    Invalid,
    Expired,
}

impl<B: Backend, C: HttpClient> AuthService<B, C> {
    fn logout_mac(&self, binding: &[u8; 32], origin: &str, payload: &str) -> hmac::Tag {
        let key = hmac::Key::new(hmac::HMAC_SHA256, self.logout_csrf_key.expose());
        let mut ctx = hmac::Context::with_key(&key);
        ctx.update(b"abalone-logout-v2\0");
        ctx.update(binding);
        ctx.update(origin.as_bytes());
        ctx.update(b"\0");
        ctx.update(payload.as_bytes());
        ctx.sign()
    }

    pub(super) async fn issue_logout_token(
        &self,
        meta: &RequestMeta,
        head: &http::request::Parts,
        body: &Bytes,
        origin: &str,
        now: UnixTime,
    ) -> Handled {
        if !matches!(&meta.origin, OriginHeader::Value(o) if o == origin)
            || meta
                .fetch
                .site
                .as_deref()
                .is_some_and(|site| site != "same-origin")
        {
            return error(StatusCode::FORBIDDEN, "access_denied")
                .with(Event::LogoutRejected { reason: "origin" });
        }
        let mut types = head.headers.get_all(header::CONTENT_TYPE).iter();
        if !types
            .next()
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(';').next())
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("application/json"))
            || types.next().is_some()
        {
            return error(StatusCode::UNSUPPORTED_MEDIA_TYPE, "bad_request");
        }
        let bad = || error(StatusCode::BAD_REQUEST, "bad_request");
        // Serde also accepts positional sequences for derived structs.
        if !body.trim_ascii_start().starts_with(b"{") {
            return bad();
        }
        let Ok(req) = serde_json::from_slice::<Request>(body) else {
            return bad();
        };
        if !(1..=1800).contains(&req.expires_in) {
            return bad();
        }
        let (binding, expiry) = match self.logout_targets(head, false, Some(origin), now).await {
            Ok((_, Some(binding), expiry)) if expiry > now.0 => (binding, expiry),
            Ok(_) => return error(StatusCode::UNAUTHORIZED, "authentication_required"),
            Err(e) => {
                return error(StatusCode::SERVICE_UNAVAILABLE, "unavailable").with(
                    Event::StoreUnavailable {
                        reason: e.audit_reason().unwrap_or("protocol"),
                    },
                );
            }
        };
        let Ok(destination) = self.logout_redirect(&meta.host, req.redirect_uri.as_deref()) else {
            return bad();
        };
        let expires = now.0.saturating_add(req.expires_in).min(expiry);
        let url = cookies::encode(destination.as_deref().unwrap_or_default().as_bytes());
        let payload = format!("v2.{expires}.{url}");
        let mac = self.logout_mac(&binding, origin, &payload);
        let token = format!("{payload}.{}", cookies::encode(mac.as_ref()));
        json(
            StatusCode::OK,
            serde_json::json!({
                "csrf_token": token,
                "expires_in": expires.saturating_sub(now.0),
            }),
        )
    }

    pub(super) fn verify_logout_token(
        &self,
        binding: &[u8; 32],
        origin: &str,
        token: &str,
        now: UnixTime,
    ) -> Result<Option<String>, Rejection> {
        use Rejection::{Expired, Invalid};

        let (payload, tag) = token.rsplit_once('.').ok_or(Invalid)?;
        let mac = self.logout_mac(binding, origin, payload);
        verify_slices_are_equal(cookies::encode(mac.as_ref()).as_bytes(), tag.as_bytes())
            .map_err(|_| Invalid)?;
        let (exp, url) = payload
            .strip_prefix("v2.")
            .and_then(|p| p.split_once('.'))
            .ok_or(Invalid)?;
        if now.0 >= exp.parse::<u64>().map_err(|_| Invalid)? {
            return Err(Expired);
        }
        if url.is_empty() {
            return Ok(None);
        }
        let decoded = URL_SAFE_NO_PAD.decode(url).map_err(|_| Invalid)?;
        Ok(Some(String::from_utf8(decoded).map_err(|_| Invalid)?))
    }
}
