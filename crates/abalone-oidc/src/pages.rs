//! The static pages of ADR 0012: compiled in, no JavaScript, no template engine, nothing
//! from the request echoed. English and French, chosen from `Accept-Language`. The only
//! dynamic content is the logout CSRF token, which Abalone generates.

use std::collections::BTreeMap;

use abalone_core::config::{Language, PageCode};
use abalone_core::policy::{RequestMeta, parse_q};
use bytes::Bytes;
use http::{HeaderValue, Response, StatusCode, header};

/// Base policy. Only the active logout form needs cross-origin redirects.
pub const CSP: &str =
    "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'";

/// Derive form destinations from trusted configuration and validated discovery.
/// Never include URL credentials, paths, query strings or CSP metacharacters.
fn logout_csp(base: &str, destinations: &[url::Url]) -> Option<HeaderValue> {
    let mut sources = String::from("form-action 'self'");
    for url in destinations {
        let Some(host) = url.host_str() else { continue };
        if matches!(url.scheme(), "https" | "http")
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        {
            sources.push(' ');
            sources.push_str(&url.origin().ascii_serialization());
        }
    }
    HeaderValue::from_str(&base.replace("form-action 'self'", &sources)).ok()
}

pub(crate) const LOGO_PATH: &str = "/.abalone/assets/logo.png";

/// Path of the stylesheet (endpoints.md §2.6).
pub const STYLESHEET_PATH: &str = "/.abalone/assets/abalone.css";

/// The built-in stylesheet.
pub const STYLESHEET: &str = include_str!("pages.css");

/// Picks the page language: the first of `en`/`fr` with the highest `q` in
/// `Accept-Language`, else the configured default.
#[must_use]
pub fn language(accept_language: Option<&HeaderValue>, default: Language) -> Language {
    let Some(v) = accept_language.and_then(|v| v.to_str().ok()) else {
        return default;
    };
    let mut best: Option<(u16, Language)> = None;
    for item in v.split(',').take(32) {
        let mut parts = item.split(';');
        let tag = parts.next().unwrap_or_default().trim().to_ascii_lowercase();
        let lang = match tag.split('-').next() {
            Some("en") => Language::En,
            Some("fr") => Language::Fr,
            _ => continue,
        };
        let q = parts
            .find_map(|p| p.trim().strip_prefix("q="))
            .map_or(Some(1000), parse_q);
        let Some(q) = q else { continue };
        if q > 0 && best.is_none_or(|(bq, _)| q > bq) {
            best = Some((q, lang));
        }
    }
    best.map_or(default, |(_, l)| l)
}

struct Text {
    title: &'static str,
    body: &'static str,
}

fn text(code: PageCode, lang: Language) -> Text {
    use Language::{En, Fr};
    use PageCode as C;
    let (title, body) = match (code, lang) {
        (C::BadRequest, En) => ("Bad request", "The request could not be processed."),
        (C::BadRequest, Fr) => ("Requête invalide", "La requête n’a pas pu être traitée."),
        (C::NotFound, En) => ("Not found", "There is nothing at this address."),
        (C::NotFound, Fr) => ("Page introuvable", "Il n’y a rien à cette adresse."),
        (C::LoginFailed, En) => (
            "Sign-in failed",
            "Signing you in did not succeed. Go back to the application and try again.",
        ),
        (C::LoginFailed, Fr) => (
            "Échec de la connexion",
            "La connexion n’a pas abouti. Revenez à l’application et réessayez.",
        ),
        (C::LoginExpired, En) => (
            "Sign-in expired",
            "This sign-in link has expired or was already used. Go back to the application and try again.",
        ),
        (C::LoginExpired, Fr) => (
            "Connexion expirée",
            "Ce lien de connexion a expiré ou a déjà servi. Revenez à l’application et réessayez.",
        ),
        (C::AccessDenied, En) => (
            "Access denied",
            "Your account is not allowed to use this application.",
        ),
        (C::AccessDenied, Fr) => (
            "Accès refusé",
            "Votre compte n’est pas autorisé à utiliser cette application.",
        ),
        (C::RequestLimited, En) => (
            "Too many requests",
            "This application is receiving too many requests. Wait a moment and try again.",
        ),
        (C::RequestLimited, Fr) => (
            "Trop de requêtes",
            "Cette application reçoit trop de requêtes. Patientez un moment puis réessayez.",
        ),
        (C::TooManyRequests, En) => (
            "Too many attempts",
            "Too many sign-in attempts. Wait a moment and try again.",
        ),
        (C::TooManyRequests, Fr) => (
            "Trop de tentatives",
            "Trop de tentatives de connexion. Patientez un moment puis réessayez.",
        ),
        (C::ProviderUnavailable, En) => (
            "Sign-in unavailable",
            "The identity provider could not be reached. Try again later.",
        ),
        (C::ProviderUnavailable, Fr) => (
            "Connexion indisponible",
            "Le fournisseur d’identité est injoignable. Réessayez plus tard.",
        ),
        (C::Unavailable, En) => (
            "Service unavailable",
            "The service is temporarily unavailable. Try again later.",
        ),
        (C::Unavailable, Fr) => (
            "Service indisponible",
            "Le service est momentanément indisponible. Réessayez plus tard.",
        ),
        (C::Error, En) => (
            "Error",
            "Something went wrong on our side. Try again later.",
        ),
        (C::Error, Fr) => (
            "Erreur",
            "Une erreur s’est produite de notre côté. Réessayez plus tard.",
        ),
        (C::SignedOut, En) => ("Signed out", "You are signed out."),
        (C::SignedOut, Fr) => ("Déconnecté", "Vous êtes déconnecté."),
        (C::LogoutConfirm, En) => ("Sign out", "Do you want to sign out?"),
        (C::LogoutConfirm, Fr) => ("Déconnexion", "Voulez-vous vous déconnecter\u{202f}?"),
    };
    Text { title, body }
}

const fn lang_tag(lang: Language) -> &'static str {
    match lang {
        Language::En => "en",
        Language::Fr => "fr",
    }
}

fn escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn document(
    pages: &Pages,
    lang: Language,
    title: &str,
    inner: &str,
    status: StatusCode,
    policy: &'static str,
) -> Response<Bytes> {
    let href = pages
        .stylesheet_url
        .as_ref()
        .map(|u| escape(&u.to_string()))
        .unwrap_or_else(|| STYLESHEET_PATH.to_owned());
    let mut brand = String::new();
    if pages.logo.is_some() {
        brand.push_str(&format!("<img src=\"{LOGO_PATH}\" alt=\"\">"));
    }
    if let Some(name) = &pages.product_name {
        brand.push_str(&escape(name));
    }
    let html = format!(
        "<!DOCTYPE html>\n<html lang=\"{}\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
<meta name=\"referrer\" content=\"{policy}\">\
<title>{title}</title><link rel=\"stylesheet\" href=\"{href}\" referrerpolicy=\"no-referrer\"></head>\
<body><main><div class=\"brand\">{brand}</div><h1>{title}</h1>{inner}</main></body></html>\n",
        lang_tag(lang)
    );
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CONTENT_SECURITY_POLICY, pages.csp())
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::REFERRER_POLICY, policy)
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::X_FRAME_OPTIONS, "DENY")
        .header("Cross-Origin-Opener-Policy", "same-origin")
        .header("Cross-Origin-Resource-Policy", "same-origin")
        .header(header::CONTENT_LANGUAGE, lang_tag(lang))
        .body(Bytes::from(html))
        .unwrap_or_else(|_| fallback())
}

fn status(code: PageCode) -> StatusCode {
    StatusCode::from_u16(code.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
}

fn fallback() -> Response<Bytes> {
    let mut r = Response::new(Bytes::new());
    *r.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
    r
}

/// The page set: configured language default and redirects.
#[derive(Clone, Debug, Default)]
pub struct Pages {
    pub default_language: Language,
    /// Code → external HTTPS URL (configuration.md §2.14).
    pub redirects: BTreeMap<PageCode, String>,
    /// Replacement stylesheet, if configured.
    pub stylesheet: Option<Bytes>,
    pub stylesheet_url: Option<http::Uri>,
    pub product_name: Option<String>,
    pub logo: Option<Bytes>,
}

impl Pages {
    /// From the configuration (the stylesheet file is read by the caller).
    #[must_use]
    pub fn from_config(
        pages: &abalone_core::config::Pages,
        stylesheet: Option<Bytes>,
        logo: Option<Bytes>,
    ) -> Self {
        Self {
            default_language: pages.default_language,
            redirects: pages.redirects.clone(),
            stylesheet,
            stylesheet_url: pages.stylesheet_url.clone(),
            product_name: pages.product_name.clone(),
            logo,
        }
    }

    fn csp(&self) -> String {
        let mut policy = CSP.to_owned();
        if let Some(host) = self.stylesheet_url.as_ref().and_then(http::Uri::authority) {
            policy = policy.replace("style-src 'self'", &format!("style-src https://{host}"));
        }
        if self.logo.is_some() {
            policy.push_str("; img-src 'self'");
        }
        policy
    }

    pub(crate) fn logout_csp(&self, destinations: &[url::Url]) -> Option<HeaderValue> {
        logout_csp(&self.csp(), destinations)
    }

    pub(crate) fn logo_response(&self) -> Response<Bytes> {
        Response::builder()
            .header(header::CONTENT_TYPE, "image/png")
            .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
            .header(
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; sandbox",
            )
            .header(header::CACHE_CONTROL, "no-cache")
            .body(self.logo.clone().unwrap_or_default())
            .unwrap_or_else(|_| fallback())
    }

    /// A page for a navigation, or the configured redirect carrying only `?code=<code>`.
    /// `logout_confirm` is never redirected.
    #[must_use]
    pub fn render(&self, code: PageCode, accept_language: Option<&HeaderValue>) -> Response<Bytes> {
        if code != PageCode::LogoutConfirm
            && let Some(url) = self.redirects.get(&code)
        {
            let sep = if url.contains('?') { '&' } else { '?' };
            let location = format!("{url}{sep}code={}", code_name(code));
            return Response::builder()
                .status(StatusCode::FOUND)
                .header(header::LOCATION, location)
                .header(header::CACHE_CONTROL, "no-store")
                .header(header::REFERRER_POLICY, "no-referrer")
                .body(Bytes::new())
                .unwrap_or_else(|_| fallback());
        }
        self.inline(code, accept_language)
    }

    /// Non-navigation errors keep the HTTP status and never redirect a POST.
    pub fn error_page(
        &self,
        code: PageCode,
        meta: &RequestMeta,
        language: Option<&HeaderValue>,
    ) -> Response<Bytes> {
        if meta.is_navigation() {
            self.render(code, language)
        } else {
            self.inline(code, language)
        }
    }

    fn inline(&self, code: PageCode, accept_language: Option<&HeaderValue>) -> Response<Bytes> {
        let lang = language(accept_language, self.default_language);
        let t = text(code, lang);
        document(
            self,
            lang,
            t.title,
            &format!("<p>{}</p>", t.body),
            status(code),
            "no-referrer",
        )
    }

    /// No login redirect or request replay when a form needs a fresh session.
    pub fn authentication_required(
        &self,
        accept_language: Option<&HeaderValue>,
    ) -> Response<Bytes> {
        let lang = language(accept_language, self.default_language);
        let (title, body) = match lang {
            Language::En => ("Sign in required", "Sign in and try again."),
            Language::Fr => ("Connexion requise", "Connectez-vous et réessayez."),
        };
        document(
            self,
            lang,
            title,
            &format!("<p>{body}</p>"),
            StatusCode::UNAUTHORIZED,
            "no-referrer",
        )
    }

    /// A failed logout check is distinct from an application policy denial.
    pub fn logout_denied(&self, accept_language: Option<&HeaderValue>) -> Response<Bytes> {
        let lang = language(accept_language, self.default_language);
        let (title, body) = match lang {
            Language::En => (
                "Sign out failed",
                "Return to the application and try signing out again.",
            ),
            Language::Fr => (
                "Échec de la déconnexion",
                "Retournez à l’application et réessayez de vous déconnecter.",
            ),
        };
        document(
            self,
            lang,
            title,
            &format!("<p>{body}</p>"),
            StatusCode::FORBIDDEN,
            "no-referrer",
        )
    }

    /// The logout confirmation (endpoints.md §2.4): a single POST form with the CSRF token,
    /// or, with no session, the signed-out text and no form.
    #[must_use]
    pub fn logout_confirm(
        &self,
        csrf: Option<&str>,
        accept_language: Option<&HeaderValue>,
    ) -> Response<Bytes> {
        let lang = language(accept_language, self.default_language);
        let inner = match csrf {
            // The token is base64url (Abalone's own), so it needs no escaping; checked anyway.
            Some(token)
                if token
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') =>
            {
                let t = text(PageCode::LogoutConfirm, lang);
                let button = match lang {
                    Language::En => "Sign out",
                    Language::Fr => "Se déconnecter",
                };
                format!(
                    "<p>{}</p><form method=\"post\" action=\"/.abalone/logout\">\
<input type=\"hidden\" name=\"csrf\" value=\"{token}\"><button type=\"submit\">{button}</button></form>",
                    t.body
                )
            }
            _ => format!("<p>{}</p>", text(PageCode::SignedOut, lang).body),
        };
        let title = text(PageCode::LogoutConfirm, lang).title;
        // A native POST under no-referrer would send Origin: null.
        document(self, lang, title, &inner, StatusCode::OK, "same-origin")
    }

    /// The stylesheet response (endpoints.md §2.6).
    #[must_use]
    pub fn stylesheet(&self) -> Response<Bytes> {
        let body = self
            .stylesheet
            .clone()
            .unwrap_or_else(|| Bytes::from_static(STYLESHEET.as_bytes()));
        Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/css; charset=utf-8")
            .header(header::CACHE_CONTROL, "public, max-age=86400")
            .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
            .body(body)
            .unwrap_or_else(|_| fallback())
    }
}

/// The code as written in configuration and audit events (endpoints.md §4).
#[must_use]
pub const fn code_name(code: PageCode) -> &'static str {
    match code {
        PageCode::BadRequest => "bad_request",
        PageCode::NotFound => "not_found",
        PageCode::LoginFailed => "login_failed",
        PageCode::LoginExpired => "login_expired",
        PageCode::AccessDenied => "access_denied",
        PageCode::TooManyRequests => "too_many_requests",
        PageCode::RequestLimited => "request_limited",
        PageCode::ProviderUnavailable => "provider_unavailable",
        PageCode::Unavailable => "unavailable",
        PageCode::Error => "error",
        PageCode::SignedOut => "signed_out",
        PageCode::LogoutConfirm => "logout_confirm",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [PageCode; 12] = [
        PageCode::BadRequest,
        PageCode::NotFound,
        PageCode::LoginFailed,
        PageCode::LoginExpired,
        PageCode::AccessDenied,
        PageCode::TooManyRequests,
        PageCode::RequestLimited,
        PageCode::ProviderUnavailable,
        PageCode::Unavailable,
        PageCode::Error,
        PageCode::SignedOut,
        PageCode::LogoutConfirm,
    ];

    fn has_event_handler(body: &str) -> bool {
        body.split(" on").skip(1).any(|rest| {
            let name: String = rest.chars().take_while(char::is_ascii_alphabetic).collect();
            !name.is_empty() && rest[name.len()..].starts_with('=')
        })
    }

    fn hv(s: &str) -> HeaderValue {
        HeaderValue::from_str(s).unwrap()
    }

    #[test]
    fn every_page_has_adr_0012_headers_and_no_script() {
        let pages = Pages::default();
        for code in ALL {
            for al in [None, Some(hv("fr-FR,fr;q=0.9"))] {
                let r = pages.render(code, al.as_ref());
                assert_eq!(r.status().as_u16(), code.status());
                let h = r.headers();
                assert_eq!(h[header::CONTENT_SECURITY_POLICY], CSP);
                assert_eq!(h[header::CACHE_CONTROL], "no-store");
                assert_eq!(h[header::REFERRER_POLICY], "no-referrer");
                assert_eq!(h[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
                let body = std::str::from_utf8(r.body()).unwrap();
                assert!(!body.to_ascii_lowercase().contains("<script"));
                assert!(!has_event_handler(body), "no event handlers");
                assert!(body.contains(STYLESHEET_PATH));
            }
        }
    }

    #[test]
    fn language_selection() {
        assert_eq!(language(None, Language::Fr), Language::Fr);
        assert_eq!(language(Some(&hv("fr-CA")), Language::En), Language::Fr);
        assert_eq!(
            language(Some(&hv("de, en;q=0.5, fr;q=0.8")), Language::En),
            Language::Fr
        );
        assert_eq!(
            language(Some(&hv("fr;q=0, en")), Language::Fr),
            Language::En
        );
        assert_eq!(language(Some(&hv("en, fr")), Language::Fr), Language::En);
        assert_eq!(language(Some(&hv("de")), Language::Fr), Language::Fr);
        assert_eq!(
            language(Some(&hv("fr;q=2, en;q=0.1")), Language::Fr),
            Language::En
        );
        assert_eq!(parse_q("0.875"), Some(875));
        assert_eq!(parse_q("1.000"), Some(1000));
        assert_eq!(parse_q("1.5"), None);
        let fr = Pages::default().render(PageCode::AccessDenied, Some(&hv("fr")));
        assert!(
            std::str::from_utf8(fr.body())
                .unwrap()
                .contains("Accès refusé")
        );
        assert_eq!(fr.headers()[header::CONTENT_LANGUAGE], "fr");
    }

    #[test]
    fn redirects_carry_only_the_code() {
        let mut p = Pages::default();
        p.redirects.insert(
            PageCode::AccessDenied,
            "https://help.example.com/denied".into(),
        );
        p.redirects
            .insert(PageCode::LogoutConfirm, "https://help.example.com/x".into());
        let r = p.render(PageCode::AccessDenied, None);
        assert_eq!(r.status(), StatusCode::FOUND);
        assert_eq!(
            r.headers()[header::LOCATION],
            "https://help.example.com/denied?code=access_denied"
        );
        assert_eq!(
            p.render(PageCode::LogoutConfirm, None).status(),
            StatusCode::OK
        );
    }

    #[test]
    fn logout_policy_includes_only_web_origins() {
        let urls = [
            "https://idp.test:8443/end?x=1#fragment",
            "https://landing.test/bye;script-src",
            "https://*.test/",
            "data:text/plain,invalid",
        ]
        .map(|s| url::Url::parse(s).unwrap());
        let csp = logout_csp(CSP, &urls).unwrap();
        assert_eq!(
            csp,
            "default-src 'none'; style-src 'self'; form-action 'self' https://idp.test:8443 https://landing.test; frame-ancestors 'none'"
        );
    }

    #[test]
    fn logout_confirm_form_or_signed_out() {
        let p = Pages::default();
        let r = p.logout_confirm(Some("abc_DEF-123"), None);
        let body = std::str::from_utf8(r.body()).unwrap();
        assert_eq!(r.headers()[header::REFERRER_POLICY], "same-origin");
        assert!(body.contains("<meta name=\"referrer\" content=\"same-origin\">"));
        let denied = p.render(PageCode::AccessDenied, None);
        assert_eq!(denied.headers()[header::REFERRER_POLICY], "no-referrer");
        assert!(
            std::str::from_utf8(denied.body())
                .unwrap()
                .contains("<meta name=\"referrer\" content=\"no-referrer\">")
        );
        assert!(body.contains("method=\"post\"") && body.contains("value=\"abc_DEF-123\""));
        let r = p.logout_confirm(Some("\"><script>"), None);
        let body = std::str::from_utf8(r.body()).unwrap();
        assert!(!body.contains("<form") && !body.contains("<script"));
        let r = p.logout_confirm(None, None);
        assert!(!std::str::from_utf8(r.body()).unwrap().contains("<form"));
        assert_eq!(r.headers()[header::CONTENT_SECURITY_POLICY], CSP);
    }

    #[test]
    fn browser_loaded_branding_preserves_logout_policy() {
        let pages = Pages {
            stylesheet_url: Some("https://cdn.test:9443/brand.css?a=1&b=2".parse().unwrap()),
            product_name: Some("Fog & <Frog> \"Inc\"".to_owned()),
            logo: Some(Bytes::from_static(b"logo")),
            ..Pages::default()
        };
        let response = pages.logout_confirm(Some("test"), None);
        let body = std::str::from_utf8(response.body()).unwrap();
        assert!(body.contains(
            "href=\"https://cdn.test:9443/brand.css?a=1&amp;b=2\" referrerpolicy=\"no-referrer\""
        ));
        assert!(!body.contains(STYLESHEET_PATH));
        assert!(body.contains("Fog &amp; &lt;Frog&gt; &quot;Inc&quot;"));
        assert!(body.contains(LOGO_PATH));
        let csp = pages
            .logout_csp(&["https://idp.test/end".parse().unwrap()])
            .unwrap();
        assert_eq!(
            csp,
            "default-src 'none'; style-src https://cdn.test:9443; form-action 'self' https://idp.test; frame-ancestors 'none'; img-src 'self'"
        );
        let logo = pages.logo_response();
        assert_eq!(logo.headers()[header::CONTENT_TYPE], "image/png");
        assert_eq!(logo.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        let error = pages.logout_denied(None);
        assert_eq!(
            error.headers()[header::CONTENT_SECURITY_POLICY],
            "default-src 'none'; style-src https://cdn.test:9443; form-action 'self'; frame-ancestors 'none'; img-src 'self'"
        );
        assert_eq!(error.status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn stylesheet_is_cacheable_css() {
        let r = Pages::default().stylesheet();
        assert_eq!(r.headers()[header::CACHE_CONTROL], "public, max-age=86400");
        assert!(
            r.headers()[header::CONTENT_TYPE]
                .to_str()
                .unwrap()
                .starts_with("text/css")
        );
    }
}
