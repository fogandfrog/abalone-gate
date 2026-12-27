//! routing.md §5 and §8: route selection through canonicalisation, and `Core::decide`.

#![allow(clippy::arithmetic_side_effects)]

use std::net::{IpAddr, Ipv4Addr};

use http::Method;

use super::*;
use crate::canon::{CanonError, canonical_target};
use crate::config;
use crate::validate::{IssueKind, ValidationOptions, check};

pub(crate) const FIXTURE: &str = r#"
version = 1
[auth]
origin = "https://auth.example.com"
[session_store]
backend = "memory"
[secrets]
session_encryption_key_file = "/s/a"
sid_key_file = "/s/b"
log_hash_key_file = "/s/c"

[[providers]]
id = "logto"
issuer = "https://logto.example.com/oidc"
endpoint_hosts = ["logto.example.com"]
id_token_algorithms = ["ES384"]
client_id = "abalone"
client_secret_file = "/s/logto"
groups_claim = "id_token:groups"

[[providers]]
id = "other"
issuer = "https://other.example.com"
endpoint_hosts = ["other.example.com"]
id_token_algorithms = ["ES256"]
client_id = "abalone"
client_secret_file = "/s/other"

[[providers]]
id = "google"
kind = "google"
issuer = "https://accounts.google.com"
endpoint_hosts = ["accounts.google.com", "oauth2.googleapis.com", "www.googleapis.com", "openidconnect.googleapis.com"]
id_token_algorithms = ["RS256"]
client_id = "abalone"
client_secret_file = "/s/google"

[[keys]]
alg = "EdDSA"
state = "active"
private_key_file = "/s/key"

[[applications]]
id = "app"
audience = "https://app.example.com"
roles = { "admins" = "admin" }

[[applications.claims]]
name = "email"
from = "id_token:email"
type = "string"
max_length = 254
required = true

[[applications.claims]]
name = "roles"
from = "roles"
type = "string_array"
max_items = 4
max_item_length = 16

[[applications]]
id = "plain"
audience = "https://plain.example.com"

[[upstreams]]
id = "app"
url = "https://app.svc:443"
tls_ca_file = "/s/upstream-ca.pem"
max_request_header_bytes = "64KiB"

[[upstreams]]
id = "other"
url = "https://other.svc:443"
tls_ca_file = "/s/upstream-ca.pem"
max_request_header_bytes = "64KiB"

[[routes]]
id = "root"
host = "app.example.com"
path = "/"
mode = "browser"
upstream = "app"
application = "app"
provider = "logto"
policy = { allow_any_authenticated = true }

[[routes]]
id = "static"
host = "app.example.com"
path = "/static"
mode = "public"
upstream = "app"

[[routes]]
id = "health"
host = "app.example.com"
path = "=/health"
mode = "public"
upstream = "app"

[[routes]]
id = "api"
host = "app.example.com"
path = "/api"
mode = "browser"
upstream = "app"
application = "app"
provider = "logto"
allow_upgrade = true
allowed_origins = ["https://console.example.com"]
policy = { allow_any_authenticated = true, deny_subjects = [{ iss = "https://logto.example.com/oidc", sub = "banned" }] }

[[routes]]
id = "hook"
host = "app.example.com"
path = "/api/v2/webhook"
mode = "upstream-auth"
upstream = "app"

[[routes]]
id = "admin"
host = "app.example.com"
path = "=/admin"
mode = "browser"
upstream = "app"
application = "app"
provider = "logto"
policy = { allow_groups = ["admins"] }

[[routes]]
id = "mail"
host = "app.example.com"
path = "/mail"
mode = "browser"
upstream = "app"
application = "app"
provider = "logto"
policy = { allow_email_domains = ["example.com"] }

[[routes]]
id = "subject"
host = "app.example.com"
path = "/subject"
mode = "browser"
upstream = "app"
application = "app"
provider = "logto"
policy = { allow_subjects = [{ iss = "https://logto.example.com/oidc", sub = "alice" }] }

[[routes]]
id = "fresh"
host = "app.example.com"
path = "/fresh"
mode = "browser"
upstream = "app"
application = "app"
provider = "logto"
policy = { allow_any_authenticated = true, max_auth_age = "1h" }

[[routes]]
id = "sw"
host = "app.example.com"
path = "=/sw.js"
mode = "browser"
upstream = "app"
application = "app"
provider = "logto"
allow_service_worker = true
policy = { allow_any_authenticated = true }

[[routes]]
id = "semi-root"
host = "semi.example.com"
path = "/"
mode = "browser"
upstream = "app"
application = "app"
provider = "logto"
allow_semicolon = true
policy = { allow_any_authenticated = true }

[[routes]]
id = "semi-admin"
host = "semi.example.com"
path = "/admin"
mode = "browser"
upstream = "app"
application = "app"
provider = "logto"
policy = { allow_groups = ["admins"] }

[[routes]]
id = "semi-static"
host = "semi.example.com"
path = "/static"
mode = "public"
upstream = "app"
allow_semicolon = true

[[routes]]
id = "other-root"
host = "other.example.org"
path = "/"
mode = "browser"
upstream = "other"
application = "plain"
provider = "other"
policy = { allow_any_authenticated = true }

[[routes]]
id = "google-root"
host = "g.example.net"
path = "/"
mode = "browser"
upstream = "other"
application = "plain"
provider = "google"
policy = { allow_hosted_domains = ["example.com"] }

[[routes]]
id = "public-only"
host = "pub.example.com"
path = "/"
mode = "public"
upstream = "other"
"#;

pub(crate) fn core() -> Core {
    Core::new(ValidatedConfig::assume_valid(
        config::parse(FIXTURE).unwrap(),
    ))
}

#[test]
fn fixture_passes_every_implemented_rule() {
    let c = config::parse(FIXTURE).unwrap();
    let report = check(
        &c,
        ValidationOptions {
            debug_build: false,
            read_files: false,
        },
    );
    let real: Vec<_> = report
        .issues
        .iter()
        .filter(|i| i.kind == IssueKind::Rule)
        .collect();
    assert!(real.is_empty(), "{real:#?}");
}

/// Canonicalises and selects, as the proxy does (routing.md steps 2–5).
fn route(core: &Core, host: &str, raw: &str) -> String {
    match canonical_target(raw.as_bytes(), 8192) {
        Err(CanonError::BadRequest) => "400".to_owned(),
        Err(CanonError::UriTooLong) => "414".to_owned(),
        Ok(t) => match core.select_route(host, &t) {
            RouteSelection::Route(i) => core.table().get(i).unwrap().id.to_string(),
            RouteSelection::Reserved => "reserved".to_owned(),
            RouteSelection::NoRoute => "404".to_owned(),
            RouteSelection::Unstable(_) => "400".to_owned(),
        },
    }
}

#[test]
fn routing_vectors() {
    let core = core();
    let app = "app.example.com";
    let semi = "semi.example.com";
    let cases: &[(&str, &str, &str, &str)] = &[
        ("1", app, "/", "root"),
        ("2", app, "/static/app.js", "static"),
        ("3", app, "/staticx", "root"),
        ("4", app, "/static", "static"),
        ("5", app, "/health", "health"),
        ("6", app, "/health/", "400"),
        ("7", app, "/api/v2/webhook", "hook"),
        ("8", app, "/api/v2/webhook/../../admin", "400"),
        ("9", app, "/static/%2e%2e/api", "400"),
        ("10", app, "/static%2F..%2Fapi", "400"),
        ("11", app, "/%61pi/x", "api"),
        ("12", app, "/api/%7euser", "api"),
        ("13", app, "/api/a%2fb", "400"),
        ("14", app, "/api/a%252e%252e/", "400"),
        ("15", app, "/api/a%zz", "400"),
        ("16", app, "//api/x", "400"),
        ("17", app, "/api/x/", "api"),
        ("18", app, "/api;jsessionid=1/x", "400"),
        ("19", app, "/api\\x", "400"),
        ("20", app, "/API/x", "400"),
        ("21", app, "/.abalone/callback?code=x", "reserved"),
        ("22", app, "/%2Eabalone/callback", "400"),
        ("23", app, "/.abalonex", "root"),
        ("24", app, "/.abalone/unknown", "reserved"),
        ("56", app, "/api/é", "400"),
        ("57", app, "/api/%C3%A9", "api"),
        ("58", app, "/api?x=%2F..%2F", "api"),
        ("60", "nothing.example.com", "/", "404"),
        ("61", app, "/ADMIN", "400"),
        ("62", app, "/admin/", "400"),
        ("63", app, "/admin", "admin"),
        ("64", semi, "/admin;x/panel", "400"),
        ("64b", semi, "/x;y/z", "semi-root"),
        ("64c", semi, "/static;v=1/app.js", "semi-static"),
        ("65", semi, "/static/..;/admin", "400"),
        ("66", app, "/api/%25%32%65%25%32%65/", "400"),
        ("67", app, "/api/%C0%AE%C0%AE/", "400"),
        ("68", app, "/api/%3B", "400"),
        ("69", app, "/api/%E2%82%AC", "api"),
        (
            "one-route-host",
            "pub.example.com",
            "/ANY/Thing/",
            "public-only",
        ),
        ("reserved-semicolon", app, "/.abalone;x/signin", "reserved"),
        ("prefix-boundary", app, "/apix", "root"),
        ("prefix-normal", app, "/Apix", "root"),
        ("exact-root-normal", app, "/Static/app.js", "400"),
    ];
    for (n, host, raw, expected) in cases {
        assert_eq!(
            route(&core, host, raw),
            *expected,
            "vector {n}: {host} {raw}"
        );
    }
}

#[test]
fn strict_upstreams_skip_route_stability() {
    let text = FIXTURE.replacen(
        "url = \"https://app.svc:443\"",
        "url = \"https://app.svc:443\"\npath_semantics = \"strict\"",
        1,
    );
    let core = Core::new(ValidatedConfig::assume_valid(config::parse(&text).unwrap()));
    assert_eq!(route(&core, "app.example.com", "/ADMIN"), "root");
    assert_eq!(route(&core, "app.example.com", "/health/"), "root");
    // `;` still needs allow_semicolon.
    assert_eq!(route(&core, "app.example.com", "/api;x/y"), "400");
}

/// Format suffixes (routing.md §3.1): a lax upstream built on Rails or older Spring MVC
/// routes `/admin.json` to the `/admin` handler, so the request may not reach it through
/// `/`. Vectors 116–122.
#[test]
fn format_suffixes_do_not_escape_a_stricter_route() {
    let core = core();
    let app = "app.example.com";
    for (n, raw, expected) in [
        ("116", "/admin.json", "400"),
        ("117", "/health.json", "400"),
        ("118", "/api/v2/webhook.json", "400"),
        ("119", "/favicon.ico", "root"),
        ("120", "/static/app.js", "static"),
        ("121", "/sw.js", "sw"),
        ("121b", "/api.json", "400"),
        ("121c", "/api/admin.json", "api"),
    ] {
        assert_eq!(route(&core, app, raw), expected, "vector {n}: {raw}");
    }
    // Vector 122: between two strict routes the suffix is not compared.
    let text = format!("{FIXTURE}\n{STRICT_PAIR}");
    let core = Core::new(ValidatedConfig::assume_valid(config::parse(&text).unwrap()));
    assert_eq!(
        route(&core, "strict.example.com", "/@staff.json"),
        "strict-root"
    );
}

/// Routes `/` (public) and `/@staff` (browser), both on a strict upstream.
const STRICT_PAIR: &str = r#"
[[upstreams]]
id = "strictup"
url = "http://strict.svc:80"
path_semantics = "strict"

[[routes]]
id = "strict-root"
host = "strict.example.com"
path = "/"
mode = "public"
upstream = "strictup"

[[routes]]
id = "strict-staff"
host = "strict.example.com"
path = "/@staff"
mode = "browser"
upstream = "strictup"
application = "app"
provider = "logto"
policy = { allow_groups = ["admins"] }
"#;

/// A strict upstream (nginx, Go's `ServeMux`) decodes `%40` before it matches: between
/// two strict routes, the strict normal form (escaped sub-delimiters decoded, nothing
/// else) is still compared, so `/%40staff` cannot reach the `/@staff` handler through `/`.
#[test]
fn strict_pairs_still_decode_sub_delimiters() {
    let text = format!("{FIXTURE}\n{STRICT_PAIR}");
    let core = Core::new(ValidatedConfig::assume_valid(config::parse(&text).unwrap()));
    let strict = "strict.example.com";
    for raw in ["/%40staff", "/%40staff/", "/%40staff/x"] {
        assert_eq!(route(&core, strict, raw), "400", "{raw}");
    }
    assert_eq!(route(&core, strict, "/@staff"), "strict-staff");
    assert_eq!(route(&core, strict, "/@staff/x"), "strict-staff");
    // Case, trailing slashes and Unicode folding stay significant on strict upstreams.
    for raw in ["/@STAFF", "/%40STAFF", "/@%C5%BFtaff", "/x%40y"] {
        assert_eq!(route(&core, strict, raw), "strict-root", "{raw}");
    }
}

fn meta(method: Method, path: &str) -> RequestMeta {
    RequestMeta {
        method,
        host: "app.example.com".to_owned(),
        target: canonical_target(path.as_bytes(), 8192).unwrap(),
        client_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)),
        fetch: FetchMetadata::default(),
        origin: OriginHeader::Absent,
        websocket_upgrade: false,
        cors_preflight: false,
        service_worker_script: false,
    }
}

fn nav(mut m: RequestMeta) -> RequestMeta {
    m.fetch.mode = Some("navigate".to_owned());
    m.fetch.dest = Some("document".to_owned());
    m
}

const NOW: UnixTime = UnixTime(2_000_000_000);
const LOGTO: &str = "https://logto.example.com/oidc";

fn view(provider: &str, iss: &str, sub: &str) -> SessionView {
    let mut id_token = serde_json::Map::new();
    id_token.insert("email".into(), "alice@Example.COM".into());
    id_token.insert("email_verified".into(), true.into());
    SessionView {
        central: SessionDigest([1; 32]),
        provider: provider.parse().unwrap(),
        principal: Principal {
            sub: Subject("u1.x".to_owned()),
            idp: ProviderIdentity {
                iss: iss.to_owned(),
                sub: sub.to_owned(),
            },
            kind: PrincipalKind::User,
        },
        auth_time: UnixTime(NOW.0 - 60),
        auth_time_asserted: true,
        groups: vec!["staff".to_owned()],
        claims: ClaimData {
            id_token,
            userinfo: None,
        },
        absolute_expiry: UnixTime(NOW.0 + 3600),
    }
}

fn alice() -> SessionView {
    view("logto", LOGTO, "alice")
}

fn valid(v: SessionView) -> SessionState {
    SessionState::Valid(Box::new(v))
}

fn idx(core: &Core, id: &str) -> RouteIndex {
    let i = core
        .table()
        .routes()
        .iter()
        .position(|r| r.id.as_str() == id)
        .unwrap();
    RouteIndex(i)
}

fn decide(core: &Core, id: &str, m: &RequestMeta, s: &SessionState) -> Decision {
    let mut m = m.clone();
    m.host = core.route(idx(core, id)).unwrap().host.clone();
    core.decide(idx(core, id), &m, s, NOW)
}

fn forward_with(core: &Core, id: &str) -> Decision {
    Decision::Forward {
        route: idx(core, id),
        assert_for: Some("app".parse().unwrap()),
    }
}

fn forward_without(core: &Core, id: &str) -> Decision {
    Decision::Forward {
        route: idx(core, id),
        assert_for: None,
    }
}

#[test]
fn classification_vectors_45_to_49() {
    let core = core();
    let signin = Decision::SignIn {
        route: idx(&core, "api"),
        reauth: false,
    };
    let absent = SessionState::Absent;
    // 45
    assert_eq!(
        decide(&core, "api", &nav(meta(Method::GET, "/api/x")), &absent),
        signin
    );
    // 46
    let mut m = meta(Method::GET, "/api/x");
    m.fetch.mode = Some("cors".to_owned());
    assert_eq!(decide(&core, "api", &m, &absent), Decision::Unauthenticated);
    // 47
    let mut m = nav(meta(Method::GET, "/api/x"));
    m.fetch.dest = Some("iframe".to_owned());
    assert_eq!(decide(&core, "api", &m, &absent), Decision::Unauthenticated);
    // Sec-Fetch-Mode navigate without Dest counts as a navigation.
    let mut m = nav(meta(Method::HEAD, "/api/x"));
    m.fetch.dest = None;
    assert_eq!(decide(&core, "api", &m, &absent), signin);
    // 48
    let mut m = meta(Method::GET, "/api/x");
    m.fetch.accepts_html = true;
    assert_eq!(decide(&core, "api", &m, &absent), signin);
    // Fetch Metadata present wins over Accept.
    m.fetch.mode = Some("no-cors".to_owned());
    assert_eq!(decide(&core, "api", &m, &absent), Decision::Unauthenticated);
    // 49
    let m = nav(meta(Method::POST, "/api/x"));
    assert_eq!(decide(&core, "api", &m, &absent), Decision::Unauthenticated);
    // Nothing at all: API.
    assert_eq!(
        decide(&core, "api", &meta(Method::GET, "/api/x"), &absent),
        Decision::Unauthenticated
    );
}

#[test]
fn modes_and_store() {
    let core = core();
    let m = meta(Method::POST, "/static/x");
    for s in [
        SessionState::Absent,
        SessionState::StoreUnavailable,
        valid(alice()),
    ] {
        // public and upstream-auth: forward, no JWT, whatever the session (H11).
        assert_eq!(
            decide(&core, "static", &m, &s),
            forward_without(&core, "static")
        );
        assert_eq!(
            decide(&core, "hook", &m, &s),
            forward_without(&core, "hook")
        );
    }
    assert_eq!(
        decide(
            &core,
            "api",
            &meta(Method::GET, "/api/x"),
            &SessionState::StoreUnavailable
        ),
        Decision::Unavailable
    );
    assert_eq!(
        decide(&core, "api", &meta(Method::GET, "/api/x"), &valid(alice())),
        forward_with(&core, "api")
    );
    // A host mismatch between the request and the route is a wiring bug.
    let mut m = meta(Method::GET, "/api/x");
    m.host = "semi.example.com".to_owned();
    assert_eq!(
        core.decide(idx(&core, "api"), &m, &valid(alice()), NOW),
        Decision::Internal
    );
    assert_eq!(
        core.decide(RouteIndex(999), &m, &valid(alice()), NOW),
        Decision::Internal
    );
}

#[test]
fn provider_binding_i1() {
    let core = core();
    let m = meta(Method::GET, "/api/x");
    // A session from another provider is not valid here, even with allow_any_authenticated.
    let other = view("other", "https://other.example.com", "alice");
    assert_eq!(
        decide(&core, "api", &m, &valid(other.clone())),
        Decision::Unauthenticated
    );
    assert_eq!(
        decide(&core, "api", &nav(m.clone()), &valid(other.clone())),
        Decision::SignIn {
            route: idx(&core, "api"),
            reauth: false
        }
    );
    // ... and it is valid on its own provider's host.
    assert_eq!(
        decide(&core, "other-root", &m, &valid(other)),
        Decision::Forward {
            route: idx(&core, "other-root"),
            assert_for: Some("plain".parse().unwrap())
        }
    );
    // A provider id that does not agree with the principal's issuer is refused too.
    let forged = view("logto", "https://other.example.com", "alice");
    assert_eq!(
        decide(&core, "api", &m, &valid(forged)),
        Decision::Unauthenticated
    );
    // Expired absolute lifetime.
    let mut old = alice();
    old.absolute_expiry = NOW;
    assert_eq!(
        decide(&core, "api", &m, &valid(old)),
        Decision::Unauthenticated
    );
}

#[test]
fn origin_enforcement_vectors_76_to_79() {
    let core = core();
    let s = valid(alice());
    let refused = Decision::Forbidden(Refusal::OriginRefused);
    // 76
    let mut m = meta(Method::POST, "/api/x");
    m.origin = OriginHeader::Value("https://evil.example.com".to_owned());
    assert_eq!(decide(&core, "api", &m, &s), refused);
    // 77
    let mut m = meta(Method::POST, "/api/x");
    m.fetch.site = Some("same-site".to_owned());
    assert_eq!(decide(&core, "api", &m, &s), refused);
    m.fetch.site = Some("cross-site".to_owned());
    assert_eq!(decide(&core, "api", &m, &s), refused);
    m.fetch.site = Some("bogus".to_owned());
    assert_eq!(decide(&core, "api", &m, &s), refused);
    m.fetch.site = Some("same-origin".to_owned());
    assert_eq!(decide(&core, "api", &m, &s), forward_with(&core, "api"));
    m.fetch.site = Some("none".to_owned());
    assert_eq!(decide(&core, "api", &m, &s), forward_with(&core, "api"));
    // 78
    let m = meta(Method::POST, "/api/x");
    assert_eq!(decide(&core, "api", &m, &s), forward_with(&core, "api"));
    // 79: WebSocket upgrade from another origin, even with GET.
    let mut m = meta(Method::GET, "/api/ws");
    m.websocket_upgrade = true;
    m.origin = OriginHeader::Value("https://other.example.com".to_owned());
    assert_eq!(decide(&core, "api", &m, &s), refused);
    m.origin = OriginHeader::Value("https://app.example.com".to_owned());
    assert_eq!(decide(&core, "api", &m, &s), forward_with(&core, "api"));
    // Own origin, case-insensitive; allowed_origins; null never.
    for (origin, ok) in [
        (
            OriginHeader::Value("https://APP.example.com".to_owned()),
            true,
        ),
        (
            OriginHeader::Value("https://console.example.com".to_owned()),
            true,
        ),
        (
            OriginHeader::Value("http://app.example.com".to_owned()),
            false,
        ),
        (
            OriginHeader::Value("https://app.example.com:8443".to_owned()),
            false,
        ),
        (
            OriginHeader::Value("https://app.example.com.evil".to_owned()),
            false,
        ),
        (OriginHeader::Null, false),
    ] {
        for method in [Method::POST, Method::PUT, Method::PATCH, Method::DELETE] {
            let mut m = meta(method, "/api/x");
            m.origin = origin.clone();
            let d = decide(&core, "api", &m, &s);
            assert_eq!(d == forward_with(&core, "api"), ok, "{origin:?}: {d:?}");
        }
    }
    // Safe methods are not checked.
    let mut m = meta(Method::GET, "/api/x");
    m.origin = OriginHeader::Value("https://evil.example.com".to_owned());
    assert_eq!(decide(&core, "api", &m, &s), forward_with(&core, "api"));
    // Without a session the origin is not reached: 401 first.
    let mut m = meta(Method::POST, "/api/x");
    m.origin = OriginHeader::Null;
    assert_eq!(
        decide(&core, "api", &m, &SessionState::Absent),
        Decision::Unauthenticated
    );
}

#[test]
fn route_origin_with_port() {
    let text = format!("{FIXTURE}\n[listeners]\nexternal_port = 8443\n");
    let core = Core::new(ValidatedConfig::assume_valid(config::parse(&text).unwrap()));
    assert_eq!(
        core.route_origin("app.example.com"),
        "https://app.example.com:8443"
    );
    assert_eq!(
        super::tests::core().route_origin("app.example.com"),
        "https://app.example.com"
    );
}

#[test]
fn preflight_and_service_worker_81_82() {
    let core = core();
    // 81
    let mut m = meta(Method::OPTIONS, "/api/x");
    m.cors_preflight = true;
    for s in [
        SessionState::Absent,
        SessionState::StoreUnavailable,
        valid(alice()),
    ] {
        assert_eq!(decide(&core, "api", &m, &s), forward_without(&core, "api"));
    }
    // A flag on a non-OPTIONS request is ignored.
    let mut m = meta(Method::GET, "/api/x");
    m.cors_preflight = true;
    assert_eq!(
        decide(&core, "api", &m, &SessionState::Absent),
        Decision::Unauthenticated
    );
    // 82: on browser routes, and on public routes of a host with browser routes.
    let sw = Decision::Forbidden(Refusal::ServiceWorker);
    let mut m = meta(Method::GET, "/api/sw.js");
    m.service_worker_script = true;
    assert_eq!(decide(&core, "api", &m, &valid(alice())), sw);
    assert_eq!(decide(&core, "static", &m, &valid(alice())), sw);
    assert_eq!(
        decide(&core, "sw", &m, &valid(alice())),
        forward_with(&core, "sw")
    );
    // A host without browser routes is not concerned.
    assert_eq!(
        decide(&core, "public-only", &m, &SessionState::Absent),
        forward_without(&core, "public-only")
    );
}

#[test]
fn policy_rules() {
    let core = core();
    let m = meta(Method::GET, "/x");
    let no_rule = Decision::Forbidden(Refusal::Policy(DenyReason::NoAllowRule));
    // deny_subjects overrides allow_any_authenticated.
    let banned = view("logto", LOGTO, "banned");
    assert_eq!(
        decide(&core, "api", &m, &valid(banned)),
        Decision::Forbidden(Refusal::Policy(DenyReason::DenyRule))
    );
    // allow_groups
    assert_eq!(decide(&core, "admin", &m, &valid(alice())), no_rule);
    let mut admin = alice();
    admin.groups.push("admins".to_owned());
    assert_eq!(
        decide(&core, "admin", &m, &valid(admin)),
        forward_with(&core, "admin")
    );
    // allow_subjects
    assert_eq!(
        decide(&core, "subject", &m, &valid(alice())),
        forward_with(&core, "subject")
    );
    let bob = view("logto", LOGTO, "bob");
    let mut bob_claims = bob.clone();
    bob_claims
        .claims
        .id_token
        .insert("email".into(), "bob@example.com".into());
    assert_eq!(decide(&core, "subject", &m, &valid(bob_claims)), no_rule);
    // allow_email_domains: verified boolean true, one @, UTS #46 canonical compare.
    assert_eq!(
        decide(&core, "mail", &m, &valid(alice())),
        forward_with(&core, "mail")
    );
    for (email, verified, ok) in [
        (
            serde_json::json!("a@example.com"),
            serde_json::json!(true),
            true,
        ),
        (
            serde_json::json!("a@EXAMPLE.com"),
            serde_json::json!(true),
            true,
        ),
        (
            serde_json::json!("a@example.com"),
            serde_json::json!("true"),
            false,
        ),
        (
            serde_json::json!("a@example.com"),
            serde_json::json!(false),
            false,
        ),
        (
            serde_json::json!("a@b@example.com"),
            serde_json::json!(true),
            false,
        ),
        (
            serde_json::json!("@example.com"),
            serde_json::json!(true),
            false,
        ),
        (
            serde_json::json!("a@example.com."),
            serde_json::json!(true),
            true,
        ),
        (
            serde_json::json!("a@EXAMPLE.COM."),
            serde_json::json!(true),
            true,
        ),
        // Fullwidth letters map to ASCII under UTS #46.
        (
            serde_json::json!("a@\u{ff45}\u{ff58}\u{ff41}\u{ff4d}\u{ff50}\u{ff4c}\u{ff45}.com"),
            serde_json::json!(true),
            true,
        ),
        // A confusable (Cyrillic a) is another domain.
        (
            serde_json::json!("a@ex\u{430}mple.com"),
            serde_json::json!(true),
            false,
        ),
        (
            serde_json::json!("a@example..com"),
            serde_json::json!(true),
            false,
        ),
        (
            serde_json::json!("a@[192.0.2.1]"),
            serde_json::json!(true),
            false,
        ),
        (
            serde_json::json!("a@sub.example.com"),
            serde_json::json!(true),
            false,
        ),
        (
            serde_json::json!("a@exämple.com"),
            serde_json::json!(true),
            false,
        ),
        (
            serde_json::json!(["a@example.com"]),
            serde_json::json!(true),
            false,
        ),
    ] {
        let mut v = alice();
        v.claims
            .id_token
            .insert("email_verified".into(), verified.clone());
        v.claims.id_token.insert("email".into(), email.clone());
        let d = decide(&core, "mail", &m, &valid(v));
        // A non-string email also fails the required `email` claim: 403 either way.
        assert_eq!(
            d == forward_with(&core, "mail"),
            ok,
            "{email} {verified}: {d:?}"
        );
        assert!(matches!(
            d,
            Decision::Forward { .. } | Decision::Forbidden(_)
        ));
    }
    let mut v = alice();
    v.claims.id_token.remove("email_verified");
    assert_eq!(decide(&core, "mail", &m, &valid(v)), no_rule);
}

/// configuration.md §2.11.1: a configured Unicode, mixed-case or rooted domain is stored in
/// its canonical ASCII form and matches every spelling of the same domain, never a
/// confusable one.
#[test]
fn unicode_email_domains() {
    let text = FIXTURE.replace(
        "policy = { allow_email_domains = [\"example.com\"] }",
        "policy = { allow_email_domains = [\"B\u{dc}CHER.example.\"] }",
    );
    assert_ne!(text, FIXTURE);
    let core = Core::new(ValidatedConfig::assume_valid(config::parse(&text).unwrap()));
    let mail = core.route(idx(&core, "mail")).unwrap();
    assert_eq!(
        mail.policy.as_ref().unwrap().allow_email_domains,
        ["xn--bcher-kva.example"]
    );
    let m = meta(Method::GET, "/mail");
    for (email, ok) in [
        ("a@b\u{fc}cher.example", true),
        ("a@B\u{dc}CHER.EXAMPLE.", true),
        ("a@xn--bcher-kva.example", true),
        ("a@XN--BCHER-KVA.example", true),
        ("a@bucher.example", false),
        ("a@b\u{fc}cher.example.com", false),
        // U+0075 U+0308 (u and a combining diaeresis): NFC makes it the same ü.
        ("a@bu\u{308}cher.example", true),
    ] {
        let mut v = alice();
        v.claims.id_token.insert("email".into(), email.into());
        let d = decide(&core, "mail", &m, &valid(v));
        assert_eq!(d == forward_with(&core, "mail"), ok, "{email}: {d:?}");
    }
}

#[test]
fn email_domain_states() {
    let token = |v: serde_json::Value| v.as_object().unwrap().clone();
    let canonical = |d: &str| EmailDomain::Canonical(d.to_owned());
    for (claims, want) in [
        (
            serde_json::json!({"email": "a@Example.com.", "email_verified": true}),
            canonical("example.com"),
        ),
        (
            serde_json::json!({"email": "a@ex\u{e4}mple.com", "email_verified": true}),
            canonical("xn--exmple-cua.com"),
        ),
        (
            serde_json::json!({"email": "a@example..com", "email_verified": true}),
            EmailDomain::Invalid,
        ),
        (
            serde_json::json!({"email": "a@", "email_verified": true}),
            EmailDomain::Invalid,
        ),
        (
            serde_json::json!({"email": "a@exa_mple.com", "email_verified": true}),
            EmailDomain::Invalid,
        ),
        (
            serde_json::json!({"email": "a@[192.0.2.1]", "email_verified": true}),
            EmailDomain::Invalid,
        ),
        // Not verified, or not one address: no domain at all, and no login refusal.
        (
            serde_json::json!({"email": "a@example..com", "email_verified": "true"}),
            EmailDomain::Unverified,
        ),
        (
            serde_json::json!({"email": "a@example..com"}),
            EmailDomain::Unverified,
        ),
        (
            serde_json::json!({"email": "a@b@example.com", "email_verified": true}),
            EmailDomain::Unverified,
        ),
        (
            serde_json::json!({"email": "@example.com", "email_verified": true}),
            EmailDomain::Unverified,
        ),
        (
            serde_json::json!({"email": "example.com", "email_verified": true}),
            EmailDomain::Unverified,
        ),
        (
            serde_json::json!({"email": 7, "email_verified": true}),
            EmailDomain::Unverified,
        ),
    ] {
        assert_eq!(email_domain(&token(claims.clone())), want, "{claims}");
    }
}

#[test]
fn hosted_domains() {
    let core = core();
    let m = meta(Method::GET, "/");
    let mut v = view("google", "https://accounts.google.com", "123");
    let route = idx(&core, "google-root");
    let ok = Decision::Forward {
        route,
        assert_for: Some("plain".parse().unwrap()),
    };
    assert_eq!(
        decide(&core, "google-root", &m, &valid(v.clone())),
        Decision::Forbidden(Refusal::Policy(DenyReason::NoAllowRule))
    );
    v.claims.id_token.insert("hd".into(), "example.com".into());
    assert_eq!(decide(&core, "google-root", &m, &valid(v.clone())), ok);
    v.claims.id_token.insert("hd".into(), "Example.com".into());
    assert_ne!(decide(&core, "google-root", &m, &valid(v.clone())), ok);
    // A configured value in another spelling is stored canonical, and matches.
    let text = FIXTURE.replacen(
        "allow_hosted_domains = [\"example.com\"]",
        "allow_hosted_domains = [\"Example.COM.\"]",
        1,
    );
    assert_ne!(text, FIXTURE);
    let core = Core::new(ValidatedConfig::assume_valid(config::parse(&text).unwrap()));
    v.claims.id_token.insert("hd".into(), "example.com".into());
    assert_eq!(decide(&core, "google-root", &m, &valid(v)), ok);
}

#[test]
fn max_auth_age() {
    let core = core();
    let route = idx(&core, "fresh");
    let reauth = Decision::SignIn {
        route,
        reauth: true,
    };
    let api = meta(Method::GET, "/fresh");
    let navigation = nav(api.clone());
    assert_eq!(
        decide(&core, "fresh", &api, &valid(alice())),
        forward_with(&core, "fresh")
    );
    let mut v = alice();
    v.auth_time = UnixTime(NOW.0 - 3600);
    assert_eq!(
        decide(&core, "fresh", &api, &valid(v.clone())),
        forward_with(&core, "fresh")
    );
    v.auth_time = UnixTime(NOW.0 - 3601);
    assert_eq!(
        decide(&core, "fresh", &navigation, &valid(v.clone())),
        reauth
    );
    assert_eq!(
        decide(&core, "fresh", &api, &valid(v)),
        Decision::Unauthenticated
    );
    // Not provider-asserted: never passes.
    let mut v = alice();
    v.auth_time_asserted = false;
    assert_eq!(decide(&core, "fresh", &navigation, &valid(v)), reauth);
    // Both age bounds are inclusive. A clock behind the login cannot establish freshness.
    let mut v = alice();
    v.auth_time = NOW;
    assert_eq!(
        decide(&core, "fresh", &api, &valid(v.clone())),
        forward_with(&core, "fresh")
    );
    v.auth_time = UnixTime(NOW.0 + 1);
    let future = valid(v);
    assert_eq!(decide(&core, "fresh", &navigation, &future), reauth);
    assert_eq!(
        decide(&core, "fresh", &api, &future),
        Decision::Unauthenticated
    );
    assert_eq!(
        decide(&core, "api", &meta(Method::GET, "/api/x"), &future),
        forward_with(&core, "api")
    );
    // A refused user is refused before re-authentication is asked for.
    let mut v = view("logto", LOGTO, "carol");
    v.auth_time_asserted = false;
    assert_eq!(
        decide(&core, "admin", &nav(meta(Method::GET, "/admin")), &valid(v)),
        Decision::Forbidden(Refusal::Policy(DenyReason::NoAllowRule))
    );
}

#[test]
fn required_claims() {
    let core = core();
    let m = meta(Method::GET, "/x");
    let missing = Decision::Forbidden(Refusal::Policy(DenyReason::RequiredClaimMissing));
    let mut v = alice();
    v.claims.id_token.remove("email");
    assert_eq!(decide(&core, "root", &m, &valid(v)), missing);
    let mut v = alice();
    v.claims
        .id_token
        .insert("email".into(), serde_json::json!(42));
    assert_eq!(decide(&core, "root", &m, &valid(v)), missing);
}

/// Wave C review JT-07 and JT-03: the core decides with the check issuance applies
/// (`claims::check_claim`), so a request it forwards never fails issuance for a missing
/// claim, and a provider string mapped after the login is refused, never emitted.
#[test]
fn claim_refusals_match_issuance() {
    let core = core();
    let m = meta(Method::GET, "/x");
    let missing = Decision::Forbidden(Refusal::Policy(DenyReason::RequiredClaimMissing));
    let refused = Decision::Forbidden(Refusal::Policy(DenyReason::ProviderStringInvalid));
    assert_eq!(
        DenyReason::ProviderStringInvalid.code(),
        "provider_string_invalid"
    );
    // Required `email` (string, max_length 254) over its limit: omitted, so missing.
    let mut v = alice();
    v.claims
        .id_token
        .insert("email".into(), serde_json::json!("a".repeat(255)));
    assert_eq!(decide(&core, "root", &m, &valid(v)), missing);
    // A refused character, in a required or an optional claim, at any depth.
    for bad in ["a\u{1b}[31m@example.com", "a\u{2028}b", "a\u{7f}"] {
        let mut v = alice();
        v.claims
            .id_token
            .insert("email".into(), serde_json::json!(bad));
        assert_eq!(decide(&core, "root", &m, &valid(v)), refused, "{bad:?}");
    }
    let c = core.config().config();
    let mut app = c.applications[0].clone();
    let mapping =
        |v: serde_json::Value| -> config::ClaimMapping { serde_json::from_value(v).unwrap() };
    app.claims = vec![
        mapping(
            serde_json::json!({"name": "n", "from": "id_token:n", "type": "integer", "required": true}),
        ),
        mapping(
            serde_json::json!({"name": "d", "from": "id_token:d", "type": "string", "max_length": 8, "required": true}),
        ),
        mapping(
            serde_json::json!({"name": "g", "from": "userinfo:g", "type": "string_array", "max_items": 2, "max_item_length": 8}),
        ),
    ];
    let with = |n: serde_json::Value, d: serde_json::Value, g: serde_json::Value| {
        let mut v = alice();
        v.claims.id_token.insert("n".into(), n);
        v.claims.id_token.insert("d".into(), d);
        v.claims.userinfo = Some(serde_json::Map::from_iter([("g".to_owned(), g)]));
        v
    };
    let ok = (
        serde_json::json!(7),
        serde_json::json!("eng"),
        serde_json::json!(["a"]),
    );
    assert_eq!(
        claims_refusal(&app, &with(ok.0.clone(), ok.1.clone(), ok.2.clone())),
        None
    );
    for (n, d, g, want) in [
        // Integers outside the signed 64-bit range are absent (issuance's rule).
        (
            serde_json::json!(u64::MAX),
            ok.1.clone(),
            ok.2.clone(),
            Some(DenyReason::RequiredClaimMissing),
        ),
        (
            serde_json::json!(i64::MIN),
            ok.1.clone(),
            ok.2.clone(),
            None,
        ),
        (
            serde_json::json!(1.5),
            ok.1.clone(),
            ok.2.clone(),
            Some(DenyReason::RequiredClaimMissing),
        ),
        // A required string over `max_length` (`on_oversize = "omit"`).
        (
            ok.0.clone(),
            serde_json::json!("engineering"),
            ok.2.clone(),
            Some(DenyReason::RequiredClaimMissing),
        ),
        // An optional array over its limits is omitted, not refused.
        (
            ok.0.clone(),
            ok.1.clone(),
            serde_json::json!(["a", "b", "c"]),
            None,
        ),
        // A refused character in an optional claim, inside an array: refused.
        (
            ok.0.clone(),
            ok.1.clone(),
            serde_json::json!(["a\u{0}"]),
            Some(DenyReason::ProviderStringInvalid),
        ),
        // Refused strings win over a missing claim.
        (
            serde_json::Value::Null,
            ok.1.clone(),
            serde_json::json!(["\n"]),
            Some(DenyReason::ProviderStringInvalid),
        ),
    ] {
        assert_eq!(
            claims_refusal(&app, &with(n.clone(), d.clone(), g.clone())),
            want,
            "{n} {d} {g}"
        );
    }
    // `on_oversize = "reject"` on a required claim: issuance answers 500 `oversize`.
    app.claims[1].on_oversize = config::OnOversize::Reject;
    let v = with(ok.0.clone(), serde_json::json!("engineering"), ok.2.clone());
    assert_eq!(claims_refusal(&app, &v), None);
    assert_eq!(resolve_claim(&app.claims[1], &app, &v), None);
}

#[test]
fn claim_resolution() {
    let core = core();
    let c = core.config().config();
    let app = &c.applications[0];
    let roles = &app.claims[1];
    let mut v = alice();
    assert_eq!(resolve_claim(roles, app, &v), None);
    v.groups = vec!["admins".into(), "admins".into(), "x".into()];
    assert_eq!(
        resolve_claim(roles, app, &v),
        Some(serde_json::json!(["admin"]))
    );
    let email = &app.claims[0];
    assert_eq!(
        resolve_claim(email, app, &v),
        Some(serde_json::json!("alice@Example.COM"))
    );
    let mut userinfo = email.clone();
    userinfo.from = "userinfo:email".parse().unwrap();
    assert_eq!(resolve_claim(&userinfo, app, &v), None);
    v.claims.userinfo = Some(serde_json::Map::from_iter([(
        "email".to_owned(),
        serde_json::json!("u@example.com"),
    )]));
    assert_eq!(
        resolve_claim(&userinfo, app, &v),
        Some(serde_json::json!("u@example.com"))
    );
    let mut constant = email.clone();
    constant.from = config::ClaimSource::Const;
    constant.value = Some(config::ClaimValue::Integer(3));
    // Of another type than the mapping declares: absent, as issuance counts it (JT-07).
    assert_eq!(resolve_claim(&constant, app, &v), None);
    constant.claim_type = config::ClaimType::Integer;
    assert_eq!(
        resolve_claim(&constant, app, &v),
        Some(serde_json::json!(3))
    );
    let mut typed = email.clone();
    for (ty, value, ok) in [
        (config::ClaimType::Bool, serde_json::json!(true), true),
        (config::ClaimType::Bool, serde_json::json!("true"), false),
        (config::ClaimType::Integer, serde_json::json!(5), true),
        (config::ClaimType::Integer, serde_json::json!(5.5), false),
        (
            config::ClaimType::StringArray,
            serde_json::json!(["a"]),
            true,
        ),
        (
            config::ClaimType::StringArray,
            serde_json::json!(["a", 1]),
            false,
        ),
        (config::ClaimType::String, serde_json::Value::Null, false),
    ] {
        typed.claim_type = ty;
        v.claims.id_token.insert("email".into(), value.clone());
        assert_eq!(resolve_claim(&typed, app, &v).is_some(), ok, "{value}");
    }
}

// ---------------------------------------------------------------- wave B red team
// docs/reviews/waveb-transport.md. The `rt0*` tests demonstrated the findings and now pin
// their fixes.

const RT_ROUTES: &str = r#"
[[upstreams]]
id = "strictup"
url = "http://strict.svc:80"
path_semantics = "strict"

[[routes]]
id = "at-admin"
host = "app.example.com"
path = "/@admin"
mode = "browser"
upstream = "app"
application = "app"
provider = "logto"
policy = { allow_groups = ["admins"] }

[[routes]]
id = "cafe"
host = "app.example.com"
path = "/caf%C3%A9"
mode = "browser"
upstream = "strictup"
application = "app"
provider = "logto"
policy = { allow_groups = ["admins"] }
"#;

fn rt_core() -> Core {
    let text = format!("{FIXTURE}\n{RT_ROUTES}");
    Core::new(ValidatedConfig::assume_valid(config::parse(&text).unwrap()))
}

/// RT-06. The upstream-normal form keeps percent-encoded reserved bytes encoded, but
/// every common upstream decodes `%40` to `@` (and `%3A`, `%21`, `%24`, `%2B`, ...) before
/// it matches routes. `/%40admin/x` selects the laxer `/` route in Abalone and reaches the
/// `/@admin` handler upstream, without the `admins` policy.
#[test]
fn rt06_encoded_reserved_bytes_do_not_escape_a_stricter_route() {
    let core = rt_core();
    let app = "app.example.com";
    assert_eq!(route(&core, app, "/@admin/x"), "at-admin");
    for raw in ["/%40admin/x", "/%40admin"] {
        assert_ne!(route(&core, app, raw), "root", "{raw}");
    }
}

/// RT-07. The upstream-normal form folds ASCII case only. Case-insensitive matchers built
/// on Unicode case mapping fold more: Java's `equalsIgnoreCase` (and Spring or JAX-RS
/// matchers set case-insensitive) uppercases `ı` (U+0131) and `ſ` (U+017F) to ASCII `I`
/// and `S`; Python's `str.lower()` maps the Kelvin sign (U+212A) to `k`. `/adm%C4%B1n`
/// selects `/` in Abalone and the `=/admin` handler on such an upstream.
#[test]
fn rt07_unicode_case_folding_does_not_escape_a_stricter_route() {
    let core = core();
    let app = "app.example.com";
    for raw in ["/adm%C4%B1n", "/ADM%C4%B1N"] {
        assert_ne!(route(&core, app, raw), "root", "{raw}");
    }
}

/// RT-08. The upstream-normal form lowercases the hex digits of kept escapes, which the
/// canonical form uppercases. On a host with a lax `/` route, a route whose path carries an
/// escape (possible on a strict upstream; rule 24 forbids it on a lax one) is unreachable:
/// its own canonical path normalises to `/caf%c3%a9`, which selects `/`, and the request is
/// refused as unstable.
#[test]
fn rt08_canonical_request_to_a_route_with_an_escape_is_not_refused() {
    let core = rt_core();
    assert_eq!(route(&core, "app.example.com", "/caf%C3%A9"), "cafe");
    assert_eq!(route(&core, "app.example.com", "/caf%C3%A9/x"), "cafe");
}

/// RT-06, RT-07, RT-08 fixed: the stricter route wins whichever spelling reaches it, and
/// requests already in normal form are routed as written.
#[test]
fn route_stability_covers_decoding_and_folding() {
    let core = rt_core();
    let app = "app.example.com";
    for raw in ["/%40admin", "/%40ADMIN/x", "/%40admin/"] {
        assert_eq!(route(&core, app, raw), "400", "{raw}");
    }
    // A request for the root route that no upstream reading changes is routed.
    assert_eq!(route(&core, app, "/%41dmin"), "400");
    assert_eq!(route(&core, app, "/x%40y"), "root");
    assert_eq!(route(&core, app, "/%E2%84%ABx"), "root");
    // Escaped `İ` folds like `ı`.
    assert_eq!(route(&core, app, "/adm%C4%B0n"), "400");
}

/// RT-I5: case variants of the reserved prefix are refused with 404 before routing, like
/// unknown paths under `/.abalone/`; they never reach an upstream.
#[test]
fn reserved_prefix_case_variants_are_404() {
    let core = core();
    let app = "app.example.com";
    assert_eq!(route(&core, app, "/.abalone/signin"), "reserved");
    for raw in [
        "/.ABALONE/signin",
        "/.Abalone",
        "/.aBalone/x/",
        "/.%41BALONE/x",
    ] {
        assert_eq!(route(&core, app, raw), "404", "{raw}");
    }
    assert_eq!(route(&core, app, "/.ABALONEx"), "root");
}

/// Held up: encoded dots, slashes, backslashes, NUL and `;`, double encoding, overlong
/// and surrogate UTF-8, and dot segments hidden behind segment parameters are all refused
/// before route selection, on every host.
#[test]
fn held_path_tricks_refused() {
    let core = core();
    let app = "app.example.com";
    let semi = "semi.example.com";
    for (host, raw) in [
        (app, "/api/%2E%2E/admin"),
        (app, "/api/.%2E/admin"),
        (app, "/api/%2F/admin"),
        (app, "/api/%5C..%5Cadmin"),
        (app, "/api/%00"),
        (app, "/api/%0A"),
        (app, "/api/%7F"),
        (app, "/api/%3b/admin"),
        (app, "/api/%252F"),
        (app, "/api/%25%32%46"),
        (app, "/api/%2%35%32%46"),
        (app, "/api/%ED%A0%80"),
        (app, "/api/%F4%90%80%80"),
        (app, "/api/%E0%80%AE"),
        (app, "/api/%C3"),
        (app, "/api/%C3%A9%C3"),
        (app, "/api/./x"),
        (app, "/api//x"),
        (app, "/api/x\u{0}"),
        (app, "api/x"),
        (app, "*"),
        (semi, "/static;x=1/..;/admin"),
        (semi, "/static/.;x/admin"),
        (app, "/.abalone%2Fsignin"),
        (app, "/%2eabalone/signin"),
    ] {
        assert_eq!(route(&core, host, raw), "400", "{host} {raw}");
    }
    // Trailing-slash and case variants of the stricter routes stay refused.
    for raw in ["/Admin", "/aDmin/", "/HEALTH", "/Api;x/y"] {
        assert_eq!(route(&core, app, raw), "400", "{raw}");
    }
}
