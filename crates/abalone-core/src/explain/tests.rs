#![allow(clippy::arithmetic_side_effects)]

use super::*;
use crate::policy::tests::core;

fn out(method: &str, url: &str) -> Outcome {
    explain(&core(), method, url).outcome
}

#[test]
fn refusals() {
    for (method, url, status) in [
        ("PROPFIND", "https://app.example.com/", 405),
        ("CONNECT", "https://app.example.com/", 400),
        ("G T", "https://app.example.com/", 400),
        ("GET", "http://app.example.com/", 400),
        ("GET", "https://app.example.com.//", 400),
        ("GET", "https://app.example.com/a/../b", 400),
        ("GET", "https://app.example.com/API/x", 400),
        ("GET", "https://user@app.example.com/", 400),
    ] {
        match out(method, url) {
            Outcome::Refused { status: s, .. } => assert_eq!(s, status, "{method} {url}"),
            other => panic!("{method} {url}: {other:?}"),
        }
    }
    let long = format!("https://app.example.com/{}", "a".repeat(9000));
    assert!(matches!(
        out("GET", &long),
        Outcome::Refused { status: 414, .. }
    ));
}

#[test]
fn routed_browser() {
    let e = explain(&core(), "GET", "https://APP.example.com:443/%61pi/x?q=1");
    let Outcome::Routed(r) = &e.outcome else {
        panic!("{e:?}");
    };
    assert_eq!(r.host, "app.example.com");
    assert_eq!(r.target.forwarded(), "/api/x");
    assert_eq!(r.route.as_str(), "api");
    assert_eq!(r.provider.as_ref().map(Id::as_str), Some("logto"));
    assert_eq!(
        r.scenarios[0],
        (
            "navigation, no session",
            "302 to the sign-in hop".to_owned()
        )
    );
    assert_eq!(
        r.scenarios[1],
        (
            "API request, no session",
            "401 (WWW-Authenticate: Abalone)".to_owned()
        )
    );
    assert_eq!(r.scenarios[2].1, "503 unavailable");
    let text = e.to_string();
    assert!(text.contains("route:     api (browser)"), "{text}");
    assert!(text.contains("deny subject https://logto.example.com/oidc banned"));
    assert!(text.contains("allow any authenticated user"));
}

#[test]
fn other_outcomes() {
    assert!(matches!(
        out("GET", "https://app.example.com/.abalone/signin"),
        Outcome::Reserved { .. }
    ));
    assert_eq!(
        out("GET", "https://nothing.example.com/"),
        Outcome::NoRoute {
            host: Some("nothing.example.com".to_owned())
        }
    );
    assert_eq!(
        out("GET", "https://10.0.0.1/"),
        Outcome::NoRoute { host: None }
    );
    let e = explain(&core(), "POST", "https://app.example.com/api/v2/webhook");
    let Outcome::Routed(r) = &e.outcome else {
        panic!("{e:?}");
    };
    assert_eq!(r.mode, Mode::UpstreamAuth);
    assert_eq!(
        r.scenarios,
        vec![("any request", "forward without an assertion".to_owned())]
    );
    assert!(e.to_string().contains("(upstream-auth)"));
    // Query only, no path.
    let e = explain(&core(), "GET", "https://app.example.com?x");
    let Outcome::Routed(r) = &e.outcome else {
        panic!("{e:?}");
    };
    assert_eq!(r.target.forwarded(), "/");
    let e = explain(&core(), "GET", "https://semi.example.com/a;b/c");
    assert!(e.to_string().contains("matching:  /a/c"));
}

#[test]
fn every_decision_is_described() {
    let route = crate::route::RouteIndex(0);
    for d in [
        Decision::Forward {
            route,
            assert_for: None,
        },
        Decision::SignIn {
            route,
            reauth: true,
        },
        Decision::Forbidden(Refusal::OriginRefused),
        Decision::Forbidden(Refusal::ServiceWorker),
        Decision::Forbidden(Refusal::Policy(crate::policy::DenyReason::AuthTooOld)),
        Decision::Internal,
    ] {
        assert!(!describe(&d).is_empty());
    }
    assert_eq!(
        describe(&Decision::Forbidden(Refusal::Policy(
            crate::policy::DenyReason::RequiredClaimMissing
        ))),
        "403 access_denied (required_claim_missing)"
    );
}

#[test]
fn route_table_lists_review_sections() {
    let core = core();
    let t = route_table(core.config().config());
    assert!(
        t.contains("  app.example.com =/admin -> app [browser] route admin, application app"),
        "{t}"
    );
    let public = t.split("(public):").nth(1).unwrap();
    assert!(
        public.starts_with(
            "\n  app.example.com =/health (health)\n  app.example.com /static (static)"
        ),
        "{t}"
    );
    assert!(
        t.contains("(upstream-auth):\n  app.example.com /api/v2/webhook (hook)"),
        "{t}"
    );
    assert!(
        t.contains("(cache_control = \"upstream\"):\n  (none)"),
        "{t}"
    );
    assert!(
        t.contains("service worker scripts:\n  app.example.com =/sw.js (sw)"),
        "{t}"
    );
}

#[test]
fn explanations_keep_only_safe_request_context() {
    let core = core();
    for (method, url) in [
        ("GET", "https://app.example.com/api/x?token=marker"),
        (
            "GET",
            "https://app.example.com/.abalone/callback?code=marker",
        ),
        ("GET", "https://nothing.example.com/?marker"),
        ("GET", "https://user:marker@app.example.com/"),
        ("GET", "https://app.example.com/#marker"),
        ("GET", "https://app.example.com/\x1b[2Jmarker"),
        ("\x1b[2Jmarker", "https://app.example.com/"),
    ] {
        let e = explain(&core, method, url);
        let output = format!("{e} {e:?}");
        assert!(!output.contains("marker"));
        assert!(!output.contains('\x1b'));
    }
    let long = format!("https://app.example.com/api/x?{}", "x".repeat(9000));
    assert!(matches!(
        explain(&core, "GET", &long).outcome,
        Outcome::Refused { status: 414, .. }
    ));
}

/// `config validate` and `explain` name every plaintext upstream and what permits it.
#[test]
fn plaintext_upstreams_are_shown() {
    let text = |extra: &str| {
        format!(
            r#"
version = 1
[auth]
origin = "https://auth.example.com"
[session_store]
backend = "memory"
[secrets]
session_encryption_key_file = "/s/a"
sid_key_file = "/s/b"
log_hash_key_file = "/s/c"
[[upstreams]]
id = "umami"
url = "http://umami:3000"
{extra}
[[upstreams]]
id = "tls"
url = "https://tls:3443"
tls_ca_file = "/s/ca"
[[routes]]
id = "umami"
host = "umami.example.com"
path = "/"
mode = "public"
upstream = "umami"
[[routes]]
id = "tls"
host = "tls.example.com"
path = "/"
mode = "public"
upstream = "tls"
"#
        )
    };
    for (extra, note) in [
        (
            "allow_plaintext = true",
            "allow_plaintext, private addresses only",
        ),
        ("", "[development] allow_insecure"),
    ] {
        let core = Core::new(crate::validate::ValidatedConfig::assume_valid(
            crate::config::parse(&text(extra)).unwrap(),
        ));
        let table = route_table(core.config().config());
        assert!(
            table.ends_with(&format!(
                "Upstreams reached over PLAIN HTTP, not encrypted:\n  umami http://umami:3000 ({note})\n"
            )),
            "{table}"
        );
        let shown = explain(&core, "GET", "https://umami.example.com/").to_string();
        assert!(
            shown.contains(&format!(
                "upstream:  umami\ntransport: PLAIN HTTP, not encrypted ({note})\n"
            )),
            "{shown}"
        );
        let shown = explain(&core, "GET", "https://tls.example.com/").to_string();
        assert!(!shown.contains("transport:"), "{shown}");
    }
}
