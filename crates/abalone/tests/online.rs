//! `abalone config validate --online` (configuration.md §4) against the in-process test
//! IdP of abalone-oidc, through the `HttpClient` seam the gateway's tests use: the
//! discovery document fetched and checked as the gateway does (rule 15), the hosts it uses
//! printed to pin `endpoint_hosts`, and `claims_supported` for rules 16 and 25.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

#[path = "../../abalone-oidc/tests/support/mod.rs"]
mod idp;

use std::sync::Arc;

use abalone_core::config::{self, Config};
use abalone_core::validate::{Report, Severity};
use idp::{Net, TestIdp};
use serde_json::{Value, json};

const DISCOVERY: &str = "https://idp-a.test/.well-known/openid-configuration";

/// A configuration with `providers` and two `browser` routes on provider `a`: `mail`
/// (`allow_email_domains`, no `provider` key when `a` is the only provider) and `recent`
/// (`max_auth_age`).
fn config(providers: &str) -> Config {
    let only_a = !providers.contains("id = \"b\"");
    let mail_provider = if only_a { "" } else { "provider = \"a\"" };
    let text = format!(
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
id = "app"
url = "http://app.internal:8080"

[[applications]]
id = "app"
audience = "https://app.example.com"

{providers}

[[routes]]
id = "mail"
host = "mail.example.com"
path = "/"
mode = "browser"
upstream = "app"
application = "app"
{mail_provider}
policy = {{ allow_email_domains = ["example.com"] }}

[[routes]]
id = "recent"
host = "admin.example.com"
path = "/"
mode = "browser"
upstream = "app"
application = "app"
provider = "a"
policy = {{ allow_any_authenticated = true, max_auth_age = "1h" }}
"#
    );
    config::parse(&text).unwrap_or_else(|e| panic!("{e}\n{text}"))
}

/// Provider `id` on the test IdP at `issuer`, with `extra` keys.
fn provider(id: &str, issuer: &str, extra: &str) -> String {
    format!(
        r#"
[[providers]]
id = "{id}"
issuer = "{issuer}"
client_id = "client-1"
client_secret_file = "/s/secret"
id_token_algorithms = ["ES384"]
{extra}
"#
    )
}

fn idp_a(claims: Option<Value>) -> Arc<TestIdp> {
    let idp = TestIdp::new("idp-a.test", "ES384");
    if let Some(claims) = claims {
        idp.knobs().discovery_mutate = Some(Box::new(move |d| {
            d["claims_supported"] = claims.clone();
        }));
    }
    idp
}

fn all_claims() -> Option<Value> {
    Some(json!(["sub", "email", "email_verified", "auth_time"]))
}

/// The findings as `config validate` prints them, and the summary.
async fn online(c: &Config, idps: &[&Arc<TestIdp>]) -> (Vec<String>, String) {
    let net = Net(idps.iter().map(|i| Arc::clone(i)).collect());
    let mut report = Report::default();
    let summary = abalone::online::check(c, &net, &mut report).await;
    assert!(report.issues.iter().all(|i| i.severity == Severity::Error));
    (
        report.issues.iter().map(ToString::to_string).collect(),
        summary,
    )
}

fn rows(rows: &[(&str, &str)]) -> String {
    rows.iter()
        .map(|(name, host)| format!("    {name:<24}{host}\n"))
        .collect()
}

#[tokio::test]
async fn valid_discovery_prints_the_hosts_in_use() {
    let idp = idp_a(all_claims());
    let c = config(&provider(
        "a",
        "https://idp-a.test",
        r#"endpoint_hosts = ["idp-a.test", "unused.test"]"#,
    ));
    let (issues, summary) = online(&c, &[&idp]).await;
    assert!(issues.is_empty(), "{issues:#?}");
    let expected = format!(
        "Provider discovery (--online):\n  providers[a]: {DISCOVERY} fetched and validated\n{}    hosts in use: [\"idp-a.test\"]\n    endpoint_hosts not in use: [\"unused.test\"]\n",
        rows(&[
            ("discovery", "idp-a.test"),
            ("authorization_endpoint", "idp-a.test"),
            ("token_endpoint", "idp-a.test"),
            ("jwks_uri", "idp-a.test"),
            ("userinfo_endpoint", "idp-a.test"),
            ("end_session_endpoint", "idp-a.test"),
        ])
    );
    assert_eq!(summary, expected);
    // The discovery document only: no JWKS, token or userinfo request.
    assert_eq!(*idp.log.lock().unwrap(), [format!("GET {DISCOVERY}")]);

    // Optional endpoints the document does not name.
    idp.knobs().discovery_mutate = Some(Box::new(|d| {
        d["claims_supported"] = json!(["email_verified", "auth_time"]);
        let d = d.as_object_mut().unwrap();
        d.remove("userinfo_endpoint");
        d.remove("end_session_endpoint");
    }));
    let (issues, summary) = online(&c, &[&idp]).await;
    assert!(issues.is_empty(), "{issues:#?}");
    assert!(
        summary.contains(&rows(&[
            ("userinfo_endpoint", "(not advertised)"),
            ("end_session_endpoint", "(not advertised)"),
        ])),
        "{summary}"
    );
}

#[tokio::test]
async fn endpoint_outside_endpoint_hosts_or_ports_is_refused() {
    let idp = idp_a(all_claims());
    idp.knobs().token_host = Some("tokens.idp-a.test".into());
    let pinned = r#"endpoint_hosts = ["idp-a.test"]"#;
    let c = config(&provider("a", "https://idp-a.test", pinned));
    let (issues, summary) = online(&c, &[&idp]).await;
    assert_eq!(
        issues,
        [format!(
            "error (rule 15) providers[a].endpoint_hosts: discovery {DISCOVERY}: token_endpoint \"https://tokens.idp-a.test/token\": host tokens.idp-a.test is not in endpoint_hosts; logins would fail with provider_unavailable"
        )]
    );
    assert_eq!(summary, "");

    // Pinned, it passes and the summary shows the second host.
    let c = config(&provider(
        "a",
        "https://idp-a.test",
        r#"endpoint_hosts = ["idp-a.test", "tokens.idp-a.test"]"#,
    ));
    let (issues, summary) = online(&c, &[&idp]).await;
    assert!(issues.is_empty(), "{issues:#?}");
    assert!(
        summary.contains(&rows(&[("token_endpoint", "tokens.idp-a.test")])),
        "{summary}"
    );
    assert!(
        summary.contains("hosts in use: [\"idp-a.test\", \"tokens.idp-a.test\"]"),
        "{summary}"
    );
    assert!(!summary.contains("not in use"), "{summary}");

    // A port other than the issuer's, refused until `endpoint_ports` lists it.
    idp.knobs().token_host = None;
    idp.knobs().discovery_mutate = Some(Box::new(|d| {
        d["claims_supported"] = json!(["email_verified", "auth_time"]);
        d["jwks_uri"] = json!("https://idp-a.test:8443/jwks");
    }));
    let c = config(&provider("a", "https://idp-a.test", pinned));
    let (issues, _) = online(&c, &[&idp]).await;
    assert_eq!(issues.len(), 1, "{issues:#?}");
    assert!(
        issues[0].starts_with("error (rule 15) providers[a].endpoint_ports: ")
            && issues[0].contains(
                "jwks_uri \"https://idp-a.test:8443/jwks\": port 8443 is neither the issuer's nor in endpoint_ports"
            ),
        "{issues:#?}"
    );
    let c = config(&provider(
        "a",
        "https://idp-a.test",
        &format!("{pinned}\nendpoint_ports = [8443]"),
    ));
    let (issues, summary) = online(&c, &[&idp]).await;
    assert!(issues.is_empty(), "{issues:#?}");
    assert!(
        summary.contains(&rows(&[("jwks_uri", "idp-a.test:8443")])),
        "{summary}"
    );
}

#[tokio::test]
async fn issuer_mismatch_is_refused() {
    let idp = idp_a(None);
    idp.knobs().discovery_mutate = Some(Box::new(|d| {
        d["issuer"] = json!("https://idp-b.test");
        d["claims_supported"] = json!(["email_verified", "auth_time"]);
    }));
    let c = config(&provider(
        "a",
        "https://idp-a.test",
        r#"endpoint_hosts = ["idp-a.test"]"#,
    ));
    let (issues, summary) = online(&c, &[&idp]).await;
    assert_eq!(
        issues,
        [format!(
            "error (rule 15) providers[a].issuer: discovery {DISCOVERY}: issuer \"https://idp-b.test\" is not exactly the configured issuer; logins would fail with provider_unavailable"
        )]
    );
    assert_eq!(summary, "");
}

#[tokio::test]
async fn malformed_discovery_does_not_quote_provider_values() {
    let idp = idp_a(None);
    idp.knobs().discovery_mutate = Some(Box::new(|d| {
        d["authorization_response_iss_parameter_supported"] = json!("sensitive-marker");
    }));
    let c = config(&provider(
        "a",
        "https://idp-a.test",
        r#"endpoint_hosts = ["idp-a.test"]"#,
    ));
    let (issues, summary) = online(&c, &[&idp]).await;
    assert_eq!(issues.len(), 1);
    assert!(issues[0].contains("not a discovery document: line "));
    assert!(!issues[0].contains("sensitive-marker"));
    assert!(summary.is_empty());
}

#[tokio::test]
async fn unreachable_or_refused_discovery_is_an_error() {
    let idp = idp_a(all_claims());
    idp.knobs().down = true;
    let c = config(&provider(
        "a",
        "https://idp-a.test",
        r#"endpoint_hosts = ["idp-a.test"]"#,
    ));
    let (issues, summary) = online(&c, &[&idp]).await;
    assert_eq!(issues.len(), 1, "{issues:#?}");
    assert!(
        issues[0].starts_with(&format!(
            "error (rule 15) providers[a]: discovery {DISCOVERY}: no response ("
        )) && issues[0].ends_with("; logins would fail with provider_unavailable"),
        "{issues:#?}"
    );
    assert_eq!(summary, "");

    // A status other than 200 (here, no document at the tenant's path).
    idp.knobs().down = false;
    let c = config(&provider(
        "a",
        "https://idp-a.test/tenant",
        r#"endpoint_hosts = ["idp-a.test"]"#,
    ));
    let (issues, _) = online(&c, &[&idp]).await;
    assert_eq!(
        issues,
        [
            "error (rule 15) providers[a]: discovery https://idp-a.test/tenant/.well-known/openid-configuration: status 404, not 200 (redirects are not followed); logins would fail with provider_unavailable"
        ]
    );

    // The issuer's own host outside `endpoint_hosts`: refused before any request.
    idp.log.lock().unwrap().clear();
    let c = config(&provider(
        "a",
        "https://idp-a.test",
        r#"endpoint_hosts = ["login.idp-a.test"]"#,
    ));
    let (issues, _) = online(&c, &[&idp]).await;
    assert_eq!(
        issues,
        [format!(
            "error (rule 15) providers[a].endpoint_hosts: discovery {DISCOVERY}: the discovery URL is refused: host idp-a.test is not in endpoint_hosts; logins would fail with provider_unavailable"
        )]
    );
    assert!(idp.log.lock().unwrap().is_empty());
}

#[tokio::test]
async fn rule_16_allow_email_domains_needs_email_verified() {
    let pinned = r#"endpoint_hosts = ["idp-a.test"]"#;
    let c = config(&provider("a", "https://idp-a.test", pinned));
    let idp = idp_a(Some(json!(["sub", "email", "auth_time"])));
    let (issues, summary) = online(&c, &[&idp]).await;
    assert_eq!(
        issues,
        [format!(
            "error (rule 16) providers[a]: discovery {DISCOVERY}: its claims_supported does not list email_verified, which allow_email_domains needs (routes[mail])"
        )]
    );
    // The document itself was accepted.
    assert!(summary.contains("fetched and validated"), "{summary}");

    let idp = idp_a(Some(json!(["sub", "email", "email_verified", "auth_time"])));
    let (issues, _) = online(&c, &[&idp]).await;
    assert!(issues.is_empty(), "{issues:#?}");
}

#[tokio::test]
async fn rule_25_max_auth_age_needs_auth_time() {
    let pinned = r#"endpoint_hosts = ["idp-a.test"]"#;
    let c = config(&provider("a", "https://idp-a.test", pinned));
    let idp = idp_a(Some(json!(["sub", "email_verified"])));
    let (issues, _) = online(&c, &[&idp]).await;
    assert_eq!(
        issues,
        [format!(
            "error (rule 25) providers[a]: discovery {DISCOVERY}: its claims_supported does not list auth_time, which max_auth_age needs (routes[recent])"
        )]
    );
    let idp = idp_a(Some(json!(["sub", "email_verified", "auth_time"])));
    let (issues, _) = online(&c, &[&idp]).await;
    assert!(issues.is_empty(), "{issues:#?}");

    // No `claims_supported` (or not an array of strings): it lists nothing.
    for claims in [None, Some(json!("auth_time email_verified"))] {
        let idp = idp_a(claims);
        let (issues, _) = online(&c, &[&idp]).await;
        assert_eq!(
            issues,
            [
                format!(
                    "error (rule 16) providers[a]: discovery {DISCOVERY}: it has no claims_supported array of strings, so it does not list email_verified, which allow_email_domains needs (routes[mail])"
                ),
                format!(
                    "error (rule 25) providers[a]: discovery {DISCOVERY}: it has no claims_supported array of strings, so it does not list auth_time, which max_auth_age needs (routes[recent])"
                ),
            ]
        );
    }
}

/// Only the routes of a provider count against its `claims_supported`, and every provider
/// is checked.
#[tokio::test]
async fn each_provider_is_checked_against_its_own_routes() {
    let a = idp_a(all_claims());
    let b = TestIdp::new("idp-b.test", "ES384");
    let c = config(&format!(
        "{}{}",
        provider(
            "a",
            "https://idp-a.test",
            r#"endpoint_hosts = ["idp-a.test"]"#
        ),
        provider(
            "b",
            "https://idp-b.test",
            r#"endpoint_hosts = ["idp-b.test"]"#
        ),
    ));
    let (issues, summary) = online(&c, &[&a, &b]).await;
    assert!(issues.is_empty(), "{issues:#?}");
    assert!(
        summary.contains("providers[a]: https://idp-a.test/")
            && summary.contains("providers[b]: https://idp-b.test/"),
        "{summary}"
    );

    b.knobs().down = true;
    let (issues, summary) = online(&c, &[&a, &b]).await;
    assert_eq!(issues.len(), 1, "{issues:#?}");
    assert!(issues[0].starts_with("error (rule 15) providers[b]: "));
    assert!(summary.contains("providers[a]: "), "{summary}");
    assert!(!summary.contains("providers[b]: "), "{summary}");
}
