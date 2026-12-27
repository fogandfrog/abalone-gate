//! `abalone config validate --online` (configuration.md §4): each provider's discovery
//! document is fetched and checked by the gateway's own relying party
//! ([`RelyingParty::check_discovery`]) through the client the gateway uses for providers
//! (the binary passes [`crate::outbound::ProviderClient`]: HTTPS with Mozilla's roots,
//! `endpoint_hosts` and the ports, the address rule, 10 s, 256 KiB), so a document that
//! passes is one the gateway accepts. Then `claims_supported` is checked for rules 16 and
//! 25. Every finding is an error.

use std::fmt::Write as _;

use abalone_core::config::{Config, Policy, Provider};
use abalone_core::validate::{Report, route_provider};
use abalone_oidc::rp::{Discovery, DiscoveryError, UrlProblem};
use abalone_oidc::{HttpClient, RelyingParty};

/// Rule of configuration.md §4 for a discovery document that cannot be fetched or that the
/// gateway refuses.
pub const DISCOVERY_RULE: u8 = 15;

/// The reason the gateway gives a login when it cannot use the provider's discovery
/// document (endpoints.md §3.3, audit-events.md §3).
const REASON: &str = "provider_unavailable";

/// Checks every provider through `client`, adding the findings to `report`. Returns what
/// to print for the providers whose discovery passed: its URL and the hosts its endpoints
/// use, to pin `endpoint_hosts` (configuration.md §2.7); empty if none passed.
pub async fn check<C: HttpClient + Clone>(
    config: &Config,
    client: &C,
    report: &mut Report,
) -> String {
    let origin = config.auth.origin.trim_end_matches('/');
    let mut out = String::new();
    for provider in &config.providers {
        let rp = RelyingParty::new(provider.clone(), origin, client.clone());
        let url = rp.discovery_url();
        match rp.check_discovery().await {
            Ok(d) => {
                describe(&mut out, provider, &url, &d);
                claims(config, provider, &url, &d, report);
            }
            Err(e) => refused(provider, &url, &e, report),
        }
    }
    if out.is_empty() {
        out
    } else {
        format!("Provider discovery (--online):\n{out}")
    }
}

/// Rule 15: one error per refused endpoint, or one for the document. The key path names
/// the key to fix when there is one.
fn refused(p: &Provider, url: &str, e: &DiscoveryError, r: &mut Report) {
    let at = format!("providers[{}]", p.id);
    let key = |problem: &UrlProblem| match problem {
        UrlProblem::Host(_) => ".endpoint_hosts",
        UrlProblem::Port(_) => ".endpoint_ports",
        _ => "",
    };
    let mut error = |key: &str, detail: &dyn std::fmt::Display| {
        r.error(
            DISCOVERY_RULE,
            format!("{at}{key}"),
            format!("discovery {url}: {detail}; logins would fail with {REASON}"),
        );
    };
    match e {
        DiscoveryError::Endpoints(endpoints) => {
            for x in endpoints {
                error(key(&x.problem), x);
            }
        }
        DiscoveryError::IssuerMismatch(_) => error(".issuer", e),
        DiscoveryError::Url(problem) => error(key(problem), e),
        _ => error("", e),
    }
}

/// A policy key that works only if the provider puts a claim in its ID tokens, which its
/// discovery must list in `claims_supported`.
struct Needs {
    rule: u8,
    claim: &'static str,
    key: &'static str,
    /// Whether a policy uses the key.
    used: fn(&Policy) -> bool,
}

fn uses_email_domains(p: &Policy) -> bool {
    !p.allow_email_domains.is_empty()
}

fn uses_max_auth_age(p: &Policy) -> bool {
    p.max_auth_age.is_some()
}

/// Rule 16: `allow_email_domains` matches only on `email_verified` (§2.11.1). Rule 25:
/// `max_auth_age` compares `auth_time`.
const NEEDS: [Needs; 2] = [
    Needs {
        rule: 16,
        claim: "email_verified",
        key: "allow_email_domains",
        used: uses_email_domains,
    },
    Needs {
        rule: 25,
        claim: "auth_time",
        key: "max_auth_age",
        used: uses_max_auth_age,
    },
];

/// Rules 16 and 25: the claims the policies of the provider's routes rely on are in
/// `claims_supported`. A document without it, or with something other than an array of
/// strings, lists none.
fn claims(c: &Config, p: &Provider, url: &str, d: &Discovery, r: &mut Report) {
    for needs in &NEEDS {
        let routes: Vec<String> = c
            .routes
            .iter()
            .filter(|route| route_provider(c, route).is_some_and(|x| x.id == p.id))
            .filter(|route| route.policy.as_ref().is_some_and(needs.used))
            .map(|route| format!("routes[{}]", route.id))
            .collect();
        let listed = d
            .claims_supported
            .as_ref()
            .is_some_and(|l| l.iter().any(|x| x == needs.claim));
        if routes.is_empty() || listed {
            continue;
        }
        let found = if d.claims_supported.is_some() {
            format!("its claims_supported does not list {}", needs.claim)
        } else {
            format!(
                "it has no claims_supported array of strings, so it does not list {}",
                needs.claim
            )
        };
        r.error(
            needs.rule,
            format!("providers[{}]", p.id),
            format!(
                "discovery {url}: {found}, which {} needs ({})",
                needs.key,
                routes.join(", ")
            ),
        );
    }
}

/// `host`, or `host:port` for a port other than the scheme's default.
fn host_port(u: &url::Url) -> String {
    let host = u.host_str().unwrap_or_default();
    match u.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    }
}

/// The summary of one provider whose discovery passed: the host of every endpoint, the
/// hosts in use (the discovery URL's included: it is fetched from `endpoint_hosts` too)
/// and the `endpoint_hosts` entries nothing uses.
fn describe(out: &mut String, p: &Provider, url: &str, d: &Discovery) {
    let discovery = url::Url::parse(url).ok();
    let rows = [
        ("discovery", discovery.as_ref()),
        ("authorization_endpoint", Some(&d.authorization_endpoint)),
        ("token_endpoint", Some(&d.token_endpoint)),
        ("jwks_uri", Some(&d.jwks_uri)),
        ("userinfo_endpoint", d.userinfo_endpoint.as_ref()),
        ("end_session_endpoint", d.end_session_endpoint.as_ref()),
    ];
    let _ = writeln!(out, "  providers[{}]: {url} fetched and validated", p.id);
    let mut used: Vec<&str> = Vec::new();
    for (name, u) in rows {
        let shown = match u {
            Some(u) => {
                if let Some(h) = u.host_str()
                    && !used.contains(&h)
                {
                    used.push(h);
                }
                host_port(u)
            }
            None => "(not advertised)".to_owned(),
        };
        let _ = writeln!(out, "    {name:<24}{shown}");
    }
    used.sort_unstable();
    let _ = writeln!(out, "    hosts in use: {used:?}");
    let unused: Vec<&str> = p
        .endpoint_hosts
        .iter()
        .map(String::as_str)
        .filter(|h| !used.iter().any(|u| u.eq_ignore_ascii_case(h)))
        .collect();
    if !unused.is_empty() {
        let _ = writeln!(out, "    endpoint_hosts not in use: {unused:?}");
    }
}
