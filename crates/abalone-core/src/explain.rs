//! `abalone explain`: how a request would be canonicalised, routed and decided, without
//! sending it (ADR 0003). The CLI prints [`Explanation`]'s `Display`.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr};

use http::Method;

use crate::canon::{CanonError, CanonicalHost, CanonicalTarget, HostInput};
use crate::config::{
    ExternalScheme, LimitAction, LimitKey, LimitKind, Mode, Policy, RequestLimit, Upstream,
};
use crate::policy::{
    Core, Decision, FetchMetadata, OriginHeader, Refusal, RequestMeta, RouteSelection,
    SessionState, UnixTime,
};
use crate::units::Id;
use crate::validate::route_provider;

/// Methods Abalone accepts (routing.md §1.1); anything else is 405.
pub const ALLOWED_METHODS: [Method; 7] = [
    Method::GET,
    Method::HEAD,
    Method::POST,
    Method::PUT,
    Method::PATCH,
    Method::DELETE,
    Method::OPTIONS,
];

/// The explanation of one request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Explanation {
    pub method: String,
    pub url: String,
    pub outcome: Outcome,
}

/// Where the request ends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Refused before route matching: status and reason.
    Refused { status: u16, reason: String },
    /// `/.abalone/…`: Abalone's own endpoint (endpoints.md).
    Reserved { host: String, path: String },
    /// 404.
    NoRoute { host: Option<String> },
    /// A route was selected.
    Routed(Box<Routed>),
}

/// A selected route and what each kind of request would get.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Routed {
    pub host: String,
    pub target: CanonicalTarget,
    pub route: Id,
    pub mode: Mode,
    pub upstream: Id,
    /// How the upstream is reached, when that is over plain HTTP ([`plaintext_note`]).
    pub plaintext: Option<&'static str>,
    pub application: Option<Id>,
    pub provider: Option<Id>,
    /// One line per policy rule.
    pub policy: Vec<String>,
    /// One line per request limit.
    pub limits: Vec<String>,
    /// Scenario and its outcome, in display order.
    pub scenarios: Vec<(&'static str, String)>,
}

/// Explains `method` on `url` (`http[s]://host[:port]/path?query`).
#[must_use]
pub fn explain(core: &Core, method: &str, url: &str) -> Explanation {
    // Evaluate the complete input first, including the query for URI limits.
    // Keep only validated components in both Display and derived Debug output.
    let mut outcome = outcome(core, method, url);
    let url = match &mut outcome {
        Outcome::Routed(r) => {
            r.target.query = None;
            format!("{}{}", core.route_origin(&r.host), r.target.path)
        }
        Outcome::Reserved { host, path } => format!("{}{path}", core.route_origin(host)),
        Outcome::NoRoute { host: Some(host) } => core.route_origin(host),
        Outcome::NoRoute { host: None } | Outcome::Refused { .. } => "[redacted]".to_owned(),
    };
    Explanation {
        method: Method::from_bytes(method.as_bytes())
            .map_or_else(|_| "[invalid]".to_owned(), |m| m.to_string()),
        url,
        outcome,
    }
}

fn refused(status: u16, reason: impl Into<String>) -> Outcome {
    Outcome::Refused {
        status,
        reason: reason.into(),
    }
}

fn canon_refusal(e: CanonError, what: &str) -> Outcome {
    match e {
        CanonError::BadRequest => refused(400, format!("{what} is not canonical (routing.md §1)")),
        CanonError::UriTooLong => refused(414, "request target longer than limits.max_uri_bytes"),
    }
}

fn outcome(core: &Core, method: &str, url: &str) -> Outcome {
    let c = core.config().config();
    let Ok(method) = Method::from_bytes(method.as_bytes()) else {
        return refused(400, "malformed method");
    };
    if method == Method::CONNECT {
        return refused(400, "CONNECT is never supported (routing.md §1.1)");
    }
    if !ALLOWED_METHODS.contains(&method) {
        return refused(405, "method not allowed (routing.md §1.1)");
    }
    let expected = match c.listeners.external_scheme {
        ExternalScheme::Https => "https://",
        ExternalScheme::Http => "http://",
    };
    let Some(rest) = url.strip_prefix(expected) else {
        return refused(400, format!("the URL must start with {expected}"));
    };
    let split = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, target) = rest.split_at(split);
    let target = if target.starts_with('/') {
        target.to_owned()
    } else {
        format!("/{target}")
    };
    let hosts: [&[u8]; 1] = [authority.as_bytes()];
    let host = match crate::canon::canonical_host(&HostInput {
        host_headers: &hosts,
        authority: None,
        absolute_form_authority: None,
        is_http2: false,
        external_port: c.listeners.external_port,
    }) {
        Ok(CanonicalHost::Name(h)) => h,
        Ok(CanonicalHost::NoRoute) => return Outcome::NoRoute { host: None },
        Err(e) => return canon_refusal(e, "host"),
    };
    let target =
        match crate::canon::canonical_target(target.as_bytes(), c.limits.max_uri_bytes.get()) {
            Ok(t) => t,
            Err(e) => return canon_refusal(e, "path"),
        };
    let index = match core.select_route(&host, &target) {
        RouteSelection::Reserved => {
            return Outcome::Reserved {
                host,
                path: target.matching_path,
            };
        }
        RouteSelection::NoRoute => return Outcome::NoRoute { host: Some(host) },
        RouteSelection::Unstable(_) => {
            return refused(
                400,
                "unstable route: an upstream would map this path to another route, or `;` \
                 on a route without allow_semicolon (routing.md §3.1, §1.3)",
            );
        }
        RouteSelection::Route(i) => i,
    };
    let Some(r) = core.route(index) else {
        return refused(500, "route table out of step with the configuration");
    };
    let mut scenarios = Vec::new();
    let meta = |navigation: bool| RequestMeta {
        method: method.clone(),
        host: host.clone(),
        target: target.clone(),
        client_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        fetch: FetchMetadata {
            mode: Some(if navigation { "navigate" } else { "cors" }.to_owned()),
            dest: Some(if navigation { "document" } else { "empty" }.to_owned()),
            site: Some("same-origin".to_owned()),
            accepts_html: navigation,
            html_errors: None,
        },
        origin: OriginHeader::Value(core.route_origin(&host)),
        websocket_upgrade: false,
        cors_preflight: false,
        service_worker_script: false,
    };
    let now = UnixTime::now();
    if r.mode == Mode::Browser {
        for (label, nav) in [
            ("navigation, no session", true),
            ("API request, no session", false),
        ] {
            let d = core.decide(index, &meta(nav), &SessionState::Absent, now);
            scenarios.push((label, describe(&d)));
        }
        let d = core.decide(index, &meta(false), &SessionState::StoreUnavailable, now);
        scenarios.push(("session store unavailable", describe(&d)));
        scenarios.push((
            "valid session of the route's provider",
            "policy below; forward with Abalone-Assertion if it allows".to_owned(),
        ));
    } else {
        let d = core.decide(index, &meta(false), &SessionState::Absent, now);
        scenarios.push(("any request", describe(&d)));
    }
    Outcome::Routed(Box::new(Routed {
        host,
        target,
        route: r.id.clone(),
        mode: r.mode,
        upstream: r.upstream.clone(),
        plaintext: c
            .upstreams
            .iter()
            .find(|u| u.id == r.upstream)
            .and_then(plaintext_note),
        application: r.application.clone(),
        provider: route_provider(c, r).map(|p| p.id.clone()),
        policy: r.policy.as_ref().map(policy_lines).unwrap_or_default(),
        limits: r
            .request_limits
            .iter()
            .filter_map(|id| c.request_limits.iter().find(|l| &l.id == id))
            .map(limit_line)
            .collect(),
        scenarios,
    }))
}

/// For an upstream reached over plain HTTP, which setting permits it (configuration.md §4
/// rule 8); `None` over TLS.
#[must_use]
pub fn plaintext_note(u: &Upstream) -> Option<&'static str> {
    match (u.is_plaintext(), u.allow_plaintext) {
        (false, _) => None,
        (true, true) => Some("allow_plaintext, private addresses only"),
        (true, false) => Some("[development] allow_insecure"),
    }
}

/// A request limit as an operator reads it.
fn limit_line(l: &RequestLimit) -> String {
    let what = match l.kind() {
        Some(LimitKind::Rate {
            requests,
            per,
            burst,
        }) => format!(
            "{requests} requests per {}s, burst {burst},",
            per.get().as_secs_f64()
        ),
        Some(LimitKind::Concurrent(n)) => format!("{n} concurrent requests"),
        None => "invalid limit".to_owned(),
    };
    let whom = match l.key {
        LimitKey::ClientIp => "per client address",
        LimitKey::User => "per user",
        LimitKey::Total => "for all callers together",
    };
    let methods = l
        .methods
        .as_ref()
        .map(|m| format!(" ({})", m.join(", ")))
        .unwrap_or_default();
    let observed = match l.action {
        LimitAction::Enforce => "",
        LimitAction::Observe => ", observed only",
    };
    format!("{}: {what} {whom}{methods}{observed}", l.id)
}

/// One line per rule of a policy.
#[must_use]
pub fn policy_lines(p: &Policy) -> Vec<String> {
    let mut out = Vec::new();
    if p.allow_any_authenticated {
        out.push("allow any authenticated user of the route's provider".to_owned());
    }
    for s in &p.allow_subjects {
        out.push(format!("allow subject {} {}", s.iss, s.sub));
    }
    if !p.allow_groups.is_empty() {
        out.push(format!("allow groups {}", p.allow_groups.join(", ")));
    }
    if !p.allow_email_domains.is_empty() {
        out.push(format!(
            "allow verified email domains {}",
            p.allow_email_domains.join(", ")
        ));
    }
    if !p.allow_hosted_domains.is_empty() {
        out.push(format!(
            "allow hosted domains {}",
            p.allow_hosted_domains.join(", ")
        ));
    }
    for s in &p.deny_subjects {
        out.push(format!("deny subject {} {}", s.iss, s.sub));
    }
    if let Some(age) = p.max_auth_age {
        out.push(format!(
            "re-authenticate after {}s (max_auth_age)",
            age.get().as_secs()
        ));
    }
    out
}

/// A decision as an operator reads it.
#[must_use]
pub fn describe(d: &Decision) -> String {
    match d {
        Decision::Forward {
            assert_for: Some(app),
            ..
        } => format!("forward with an assertion for application {app}"),
        Decision::Forward {
            assert_for: None, ..
        } => "forward without an assertion".to_owned(),
        Decision::SignIn { reauth: false, .. } => "302 to the sign-in hop".to_owned(),
        Decision::SignIn { reauth: true, .. } => {
            "302 to the sign-in hop with re-authentication".to_owned()
        }
        Decision::Unauthenticated => "401 (WWW-Authenticate: Abalone)".to_owned(),
        Decision::Forbidden(Refusal::OriginRefused) => "403 origin_refused".to_owned(),
        Decision::Forbidden(Refusal::ServiceWorker) => "403 (service worker script)".to_owned(),
        Decision::Forbidden(Refusal::Policy(r)) => format!("403 access_denied ({})", r.code()),
        Decision::Unavailable => "503 unavailable".to_owned(),
        Decision::Internal => "500 internal".to_owned(),
    }
}

impl fmt::Display for Explanation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "request:   {} {}", self.method, self.url)?;
        match &self.outcome {
            Outcome::Refused { status, reason } => writeln!(f, "result:    {status}: {reason}"),
            Outcome::Reserved { host, path } => writeln!(
                f,
                "result:    Abalone endpoint {path} on {host} (endpoints.md; 404 if unknown)"
            ),
            Outcome::NoRoute { host } => {
                if let Some(h) = host {
                    writeln!(f, "host:      {h}")?;
                }
                writeln!(f, "result:    404: no route")
            }
            Outcome::Routed(r) => {
                writeln!(f, "host:      {}", r.host)?;
                writeln!(f, "forwarded: {}", r.target.forwarded())?;
                if r.target.matching_path != r.target.path {
                    writeln!(f, "matching:  {}", r.target.matching_path)?;
                }
                writeln!(f, "route:     {} ({})", r.route, mode_name(r.mode))?;
                writeln!(f, "upstream:  {}", r.upstream)?;
                if let Some(note) = r.plaintext {
                    writeln!(f, "transport: PLAIN HTTP, not encrypted ({note})")?;
                }
                if let Some(a) = &r.application {
                    writeln!(f, "application: {a}")?;
                }
                if let (Mode::Browser, Some(p)) = (r.mode, &r.provider) {
                    writeln!(f, "provider:  {p}")?;
                }
                for line in &r.policy {
                    writeln!(f, "policy:    {line}")?;
                }
                for line in &r.limits {
                    writeln!(f, "limit:     {line}")?;
                }
                for (scenario, result) in &r.scenarios {
                    writeln!(f, "  {scenario}: {result}")?;
                }
                Ok(())
            }
        }
    }
}

/// The route table and the review lists `config validate` prints (configuration.md §4).
#[must_use]
pub fn route_table(c: &crate::config::Config) -> String {
    use std::fmt::Write as _;
    let mut out = String::from("Route table:\n");
    let mut rows: Vec<&crate::config::Route> = c.routes.iter().collect();
    rows.sort_by(|a, b| (&a.host, a.path.path()).cmp(&(&b.host, b.path.path())));
    let path = |r: &crate::config::Route| match &r.path {
        crate::config::RoutePath::Prefix(p) => p.clone(),
        crate::config::RoutePath::Exact(p) => format!("={p}"),
    };
    for r in &rows {
        let _ = writeln!(
            out,
            "  {} {} -> {} [{}] route {}{}",
            r.host,
            path(r),
            r.upstream,
            mode_name(r.mode),
            r.id,
            r.application
                .as_ref()
                .map(|a| format!(", application {a}"))
                .unwrap_or_default()
        );
    }
    let mut section = |title: &str, keep: &dyn Fn(&crate::config::Route) -> bool| {
        let _ = writeln!(out, "{title}:");
        let mut any = false;
        for r in rows.iter().filter(|r| keep(r)) {
            any = true;
            let _ = writeln!(out, "  {} {} ({})", r.host, path(r), r.id);
        }
        if !any {
            out.push_str("  (none)\n");
        }
    };
    section("Routes without Abalone authentication (public)", &|r| {
        r.mode == Mode::Public
    });
    section(
        "Routes authenticated by the upstream (upstream-auth)",
        &|r| r.mode == Mode::UpstreamAuth,
    );
    section(
        "Routes passing upstream caching headers (cache_control = \"upstream\")",
        &|r| r.cache_control == crate::config::CacheControlMode::Upstream,
    );
    section("Routes accepting service worker scripts", &|r| {
        r.allow_service_worker
    });
    out.push_str("Upstreams reached over PLAIN HTTP, not encrypted:\n");
    let mut any = false;
    for u in &c.upstreams {
        let Some(note) = plaintext_note(u) else {
            continue;
        };
        any = true;
        let _ = writeln!(out, "  {} {} ({note})", u.id, u.url);
    }
    if !any {
        out.push_str("  (none)\n");
    }
    out
}

/// The configuration spelling of a mode.
#[must_use]
pub const fn mode_name(m: Mode) -> &'static str {
    match m {
        Mode::Public => "public",
        Mode::Browser => "browser",
        Mode::UpstreamAuth => "upstream-auth",
    }
}

#[cfg(test)]
mod tests;
