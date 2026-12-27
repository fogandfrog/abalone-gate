//! Header hygiene (routing.md §6): pure functions over header maps, shared by the request
//! pipeline, the response pipeline, the tests and the `header_hygiene` fuzz target.
//!
//! Order matters (spike finding 4): `Connection`-nominated headers are removed before the
//! identity headers, and Abalone's own headers are added last, so nothing a client sends
//! can delete or replace a header Abalone sets.

use http::header::{self, HeaderMap, HeaderName, HeaderValue};

/// A header-name rule: an exact lowercase name, or a prefix (written with a trailing `*`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NameRule {
    Exact(String),
    Prefix(String),
}

impl NameRule {
    /// Parses `name` or `prefix*`, lowercased.
    #[must_use]
    pub fn parse(rule: &str) -> Self {
        let lower = rule.trim().to_ascii_lowercase();
        match lower.strip_suffix('*') {
            Some(prefix) => Self::Prefix(prefix.to_owned()),
            None => Self::Exact(lower),
        }
    }

    /// Whether `name` (lowercase, as [`HeaderName`] stores it) matches.
    #[must_use]
    pub fn matches(&self, name: &str) -> bool {
        match self {
            Self::Exact(e) => name == e,
            Self::Prefix(p) => name.starts_with(p.as_str()),
        }
    }
}

/// routing.md §6.1: identity headers removed from every request on every route.
pub const IDENTITY_RULES: &[&str] = &[
    "abalone-*",
    "x-pomerium-*",
    "x-forwarded-*",
    "x-auth-request-*",
    "x-authenticated-*",
    "x-webauth-*",
    // Authelia (`Remote-User`, `-Groups`, `-Email`, `-Name`) and Apache-style `Remote-*`.
    "remote-*",
    "x-remote-*",
    "x-user",
    "x-email",
    "x-user-id",
    // Keycloak Gatekeeper / Louketo identity headers. Not the `x-auth-*` prefix:
    // `X-Auth-Token` is the client's own credential in several APIs (OpenStack, Swift).
    "x-auth-user",
    "x-auth-userid",
    "x-auth-username",
    "x-auth-subject",
    "x-auth-email",
    "x-auth-name",
    "x-auth-roles",
    "x-auth-groups",
    "x-auth-audience",
    "x-auth-expiresin",
    "x-authentik-*",
    "x-vouch-*",
    "x-goog-authenticated-user-*",
    "x-goog-iap-jwt-assertion",
    "x-appengine-*",
    "x-ms-client-principal*",
    "x-amzn-oidc-*",
    "cf-access-*",
    "tailscale-user-*",
    // Client certificates passed on by a TLS-terminating proxy (nginx ingress, Azure ARR,
    // Traefik, HAProxy set-ups).
    "ssl-client-*",
    "x-ssl-client-*",
    "x-client-cert*",
    "x-arr-clientcert",
];

/// routing.md §6.2 step 3: forwarding, scheme and rewrite headers, never forwarded.
pub const FORWARDING_RULES: &[&str] = &[
    "forwarded",
    "x-forwarded-*",
    "x-original-*",
    "x-envoy-*",
    "cf-connecting-*",
    "cf-visitor",
    "cf-ray",
    "cf-ipcountry",
    "x-real-ip",
    "true-client-ip",
    "x-client-ip",
    "x-cluster-client-ip",
    "x-rewrite-url",
    "x-host",
    "x-url-scheme",
    "front-end-https",
    "x-http-method-override",
    "x-http-method",
    "x-method-override",
    // Client-address and scheme helpers read by common "real IP" code and frameworks.
    "x-forwarded",
    "forwarded-for",
    "client-ip",
    "x-proxyuser-ip",
    "fastly-client-ip",
    "fly-client-ip",
    "cloudfront-viewer-address",
    "x-azure-clientip",
    "x-azure-socketip",
    "x-scheme",
    "x-arr-ssl",
];

/// routing.md §6.2 step 2: connection-specific headers.
pub const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authorization",
    "proxy-authenticate",
    "transfer-encoding",
    "te",
    "upgrade",
    "http2-settings",
];

/// Other request headers Abalone replaces or never forwards: tracing and request ID
/// (steps 7–8), the original framing (`Content-Length`, step 1) and `Expect` (the
/// `100 Continue` exchange is Abalone's own, with the client).
pub const REPLACED_REQUEST: &[&str] = &[
    "traceparent",
    "tracestate",
    "baggage",
    "x-request-id",
    "content-length",
    "expect",
    "host",
];

/// routing.md §6.3 step 4: CDN-targeted caching headers.
pub const CDN_CACHE_HEADERS: &[&str] = &[
    "cdn-cache-control",
    "cloudflare-cdn-cache-control",
    "surrogate-control",
    "surrogate-key",
];

/// The rules of [`IDENTITY_RULES`] and [`FORWARDING_RULES`], parsed.
#[must_use]
pub fn builtin_rules() -> Vec<NameRule> {
    IDENTITY_RULES
        .iter()
        .chain(FORWARDING_RULES)
        .chain(REPLACED_REQUEST)
        .map(|r| NameRule::parse(r))
        .collect()
}

/// The request rules of the transport: [`builtin_rules`] and `trusted_proxies.proto_header`
/// (routing.md §6.2 step 3). The default name is already covered by `x-forwarded-*`; a
/// custom one (`cloudfront-forwarded-proto`) is read from a trusted peer and then removed
/// like the other scheme headers, and from an untrusted peer it is only removed. Matched
/// exactly: a `*` in the configured name is not a prefix.
#[must_use]
pub fn request_rules(proto_header: &str) -> Vec<NameRule> {
    let mut rules = builtin_rules();
    let proto = proto_header.trim().to_ascii_lowercase();
    if !rules.iter().any(|r| r.matches(&proto)) {
        rules.push(NameRule::Exact(proto));
    }
    rules
}

/// Removes every header matching any rule, all occurrences.
pub fn remove_matching(headers: &mut HeaderMap, rules: &[NameRule]) {
    let doomed: Vec<HeaderName> = headers
        .keys()
        .filter(|name| rules.iter().any(|r| r.matches(name.as_str())))
        .cloned()
        .collect();
    for name in doomed {
        headers.remove(name);
    }
}

/// routing.md §6.1: whether a header name contains `_`. Such headers are dropped before
/// routing (nginx's `underscores_in_headers off`): gateways that map names to variables
/// (CGI, WSGI, Rack, PHP-FPM) read `X_Forwarded_User` as `X-Forwarded-User`.
#[must_use]
pub fn has_underscore(name: &HeaderName) -> bool {
    name.as_str().contains('_')
}

/// Removes every header whose name contains `_` and returns them, in order.
pub fn take_underscore_headers(headers: &mut HeaderMap) -> Vec<(HeaderName, HeaderValue)> {
    let names: Vec<HeaderName> = headers
        .keys()
        .filter(|n| has_underscore(n))
        .cloned()
        .collect();
    let mut taken = Vec::new();
    for name in names {
        for value in headers.get_all(&name) {
            taken.push((name.clone(), value.clone()));
        }
        headers.remove(&name);
    }
    taken
}

/// Whether a header must not reach the upstream under the name it has with `_` read as
/// `-`: the built-in lists and the route's rules (`rules`), the hop-by-hop headers and the
/// trailer-forbidden fields. Used for upstreams with `allow_underscore_headers`, so that
/// `Abalone_Assertion` or `X_Forwarded_For` stay stripped there.
#[must_use]
pub fn dashed_name_denied(name: &str, rules: &[NameRule]) -> bool {
    let dashed = name.replace('_', "-");
    rules.iter().any(|r| r.matches(&dashed))
        || HOP_BY_HOP.contains(&dashed.as_str())
        || CDN_CACHE_HEADERS.contains(&dashed.as_str())
        || abalone_core::config::ROUTE_RESPONSE_HEADERS.contains(&dashed.as_str())
        || TRAILER_FORBIDDEN.contains(&dashed.as_str())
}

/// Fields never accepted in trailers (RFC 9110 §6.5.1): framing, routing, request
/// modifiers, authentication, response control and content metadata.
pub const TRAILER_FORBIDDEN: &[&str] = &[
    "age",
    "authorization",
    "cache-control",
    "content-encoding",
    "content-length",
    "content-range",
    "content-type",
    "cookie",
    "date",
    "expect",
    "expires",
    "host",
    "if-match",
    "if-modified-since",
    "if-none-match",
    "if-range",
    "if-unmodified-since",
    "location",
    "max-forwards",
    "pragma",
    "range",
    "retry-after",
    "set-cookie",
    "te",
    "trailer",
    "transfer-encoding",
    "vary",
    "www-authenticate",
    "clear-site-data",
    "origin",
    "sec-fetch-site",
    "sec-fetch-mode",
    "sec-fetch-dest",
    "sec-fetch-user",
    "service-worker",
    "access-control-request-method",
    "access-control-request-headers",
];

/// routing.md §6.2 step 2a: hygiene of the request trailers of a route with
/// `trailers = true`. `rules` are the built-in and route rules. Removes names with `_`,
/// hop-by-hop and trailer-forbidden fields, and everything the rules match.
pub fn request_trailer_hygiene(trailers: &mut HeaderMap, rules: &[NameRule]) {
    let doomed: Vec<HeaderName> = trailers
        .keys()
        .filter(|n| has_underscore(n) || dashed_name_denied(n.as_str(), rules))
        .cloned()
        .collect();
    for name in doomed {
        trailers.remove(name);
    }
}

/// routing.md §6.3 step 5: hygiene of the response trailers of a route with
/// `trailers = true`: hop-by-hop and trailer-forbidden fields (which include `Set-Cookie`
/// and `Clear-Site-Data`) and `abalone-*` are removed.
pub fn response_trailer_hygiene(trailers: &mut HeaderMap) {
    let rules = [NameRule::Prefix("abalone-".to_owned())];
    let doomed: Vec<HeaderName> = trailers
        .keys()
        .filter(|n| dashed_name_denied(n.as_str(), &rules))
        .cloned()
        .collect();
    for name in doomed {
        trailers.remove(name);
    }
}

/// Rewrites the `Trailer` header so that it declares only the names `filter` keeps; no
/// `Trailer` header if none remain.
pub fn filter_trailer_declaration(headers: &mut HeaderMap, filter: impl Fn(&mut HeaderMap)) {
    let mut declared = HeaderMap::new();
    for value in headers.get_all(header::TRAILER) {
        for token in value.as_bytes().split(|&b| b == b',') {
            if let Ok(name) = HeaderName::from_bytes(token.trim_ascii())
                && declared
                    .try_insert(name, HeaderValue::from_static(""))
                    .is_err()
            {
                headers.remove(header::TRAILER);
                return;
            }
        }
    }
    headers.remove(header::TRAILER);
    filter(&mut declared);
    let names: Vec<&str> = declared.keys().map(HeaderName::as_str).collect();
    if !names.is_empty()
        && let Ok(v) = HeaderValue::from_str(&names.join(", "))
    {
        headers.insert(header::TRAILER, v);
    }
}

/// The `Clear-Site-Data` directives an upstream may never send: they clear Abalone's
/// cookies (`"cookies"`, `"*"`) or more than the application's own state (`"storage"`).
const CLEAR_SITE_DATA: HeaderName = HeaderName::from_static("clear-site-data");

const CLEAR_SITE_DATA_DENIED: &[&[u8]] = &[b"cookies", b"storage", b"*"];

/// routing.md §6.3 step 3: `Clear-Site-Data` from an upstream is removed, unless the route
/// sets `allow_clear_site_data`; then only `"cookies"`, `"storage"` and `"*"` are removed
/// (and the header if nothing remains). An upstream never clears Abalone's cookies.
pub fn filter_clear_site_data(headers: &mut HeaderMap, allowed: bool) {
    let values: Vec<HeaderValue> = headers.get_all(CLEAR_SITE_DATA).iter().cloned().collect();
    headers.remove(CLEAR_SITE_DATA);
    if !allowed {
        return;
    }
    let mut kept: Vec<Vec<u8>> = Vec::new();
    for v in &values {
        if !quotes_balanced(v.as_bytes()) {
            continue;
        }
        for directive in split_list(v.as_bytes()) {
            let lower = directive.to_ascii_lowercase();
            let unquoted = lower
                .strip_prefix(b"\"")
                .and_then(|d| d.strip_suffix(b"\""))
                .unwrap_or(&lower);
            if !CLEAR_SITE_DATA_DENIED.contains(&unquoted.trim_ascii()) {
                kept.push(directive.to_vec());
            }
        }
    }
    if !kept.is_empty()
        && let Ok(v) = HeaderValue::from_bytes(&kept.join(&b", "[..]))
    {
        headers.insert(CLEAR_SITE_DATA, v);
    }
}

/// RFC 9112 §6.1: the number of transfer codings across every `Transfer-Encoding` line.
/// Abalone accepts exactly one (`chunked`); a repeated or layered coding is refused (400).
#[must_use]
pub fn transfer_coding_count(headers: &HeaderMap) -> usize {
    headers
        .get_all(header::TRANSFER_ENCODING)
        .iter()
        .flat_map(|v| v.as_bytes().split(|&b| b == b','))
        .filter(|t| !t.trim_ascii().is_empty())
        .count()
}

/// The lowercase tokens of every `Connection` header. Tokens that are not valid header
/// names are returned too (they can name nothing, and are dropped by the caller).
#[must_use]
pub fn connection_tokens(headers: &HeaderMap) -> Vec<Vec<u8>> {
    headers
        .get_all(header::CONNECTION)
        .iter()
        .flat_map(|v| v.as_bytes().split(|&b| b == b','))
        .map(|t| t.trim_ascii().to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect()
}

/// Whether the `Connection` header contains `token` (case-insensitive).
#[must_use]
pub fn connection_has(headers: &HeaderMap, token: &[u8]) -> bool {
    connection_tokens(headers)
        .iter()
        .any(|t| t.eq_ignore_ascii_case(token))
}

/// routing.md §6.2 step 2, second paragraph: a `Connection` header naming an identity
/// header (built-in or the route's), `Host`, `Cookie`, `Authorization` or a pseudo-header
/// is malicious (400). Names are compared with `_` read as `-` (§6.1).
#[must_use]
pub fn connection_is_malicious(headers: &HeaderMap, route_rules: &[NameRule]) -> bool {
    let identity: Vec<NameRule> = IDENTITY_RULES.iter().map(|r| NameRule::parse(r)).collect();
    connection_tokens(headers).iter().any(|token| {
        if token.first() == Some(&b':') {
            return true;
        }
        let Ok(name) = std::str::from_utf8(token) else {
            return false;
        };
        let name = name.replace('_', "-");
        matches!(name.as_str(), "host" | "cookie" | "authorization")
            || identity.iter().chain(route_rules).any(|r| r.matches(&name))
    })
}

/// routing.md §6.2 step 2 and §6.3 step 1: removes the hop-by-hop headers and every header
/// the `Connection` header nominates.
pub fn strip_hop_by_hop(headers: &mut HeaderMap) {
    for token in connection_tokens(headers) {
        if let Ok(name) = HeaderName::from_bytes(&token) {
            headers.remove(name);
        }
    }
    for name in HOP_BY_HOP {
        headers.remove(*name);
    }
}

/// Whether the request's `TE` header carries `trailers` (re-added towards an HTTP/2
/// upstream, §6.2 step 2).
#[must_use]
pub fn te_trailers(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::TE)
        .iter()
        .flat_map(|v| v.as_bytes().split(|&b| b == b','))
        .any(|t| {
            let t = t.split(|&b| b == b';').next().unwrap_or_default();
            t.trim_ascii().eq_ignore_ascii_case(b"trailers")
        })
}

/// Whether a cookie name (already trimmed) belongs to Abalone (§6.2 step 5).
#[must_use]
pub fn is_abalone_cookie_name(name: &[u8]) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with(b"__host-abalone") || lower.starts_with(b"abalone")
}

/// Whether a nameless cookie's value could be read by a browser as a prefixed cookie.
fn nameless_value_is_prefixed(value: &[u8]) -> bool {
    let lower = value.trim_ascii().to_ascii_lowercase();
    lower.starts_with(b"__host-") || lower.starts_with(b"__secure-")
}

/// One `name=value` pair of a request `Cookie` header, or a nameless value.
fn request_cookie_is_abalone(pair: &[u8]) -> bool {
    match pair.iter().position(|&b| b == b'=') {
        Some(eq) => {
            let (name, value) = pair.split_at(eq);
            let value = value.get(1..).unwrap_or_default();
            let name = name.trim_ascii();
            if name.is_empty() {
                nameless_value_is_prefixed(value)
            } else {
                is_abalone_cookie_name(name)
            }
        }
        None => nameless_value_is_prefixed(pair) || is_abalone_cookie_name(pair.trim_ascii()),
    }
}

/// routing.md §6.2 step 5: removes Abalone's cookies from every `Cookie` header and joins
/// what remains into one header (HTTP/2 to HTTP/1.1 needs a single field).
pub fn filter_request_cookies(headers: &mut HeaderMap) {
    let mut kept: Vec<u8> = Vec::new();
    for value in headers.get_all(header::COOKIE) {
        for pair in value.as_bytes().split(|&b| b == b';') {
            let pair = pair.trim_ascii();
            if pair.is_empty() || request_cookie_is_abalone(pair) {
                continue;
            }
            if !kept.is_empty() {
                kept.extend_from_slice(b"; ");
            }
            kept.extend_from_slice(pair);
        }
    }
    headers.remove(header::COOKIE);
    if !kept.is_empty()
        && let Ok(v) = HeaderValue::from_bytes(&kept)
    {
        headers.insert(header::COOKIE, v);
    }
}

/// routing.md §6.3 step 3: whether a `Set-Cookie` value must be removed.
#[must_use]
pub fn set_cookie_is_abalone(value: &[u8]) -> bool {
    let pair = value.split(|&b| b == b';').next().unwrap_or_default();
    match pair.iter().position(|&b| b == b'=') {
        Some(eq) => {
            let (name, rest) = pair.split_at(eq);
            let rest = rest.get(1..).unwrap_or_default();
            let name = name.trim_ascii();
            if name.is_empty() {
                nameless_value_is_prefixed(rest)
            } else {
                is_abalone_cookie_name(name)
            }
        }
        // No `=` before the first `;`: a nameless cookie whose value is the whole pair.
        None => nameless_value_is_prefixed(pair) || is_abalone_cookie_name(pair.trim_ascii()),
    }
}

/// routing.md §6.3 steps 1–3. `keep_upgrade` keeps `Connection` and `Upgrade` on an
/// accepted WebSocket upgrade (§6.4).
pub fn response_hygiene(headers: &mut HeaderMap, keep_upgrade: bool) {
    let upgrade = keep_upgrade
        .then(|| headers.get(header::UPGRADE).cloned())
        .flatten();
    strip_hop_by_hop(headers);
    if let Some(upgrade) = upgrade {
        headers.insert(header::UPGRADE, upgrade);
        headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
    }
    remove_matching(headers, &[NameRule::Prefix("abalone-".to_owned())]);
    let cookies: Vec<HeaderValue> = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter(|v| !set_cookie_is_abalone(v.as_bytes()))
        .cloned()
        .collect();
    headers.remove(header::SET_COOKIE);
    for c in cookies {
        headers.append(header::SET_COOKIE, c);
    }
}

/// Splits a comma-separated header value, ignoring commas inside quoted strings.
#[must_use]
pub fn split_list(value: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut quoted = false;
    let mut escaped = false;
    for (i, &b) in value.iter().enumerate() {
        if escaped {
            escaped = false;
        } else if quoted && b == b'\\' {
            escaped = true;
        } else if b == b'"' {
            quoted = !quoted;
        } else if b == b',' && !quoted {
            out.push(value.get(start..i).unwrap_or_default());
            start = i.saturating_add(1);
        }
    }
    out.push(value.get(start..).unwrap_or_default());
    out.into_iter()
        .map(<[u8]>::trim_ascii)
        .filter(|s| !s.is_empty())
        .collect()
}

/// Whether every quoted string in a list value is closed (same scan as [`split_list`]).
fn quotes_balanced(value: &[u8]) -> bool {
    let mut quoted = false;
    let mut escaped = false;
    for &b in value {
        if escaped {
            escaped = false;
        } else if quoted && b == b'\\' {
            escaped = true;
        } else if b == b'"' {
            quoted = !quoted;
        }
    }
    !quoted && !escaped
}

/// routing.md §6.3 step 4: CDN headers removed; `Cache-Control` loses `public`,
/// `s-maxage` and qualified `private="…"`, and gains `private` unless it has an
/// unqualified `private`, or `no-store` without `must-understand`; no `Cache-Control` at
/// all becomes `private, no-store`.
pub fn rewrite_cache_headers(headers: &mut HeaderMap) {
    for name in CDN_CACHE_HEADERS {
        headers.remove(*name);
    }
    let values: Vec<HeaderValue> = headers
        .get_all(header::CACHE_CONTROL)
        .iter()
        .cloned()
        .collect();
    headers.remove(header::CACHE_CONTROL);
    if values.is_empty() {
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("private, no-store"),
        );
        return;
    }
    // A value whose quoted strings do not close cannot be split reliably: fail closed.
    if !values.iter().all(|v| quotes_balanced(v.as_bytes())) {
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("private, no-store"),
        );
        return;
    }
    let mut kept: Vec<Vec<u8>> = Vec::new();
    for v in &values {
        for directive in split_list(v.as_bytes()) {
            let name = directive
                .split(|&b| b == b'=')
                .next()
                .unwrap_or_default()
                .trim_ascii()
                .to_ascii_lowercase();
            // `private="…"` is superseded by the unqualified `private` added below; kept,
            // it would repeat the directive with a conflicting meaning.
            let qualified_private = name == b"private" && directive.contains(&b'=');
            if name == b"public" || name == b"s-maxage" || qualified_private {
                continue;
            }
            kept.push(directive.to_vec());
        }
    }
    // Only the unqualified forms protect the whole response (RFC 9111 §5.2.2.5, §5.2.2.7):
    // `private="set-cookie"` lets shared caches store everything but that field, and
    // `must-understand` lets a cache that knows the status code ignore `no-store`
    // (§5.2.2.3), so `no-store` alone does not count when it is present.
    let bare = |d: &[u8], name: &[u8]| d.trim_ascii().eq_ignore_ascii_case(name);
    let must_understand = kept.iter().any(|d| bare(d, b"must-understand"));
    let protective = kept
        .iter()
        .any(|d| bare(d, b"private") || (!must_understand && bare(d, b"no-store")));
    if !protective {
        kept.insert(0, b"private".to_vec());
    }
    let joined = kept.join(&b", "[..]);
    let value = HeaderValue::from_bytes(&joined)
        .unwrap_or_else(|_| HeaderValue::from_static("private, no-store"));
    headers.insert(header::CACHE_CONTROL, value);
}

#[cfg(test)]
mod tests;
