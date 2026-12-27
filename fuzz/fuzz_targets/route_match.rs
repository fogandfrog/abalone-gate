//! Route matching with the route-stability rule (routing.md §3, §3.1, §4) on the routes
//! of routing.md §8: whatever is selected actually matches, `;` only reaches routes that
//! allow it, the selection is stable under the upstream-normal form, and forwarding the
//! canonical target selects the same route again.
#![no_main]

use std::sync::OnceLock;

use abalone_core::canon::{canonical_target, upstream_normal_form};
use abalone_core::config::{self, RoutePath};
use abalone_core::policy::{Core, RouteSelection};
use abalone_core::validate::ValidatedConfig;
use libfuzzer_sys::fuzz_target;

const CONFIG: &str = r#"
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
id = "lax"
url = "http://lax.svc:80"
[[upstreams]]
id = "strict"
url = "http://strict.svc:80"
path_semantics = "strict"
[[routes]]
id = "root"
host = "app.example.com"
path = "/"
mode = "public"
upstream = "lax"
[[routes]]
id = "static"
host = "app.example.com"
path = "/static"
mode = "public"
upstream = "lax"
[[routes]]
id = "health"
host = "app.example.com"
path = "=/health"
mode = "public"
upstream = "lax"
[[routes]]
id = "api"
host = "app.example.com"
path = "/api"
mode = "public"
upstream = "lax"
[[routes]]
id = "hook"
host = "app.example.com"
path = "/api/v2/webhook"
mode = "upstream-auth"
upstream = "lax"
[[routes]]
id = "admin"
host = "app.example.com"
path = "=/admin"
mode = "public"
upstream = "lax"
[[routes]]
id = "semi-root"
host = "semi.example.com"
path = "/"
mode = "public"
upstream = "lax"
allow_semicolon = true
[[routes]]
id = "semi-admin"
host = "semi.example.com"
path = "/admin"
mode = "public"
upstream = "lax"
[[routes]]
id = "semi-static"
host = "semi.example.com"
path = "/static"
mode = "public"
upstream = "lax"
allow_semicolon = true
[[routes]]
id = "strict-root"
host = "strict.example.com"
path = "/"
mode = "public"
upstream = "strict"
[[routes]]
id = "strict-a"
host = "strict.example.com"
path = "/A"
mode = "public"
upstream = "strict"
"#;

const HOSTS: [&str; 4] = [
    "app.example.com",
    "semi.example.com",
    "strict.example.com",
    "none.example.com",
];

fn core() -> &'static Core {
    static CORE: OnceLock<Core> = OnceLock::new();
    CORE.get_or_init(|| {
        Core::new(ValidatedConfig::assume_valid(
            config::parse(CONFIG).expect("fuzz configuration parses"),
        ))
    })
}

fn matches(path: &RoutePath, p: &str) -> bool {
    match path {
        RoutePath::Exact(e) => e == p,
        RoutePath::Prefix(x) => {
            x == "/"
                || p == x
                || p.strip_prefix(x.as_str())
                    .is_some_and(|r| r.starts_with('/'))
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&selector, raw)) = data.split_first() else {
        return;
    };
    let host = HOSTS[usize::from(selector) % HOSTS.len()];
    let Ok(t) = canonical_target(raw, 8192) else {
        return;
    };
    let core = core();
    let selection = core.select_route(host, &t);
    let p = t.matching_path.as_str();
    match selection {
        RouteSelection::Reserved => {
            assert!(p == "/.abalone" || p.starts_with("/.abalone/"));
        }
        RouteSelection::Route(i) => {
            let entry = core.table().get(i).expect("selected index exists");
            assert!(matches(&entry.path, p), "{p} selected {}", entry.id);
            assert!(!t.has_semicolon || entry.allow_semicolon);
            let normal = upstream_normal_form(p);
            let other = core.table().select(host, &normal);
            let other_strict = other
                .and_then(|o| core.table().get(o))
                .is_some_and(|o| o.strict_upstream);
            assert!(
                other.is_none_or(|o| o == i) || (other_strict && entry.strict_upstream),
                "{p} unstable but selected"
            );
            // No better route exists (exact beats prefix, longer prefix beats shorter).
            for (j, e) in core.table().routes().iter().enumerate() {
                if core
                    .route(abalone_core::route::RouteIndex(j))
                    .map(|r| r.host.as_str())
                    == Some(host)
                    && matches(&e.path, p)
                {
                    let better = match (&e.path, &entry.path) {
                        (RoutePath::Exact(_), RoutePath::Prefix(_)) => true,
                        (RoutePath::Prefix(a), RoutePath::Prefix(b)) => {
                            a.matches('/').count() > b.matches('/').count() && a != "/"
                        }
                        _ => false,
                    };
                    assert!(!better, "{p}: {} beats {}", e.id, entry.id);
                }
            }
        }
        RouteSelection::NoRoute | RouteSelection::Unstable(_) => {}
    }
    // Decision/forward agreement: the forwarded target selects the same way.
    let forwarded = canonical_target(t.forwarded().as_bytes(), 8192).expect("re-canonicalises");
    assert_eq!(core.select_route(host, &forwarded), selection);
});
