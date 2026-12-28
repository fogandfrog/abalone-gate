//! Contract tests for the configuration schema and route selection.

#![allow(clippy::arithmetic_side_effects)]

use crate::canon::CanonicalTarget;
use crate::config::{self, Mode};
use crate::policy::{Core, RouteSelection};
use crate::secret::REDACTED;
use crate::validate::{IssueKind, ValidatedConfig, ValidationOptions, check};

/// The example of configuration.md §5, read from the contract itself so the two cannot drift.
fn example() -> String {
    let doc = include_str!("../../../docs/contracts/configuration.md");
    let section = doc.split("## 5. Example").nth(1).expect("example section");
    let start = section.find("```toml\n").expect("toml block") + "```toml\n".len();
    let end = section[start..].find("```").expect("end of block");
    section[start..start + end].to_owned()
}

const MINIMAL: &str = r#"
version = 1
[auth]
origin = "https://auth.example.com"
[session_store]
backend = "memory"
[secrets]
session_encryption_key_file = "/s/a"
sid_key_file = "/s/b"
log_hash_key_file = "/s/c"
"#;

#[test]
fn example_parses() {
    let c = config::parse(&example()).expect("example parses");
    assert_eq!(c.routes.len(), 11);
    assert_eq!(c.applications.len(), 2);
    assert_eq!(c.routes[1].mode, Mode::Browser);
    assert_eq!(
        c.session_store.redis_timeout.get(),
        std::time::Duration::from_millis(500)
    );
}

#[test]
fn example_passes_every_implemented_rule() {
    let c = config::parse(&example()).unwrap();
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
    // Without the external rules (rules 9 and 12, supplied by the binary through
    // `check_with`), validation refuses (fail closed); no other rule is a stub. The binary's
    // tests run the example through every rule.
    let stubs: Vec<u8> = report
        .errors()
        .filter(|i| matches!(i.kind, IssueKind::NotImplemented { .. }))
        .map(|i| i.rule)
        .collect();
    assert_eq!(stubs, [9, 12]);
}

#[test]
fn plaintext_upstreams_require_explicit_debug_development_mode() {
    let text = example().replace("https://wiki.wiki.svc:3443", "http://wiki.wiki.svc:3000");
    let opts = ValidationOptions {
        debug_build: true,
        read_files: false,
    };
    let c = config::parse(&text).unwrap();
    assert!(
        check(&c, opts)
            .errors()
            .any(|i| i.rule == 8 && i.at == "upstreams[wiki].url")
    );
    let dev = format!("{text}\n[development]\nallow_insecure = true\n");
    let c = config::parse(&dev).unwrap();
    assert!(!check(&c, opts).errors().any(|i| i.rule == 8));
    assert!(
        check(
            &c,
            ValidationOptions {
                debug_build: false,
                ..opts
            }
        )
        .errors()
        .any(|i| i.rule == 1 && i.at == "development.allow_insecure")
    );
}

/// Rule 8 for `allow_plaintext`: the errors `text` gets in a release build, as `(at, message)`.
fn rule_8(text: &str) -> Vec<(String, String)> {
    let opts = ValidationOptions {
        debug_build: false,
        read_files: false,
    };
    check(&config::parse(text).unwrap(), opts)
        .errors()
        .filter(|i| i.rule == 8)
        .map(|i| (i.at.clone(), i.message.clone()))
        .collect()
}

/// [`MINIMAL`] with one upstream and one route on it.
fn one_upstream(upstream: &str, route: &str) -> String {
    format!(
        "{MINIMAL}\n[[upstreams]]\nid = \"umami\"\n{upstream}\n\
         [[routes]]\nid = \"umami\"\nhost = \"umami.example.com\"\npath = \"/\"\nupstream = \"umami\"\n{route}\n"
    )
}

#[test]
fn allow_plaintext_permits_http_for_that_upstream_only() {
    for mode in ["public", "upstream-auth"] {
        let route = format!("mode = \"{mode}\"");
        let url = "url = \"http://umami:3000\"";
        let refused = rule_8(&one_upstream(url, &route));
        assert_eq!(refused.len(), 1, "{refused:?}");
        assert_eq!(refused[0].0, "upstreams[umami].url");
        assert!(refused[0].1.contains("allow_plaintext"), "{refused:?}");
        // An explicit `false` is the default.
        let off = format!("{url}\nallow_plaintext = false");
        assert_eq!(rule_8(&one_upstream(&off, &route)), refused);

        let on = format!("{url}\nallow_plaintext = true");
        assert_eq!(rule_8(&one_upstream(&on, &route)), []);
        // Another upstream gains nothing.
        let other = format!(
            "{}\n[[upstreams]]\nid = \"other\"\nurl = \"http://other:3000\"\n",
            one_upstream(&on, &route)
        );
        let refused = rule_8(&other);
        assert_eq!(refused.len(), 1, "{refused:?}");
        assert_eq!(refused[0].0, "upstreams[other].url");
    }
}

/// `allow_plaintext` relaxes nothing else: Redis, `external_scheme`, providers.
#[test]
fn allow_plaintext_leaves_other_transports_alone() {
    let text = example()
        .replace("rediss://redis.abalone.svc", "redis://redis.abalone.svc")
        .replace(
            "issuer = \"https://logto.example.com/oidc\"",
            "issuer = \"http://logto.example.com/oidc\"",
        )
        .replacen("[listeners]", "[listeners]\nexternal_scheme = \"http\"", 1)
        + "\n[[upstreams]]\nid = \"umami\"\nurl = \"http://umami:3000\"\nallow_plaintext = true\n";
    let opts = ValidationOptions {
        debug_build: true,
        read_files: false,
    };
    let report = check(&config::parse(&text).unwrap(), opts);
    for (rule, at) in [
        (1, "listeners.external_scheme"),
        (14, "session_store.redis_url"),
        (15, "providers[logto]"),
    ] {
        assert!(
            report
                .errors()
                .any(|i| i.rule == rule && i.at.starts_with(at)),
            "{at}: {report:#?}"
        );
    }
}

#[test]
fn allow_plaintext_excludes_tls() {
    let https = rule_8(&one_upstream(
        "url = \"https://umami:3000\"\nallow_plaintext = true",
        "mode = \"public\"",
    ));
    assert!(
        https
            .iter()
            .any(|(at, _)| at == "upstreams[umami].allow_plaintext"),
        "{https:?}"
    );
    for (key, others) in [
        ("tls_ca_file", ""),
        ("tls_server_name", ""),
        ("tls_client_cert_file", "tls_client_key_file = \"/s/key\"\n"),
        (
            "tls_client_key_file",
            "tls_client_cert_file = \"/s/cert\"\n",
        ),
    ] {
        let errors = rule_8(&one_upstream(
            &format!(
                "url = \"http://umami:3000\"\nallow_plaintext = true\n{others}{key} = \"/s/x\""
            ),
            "mode = \"public\"",
        ));
        assert!(
            errors
                .iter()
                .any(|(at, _)| at == &format!("upstreams[umami].{key}")),
            "{key}: {errors:?}"
        );
    }
}

/// A `browser` route would send its assertion in clear (T46), also in a development
/// configuration that sets `allow_plaintext`.
#[test]
fn allow_plaintext_refuses_browser_routes() {
    let text = example()
        .replace(
            "url = \"https://wiki.wiki.svc:3443\"\ntls_ca_file = \"/run/secrets/abalone/wiki-upstream-ca.pem\"",
            "url = \"http://wiki:3000\"\nallow_plaintext = true",
        );
    assert_ne!(text, example());
    let browser: Vec<String> = config::parse(&text)
        .unwrap()
        .routes
        .iter()
        .filter(|r| r.mode == Mode::Browser && r.upstream.as_str() == "wiki")
        .map(|r| format!("routes[{}].upstream", r.id))
        .collect();
    assert!(!browser.is_empty());
    let errors = rule_8(&text);
    assert_eq!(
        errors.iter().map(|(at, _)| at.clone()).collect::<Vec<_>>(),
        browser
    );
    assert!(errors.iter().all(|(_, m)| m.contains("T46")), "{errors:?}");
    let dev = format!("{text}\n[development]\nallow_insecure = true\n");
    assert_eq!(rule_8(&dev), errors);
}

#[test]
fn allow_plaintext_accepts_private_literals_only() {
    let on = |host: &str| {
        one_upstream(
            &format!("url = \"http://{host}:3000\"\nallow_plaintext = true"),
            "mode = \"public\"",
        )
    };
    for host in [
        "10.0.0.5",
        "172.18.0.2",
        "192.168.1.5",
        "[fd00::5]",
        "[::ffff:10.0.0.5]",
        "umami",
        "umami.internal",
    ] {
        assert_eq!(rule_8(&on(host)), [], "{host}");
    }
    for host in [
        "8.8.8.8",
        "100.64.0.1",
        "127.0.0.1",
        "169.254.169.254",
        "0.0.0.0",
        "224.0.0.1",
        "[2606:4700::1111]",
        "[::1]",
        "[fe80::1]",
        "[::ffff:8.8.8.8]",
        "[64:ff9b::a00:5]",
    ] {
        let errors = rule_8(&on(host));
        assert_eq!(errors.len(), 1, "{host}: {errors:?}");
        assert_eq!(errors[0].0, "upstreams[umami].url");
        assert!(errors[0].1.contains("private addresses"), "{errors:?}");
    }
    // Rule 22 still refuses loopback names.
    let report = check(
        &config::parse(&on("localhost")).unwrap(),
        ValidationOptions::default(),
    );
    assert!(report.errors().any(|i| i.rule == 22), "{report:#?}");
}

#[test]
fn minimal_parses() {
    config::parse(MINIMAL).unwrap();
}

#[test]
fn response_via_requires_a_boolean() {
    let text = format!("{MINIMAL}\n[proxy]\nresponse_via = \"false\"\n");
    assert!(config::parse(&text).is_err());
}

#[test]
fn unknown_keys_are_refused_at_every_level() {
    let cases = [
        "typo = 1",
        "[listeners]\npublik = \"0.0.0.0:1\"",
        "[limits]\nmax_header = \"8KiB\"",
        "[telemetry]\nlevel = \"info\"",
        "[proxy]\nresponse_vai = false",
        "[development]\ninsecure = true",
    ];
    for extra in cases {
        let text = format!("{MINIMAL}\n{extra}\n");
        assert!(config::parse(&text).is_err(), "accepted: {extra}");
    }
    let mut text = example();
    text = text.replacen(
        "allow_upgrade = true",
        "allow_upgrade = true\nalow_semicolon = true",
        1,
    );
    assert!(config::parse(&text).is_err());
    let text = example().replacen("max_length = 254", "max_length = 254\nmaxlength = 3", 1);
    assert!(config::parse(&text).is_err());
}

#[test]
fn inline_secrets_cannot_be_expressed() {
    let ex = example();
    let cases = [
        ex.replacen(
            "client_secret_file = \"/run/secrets/abalone/logto-client-secret\"",
            "client_secret = \"hunter2\"",
            1,
        ),
        ex.replacen(
            "redis_password_file = \"/run/secrets/abalone/redis-password\"",
            "redis_password = \"hunter2\"",
            1,
        ),
        ex.replacen(
            "sid_key_file = \"/run/secrets/abalone/sid-key\"",
            "sid_key = \"AAAA\"",
            1,
        ),
        ex.replacen(
            "private_key_file = \"/run/secrets/abalone/keys/ed25519-2026-12.der\"",
            "private_key = \"MC4C\"",
            1,
        ),
    ];
    for text in cases {
        assert_ne!(text, ex);
        assert!(config::parse(&text).is_err());
    }
}

#[test]
fn credentials_in_redis_url_are_refused() {
    let text = example().replace(
        "rediss://redis.abalone.svc",
        "rediss://abalone:hunter2@redis.abalone.svc",
    );
    let report = check(&config::parse(&text).unwrap(), ValidationOptions::default());
    assert!(report.errors().any(|i| i.rule == 14));
    assert!(!report.issues.iter().any(|i| i.message.contains("hunter2")));
}

/// Plaintext `redis://` only with `[development] allow_insecure` (debug builds).
#[test]
fn plaintext_redis_needs_allow_insecure() {
    let text = example().replace("rediss://redis.abalone.svc", "redis://redis.abalone.svc");
    assert_ne!(text, example());
    let refused = |text: &str, debug_build: bool| {
        let opts = ValidationOptions {
            debug_build,
            read_files: false,
        };
        check(&config::parse(text).unwrap(), opts)
            .errors()
            .any(|i| i.rule == 14)
    };
    assert!(refused(&text, false));
    assert!(!refused(&example(), false));
    let dev = format!("{text}\n[development]\nallow_insecure = true\n");
    assert!(!refused(&dev, true));
    assert!(refused(&dev, false));
}

#[test]
fn logout_destinations_are_unambiguous() {
    use crate::validate::logout_url;
    for invalid in [
        "http://app.test/",
        "https://trusted.test@elsewhere.test/",
        "https://*.test/",
        "https://app.test/\\evil",
        "https:///host",
        "https://app.test/.abalone/logout",
        "https://app.test/a#b",
        "https://host/\r\nLocation: bad",
        "//host",
        "data:text/plain,hello",
    ] {
        assert!(logout_url(invalid).is_none(), "{invalid}");
    }
    assert!(logout_url("https://[::1]/bye").is_none());
    let prefix = "https://app.test/?q=";
    let limit = format!("{prefix}{}", "a".repeat(2048 - prefix.len()));
    assert_eq!(logout_url(&limit).unwrap().as_str(), limit);
    assert!(logout_url(&limit.replace("q=a", "q='")).is_none());
    assert!(logout_url("https://app.test:8443/goodbye?lang=fr").is_some());
}

#[test]
fn nested_mode_is_reserved() {
    let text = format!("{MINIMAL}\n[[outer_issuers]]\nid = \"edge\"\n");
    assert!(config::parse(&text).is_err());
    let text = example().replacen("mode = \"public\"", "mode = \"nested\"", 1);
    assert!(config::parse(&text).is_err());
}

#[test]
fn rejected_configuration_never_echoes_values() {
    for field in ["client_secret", "version"] {
        let text = format!("# config\n{field} = \"sensitive-marker\"");
        let err = config::parse(&text).unwrap_err();
        assert!(err.to_string().contains("line 2, column"));
        assert!(!format!("{err} {err:?}").contains("sensitive-marker"));
        assert!(std::error::Error::source(&err).is_none());
    }
}

#[test]
fn config_debug_contains_only_secret_paths() {
    let c = config::parse(&example()).unwrap();
    let dbg = format!("{c:?}");
    assert!(dbg.contains("/run/secrets/abalone/sid-key"));
    assert!(!dbg.contains(REDACTED));
}

#[test]
fn cheap_rules_fire() {
    let ex = example();
    let cases: &[(&str, &str, u8)] = &[
        ("version = 1", "version = 2", 1),
        (
            "policy = { allow_any_authenticated = true }",
            "policy = {}",
            6,
        ),
        ("path = \"/static\"", "path = \"/.abalone/x\"", 4),
        (
            "host = \"wiki.example.com\"\npath = \"/static\"",
            "host = \"auth.example.com\"\npath = \"/static\"",
            5,
        ),
        ("max_length = 254", "max_length = 0", 11),
        ("name = \"email\"", "name = \"iss\"", 11),
        (
            "cidrs = [\"10.42.0.0/16\"]",
            "cidrs = [\"10.42.0.1/16\"]",
            23,
        ),
        (
            "cidrs = [\"10.42.0.0/16\"]",
            "peer_cidrs = [\"10.42.0.1/24\"]",
            23,
        ),
        ("cidrs = [\"10.42.0.0/16\"]", "peer_cidrs = [\"::/0\"]", 23),
        (
            "url = \"https://wiki.wiki.svc:3443\"",
            "url = \"http://127.0.0.1:3000\"",
            22,
        ),
        // RF-01: other spellings of loopback, link-local and unspecified addresses.
        (
            "url = \"https://wiki.wiki.svc:3443\"",
            "url = \"http://[::ffff:169.254.169.254]:3000\"",
            22,
        ),
        (
            "url = \"https://wiki.wiki.svc:3443\"",
            "url = \"http://[::ffff:0:7f00:1]:3000\"",
            22,
        ),
        (
            "url = \"https://wiki.wiki.svc:3443\"",
            "url = \"http://[64:ff9b:1::a9fe:a9fe]:3000\"",
            22,
        ),
        (
            "url = \"https://wiki.wiki.svc:3443\"",
            "url = \"http://0x7f.1:3000\"",
            22,
        ),
        (
            "url = \"https://wiki.wiki.svc:3443\"",
            "url = \"http://[fe80::1%25eth0]:3000\"",
            22,
        ),
        (
            "url = \"https://wiki.wiki.svc:3443\"",
            "url = \"https://wiki.wiki.svc:3443/x\"",
            8,
        ),
        ("path = \"/static\"", "path = \"/Static\"", 24),
        // RT-06, RT-07: escapes a lax upstream decodes or folds.
        ("path = \"/static\"", "path = \"/st%40tic\"", 24),
        ("path = \"/static\"", "path = \"/%C5%BFtatic\"", 24),
        // A strict upstream decodes escaped sub-delimiters too.
        ("path = \"/console\"", "path = \"/con%40sole\"", 24),
        // 29: `;` matching on a strict upstream.
        (
            "path = \"/console\"",
            "path = \"/console\"\nallow_semicolon = true",
            29,
        ),
        // RT-I5: case variants of the reserved prefix.
        ("path = \"/static\"", "path = \"/.ABALONE\"", 4),
        (
            "state = \"active\"\nprivate_key_file = \"/run/secrets/abalone/keys/mldsa65",
            "state = \"next\"\nprivate_key_file = \"/run/secrets/abalone/keys/mldsa65",
            10,
        ),
    ];
    for (from, to, rule) in cases {
        let text = ex.replacen(from, to, 1);
        assert_ne!(text, ex, "pattern not found: {from}");
        let report = check(&config::parse(&text).unwrap(), ValidationOptions::default());
        assert!(
            report
                .errors()
                .any(|i| i.rule == *rule && i.kind == IssueKind::Rule),
            "rule {rule} did not fire for {to}: {report:#?}"
        );
    }
}

/// RT-08: a route path with a kept escape (uppercase hex, as canonicalisation writes it) is
/// in upstream-normal form, so rule 24 accepts it on a lax upstream.
#[test]
fn rule_24_accepts_escapes_in_normal_form() {
    let ex = example();
    let text = ex.replacen("path = \"/static\"", "path = \"/caf%C3%A9\"", 1);
    assert_ne!(text, ex);
    let report = check(&config::parse(&text).unwrap(), ValidationOptions::default());
    assert!(
        !report.errors().any(|i| i.rule == 24 || i.rule == 7),
        "{report:#?}"
    );
}

/// Rule 24 on a strict upstream asks for the strict normal form only: case and escapes
/// of other bytes are significant there, escaped sub-delimiters are not.
#[test]
fn rule_24_on_strict_upstreams() {
    let ex = example();
    for (path, refused) in [
        ("/Console", false),
        ("/con%C3%A9sole", false),
        ("/con%C4%B1sole", false),
        ("/con@sole", false),
        ("/con%40sole", true),
        ("/con%3Asole", true),
    ] {
        let text = ex.replacen("path = \"/console\"", &format!("path = \"{path}\""), 1);
        assert_ne!(text, ex);
        let report = check(&config::parse(&text).unwrap(), ValidationOptions::default());
        assert_eq!(
            report.errors().any(|i| i.rule == 24),
            refused,
            "{path}: {report:#?}"
        );
    }
}

/// Rule 29 applies to strict upstreams only: `allow_semicolon` on a lax one is accepted.
#[test]
fn rule_29_allows_semicolons_on_lax_upstreams() {
    let ex = example();
    let text = ex.replacen(
        "path = \"/static\"",
        "path = \"/static\"\nallow_semicolon = true",
        1,
    );
    assert_ne!(text, ex);
    let report = check(&config::parse(&text).unwrap(), ValidationOptions::default());
    assert!(!report.errors().any(|i| i.rule == 29), "{report:#?}");
}

/// RF-01: rule 22 refuses only the local classes, not every IP literal or numeric-looking
/// name: canonical private addresses, a mapped private address and names whose labels are
/// not all numerals pass.
#[test]
fn rule_22_accepts_other_addresses_and_names() {
    let ex = example();
    for url in [
        "http://10.0.0.5:3000",
        "http://[fd00::5]:3000",
        "http://[::ffff:10.0.0.5]:3000",
        "http://0xcafe.wiki.svc:3000",
        "http://1e100.example.com:3000",
    ] {
        let text = ex.replacen(
            "url = \"https://wiki.wiki.svc:3443\"",
            &format!("url = \"{url}\""),
            1,
        );
        assert_ne!(text, ex);
        let report = check(&config::parse(&text).unwrap(), ValidationOptions::default());
        assert!(!report.errors().any(|i| i.rule == 22), "{url}: {report:#?}");
    }
}

fn target(path: &str) -> CanonicalTarget {
    let matching: String = path
        .split('/')
        .map(|seg| seg.split(';').next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join("/");
    CanonicalTarget {
        path: path.to_owned(),
        has_semicolon: path.contains(';'),
        matching_path: matching,
        query: None,
    }
}

/// The host of routing.md §8.
fn vector_core() -> Core {
    let text = format!(
        r#"{MINIMAL}
[[upstreams]]
id = "app"
url = "http://app.svc:80"
{}"#,
        [("root", "/", "public"), ("static", "/static", "public"), ("health", "=/health", "public"),
         ("api", "/api", "public"), ("hook", "/api/v2/webhook", "upstream-auth"), ("admin", "=/admin", "public")]
        .iter()
        .map(|(id, path, mode)| format!(
            "[[routes]]\nid = \"{id}\"\nhost = \"app.example.com\"\npath = \"{path}\"\nmode = \"{mode}\"\nupstream = \"app\"\n"
        ))
        .collect::<String>()
    );
    Core::new(ValidatedConfig::assume_valid(config::parse(&text).unwrap()))
}

#[test]
fn route_selection_vectors() {
    let core = vector_core();
    let id = |s: RouteSelection| match s {
        RouteSelection::Route(i) => core.table().get(i).unwrap().id.to_string(),
        RouteSelection::Unstable(_) => "Unstable".to_owned(),
        other => format!("{other:?}"),
    };
    let sel = |p: &str| id(core.select_route("app.example.com", &target(p)));
    assert_eq!(sel("/"), "root"); // 1
    assert_eq!(sel("/static/app.js"), "static"); // 2
    assert_eq!(sel("/staticx"), "root"); // 3
    assert_eq!(sel("/static"), "static"); // 4
    assert_eq!(sel("/health"), "health"); // 5
    assert_eq!(sel("/health/"), "Unstable"); // 6
    assert_eq!(sel("/api/v2/webhook"), "hook"); // 7
    assert_eq!(sel("/api/x/"), "api"); // 17
    assert_eq!(sel("/api;jsessionid=1/x"), "Unstable"); // 18
    assert_eq!(sel("/API/x"), "Unstable"); // 20
    assert_eq!(sel("/.abalone/callback"), "Reserved"); // 21
    assert_eq!(sel("/.abalonex"), "root"); // 23
    assert_eq!(sel("/ADMIN"), "Unstable"); // 61
    assert_eq!(sel("/admin/"), "Unstable"); // 62
    assert_eq!(sel("/admin"), "admin"); // 63
    assert_eq!(
        id(core.select_route("other.example.com", &target("/"))),
        "NoRoute"
    ); // 60
}

fn offline() -> ValidationOptions {
    ValidationOptions {
        debug_build: false,
        read_files: false,
    }
}

fn rules_fired(text: &str) -> Vec<u8> {
    let report = check(&config::parse(text).unwrap(), offline());
    report
        .errors()
        .filter(|i| i.kind == IssueKind::Rule)
        .map(|i| i.rule)
        .collect()
}

/// One refusal per rule (and per clause where cheap), each on the otherwise valid
/// example; the example itself is the "accept" case of every rule.
#[test]
fn every_rule_refuses() {
    let ex = example();
    let cases: &[(&str, &str, u8)] = &[
        // 1
        (
            "session_idle_timeout = \"2h\"",
            "session_idle_timeout = \"1m\"",
            1,
        ),
        (
            "policy = { allow_groups = [\"staff\"] }",
            "policy = { allow_email_domains = [\"exa_mple.com\"] }",
            1,
        ),
        (
            "redis_ca_file = \"/run/secrets/abalone/redis-ca.pem\"",
            "redis_ca_file = \"/run/secrets/abalone/redis-ca.pem\"\nredis_timeout = \"399ms\"",
            1,
        ),
        // 2
        (
            "audience = \"https://mcp.example.com\"",
            "audience = \"https://wiki.example.com\"",
            2,
        ),
        ("id = \"mcpportal-mcp\"", "id = \"mcpportal-admin\"", 2),
        // 3
        (
            "upstream = \"wiki\"\n\n[[routes]]\nid = \"wiki\"",
            "upstream = \"nope\"\n\n[[routes]]\nid = \"wiki\"",
            3,
        ),
        ("application = \"wiki\"", "application = \"nope\"", 3),
        // 4
        ("path = \"=/oauth/register\"", "path = \"=/oauth/token\"", 4),
        // 7
        (
            "host = \"wiki.example.com\"\npath = \"/static\"",
            "host = \"Wiki.example.com\"\npath = \"/static\"",
            7,
        ),
        (
            "host = \"wiki.example.com\"\npath = \"/static\"",
            "host = \"wiki.example.com.\"\npath = \"/static\"",
            7,
        ),
        ("path = \"/static\"", "path = \"/st%61tic\"", 7),
        ("path = \"/static\"", "path = \"/static/\"", 7),
        ("path = \"/static\"", "path = \"/a/../static\"", 7),
        ("path = \"/static\"", "path = \"/static;x\"", 7),
        ("path = \"/static\"", "path = \"//static\"", 7),
        // 8
        (
            "tls_ca_file = \"/run/secrets/abalone/internal-ca.pem\"\ntls_client",
            "tls_client",
            8,
        ),
        (
            "tls_client_cert_file = \"/run/secrets/abalone/abalone-client.pem\"\n",
            "",
            8,
        ),
        // 11
        ("from = \"userinfo:name\"", "from = \"const\"", 11),
        // 14
        ("replicas_hint = 2", "replicas_hint = 0", 14),
        ("backend = \"redis\"", "backend = \"memory\"", 14),
        (
            "rediss://redis.abalone.svc",
            "redis://redis.abalone.svc",
            14,
        ),
        // 15
        (
            "issuer = \"https://logto.example.com/oidc\"",
            "issuer = \"http://logto.example.com/oidc\"",
            15,
        ),
        (
            "backchannel_logout = true",
            "backchannel_logout = true\nscopes = [\"email\"]",
            15,
        ),
        (
            "id_token_algorithms = [\"ES384\"]",
            "id_token_algorithms = [\"ES384\", \"RS256\"]",
            15,
        ),
        (
            "backchannel_logout = true",
            "backchannel_logout = true\nextra_authorize_params = { nonce = \"x\" }",
            15,
        ),
        // 17
        ("internal_tls = \"0.0.0.0:9443\"\n", "", 17),
        ("picture = false", "picture = true", 17),
        (
            "client_cert_subjects = [\"spiffe://example.com/ns/mcpportal/sa/mcpportal\"]",
            "client_cert_subjects = [\"spiffe://example.com/ns/mcpportal/sa/mcpportal\", \"*.example.com\"]",
            17,
        ),
        (
            "client_cert_subjects = [\"spiffe://example.com/ns/mcpportal/sa/mcpportal\"]",
            "client_cert_subjects = [\"mcpportal example\"]",
            17,
        ),
        (
            "client_cert_subjects = [\"spiffe://example.com/ns/mcpportal/sa/mcpportal\"]",
            "client_cert_subjects = []",
            17,
        ),
        ("require_mtls = true", "require_mtls = false", 17),
        // 18
        (
            "path = \"/static\"\nmode = \"public\"\nupstream = \"wiki\"",
            "path = \"/static\"\nmode = \"public\"\nupstream = \"mcpportal\"",
            18,
        ),
        // 3 (unknown provider)
        (
            "policy = { allow_any_authenticated = true }",
            "provider = \"google\"\npolicy = { allow_any_authenticated = true }",
            3,
        ),
        // 21
        (
            "id = \"wiki-assets\"\nhost = \"wiki.example.com\"\npath = \"/static\"\nmode = \"public\"",
            "id = \"wiki-assets\"\nhost = \"wiki.example.com\"\npath = \"/static\"\nmode = \"public\"\nuntrusted_content = true",
            21,
        ),
        // 24 (lax upstream, uppercase)
        ("path = \"/static\"", "path = \"/Static\"", 24),
        // 25
        (
            "policy = { allow_groups = [\"staff\"] }",
            "policy = { allow_hosted_domains = [\"example.com\"] }",
            25,
        ),
        (
            "policy = { allow_groups = [\"staff\"] }",
            "policy = { allow_subjects = [{ iss = \"https://other.example.com\", sub = \"a\" }] }",
            25,
        ),
        (
            "policy = { allow_groups = [\"staff\"] }",
            "policy = { allow_groups = [\"staff\"], deny_subjects = [{ iss = \"https://other.example.com\", sub = \"a\" }] }",
            25,
        ),
        // 27
        (
            "max_request_header_bytes = \"48KiB\"",
            "max_request_header_bytes = \"40KiB\"",
            27,
        ),
        (
            "max_header_bytes = \"32KiB\"",
            "max_header_bytes = \"64KiB\"",
            27,
        ),
        // 28
        (
            "request_timeout = \"3600s\"",
            "request_timeout = \"3600s\"\nstream_max_duration = \"1m\"\nrecheck_interval = \"2m\"",
            28,
        ),
        (
            "max_header_bytes = \"32KiB\"",
            "max_header_bytes = \"32KiB\"\nshutdown_grace = \"0s\"",
            28,
        ),
    ];
    for (from, to, rule) in cases {
        let text = ex.replacen(from, to, 1);
        assert_ne!(text, ex, "pattern not found: {from}");
        let fired = rules_fired(&text);
        assert!(
            fired.contains(rule),
            "rule {rule} did not fire for {to:?}: {fired:?}"
        );
    }
}

/// `redis_timeout` leaves `WAIT` half of it plus Redis's 100 ms timer resolution
/// (configuration.md §2.5): 400 ms is the smallest accepted.
#[test]
fn redis_timeout_minimum() {
    let ex = example();
    let ca = "redis_ca_file = \"/run/secrets/abalone/redis-ca.pem\"";
    let text = ex.replacen(ca, &format!("{ca}\nredis_timeout = \"400ms\""), 1);
    assert_ne!(text, ex);
    assert!(!rules_fired(&text).contains(&1));
}

#[test]
fn rule_19_one_trust_domain_per_application() {
    let ex = example();
    // A second upstream in another trust domain, used by a route of the wiki application
    // on another host (so rule 18 does not fire first).
    let text = format!(
        "{ex}\n[[upstreams]]\nid = \"wiki2\"\nurl = \"http://wiki2.svc:80\"\nmax_request_header_bytes = \"64KiB\"\n\
         [[routes]]\nid = \"wiki2\"\nhost = \"wiki2.example.com\"\npath = \"/\"\nmode = \"browser\"\n\
         upstream = \"wiki2\"\napplication = \"wiki\"\npolicy = {{ allow_groups = [\"staff\"] }}\n"
    );
    let fired = rules_fired(&text);
    assert!(fired.contains(&19), "{fired:?}");
    assert!(!fired.contains(&18), "{fired:?}");
}

#[test]
fn rule_20_one_provider_per_host() {
    let text = crate::policy::tests::FIXTURE.replacen(
        "id = \"admin\"\nhost = \"app.example.com\"\npath = \"=/admin\"\nmode = \"browser\"\nupstream = \"app\"\napplication = \"app\"\nprovider = \"logto\"",
        "id = \"admin\"\nhost = \"app.example.com\"\npath = \"=/admin\"\nmode = \"browser\"\nupstream = \"app\"\napplication = \"app\"\nprovider = \"other\"",
        1,
    );
    assert_ne!(text, crate::policy::tests::FIXTURE);
    assert!(rules_fired(&text).contains(&20));
}

/// Rule 21 (owner decision 2026-12-11): an untrusted-content host shares its last two
/// labels with no browser route host and not with the auth origin's host. The fixture's
/// browser hosts are `app.example.com`, `semi.example.com`, `other.example.org` and
/// `g.example.net`; its auth origin is `https://auth.example.com`.
#[test]
fn rule_21_untrusted_content_last_two_labels() {
    let base = crate::policy::tests::FIXTURE;
    let untrusted = |host: &str| {
        format!(
            "{base}\n[[routes]]\nid = \"preview\"\nhost = \"{host}\"\npath = \"/preview\"\nmode = \"public\"\nupstream = \"other\"\nuntrusted_content = true\n"
        )
    };
    let rule_21 = |text: &str| -> Vec<String> {
        check(&config::parse(text).unwrap(), offline())
            .errors()
            .filter(|i| i.kind == IssueKind::Rule && i.rule == 21)
            .map(|i| format!("{}: {}", i.at, i.message))
            .collect()
    };
    // Same last two labels as a browser host or the auth origin's host: refused, the
    // same host included.
    for host in [
        "preview.example.com",
        "x.app.example.com",
        "a.b.example.net",
        "example.org",
        "app.example.com",
        "other.example.org",
        "auth.example.com",
    ] {
        let fired = rules_fired(&untrusted(host));
        assert!(fired.contains(&21), "{host}: {fired:?}");
    }
    // Different last two labels: accepted.
    for host in [
        "preview.example-usercontent.com",
        "example.io",
        "app.example.co",
        "usercontent.example",
    ] {
        let fired = rules_fired(&untrusted(host));
        assert!(fired.is_empty(), "{host}: {fired:?}");
    }
    // The message names the route, both hosts and the shared labels.
    assert_eq!(
        rule_21(&untrusted("preview.example.com")),
        [
            "routes[preview].host: untrusted content on preview.example.com shares its last two labels (example.com) with the auth origin's host auth.example.com, browser route host app.example.com, browser route host semi.example.com; untrusted content needs a domain of its own"
        ]
    );

    // The auth origin alone: its host counts even when no browser route shares the
    // labels, with a port, in any case and with a trailing dot.
    for origin in [
        "https://auth.example.dev",
        "https://auth.example.dev:8443",
        "https://AUTH.Example.DEV",
        "https://auth.example.dev.",
    ] {
        let text = untrusted("preview.example.dev").replacen(
            "origin = \"https://auth.example.com\"",
            &format!("origin = \"{origin}\""),
            1,
        );
        assert_eq!(
            rule_21(&text),
            [format!(
                "routes[preview].host: untrusted content on preview.example.dev shares its last two labels (example.dev) with the auth origin's host {}; untrusted content needs a domain of its own",
                origin
                    .trim_start_matches("https://")
                    .trim_end_matches(":8443")
                    .to_ascii_lowercase()
            )],
            "{origin}"
        );
    }

    // The browser host `other.example.org` moved elsewhere. Stricter than browsers: hosts
    // under a multi-label public suffix (`co.uk`) or a private-section suffix
    // (`github.io`) are different sites to a browser, but share their last two labels and
    // are refused together; such deployments put untrusted content on a domain of its
    // own.
    let browser_on = |browser: &str, untrusted_host: &str| {
        untrusted(untrusted_host).replace(
            "host = \"other.example.org\"",
            &format!("host = \"{browser}\""),
        )
    };
    for (browser, untrusted_host, refused) in [
        // Over-strict, accepted by the owner decision of 2026-12-11.
        ("a.co.uk", "b.co.uk", true),
        ("www.shop.co.uk", "preview.other.co.uk", true),
        ("alice.github.io", "bob.github.io", true),
        ("app.co.uk", "co.uk", true),
        // Same site to a browser too.
        ("www.shop.co.uk", "preview.shop.co.uk", true),
        ("alice.github.io", "preview.alice.github.io", true),
        // A domain of its own.
        ("www.shop.co.uk", "preview.shop-content.uk", false),
        ("alice.github.io", "alice.gitlab.io", false),
        // IDN hosts are compared as A-labels.
        (
            "www.xn--80aswg.xn--p1ai",
            "preview.xn--80aswg.xn--p1ai",
            true,
        ),
        (
            "www.xn--80aswg.xn--p1ai",
            "preview.xn--e1afmkfd.xn--p1ai",
            false,
        ),
        // A single-label host is compared by its one label.
        ("intranet", "intranet", true),
        ("intranet", "preview.intranet", false),
        ("app.intranet", "intranet", false),
        ("app.intranet", "preview.app.intranet", true),
    ] {
        let fired = rules_fired(&browser_on(browser, untrusted_host));
        assert_eq!(
            fired.contains(&21),
            refused,
            "{browser} / {untrusted_host}: {fired:?}"
        );
    }

    // IP addresses are compared whole: an auth origin on an address shares nothing with
    // a name ending in its last octets, and the same address is refused (rule 7 refuses
    // an address as a route host as well).
    let on_address = |host: &str| {
        untrusted(host).replacen(
            "origin = \"https://auth.example.com\"",
            "origin = \"https://192.0.2.1\"",
            1,
        )
    };
    assert!(!rules_fired(&on_address("preview.2.1")).contains(&21));
    assert!(!rules_fired(&on_address("preview.0.2.1")).contains(&21));
    let fired = rules_fired(&on_address("192.0.2.1"));
    assert!(fired.contains(&21) && fired.contains(&7), "{fired:?}");
}

/// configuration.md §2.11.1: configured email domains are accepted in any spelling UTS #46
/// maps to a valid domain, refused otherwise, and stored in canonical ASCII form.
#[test]
fn email_domains_are_normalised_or_refused() {
    struct NoExternal;
    impl crate::validate::ExternalRules for NoExternal {
        fn check(&self, _: &config::Config, _: ValidationOptions, _: &mut crate::validate::Report) {
        }
    }
    let ex = example();
    let with = |domains: &str| {
        let text = ex.replacen(
            "policy = { allow_groups = [\"staff\"] }",
            &format!("policy = {{ allow_email_domains = [{domains}] }}"),
            1,
        );
        assert_ne!(text, ex);
        config::parse(&text).unwrap()
    };
    let valid = crate::validate::validate_with(
        with("\"Example.COM.\", \"b\u{fc}cher.example\", \"xn--55qx5d.cn\", \"\u{ff45}x.org\""),
        offline(),
        &NoExternal,
    )
    .expect("valid");
    let wiki = valid
        .config()
        .routes
        .iter()
        .find(|r| r.id.as_str() == "wiki")
        .unwrap();
    assert_eq!(
        wiki.policy.as_ref().unwrap().allow_email_domains,
        [
            "example.com",
            "xn--bcher-kva.example",
            "xn--55qx5d.cn",
            "ex.org"
        ]
    );
    for bad in [
        "\"exa_mple.com\"",
        "\"example..com\"",
        "\"\"",
        "\"[192.0.2.1]\"",
        "\"192.0.2.1\"",
        "\"xn--a.com\"",
        "\"a@example.com\"",
        "\"-example.com\"",
    ] {
        let report = check(&with(bad), offline());
        let issue = report
            .errors()
            .find(|i| i.at.ends_with(".allow_email_domains"))
            .unwrap_or_else(|| panic!("{bad} accepted"));
        assert_eq!(issue.rule, 1, "{bad}");
        assert!(issue.message.contains("not a valid domain name"), "{issue}");
    }
}

/// configuration.md §2.11.1: configured hosted domains are checked and stored like email
/// domains, so a value written `Example.COM.` still matches `hd = "example.com"`.
#[test]
fn hosted_domains_are_normalised_or_refused() {
    let ex = example();
    let with = |domains: &str| {
        let text = ex.replacen(
            "policy = { allow_groups = [\"staff\"] }",
            &format!("policy = {{ allow_hosted_domains = [{domains}] }}"),
            1,
        );
        assert_ne!(text, ex);
        config::parse(&text).unwrap()
    };
    let at_hosted = |report: &crate::validate::Report| {
        report
            .errors()
            .find(|i| i.at.ends_with(".allow_hosted_domains"))
            .cloned()
    };
    assert!(
        at_hosted(&check(
            &with("\"Example.COM.\", \"b\u{fc}cher.example\""),
            offline()
        ))
        .is_none()
    );
    for bad in [
        "\"exa_mple.com\"",
        "\"\"",
        "\"192.0.2.1\"",
        "\"a@example.com\"",
    ] {
        let issue =
            at_hosted(&check(&with(bad), offline())).unwrap_or_else(|| panic!("{bad} accepted"));
        assert_eq!(issue.rule, 1, "{bad}");
        assert!(issue.message.contains("not a valid domain name"), "{issue}");
    }
    let valid = ValidatedConfig::assume_valid(with("\"Example.COM.\", \"b\u{fc}cher.example\""));
    let wiki = valid
        .config()
        .routes
        .iter()
        .find(|r| r.id.as_str() == "wiki")
        .unwrap();
    assert_eq!(
        wiki.policy.as_ref().unwrap().allow_hosted_domains,
        ["example.com", "xn--bcher-kva.example"]
    );
}

#[test]
fn rule_26_is_a_warning() {
    let ex = example();
    let text = ex.replacen(
        "mode = \"public\"\nupstream = \"wiki\"",
        "mode = \"public\"\nupstream = \"wiki\"\nallow_upgrade = true",
        1,
    );
    assert_ne!(text, ex);
    let report = check(&config::parse(&text).unwrap(), offline());
    assert!(report.warnings().any(|i| i.rule == 26));
    assert!(!report.errors().any(|i| i.rule == 26));
}

#[test]
fn rule_13_secret_files() {
    use std::os::unix::fs::PermissionsExt;
    let dir = crate::secret::fixture_dir("core-rule13");
    let write = |name: &str, content: &[u8], mode: u32| {
        let p = dir.join(name);
        std::fs::write(&p, content).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        p.display().to_string()
    };
    let a = write("a", &[2; 32], 0o400);
    let b = write("b", b"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=", 0o440);
    let c = write("c", &[3; 32], 0o400);
    let text = |a: &str, b: &str, c: &str| {
        format!(
            "version = 1\n[auth]\norigin = \"https://auth.example.com\"\n[session_store]\nbackend = \"memory\"\n\
             [secrets]\nsession_encryption_key_file = \"{a}\"\nsid_key_file = \"{b}\"\nlog_hash_key_file = \"{c}\"\n"
        )
    };
    let opts = ValidationOptions {
        read_files: true,
        ..offline()
    };
    let rule13 = |t: &str| {
        check(&config::parse(t).unwrap(), opts)
            .errors()
            .filter(|i| i.rule == 13)
            .map(|i| i.at.clone())
            .collect::<Vec<_>>()
    };
    let duplicate = write("duplicate", &[1; 32], 0o400);
    let previous = |file: &str| {
        format!(
            "{}session_encryption_key_previous_file = \"{file}\"\n",
            text(&a, &b, &c)
        )
    };
    assert!(rule13(&previous(&a)).is_empty());
    for reused in [
        text(&duplicate, &b, &c),
        text(&a, &b, &a),
        text(&a, &b, &duplicate),
        previous(&duplicate),
        previous(&c),
    ] {
        assert_eq!(rule13(&reused), ["secrets"]);
        let report = check(&config::parse(&reused).unwrap(), opts);
        let issue = report.errors().find(|i| i.rule == 13).unwrap();
        assert!(issue.message.contains("_key_file"));
        assert!(!issue.message.contains("duplicate"));
        assert!(!issue.message.contains("AQEBAQ"));
    }
    assert!(rule13(&text(&a, &b, &c)).is_empty());
    let world = write("world", &[1; 32], 0o644);
    let short = write("short", &[1; 31], 0o400);
    let missing = dir.join("missing").display().to_string();
    assert_eq!(
        rule13(&text(&world, &short, &missing)),
        [
            "secrets.session_encryption_key_file",
            "secrets.sid_key_file",
            "secrets.log_hash_key_file"
        ]
    );
    // Other secret files: presence and permissions; content is never echoed.
    let ex = example();
    let report = check(&config::parse(&ex).unwrap(), opts);
    let at: Vec<_> = report
        .errors()
        .filter(|i| i.rule == 13)
        .map(|i| i.at.as_str())
        .collect();
    assert!(
        at.contains(&"providers[logto].client_secret_file"),
        "{at:?}"
    );
    assert!(at.contains(&"keys[0].private_key_file"), "{at:?}");
    assert!(
        at.contains(&"upstreams[mcpportal].tls_client_key_file"),
        "{at:?}"
    );
    assert!(at.contains(&"session_store.redis_password_file"), "{at:?}");
    assert!(at.contains(&"listeners.internal_tls_key_file"), "{at:?}");
    // The error reporting DSN is a secret file, and must parse; nothing quotes it.
    let base = text(&a, &b, &c);
    let reporting = |f: &str| format!("{base}\n[telemetry.error_reporting]\ndsn_file = \"{f}\"\n");
    let dsn = write("dsn", b"https://abc@errors.example.com/7\n", 0o400);
    assert!(rule13(&reporting(&dsn)).is_empty());
    let bad = write("dsn-bad", b"https://hunter2@errors.example.com", 0o400);
    let open = write("dsn-open", b"https://abc@errors.example.com/7", 0o444);
    for f in [bad.as_str(), &open, "/nonexistent/dsn", "relative/dsn"] {
        let c = config::parse(&reporting(f)).unwrap();
        let report: String = check(&c, opts).errors().map(|i| format!("{i}\n")).collect();
        assert!(
            report.contains("(rule 13) telemetry.error_reporting.dsn_file"),
            "{report}"
        );
        assert!(!report.contains("hunter2"), "{report}");
    }
    // Trusted files (configuration.md §1): a CA file writable by others is refused even
    // though it is no secret; world-readable is fine.
    let ca_ok = write("ca-ok.pem", b"pem", 0o644);
    let ca_w = write("ca-w.pem", b"pem", 0o666);
    let ca_line = "client_ca_file = \"/run/secrets/abalone/mcpportal-client-ca.pem\"";
    assert!(ex.contains(ca_line));
    let ca_at = |path: &str| {
        let t = ex.replace(ca_line, &format!("client_ca_file = \"{path}\""));
        check(&config::parse(&t).unwrap(), opts)
            .errors()
            .filter(|i| i.rule == 13 && i.at == "applications[mcpportal].lookup.client_ca_file")
            .map(|i| i.message.clone())
            .collect::<Vec<_>>()
    };
    assert!(ca_at(&ca_ok).is_empty());
    let msg = ca_at(&ca_w);
    assert!(msg.iter().any(|m| m.contains("writable")), "{msg:?}");
    let secret = write("secret", b"canary-value", 0o644);
    let t = text(&secret, &b, &c);
    let report = check(&config::parse(&t).unwrap(), opts);
    assert!(report.issues.iter().all(|i| !i.message.contains("canary")));
}

/// Rule 17: an application with the lookup API needs `listeners.internal_tls` even without
/// `require_mtls`, since the plain listener serves lookups only in development
/// (lookup-api.md §2); `[development] allow_insecure` lifts it in a debug build.
#[test]
fn lookup_needs_the_tls_listener() {
    let without_tls = example()
        .replace("internal_tls = \"0.0.0.0:9443\"\n", "")
        .replace(
            "internal_tls_cert_file = \"/run/secrets/abalone/internal-tls.pem\"\n",
            "",
        )
        .replace(
            "internal_tls_key_file = \"/run/secrets/abalone/internal-tls-key.pem\"\n",
            "",
        )
        .replace("require_mtls = true\n", "");
    // Client-certificate settings go with `require_mtls` (rule 17).
    let without_tls: String = without_tls
        .lines()
        .filter(|l| !l.starts_with("client_ca_file") && !l.starts_with("client_cert_subjects"))
        .map(|l| format!("{l}\n"))
        .collect();
    assert!(!without_tls.contains("internal_tls"));
    assert_eq!(rules_fired(&without_tls), vec![17]);
    let disabled = without_tls.replace(
        "enabled = true\npicture = false",
        "enabled = false\npicture = false",
    );
    assert!(rules_fired(&disabled).is_empty());
    let dev = format!("{without_tls}\n[development]\nallow_insecure = true\n");
    let report = check(
        &config::parse(&dev).unwrap(),
        ValidationOptions {
            debug_build: true,
            read_files: false,
        },
    );
    assert!(
        report
            .errors()
            .all(|i| i.kind != IssueKind::Rule || i.rule != 17),
        "{:#?}",
        report.issues
    );
}

#[test]
fn route_response_headers_reject_unsafe_or_ambiguous_fields() {
    let route = format!(
        r#"{MINIMAL}
[[routes]]
id = "test"
host = "app.example.com"
path = "/"
mode = "public"
upstream = "app"
"#
    );
    assert!(
        config::parse(&route).unwrap().routes[0]
            .response_headers
            .is_empty()
    );
    for fields in [
        r#""bad name" = "x""#,
        r#"Pragma = "x", pRaGmA = "y""#,
        r#"Pragma = "x\r\nInjected: y""#,
        r#"Pragma = "\u0000""#,
        r#"Pragma = """"#,
        r#"Pragma = " padded ""#,
        "Pragma = 1",
        "Connection",
        "Upgrade",
        "Trailer",
        "Transfer-Encoding",
        "Content-Length",
        "Cookie",
        "Set-Cookie",
        "Clear-Site-Data",
        "Abalone-Assertion",
        "X-Forwarded-User",
        "CDN-Cache-Control",
        "Surrogate-Control",
    ] {
        let field = if fields.contains('=') {
            fields.to_owned()
        } else {
            format!(r#"{fields} = "x""#)
        };
        let text = format!("{route}response_headers = {{ {field} }}");
        assert!(config::parse(&text).is_err(), "accepted {field}");
    }
}

#[test]
fn dual_policy_requires_both_active_keys() {
    let text = example().replace(
        "algorithm = \"ML-DSA-65\"",
        "algorithm = \"ES384+ML-DSA-65\"",
    );
    let text = format!(
        "{text}\n[[keys]]\nalg = \"ES384\"\nstate = \"active\"\nprivate_key_file = \"/run/secrets/ec.der\"\n"
    );
    let c = config::parse(&text).unwrap();
    let fails = |c: &config::Config| {
        check(c, ValidationOptions::default())
            .errors()
            .any(|i| matches!(i.rule, 9 | 10) && i.kind == IssueKind::Rule)
    };
    assert!(!fails(&c));
    for alg in [config::SigningAlg::Es384, config::SigningAlg::MlDsa65] {
        let mut c = config::parse(&text).unwrap();
        c.keys
            .iter_mut()
            .find(|k| k.alg == alg && k.state == config::KeyState::Active)
            .unwrap()
            .state = config::KeyState::Next;
        assert!(fails(&c));
    }
}

#[test]
fn jws_lists_require_explicit_format_and_distinct_algorithms() {
    let parse = |s: &str| {
        toml::from_str::<config::Application>(&format!(
            "id='wiki'\naudience='https://wiki.example.com'\n{s}"
        ))
    };
    let jws = parse("format='jws'\nalgorithm=['ES384']").unwrap();
    assert_eq!(jws.algorithm, config::SigningAlg::Es384);
    assert_eq!(jws.assertion_format(), config::AssertionFormat::Jws);
    let triple = parse("format='jws'\nalgorithm=['ML-DSA-65','ES384','EdDSA']").unwrap();
    assert_eq!(triple.algorithm, config::SigningAlg::All);
    for bad in [
        "format='jwt'\nalgorithm=['ES384']",
        "format='jwt'\nalgorithm=['EdDSA','ES384']",
        "format='jwt'\nalgorithm='ES384+ML-DSA-65'",
        "algorithm=['ES384']",
        "format='jws'\nalgorithm=[]",
        "format='jws'\nalgorithm=['EdDSA','EdDSA']",
        "format='jws'\nalgorithm=['ES384+ML-DSA-65']",
    ] {
        assert!(parse(bad).is_err(), "{bad}");
    }
}

#[test]
fn issuer_must_be_an_https_url_without_credentials_query_or_fragment() {
    let mut c = config::parse(&example()).unwrap();
    let opts = ValidationOptions {
        read_files: false,
        debug_build: false,
    };
    for (issuer, allowed) in [
        ("https://idp.example", true),
        ("https://IDP.example:8443/tenant/a/", true),
        ("https://[2001:db8::1]:443/oidc", true),
        ("https://idp.example/tenant%20a", true),
        ("http://idp.example", false),
        ("https:///idp.example", false),
        ("https://idp.example:", false),
        ("https://idp.example:65536", false),
        ("https://idp.example:0", false),
        ("https://user:marker@idp.example", false),
        ("https://@idp.example", false),
        ("https://idp.example/tenant?key=marker", false),
        ("https://idp.example/#marker", false),
        ("https://idp.example/path\\marker", false),
        ("https://idp.example/tenant%zz", false),
    ] {
        c.providers[0].issuer = issuer.to_owned();
        let report = check(&c, opts);
        assert_eq!(!report.errors().any(|e| e.rule == 15), allowed, "{issuer}");
        assert!(!format!("{report:?}").contains("marker"));
    }
}

#[test]
fn redis_url_only_allows_an_address_and_optional_database() {
    let mut c = config::parse(&example()).unwrap();
    let opts = ValidationOptions {
        read_files: false,
        debug_build: false,
    };
    for (rest, allowed) in [
        ("redis", true),
        ("Redis.example:6380/0", true),
        ("127.0.0.1/1", true),
        ("[::1]:6380/12", true),
        ("", false),
        (":6380", false),
        ("redis:", false),
        ("redis:0", false),
        ("redis:65536", false),
        ("redis:abc", false),
        ("redis..example", false),
        ("[::1", false),
        ("redis\n", false),
        ("redis /1", false),
        ("@redis", false),
        ("redis/", true),
        ("redis/-1", false),
        ("redis/+1", false),
        ("redis/1/2", false),
        ("redis/../0", false),
        ("redis/0?password=marker", false),
        ("redis/0#insecure", false),
        ("redis#", false),
        ("redis?", false),
    ] {
        c.session_store.redis_url = Some(format!("rediss://{rest}"));
        let report = check(&c, opts);
        assert_eq!(!report.errors().any(|e| e.rule == 14), allowed, "{rest:?}");
        assert!(!format!("{report:?}").contains("marker"));
    }
}

// ------------------------------------------------------------ rule 30: request limits

/// Two public routes and a browser route; `{LIMITS}` and each route's list are filled in.
fn limited(limits: &str, public: &str, browser: &str) -> String {
    format!(
        r#"{MINIMAL}
{limits}
[[routes]]
id = "open"
host = "open.example.com"
path = "/"
mode = "public"
upstream = "u"
request_limits = [{public}]
[[routes]]
id = "app"
host = "app.example.com"
path = "/"
mode = "browser"
upstream = "u"
request_limits = [{browser}]
"#
    )
}

fn limit(id: &str, key: &str, rest: &str) -> String {
    format!("[[request_limits]]\nid = \"{id}\"\nkey = \"{key}\"\n{rest}\n")
}

/// The findings of rule 30: whether each is an error, where, and its message.
fn rule_30(text: &str) -> Vec<(bool, String, String)> {
    let c = config::parse(text).unwrap_or_else(|e| panic!("{e}\n{text}"));
    let report = check(&c, ValidationOptions::default());
    let errors = report.errors().map(|i| (true, i));
    let warnings = report.warnings().map(|i| (false, i));
    errors
        .chain(warnings)
        .filter(|(_, i)| i.rule == 30)
        .map(|(e, i)| (e, i.at.clone(), i.message.clone()))
        .collect()
}

const RATE: &str = "requests = 10\nper = \"60s\"";

#[test]
fn rule_30_accepts_every_kind_within_bounds() {
    for rest in [
        RATE,
        "requests = 1\nper = \"1s\"\nburst = 1000000",
        "requests = 1000000\nper = \"1h\"",
        "concurrent = 1",
        "concurrent = 10000",
        "requests = 5\nper = \"1m\"\nmethods = [\"GET\", \"HEAD\", \"POST\"]\naction = \"observe\"",
    ] {
        let text = limited(&limit("l", "client_ip", rest), "\"l\"", "\"l\"");
        assert_eq!(rule_30(&text), [], "{rest}");
        let text = limited(&limit("l", "user", rest), "", "\"l\"");
        assert_eq!(rule_30(&text), [], "{rest}");
        // A browser route needs no `client_ip` limit next to `total`.
        let text = limited(&limit("l", "total", rest), "", "\"l\"");
        assert_eq!(rule_30(&text), [], "{rest}");
    }
}

#[test]
fn rule_30_refuses_malformed_limits() {
    for (rest, at) in [
        ("", "request_limits[l]"),
        ("requests = 1", "request_limits[l]"),
        ("per = \"60s\"", "request_limits[l]"),
        ("burst = 1", "request_limits[l]"),
        (
            "requests = 1\nper = \"1s\"\nconcurrent = 1",
            "request_limits[l]",
        ),
        ("concurrent = 1\nburst = 1", "request_limits[l]"),
        (
            "requests = 0\nper = \"1s\"\nburst = 1",
            "request_limits[l].requests",
        ),
        (
            "requests = 1\nper = \"1s\"\nburst = 0",
            "request_limits[l].burst",
        ),
        (
            "requests = 1000001\nper = \"1s\"\nburst = 1",
            "request_limits[l].requests",
        ),
        (
            "requests = 1\nper = \"1s\"\nburst = 1000001",
            "request_limits[l].burst",
        ),
        ("requests = 1\nper = \"999ms\"", "request_limits[l].per"),
        ("requests = 1\nper = \"3601s\"", "request_limits[l].per"),
        ("concurrent = 0", "request_limits[l].concurrent"),
        ("concurrent = 10001", "request_limits[l].concurrent"),
        ("concurrent = 1\nmethods = []", "request_limits[l].methods"),
        (
            "concurrent = 1\nmethods = [\"get\"]",
            "request_limits[l].methods",
        ),
        (
            "concurrent = 1\nmethods = [\"TRACE\"]",
            "request_limits[l].methods",
        ),
    ] {
        let found = rule_30(&limited(&limit("l", "client_ip", rest), "\"l\"", ""));
        assert_eq!(found.len(), 1, "{rest}: {found:?}");
        assert!(found[0].0 && found[0].1 == at, "{rest}: {found:?}");
    }
    for bad in [
        "key = \"ip\"",
        "action = \"drop\"",
        "requests = -1",
        "cost = 2",
    ] {
        let text = limited(&format!("[[request_limits]]\nid = \"l\"\n{bad}\n"), "", "");
        assert!(config::parse(&text).is_err(), "{bad}");
    }
}

#[test]
fn rule_30_refuses_bad_references() {
    let one = limit("l", "client_ip", RATE);
    let found = rule_30(&limited(&one, "\"l\", \"nope\"", ""));
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].2.contains("unknown request limit nope"));
    assert!(rule_30(&limited(&one, "\"l\", \"l\"", ""))[0].0, "twice");
    assert!(rule_30(&limited(&format!("{one}{one}"), "\"l\"", ""))[0].0);
    let five: String = (0..5)
        .map(|i| limit(&format!("l{i}"), "client_ip", RATE))
        .collect();
    let ids = "\"l0\", \"l1\", \"l2\", \"l3\"";
    let found = rule_30(&limited(&five, ids, "\"l4\""));
    assert_eq!(found, [], "four on a route are allowed");
    let found = rule_30(&limited(&five, &format!("{ids}, \"l4\""), ""));
    assert!(found[0].0 && found[0].2.contains("at most 4"), "{found:?}");
    let found = rule_30(&limited(&limit("l", "user", RATE), "\"l\"", ""));
    assert!(found[0].0 && found[0].2.contains("browser"), "{found:?}");
}

#[test]
fn rule_30_accepts_every_limit_on_several_replicas() {
    let two = |rest| {
        limited(&limit("l", "client_ip", rest), "\"l\"", "").replace(
            "backend = \"memory\"",
            "backend = \"memory\"\nreplicas_hint = 2",
        )
    };
    // Rule 14 asks for the Redis they are counted in.
    assert_eq!(rule_30(&two("concurrent = 3")), []);
    assert_eq!(rule_30(&two(RATE)), []);
}

#[test]
fn rule_30_warns_about_unused_and_unshielded_limits() {
    let found = rule_30(&limited(&limit("l", "client_ip", RATE), "", ""));
    assert_eq!(found.len(), 1);
    assert!(!found[0].0 && found[0].2.contains("no route"), "{found:?}");

    let total = limit("all", "total", RATE);
    let with = |client: &str| {
        rule_30(&limited(
            &format!("{total}{}", limit("one", "client_ip", client)),
            "\"one\", \"all\"",
            "",
        ))
    };
    let smaller = "requests = 4\nper = \"60s\"";
    assert_eq!(with(smaller), []);
    // Another kind, observing only, or fewer methods: no protection.
    for client in [
        "concurrent = 1".to_owned(),
        format!("{smaller}\naction = \"observe\""),
        format!("{smaller}\nmethods = [\"POST\"]"),
        RATE.to_owned(),
        format!("{smaller}\nburst = 10"),
        "requests = 5\nper = \"30s\"".to_owned(),
        "requests = 5\nper = \"29999ms\"".to_owned(),
    ] {
        let found = with(&client);
        assert_eq!(found.len(), 1, "{client}");
        assert!(!found[0].0 && found[0].2.contains("anonymous"), "{found:?}");
    }
}

#[test]
fn rule_30_compares_effective_budgets_per_replica() {
    let with = |client: &str, total: &str, replicas: u32| {
        let limits = limit("all", "total", total) + &limit("one", "client_ip", client);
        rule_30(&limited(&limits, "\"one\", \"all\"", "").replace(
            "backend = \"memory\"",
            &format!("backend = \"memory\"\nreplicas_hint = {replicas}"),
        ))
    };
    assert_eq!(with("concurrent = 2", "concurrent = 3", 1), []);
    assert_eq!(with("concurrent = 3", "concurrent = 3", 1).len(), 1);
    let client = "requests = 5\nper = \"60s\"";
    assert_eq!(with(client, RATE, 1), []);
    assert_eq!(with(client, RATE, 2).len(), 1);
    assert_eq!(with("requests = 4\nper = \"60s\"", RATE, 2), []);
}

#[test]
fn explain_lists_the_limits_of_a_route() {
    let limits = format!(
        "{}{}{}",
        limit(
            "ip",
            "client_ip",
            "requests = 300\nper = \"60s\"\nburst = 100\nmethods = [\"POST\"]"
        ),
        limit("mine", "user", "concurrent = 3"),
        limit(
            "all",
            "total",
            "requests = 5\nper = \"1s\"\naction = \"observe\""
        )
    );
    let text = limited(&limits, "", "\"ip\", \"mine\", \"all\"");
    let core = Core::new(ValidatedConfig::assume_valid(config::parse(&text).unwrap()));
    let out = crate::explain::explain(&core, "GET", "https://app.example.com/").to_string();
    for line in [
        "limit:     ip: 300 requests per 60s, burst 100, per client address (POST)\n",
        "limit:     mine: 3 concurrent requests per user\n",
        "limit:     all: 5 requests per 1s, burst 5, for all callers together, observed only\n",
    ] {
        assert!(out.contains(line), "{line}{out}");
    }
}

/// Every key of every table has its row in configuration.md, in the table's own section.
/// The keys come from serde's own list, in its error about an unknown one.
#[test]
fn every_configuration_key_is_documented() {
    use crate::config as c;
    fn keys<T: serde::de::DeserializeOwned>() -> Vec<String> {
        let e = toml::from_str::<T>("not_a_key = 1").err().unwrap();
        let (_, expected) = e.message().split_once("expected ").unwrap();
        let keys: Vec<_> = expected.split('`').skip(1).step_by(2).collect();
        assert!(!keys.is_empty(), "{e}");
        keys.into_iter().map(str::to_owned).collect()
    }
    let doc = include_str!("../../../docs/contracts/configuration.md");
    for (heading, keys) in [
        ("### 2.2 `[listeners]`", keys::<c::Listeners>()),
        ("### 2.3 `[trusted_proxies]`", keys::<c::TrustedProxies>()),
        ("### 2.4 `[auth]`", keys::<c::Auth>()),
        ("### 2.5 `[session_store]`", keys::<c::SessionStore>()),
        ("### 2.6 `[secrets]`", keys::<c::Secrets>()),
        ("### 2.7 `[[providers]]`", keys::<c::Provider>()),
        ("### 2.8 `[[keys]]`", keys::<c::SigningKey>()),
        ("### 2.9 `[[applications]]`", keys::<c::Application>()),
        (
            "#### 2.9.1 `[[applications.claims]]`",
            keys::<c::ClaimMapping>(),
        ),
        ("#### 2.9.2 `[applications.lookup]`", keys::<c::Lookup>()),
        ("### 2.10 `[[upstreams]]`", keys::<c::Upstream>()),
        ("### 2.11 `[[routes]]`", keys::<c::Route>()),
        ("#### 2.11.1 `[routes.policy]`", keys::<c::Policy>()),
        ("### 2.12 `[limits]`", keys::<c::Limits>()),
        ("### 2.13 `[telemetry]`", keys::<c::Telemetry>()),
        (
            "#### `[telemetry.error_reporting]`",
            keys::<c::ErrorReporting>(),
        ),
        ("### 2.14 `[pages]`", keys::<c::Pages>()),
        ("### 2.15 `[development]`", keys::<c::Development>()),
        ("### 2.17 `[proxy]`", keys::<c::Proxy>()),
        ("### 2.18 `[[request_limits]]`", keys::<c::RequestLimit>()),
    ] {
        let (_, section) = doc.split_once(&format!("\n{heading}")).unwrap();
        let section = section.split("\n##").next().unwrap();
        for key in keys {
            let documented = section
                .lines()
                .filter_map(|l| l.strip_prefix("| ")?.split(" | ").next())
                .any(|cell| cell.contains(&format!("`{key}`")));
            // A sub-table has a heading instead of a row.
            let table = heading.trim_start_matches(['#', ' ', '.', '`', '[']);
            let table = table.split(']').next().unwrap();
            let table = table.rsplit('[').next().unwrap();
            let sub = doc.contains(&format!("`[{table}.{key}]`"));
            assert!(documented || sub, "{heading}: `{key}` is not documented");
        }
    }
    for table in keys::<c::Config>().iter().filter(|k| *k != "version") {
        assert!(
            doc.contains(&format!("`[{table}]`\n")) || doc.contains(&format!("`[[{table}]]`\n")),
            "[{table}] is not documented"
        );
    }
}
