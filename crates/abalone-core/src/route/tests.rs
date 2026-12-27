//! Route-stability precomputation (F7): the per-host shortcut never changes a decision.

use proptest::prelude::*;

use super::*;
use crate::canon::{
    canonical_target, is_canonical_path, strict_normal_form, without_format_suffix,
};

/// A table from `(host, path, strict)` triples, ids `r0`, `r1`, … in order.
fn table(routes: &[(&str, &str, bool)]) -> RouteTable {
    let mut t = RouteTable::default();
    for (i, (host, path, strict)) in routes.iter().enumerate() {
        t.routes.push(RouteEntry {
            id: format!("r{i}").parse().unwrap(),
            path: path.parse().unwrap(),
            mode: Mode::Public,
            strict_upstream: *strict,
            allow_semicolon: false,
        });
        t.by_host
            .entry((*host).to_owned())
            .or_default()
            .routes
            .push(RouteIndex(i));
    }
    t.mark_normalisation_sensitive_hosts();
    t
}

fn sensitive(routes: &[(&str, bool)]) -> bool {
    let routes: Vec<_> = routes.iter().map(|(p, s)| ("h", *p, *s)).collect();
    table(&routes).by_host["h"].normalisation_sensitive
}

fn decoding(routes: &[(&str, bool)]) -> bool {
    let routes: Vec<_> = routes.iter().map(|(p, s)| ("h", *p, *s)).collect();
    table(&routes).by_host["h"].decoding_sensitive
}

#[test]
fn hosts_where_normalisation_cannot_change_the_route() {
    // One route, disjoint prefixes, exact routes outside every prefix: no second lookup.
    assert!(!sensitive(&[("/", false)]));
    assert!(!sensitive(&[("/a", false), ("/b", false)]));
    assert!(!sensitive(&[("=/a", false), ("=/b", false), ("/c", false)]));
    assert!(!sensitive(&[
        ("/api", false),
        ("/static", false),
        ("=/health", false)
    ]));
    // Both routes of every pair on strict upstreams: only the strict normal form is
    // compared, and it cannot change the route where no prefix covers another route.
    assert!(!sensitive(&[("/", true), ("/A", true), ("=/X", true)]));
    assert!(!decoding(&[("/A", true), ("/B", true), ("=/X", true)]));
    assert!(!decoding(&[("/A", true), ("/b", false), ("=/@x", true)]));
    assert!(!decoding(&[("/", false)]));
}

#[test]
fn hosts_where_decoding_can_change_the_route() {
    // A prefix that covers another route, whatever the upstreams.
    assert!(decoding(&[("/", true), ("/@staff", true)]));
    assert!(decoding(&[("/a", true), ("=/a/b", true)]));
    assert!(decoding(&[("/", false), ("/static", false)]));
    // A route path with an escape the strict normal form decodes.
    assert!(decoding(&[("/%40a", true), ("/b", true)]));
}

/// A strict upstream decodes `%40` too: on a host whose routes are `/` and `/@staff`,
/// both strict, `/%40staff` selects `/` and reaches the `/@staff` handler upstream.
#[test]
fn strict_pairs_compare_the_strict_normal_form() {
    let t = table(&[
        ("h", "/", true),
        ("h", "/@Staff", true),
        ("h", "=/A:b", true),
    ]);
    let check = |raw: &str| {
        let p = canonical_target(raw.as_bytes(), u64::MAX)
            .unwrap()
            .matching_path;
        let selected = t.select("h", &p).unwrap();
        let normal = upstream_normal_form(&p);
        let shortcut = t.unstable("h", selected, &p, &normal);
        assert_eq!(
            shortcut,
            t.normal_form_selects_another("h", selected, &p, &normal),
            "{raw}"
        );
        shortcut
    };
    assert!(check("/%40Staff"));
    assert!(check("/%40Staff/x/"));
    assert!(check("/A%3Ab"));
    // Case, trailing slashes and Unicode folding stay significant between strict routes.
    assert!(!check("/@staff"));
    assert!(!check("/%40staff"));
    assert!(!check("/@Staff/"));
    assert!(!check("/a:b"));
    assert!(!check("/A:b/"));
    assert!(!check("/%C5%BFtaff"));
    // Requests already in strict normal form are routed as written.
    assert!(!check("/@Staff"));
    assert!(!check("/A:b"));
    assert!(t.by_host["h"].decoding_sensitive);
    assert!(!t.by_host["h"].normalisation_sensitive);
    // Next to a lax `/`, the strict normal form alone refuses `/%40Staff`: its
    // upstream-normal form `/@staff` selects `/` again.
    let t = table(&[("h", "/", false), ("h", "/@Staff", true)]);
    let p = "/%40Staff";
    let normal = upstream_normal_form(p);
    assert_eq!(t.select("h", &normal), Some(RouteIndex(0)));
    assert!(t.unstable("h", RouteIndex(0), p, &normal));
}

#[test]
fn hosts_where_normalisation_can_change_the_route() {
    // A prefix that covers another route (the root covers everything).
    assert!(sensitive(&[("/", false), ("/static", false)]));
    assert!(sensitive(&[("/a", false), ("/a/b", false)]));
    assert!(sensitive(&[("/a", false), ("=/a", false)]));
    assert!(sensitive(&[("/a", false), ("=/a/b", true)]));
    // A route path that is not its own normal form (possible on a strict upstream).
    assert!(sensitive(&[("/A", true), ("/b", false)]));
    assert!(sensitive(&[("/caf%C4%B1", true), ("/x", false)]));
}

#[test]
fn unstable_matches_routing_vectors() {
    // routing.md §8 host: vectors 6, 20, 61, 62 are unstable, 17 and 63 are not.
    let t = table(&[
        ("app", "/", false),
        ("app", "/static", false),
        ("app", "=/health", false),
        ("app", "/api", false),
        ("app", "/api/v2/webhook", false),
        ("app", "=/admin", false),
        ("other", "/a", false),
        ("other", "/b", false),
    ]);
    let check = |host: &str, raw: &str| {
        let p = canonical_target(raw.as_bytes(), u64::MAX)
            .unwrap()
            .matching_path;
        let selected = t.select(host, &p).unwrap();
        let normal = upstream_normal_form(&p);
        let unstable = t.unstable(host, selected, &p, &normal);
        assert_eq!(
            unstable,
            t.normal_form_selects_another(host, selected, &p, &normal)
        );
        unstable
    };
    assert!(check("app", "/health/"));
    assert!(check("app", "/API/x"));
    assert!(check("app", "/ADMIN"));
    assert!(check("app", "/admin/"));
    assert!(!check("app", "/api/x/"));
    assert!(!check("app", "/admin"));
    // On a host whose prefixes are disjoint, case and trailing slashes change nothing.
    assert!(!check("other", "/a/B/"));
    assert!(!t.by_host["other"].normalisation_sensitive);
}

/// Rails and Spring MVC before 5.3 route `/admin.json` to the `/admin` handler: on lax
/// upstreams the normal form without its format suffix is compared too, where the selected
/// route still matches it.
#[test]
fn format_suffixes_on_lax_upstreams() {
    let t = table(&[
        ("h", "/", false),
        ("h", "/static", false),
        ("h", "=/admin", false),
        ("h", "=/robots.txt", false),
        ("h", "/app.v2", false),
        ("s", "/", true),
        ("s", "/admin", true),
    ]);
    let check = |host: &str, raw: &str| {
        let p = canonical_target(raw.as_bytes(), u64::MAX)
            .unwrap()
            .matching_path;
        let selected = t.select(host, &p).unwrap();
        let normal = upstream_normal_form(&p);
        let unstable = t.unstable(host, selected, &p, &normal);
        assert_eq!(
            unstable,
            t.normal_form_selects_another(host, selected, &p, &normal),
            "{raw}"
        );
        unstable
    };
    assert!(check("h", "/admin.json"));
    assert!(check("h", "/admin.JSON/"));
    assert!(check("h", "/static.css"));
    // The stripped form selects the same route again.
    assert!(!check("h", "/static/app.js"));
    assert!(!check("h", "/favicon.ico"));
    assert!(!check("h", "/static/admin.json"));
    // The suffix is part of the selected route's own path.
    assert!(!check("h", "/robots.txt"));
    assert!(!check("h", "/app.v2"));
    assert!(!check("h", "/app.v2/x"));
    // Both routes on strict upstreams: not compared.
    assert!(!check("s", "/admin.json"));
}

// ---------------------------------------------------------------- property test (F7)

/// Path segments: lowercase and uppercase letters, the letters that non-ASCII code points
/// fold to (`i`, `s`, `k`), every sub-delimiter raw and escaped, and escapes that stay
/// encoded or fold (`é`, `ı`, `İ`, `ſ`, the Kelvin sign).
fn segment() -> impl Strategy<Value = &'static str> {
    prop::sample::select(vec![
        "a",
        "b",
        "A",
        "B",
        "api",
        "Api",
        "x1",
        "k",
        "key",
        "ski",
        "Kit",
        "is",
        "s",
        "@a",
        "%40a",
        "!",
        "%21",
        "$",
        "%24",
        "&x",
        "%26x",
        "'",
        "%27",
        "(",
        "%28",
        ")",
        "%29",
        "*",
        "%2A",
        "+",
        "%2B",
        ",",
        "%2C",
        "=",
        "%3D",
        ":",
        "%3A",
        "%C3%A9",
        "%C4%B1",
        "%C4%B0",
        "%C5%BF",
        "%E2%84%AA",
        "caf%C3%A9",
        "Caf%C3%A9",
        "a.json",
        "b.JS",
        "x1.v2",
        ".env",
    ])
}

fn path(min_segments: usize, max_segments: usize) -> impl Strategy<Value = String> {
    prop::collection::vec(segment(), min_segments..=max_segments)
        .prop_map(|s| format!("/{}", s.join("/")))
}

/// A route: second host, path, exact, strict.
type RouteSpec = (bool, String, bool, bool);

/// A second route that competes with a generated one.
#[derive(Clone, Copy, Debug)]
enum Companion {
    None,
    /// A prefix route on a segment prefix of its path, which covers it.
    Parent(usize),
    /// The same path, exact if it is a prefix route and the reverse.
    OtherKind,
}

fn companion() -> impl Strategy<Value = Companion> {
    prop_oneof![
        Just(Companion::None),
        any::<usize>().prop_map(Companion::Parent),
        Just(Companion::OtherKind),
    ]
}

/// Routes with companions, each strict or lax at random. Paths on lax upstreams are put
/// in normal form and paths on strict upstreams in strict normal form, as validation rule
/// 24 requires.
fn routes() -> impl Strategy<Value = Vec<RouteSpec>> {
    prop::collection::vec(
        (
            any::<bool>(),
            path(0, 3),
            any::<bool>(),
            any::<bool>(),
            companion(),
            any::<bool>(),
        ),
        1..5,
    )
    .prop_map(|generated| {
        let mut out = Vec::new();
        for (second, path, exact, strict, companion, companion_strict) in generated {
            match companion {
                Companion::None => {}
                Companion::Parent(pick) => {
                    let segments: Vec<&str> = path.split('/').skip(1).collect();
                    let keep = pick.checked_rem(segments.len()).unwrap_or(0);
                    let parent = format!("/{}", segments[..keep].join("/"));
                    out.push((second, parent, false, companion_strict));
                }
                Companion::OtherKind => out.push((second, path.clone(), !exact, companion_strict)),
            }
            out.push((second, path, exact, strict));
        }
        for (_, path, _, strict) in &mut out {
            *path = if *strict {
                strict_normal_form(path)
            } else {
                upstream_normal_form(path)
            };
        }
        out
    })
}

/// A change that a lax upstream's normalisation undoes (routing.md §3.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Op {
    /// A lowercase letter in uppercase (step 3).
    Upper,
    /// A lowercase letter as the escape of its uppercase form, `%41`, which
    /// canonicalisation decodes (§1.3) before step 3 applies.
    EscapedUpper,
    /// A raw sub-delimiter escaped, `@` as `%40` (step 1).
    EscapeSubDelim,
    /// `i` as `ı` (U+0131), escaped (step 2).
    DotlessI,
    /// `i` as `İ` (U+0130), escaped (step 2).
    DottedI,
    /// `s` as `ſ` (U+017F), escaped (step 2).
    LongS,
    /// `k` as the Kelvin sign (U+212A), escaped (step 2).
    Kelvin,
    /// A trailing slash (step 4).
    TrailingSlash,
    /// A format suffix `.json` on the last segment, which some lax upstreams strip.
    FormatSuffix,
}

const OPS: [Op; 9] = [
    Op::Upper,
    Op::EscapedUpper,
    Op::EscapeSubDelim,
    Op::DotlessI,
    Op::DottedI,
    Op::LongS,
    Op::Kelvin,
    Op::TrailingSlash,
    Op::FormatSuffix,
];

const HEX: &[u8; 16] = b"0123456789ABCDEF";

fn escape(b: u8) -> String {
    format!(
        "%{}{}",
        char::from(HEX[usize::from(b >> 4)]),
        char::from(HEX[usize::from(b & 15)])
    )
}

/// `op` applied to `path` at the `pick`-th position where it applies, or `None` if it
/// applies nowhere. Escapes are never touched: in a canonical path their hex digits are
/// uppercase and no sub-delimiter is inside one.
fn apply(op: Op, path: &str, pick: usize) -> Option<String> {
    if op == Op::TrailingSlash {
        return (path != "/" && !path.ends_with('/')).then(|| format!("{path}/"));
    }
    if op == Op::FormatSuffix {
        return (path != "/" && !path.ends_with('/')).then(|| format!("{path}.json"));
    }
    let eligible = |b: u8| match op {
        Op::Upper | Op::EscapedUpper => b.is_ascii_lowercase(),
        Op::EscapeSubDelim => b"!$&'()*+,=:@".contains(&b),
        Op::DotlessI | Op::DottedI => b == b'i',
        Op::LongS => b == b's',
        Op::Kelvin => b == b'k',
        Op::TrailingSlash | Op::FormatSuffix => false,
    };
    let positions: Vec<usize> = path
        .bytes()
        .enumerate()
        .filter(|(_, b)| eligible(*b))
        .map(|(i, _)| i)
        .collect();
    let at = *positions.get(pick.checked_rem(positions.len()).unwrap_or(0))?;
    let b = path.as_bytes()[at];
    let with = match op {
        Op::Upper => char::from(b.to_ascii_uppercase()).to_string(),
        Op::EscapedUpper => escape(b.to_ascii_uppercase()),
        Op::EscapeSubDelim => escape(b),
        Op::DotlessI => "%C4%B1".to_owned(),
        Op::DottedI => "%C4%B0".to_owned(),
        Op::LongS => "%C5%BF".to_owned(),
        Op::Kelvin => "%E2%84%AA".to_owned(),
        Op::TrailingSlash | Op::FormatSuffix => return None,
    };
    Some(format!(
        "{}{with}{}",
        &path[..at],
        &path[at.wrapping_add(1)..]
    ))
}

/// A request: derived from a generated route, or a random path on either host.
#[derive(Clone, Debug)]
enum RequestSpec {
    /// The `route`-th route's path, extended by `extra` segments (to fall under a prefix),
    /// with `ops` applied (operation, position pick).
    Derived {
        route: usize,
        extra: Vec<&'static str>,
        ops: Vec<(Op, usize)>,
    },
    Random {
        second_host: bool,
        path: String,
        slash: bool,
    },
}

fn request() -> impl Strategy<Value = RequestSpec> {
    let derived = (
        any::<usize>(),
        prop::collection::vec(segment(), 0..=1),
        prop::collection::vec((prop::sample::select(OPS.to_vec()), any::<usize>()), 0..=2),
    )
        .prop_map(|(route, extra, ops)| RequestSpec::Derived { route, extra, ops });
    let random =
        (any::<bool>(), path(0, 4), any::<bool>()).prop_map(|(second_host, path, slash)| {
            RequestSpec::Random {
                second_host,
                path,
                slash,
            }
        });
    prop_oneof![3 => derived, 1 => random]
}

/// What the generated cases exercised.
#[derive(Debug, Default)]
struct Coverage {
    cases: usize,
    /// Requests that selected a route.
    decisions: usize,
    /// … whose path is not in normal form, so the shortcut's first test passes.
    not_normal: usize,
    /// … on a host where no pair of routes can be told apart: the second lookup skipped.
    host_skipped: usize,
    /// Decisions that the rule refuses (the normal form selects another route).
    unstable: usize,
    /// The normal form selects another route, but both are on strict upstreams.
    strict_exempt: usize,
    /// Refused because the strict normal form selects another route, both strict.
    strict_decoded: usize,
    /// The normal form without its format suffix selects another route, but the suffix
    /// is part of the selected route's own path, so the request is not refused for it.
    own_suffix: usize,
    /// Refused decisions on requests derived with each operation.
    unstable_by_op: BTreeMap<Op, usize>,
}

/// The optimised check (`unstable`, which skips the second lookups on paths already in
/// normal form and on hosts where no pair of routes can differ) decides exactly as the rule
/// of routing.md §3.1 applied with the second lookups every time, the strict normal form
/// included. Requests are mostly
/// derived from the generated routes so that exact and prefix routes, strict and lax
/// upstreams, trailing slashes and each normalisation step compete for the route; the
/// test fails if the cases did not exercise them (Codex review CX-P7-01).
#[test]
fn shortcut_is_equivalent_to_the_full_rule() {
    const CASES: u32 = 4096;
    let config = ProptestConfig {
        cases: CASES,
        failure_persistence: None,
        ..ProptestConfig::default()
    };
    let coverage = std::cell::RefCell::new(Coverage::default());
    let strategy = (routes(), prop::collection::vec(request(), 1..24));
    let mut runner = proptest::test_runner::TestRunner::new(config);
    let result = runner.run(&strategy, |(routes, requests)| {
        let mut cov = coverage.borrow_mut();
        cov.cases += 1;
        let mut seen = std::collections::BTreeSet::new();
        let mut spec = Vec::new();
        for (second, path, exact, strict) in &routes {
            let host = if *second { "g" } else { "h" };
            // Validation: canonical paths only, unique per host and specificity.
            if !is_canonical_path(path) || !seen.insert((host, path.clone(), *exact)) {
                continue;
            }
            spec.push((host, path.clone(), *exact, *strict));
        }
        let texts: Vec<_> = spec
            .iter()
            .map(|(h, p, exact, s)| {
                let text = if *exact { format!("={p}") } else { p.clone() };
                (*h, text, *s)
            })
            .collect();
        let texts: Vec<_> = texts.iter().map(|(h, p, s)| (*h, p.as_str(), *s)).collect();
        let t = table(&texts);
        for request in &requests {
            let (host, raw, applied) = match request {
                RequestSpec::Derived { route, extra, ops } => {
                    let Some((host, path, _, _)) =
                        spec.get(route.checked_rem(spec.len()).unwrap_or(0))
                    else {
                        continue;
                    };
                    let mut raw = path.clone();
                    for seg in extra {
                        raw = if raw == "/" {
                            format!("/{seg}")
                        } else {
                            format!("{raw}/{seg}")
                        };
                    }
                    let mut applied = Vec::new();
                    for (op, pick) in ops {
                        if let Some(changed) = apply(*op, &raw, *pick) {
                            raw = changed;
                            applied.push(*op);
                        }
                    }
                    (*host, raw, applied)
                }
                RequestSpec::Random {
                    second_host,
                    path,
                    slash,
                } => {
                    let host = if *second_host { "g" } else { "h" };
                    let raw = if *slash && path != "/" {
                        format!("{path}/")
                    } else {
                        path.clone()
                    };
                    (host, raw, Vec::new())
                }
            };
            let Ok(target) = canonical_target(raw.as_bytes(), u64::MAX) else {
                continue;
            };
            let p = target.matching_path.as_str();
            let Some(selected) = t.select(host, p) else {
                continue;
            };
            let normal = upstream_normal_form(p);
            let shortcut = t.unstable(host, selected, p, &normal);
            let full = t.normal_form_selects_another(host, selected, p, &normal);
            prop_assert_eq!(
                shortcut,
                full,
                "host {} path {} routes {:?}",
                host,
                p,
                texts
            );
            cov.decisions += 1;
            if normal != p {
                cov.not_normal += 1;
                if !t.by_host[host].normalisation_sensitive {
                    cov.host_skipped += 1;
                }
            }
            let both_strict = |other: RouteIndex| {
                t.get(selected).unwrap().strict_upstream && t.get(other).unwrap().strict_upstream
            };
            if full {
                cov.unstable += 1;
                for op in &applied {
                    *cov.unstable_by_op.entry(*op).or_default() += 1;
                }
                if t.select(host, &strict_normal_form(p))
                    .is_some_and(|other| other != selected && both_strict(other))
                {
                    cov.strict_decoded += 1;
                }
            } else if t
                .select(host, &normal)
                .is_some_and(|other| other != selected)
            {
                cov.strict_exempt += 1;
            }
            if let Some(stripped) = without_format_suffix(&normal)
                && !super::route_matches(&t.get(selected).unwrap().path, stripped)
                && t.select(host, stripped)
                    .is_some_and(|other| other != selected)
            {
                cov.own_suffix += 1;
            }
        }
        Ok(())
    });
    if let Err(e) = result {
        panic!("{e}");
    }
    let cov = coverage.into_inner();
    println!("{cov:?}");
    let cases = usize::try_from(CASES).unwrap();
    assert_eq!(cov.cases, cases);
    assert!(cov.decisions >= 4 * cases, "{cov:?}");
    assert!(cov.not_normal >= cases, "{cov:?}");
    assert!(cov.host_skipped >= cases / 8, "{cov:?}");
    assert!(cov.unstable >= cases / 4, "{cov:?}");
    assert!(cov.strict_exempt >= cases / 32, "{cov:?}");
    assert!(cov.strict_decoded >= cases / 128, "{cov:?}");
    assert!(cov.own_suffix >= cases / 64, "{cov:?}");
    for op in OPS {
        let n = cov.unstable_by_op.get(&op).copied().unwrap_or(0);
        assert!(n >= cases / 256, "{op:?}: {cov:?}");
    }
}
