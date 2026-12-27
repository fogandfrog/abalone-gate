//! The route table and route selection (routing.md §3), with the route-stability check
//! (§3.1).

use std::collections::BTreeMap;

use crate::canon::{strict_normal_form, upstream_normal_form, without_format_suffix};
use crate::config::{Mode, RoutePath};
use crate::units::Id;
use crate::validate::ValidatedConfig;

/// Index of a route in [`RouteTable::routes`] (same order as the configuration).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RouteIndex(pub usize);

/// One entry of the table.
#[derive(Clone, Debug)]
pub struct RouteEntry {
    pub id: Id,
    pub path: RoutePath,
    pub mode: Mode,
    /// Whether every upstream of this route declares `path_semantics = "strict"`.
    pub strict_upstream: bool,
    pub allow_semicolon: bool,
}

/// The routes of one host.
#[derive(Clone, Debug, Default)]
struct HostRoutes {
    routes: Vec<RouteIndex>,
    /// Whether a path and its upstream-normal form can select two different routes of
    /// this host that are not both on strict upstreams (routing.md §3.1). Computed once
    /// from the table; when `false`, the upstream-normal form needs no second lookup (F7).
    normalisation_sensitive: bool,
    /// Whether a path and its strict normal form can select two different routes of this
    /// host, whatever their upstreams. When `false`, the strict normal form needs no
    /// second lookup (F7).
    decoding_sensitive: bool,
}

/// Routes grouped by canonical host. Built only from a validated configuration.
#[derive(Clone, Debug, Default)]
pub struct RouteTable {
    routes: Vec<RouteEntry>,
    by_host: BTreeMap<String, HostRoutes>,
    /// Hosts that carry at least one `browser` route (app origins, endpoints.md).
    app_origins: BTreeMap<String, Id>,
}

impl RouteTable {
    /// Builds the table.
    #[must_use]
    pub fn build(validated: &ValidatedConfig) -> Self {
        let c = validated.config();
        let mut table = Self::default();
        for (i, r) in c.routes.iter().enumerate() {
            let strict = c
                .upstreams
                .iter()
                .find(|u| u.id == r.upstream)
                .is_some_and(|u| u.path_semantics == crate::config::PathSemantics::Strict);
            table.routes.push(RouteEntry {
                id: r.id.clone(),
                path: r.path.clone(),
                mode: r.mode,
                strict_upstream: strict,
                allow_semicolon: r.allow_semicolon,
            });
            table
                .by_host
                .entry(r.host.clone())
                .or_default()
                .routes
                .push(RouteIndex(i));
            if r.mode == Mode::Browser
                && let Some(p) = crate::validate::route_provider(c, r)
            {
                table.app_origins.insert(r.host.clone(), p.id.clone());
            }
        }
        table.mark_normalisation_sensitive_hosts();
        table
    }

    /// Computes [`HostRoutes::normalisation_sensitive`] for every host.
    fn mark_normalisation_sensitive_hosts(&mut self) {
        let routes = &self.routes;
        for host in self.by_host.values_mut() {
            let entries: Vec<&RouteEntry> =
                host.routes.iter().filter_map(|i| routes.get(i.0)).collect();
            host.normalisation_sensitive = normalisation_sensitive(&entries);
            host.decoding_sensitive = decoding_sensitive(&entries);
        }
    }

    /// The entry at `index`.
    #[must_use]
    pub fn get(&self, index: RouteIndex) -> Option<&RouteEntry> {
        self.routes.get(index.0)
    }

    /// All entries, in configuration order.
    #[must_use]
    pub fn routes(&self) -> &[RouteEntry] {
        &self.routes
    }

    /// The provider of an app origin, or `None` if `host` has no `browser` route.
    #[must_use]
    pub fn app_origin_provider(&self, host: &str) -> Option<&Id> {
        self.app_origins.get(host)
    }

    /// Number of routes on `host`.
    #[must_use]
    pub fn host_route_count(&self, host: &str) -> usize {
        self.by_host.get(host).map_or(0, |h| h.routes.len())
    }

    /// Whether `host` has any route.
    #[must_use]
    pub fn has_host(&self, host: &str) -> bool {
        self.by_host.contains_key(host)
    }

    /// Selects the route for a canonical host and a **matching-form** path (routing.md §3:
    /// exact beats prefix, then the prefix with most segments). Route stability (§3.1) is
    /// [`Self::unstable`]; see [`crate::policy::Core::select_route`].
    #[must_use]
    pub fn select(&self, host: &str, matching_path: &str) -> Option<RouteIndex> {
        let candidates = &self.by_host.get(host)?.routes;
        let mut best: Option<(RouteIndex, usize)> = None;
        for &idx in candidates {
            let Some(entry) = self.routes.get(idx.0) else {
                continue;
            };
            let score = match &entry.path {
                RoutePath::Exact(e) if e == matching_path => usize::MAX,
                RoutePath::Exact(_) => continue,
                RoutePath::Prefix(p) if prefix_matches(p, matching_path) => segment_count(p),
                RoutePath::Prefix(_) => continue,
            };
            if best.is_none_or(|(_, s)| score > s) {
                best = Some((idx, score));
            }
        }
        best.map(|(i, _)| i)
    }

    /// Route stability (routing.md §3.1) for a request whose matching path selected
    /// `selected` on `host`: `true` if the path's strict normal form selects another
    /// route; or if `normal`, the path's upstream-normal form, or `normal` without its
    /// format suffix where the selected route still matches that, selects another route
    /// and the two are not both on strict upstreams.
    ///
    /// Equal to the rule applied with both second lookups every time (pinned by a property
    /// test against `normal_form_selects_another`), but without those lookups when the
    /// path is already in the form compared or when no two routes of the host can be told
    /// apart by that form (F7).
    #[must_use]
    pub fn unstable(
        &self,
        host: &str,
        selected: RouteIndex,
        matching_path: &str,
        normal: &str,
    ) -> bool {
        let Some(h) = self.by_host.get(host) else {
            return false;
        };
        // A path in upstream-normal form has no escape that step 1 decodes, so it is in
        // strict normal form too; only its format suffix can still change the route.
        let changed = normal != matching_path;
        (h.normalisation_sensitive
            && ((changed && self.lax_form_selects_another(host, selected, normal))
                || self.suffix_form_selects_another(host, selected, normal)))
            || (changed
                && h.decoding_sensitive
                && self.decoded_form_selects_another(host, selected, matching_path))
    }

    /// The route-stability rule as routing.md §3.1 states it, with both second lookups
    /// always done. [`Self::unstable`] must decide exactly as this does.
    #[cfg(test)]
    fn normal_form_selects_another(
        &self,
        host: &str,
        selected: RouteIndex,
        matching_path: &str,
        normal: &str,
    ) -> bool {
        self.lax_form_selects_another(host, selected, normal)
            || self.suffix_form_selects_another(host, selected, normal)
            || self.decoded_form_selects_another(host, selected, matching_path)
    }

    /// Whether `normal` without its format suffix selects a route other than `selected`,
    /// not both on strict upstreams, while `selected` still matches it. A suffix that is
    /// part of the selected route's own path (`=/robots.txt`, or a request equal to a
    /// prefix such as `/app.js`) is the operator's, and never refuses the request.
    fn suffix_form_selects_another(&self, host: &str, selected: RouteIndex, normal: &str) -> bool {
        let Some(stripped) = without_format_suffix(normal) else {
            return false;
        };
        self.get(selected)
            .is_some_and(|e| route_matches(&e.path, stripped))
            && self.lax_form_selects_another(host, selected, stripped)
    }

    /// Whether the strict normal form of `matching_path` selects a route other than
    /// `selected`, whatever their upstreams.
    fn decoded_form_selects_another(
        &self,
        host: &str,
        selected: RouteIndex,
        matching_path: &str,
    ) -> bool {
        self.select(host, &strict_normal_form(matching_path))
            .is_some_and(|other| other != selected)
    }

    /// Whether `normal` selects a route other than `selected`, not both on strict
    /// upstreams.
    fn lax_form_selects_another(&self, host: &str, selected: RouteIndex, normal: &str) -> bool {
        let Some(other) = self.select(host, normal) else {
            return false;
        };
        let strict = |i: RouteIndex| self.get(i).is_some_and(|e| e.strict_upstream);
        other != selected && !(strict(selected) && strict(other))
    }
}

/// Whether some request path and its upstream-normal form can select two different routes
/// among `entries` (the routes of one host) that are not both on strict upstreams.
/// Conservative: `false` only when that is impossible.
///
/// Let route A be selected for a path `p`. If A's path is its own upstream-normal form,
/// the normal form of `p` keeps A's path as a segment prefix (or is A's exact path), so A
/// still matches it; another route B can then win only by being more specific there,
/// which means B's path is A's prefix itself or lies under it. So when, for every ordered
/// pair (A, B) not both on strict upstreams, A's path is in normal form and A's prefix
/// does not cover B's path, the normal form always selects A again.
///
/// The same holds for the normal form without its format suffix: it is compared only
/// where A still matches it, so another route B can win there only by being more
/// specific, which again means A's prefix covers B's path.
fn normalisation_sensitive(entries: &[&RouteEntry]) -> bool {
    entries.iter().enumerate().any(|(i, a)| {
        entries.iter().enumerate().any(|(j, b)| {
            i != j
                && !(a.strict_upstream && b.strict_upstream)
                && (!path_in_normal_form(&a.path) || covers(&a.path, &b.path))
        })
    })
}

/// Whether some request path and its strict normal form can select two different routes
/// among `entries`, whatever their upstreams. Conservative, by the argument of
/// [`normalisation_sensitive`] with the strict normal form: when no route path has an
/// escape that form decodes (validation rule 24 forbids one) and no prefix covers another
/// route, the strict normal form always selects the same route again.
fn decoding_sensitive(entries: &[&RouteEntry]) -> bool {
    entries.iter().enumerate().any(|(i, a)| {
        entries.iter().enumerate().any(|(j, b)| {
            i != j && (!path_in_strict_normal_form(&a.path) || covers(&a.path, &b.path))
        })
    })
}

fn path_in_strict_normal_form(path: &RoutePath) -> bool {
    let p = path.path();
    strict_normal_form(p) == p
}

fn path_in_normal_form(path: &RoutePath) -> bool {
    let p = path.path();
    upstream_normal_form(p) == p
}

/// Whether route path `route` matches the matching-form path `path` (routing.md §3).
fn route_matches(route: &RoutePath, path: &str) -> bool {
    match route {
        RoutePath::Exact(e) => e == path,
        RoutePath::Prefix(p) => prefix_matches(p, path),
    }
}

/// Whether every path that `inner` matches is equal to or under prefix `outer`.
fn covers(outer: &RoutePath, inner: &RoutePath) -> bool {
    match outer {
        RoutePath::Exact(_) => false,
        RoutePath::Prefix(p) => prefix_matches(p, inner.path()),
    }
}

fn prefix_matches(prefix: &str, path: &str) -> bool {
    prefix == "/"
        || path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn segment_count(prefix: &str) -> usize {
    if prefix == "/" {
        0
    } else {
        prefix.matches('/').count()
    }
}

#[cfg(test)]
mod tests;
