//! Runtime settings derived once from the validated configuration.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use abalone_core::config::{CacheControlMode, Config, Mode};
use abalone_core::units::Id;

use crate::client_ip::TrustPolicy;
use crate::hygiene::NameRule;
use crate::{ProxyError, SessionLimitKey};

/// `[limits]`, as the transport uses them.
#[derive(Clone, Debug)]
pub(crate) struct Limits {
    pub max_header_bytes: usize,
    pub max_headers: usize,
    pub max_uri_bytes: u64,
    pub header_read_timeout: Duration,
    pub idle_timeout: Duration,
    pub max_connections: usize,
    pub max_h2_streams: u32,
    pub shutdown_grace: Duration,
}

/// hyper panics below this read buffer size (spike finding 7).
pub(crate) const HYPER_MIN_BUF: usize = 8192;

impl Limits {
    pub fn from_config(c: &Config) -> Self {
        let l = &c.limits;
        Self {
            max_header_bytes: usize::try_from(l.max_header_bytes.get())
                .unwrap_or(usize::MAX)
                .max(HYPER_MIN_BUF),
            max_headers: usize::try_from(l.max_headers).unwrap_or(usize::MAX),
            max_uri_bytes: l.max_uri_bytes.get(),
            header_read_timeout: l.header_read_timeout.get(),
            idle_timeout: l.idle_timeout.get(),
            max_connections: usize::try_from(l.max_connections)
                .unwrap_or(usize::MAX)
                .max(1),
            max_h2_streams: l.max_h2_streams.max(1),
            shutdown_grace: l.shutdown_grace.get(),
        }
    }
}

/// One route's transport settings (configuration.md §2.11).
#[derive(Debug)]
pub(crate) struct RouteRt {
    pub id: Id,
    pub upstream: usize,
    pub mode: Mode,
    pub preserve_host: bool,
    pub forward_authorization: bool,
    pub allow_upgrade: bool,
    pub max_body: u64,
    pub body_read_timeout: Duration,
    pub request_timeout: Duration,
    pub stream_max_duration: Duration,
    pub streaming: bool,
    pub strip: Vec<NameRule>,
    pub cache_upstream: bool,
    pub response_headers: http::HeaderMap,
    pub recheck_interval: Duration,
    pub upgrades: Arc<UpgradeCounter>,
    /// The upstream's `allow_underscore_headers`.
    pub allow_underscore_headers: bool,
    pub trailers: bool,
    pub allow_clear_site_data: bool,
}

impl RouteRt {
    pub fn from_config(c: &Config, upstream_ids: &[Id]) -> Vec<Option<Self>> {
        c.routes
            .iter()
            .map(|r| {
                let upstream = upstream_ids.iter().position(|u| *u == r.upstream)?;
                let allow_underscore_headers = c
                    .upstreams
                    .get(upstream)
                    .is_some_and(|u| u.allow_underscore_headers);
                Some(Self {
                    id: r.id.clone(),
                    upstream,
                    mode: r.mode,
                    preserve_host: r.preserve_host,
                    forward_authorization: r.forward_authorization,
                    allow_upgrade: r.allow_upgrade,
                    max_body: r.max_body.get(),
                    body_read_timeout: r.body_read_timeout.get(),
                    request_timeout: r.request_timeout.get(),
                    stream_max_duration: r.stream_max_duration.get(),
                    streaming: r.streaming,
                    strip: r
                        .strip_request_headers
                        .iter()
                        .map(|s| NameRule::parse(s))
                        .collect(),
                    cache_upstream: r.cache_control == CacheControlMode::Upstream,
                    response_headers: r.response_headers.clone(),
                    recheck_interval: r
                        .recheck_interval
                        .unwrap_or(c.auth.long_lived_recheck_interval)
                        .get(),
                    upgrades: Arc::new(UpgradeCounter::new(r.max_concurrent_upgrades)),
                    allow_underscore_headers,
                    trailers: r.trailers,
                    allow_clear_site_data: r.allow_clear_site_data,
                })
            })
            .collect()
    }
}

/// `max_concurrent_upgrades`: per route (503 over) and per session, a tenth of it with a
/// minimum of 4 (429 over).
#[derive(Debug)]
pub(crate) struct UpgradeCounter {
    max: u32,
    per_session: u32,
    state: Mutex<CounterState>,
}

#[derive(Debug, Default)]
struct CounterState {
    total: u32,
    sessions: HashMap<SessionLimitKey, u32>,
}

impl UpgradeCounter {
    fn new(max: u32) -> Self {
        Self {
            max,
            per_session: (max / 10).max(4),
            state: Mutex::new(CounterState::default()),
        }
    }

    /// Takes a slot, released when the returned guard drops.
    pub fn acquire(
        self: &Arc<Self>,
        key: Option<SessionLimitKey>,
    ) -> Result<UpgradeSlot, ProxyError> {
        let mut st = self.state.lock().map_err(|_| ProxyError::Internal)?;
        if st.total >= self.max {
            return Err(ProxyError::UpgradeLimit);
        }
        if let Some(k) = key {
            let n = st.sessions.entry(k).or_insert(0);
            if *n >= self.per_session {
                return Err(ProxyError::SessionUpgradeLimit);
            }
            *n = n.saturating_add(1);
        }
        st.total = st.total.saturating_add(1);
        Ok(UpgradeSlot {
            counter: Arc::clone(self),
            key,
        })
    }
}

/// A held upgrade slot.
#[derive(Debug)]
pub(crate) struct UpgradeSlot {
    counter: Arc<UpgradeCounter>,
    key: Option<SessionLimitKey>,
}

impl Drop for UpgradeSlot {
    fn drop(&mut self) {
        // A poisoned lock means another holder panicked; the count is then lost, which
        // only ever makes the limit stricter.
        if let Ok(mut st) = self.counter.state.lock() {
            st.total = st.total.saturating_sub(1);
            if let Some(k) = self.key
                && let Some(n) = st.sessions.get_mut(&k)
            {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    st.sessions.remove(&k);
                }
            }
        }
    }
}

/// The trust policy of `[trusted_proxies]`.
pub(crate) fn trust_policy(c: &Config) -> TrustPolicy {
    TrustPolicy {
        peer_cidrs: c.trusted_proxies.peer_cidrs.clone(),
        cidrs: c.trusted_proxies.cidrs.clone(),
        skip_cidrs: c.trusted_proxies.skip_cidrs.clone(),
        client_ip_header: c.trusted_proxies.client_ip_header,
        proto_header: c.trusted_proxies.proto_header().to_ascii_lowercase(),
        external_scheme: c.listeners.external_scheme,
    }
}

/// The lowercase host of `auth.origin`, if it parses.
pub(crate) fn auth_origin_host(c: &Config) -> Option<String> {
    let uri: http::Uri = c.auth.origin.parse().ok()?;
    uri.host().map(str::to_ascii_lowercase)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upgrade_counter_limits_route_and_session() {
        let c = Arc::new(UpgradeCounter::new(5));
        let a = Some(SessionLimitKey([1; 32]));
        let b = Some(SessionLimitKey([2; 32]));
        let held: Vec<_> = (0..4).map(|_| c.acquire(a).unwrap()).collect();
        assert_eq!(c.acquire(a).unwrap_err(), ProxyError::SessionUpgradeLimit);
        let fifth = c.acquire(b).unwrap();
        assert_eq!(c.acquire(None).unwrap_err(), ProxyError::UpgradeLimit);
        drop(fifth);
        drop(held);
        assert!(c.acquire(a).is_ok());
        let st = c.state.lock().unwrap();
        assert_eq!(st.total, 0);
        assert!(st.sessions.is_empty());
    }
}
