#![allow(clippy::arithmetic_side_effects)]

use std::net::{Ipv4Addr, Ipv6Addr};

use super::*;

const S: Duration = Duration::from_secs(1);

fn config(limits: &str, routes: &[&str]) -> Config {
    config_with(1, limits, routes)
}

fn config_with(replicas: u32, limits: &str, routes: &[&str]) -> Config {
    let mut text = format!(
        r#"
version = 1
[auth]
origin = "https://auth.example.com"
[session_store]
backend = "memory"
replicas_hint = {replicas}
[secrets]
session_encryption_key_file = "/s/a"
sid_key_file = "/s/b"
log_hash_key_file = "/s/c"
{limits}
"#
    );
    for (i, ids) in routes.iter().enumerate() {
        text.push_str(&format!(
            "[[routes]]\nid = \"r{i}\"\nhost = \"a.example.com\"\npath = \"/{i}\"\nmode = \"public\"\nupstream = \"u\"\nrequest_limits = {ids}\n"
        ));
    }
    crate::config::parse(&text).unwrap_or_else(|e| panic!("{e}\n{text}"))
}

/// The output of a future that never waits.
fn ready<T>(f: impl Future<Output = T>) -> T {
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match std::pin::pin!(f).poll(&mut cx) {
        std::task::Poll::Ready(v) => v,
        std::task::Poll::Pending => panic!("waited"),
    }
}

/// One caller-facing call: the slots taken and the limits reached.
struct Checked {
    result: Result<(), LimitReached>,
    held: Vec<Slot>,
    reached: Vec<(String, LimitAction)>,
}

struct Ask {
    route: usize,
    method: Method,
    now: Instant,
}

impl Ask {
    fn at(now: Instant) -> Self {
        Self {
            route: 0,
            method: Method::GET,
            now,
        }
    }

    fn check(&self, l: &RequestLimits, key: LimitKey, caller: &Caller) -> Checked {
        let mut held = Vec::new();
        let mut reached = Vec::new();
        let result = ready(l.check(
            &[key],
            |_| caller.clone(),
            &LimitedRequest {
                route: RouteIndex(self.route),
                method: &self.method,
                now: self.now,
            },
            &mut held,
            |id, action| reached.push((id.as_str().to_owned(), action)),
        ));
        Checked {
            result,
            held,
            reached,
        }
    }
}

fn ip(s: &str) -> Caller {
    s.parse::<IpAddr>().unwrap().into()
}

fn rate(retry_after: u64) -> Result<(), LimitReached> {
    Err(LimitReached {
        overloaded: false,
        retry_after,
    })
}

const PER_CLIENT: &str = r#"
[[request_limits]]
id = "client"
key = "client_ip"
requests = 60
per = "60s"
burst = 2
"#;

#[test]
fn a_rate_is_counted_per_caller() {
    let l = RequestLimits::from_config(&config(PER_CLIENT, &[r#"["client"]"#]));
    let t = Instant::now();
    let (a, b) = (ip("192.0.2.1"), ip("192.0.2.2"));
    let ask = Ask::at(t);
    for _ in 0..2 {
        assert_eq!(ask.check(&l, LimitKey::ClientIp, &a).result, Ok(()));
    }
    let c = ask.check(&l, LimitKey::ClientIp, &a);
    assert_eq!(c.result, rate(1));
    assert_eq!(c.reached, [("client".to_owned(), LimitAction::Enforce)]);
    assert_eq!(ask.check(&l, LimitKey::ClientIp, &b).result, Ok(()));
    // Another key does not touch it.
    assert_eq!(ask.check(&l, LimitKey::Total, &a).result, Ok(()));
    let later = Ask::at(t + S);
    assert_eq!(later.check(&l, LimitKey::ClientIp, &a).result, Ok(()));
    assert_eq!(later.check(&l, LimitKey::ClientIp, &a).result, rate(1));
    // A clock read before the last one refills nothing and breaks nothing.
    assert_eq!(ask.check(&l, LimitKey::ClientIp, &a).result, rate(1));
}

#[test]
fn ipv6_counts_per_64_and_mapped_ipv4_as_ipv4() {
    assert_eq!(ip("2001:db8:1:2::1"), ip("2001:db8:1:2:ffff::9"));
    assert_ne!(ip("2001:db8:1:2::1"), ip("2001:db8:1:3::1"));
    assert_eq!(ip("::ffff:198.51.100.7"), ip("198.51.100.7"));
}

#[test]
fn burst_defaults_to_requests() {
    let text = PER_CLIENT.replace("burst = 2\n", "");
    let l = RequestLimits::from_config(&config(&text, &[r#"["client"]"#]));
    let ask = Ask::at(Instant::now());
    let a = ip("192.0.2.1");
    for _ in 0..60 {
        assert_eq!(ask.check(&l, LimitKey::ClientIp, &a).result, Ok(()));
    }
    assert!(ask.check(&l, LimitKey::ClientIp, &a).result.is_err());
}

#[test]
fn routes_naming_the_same_limit_share_it() {
    let l = RequestLimits::from_config(&config(
        PER_CLIENT,
        &[r#"["client"]"#, r#"["client"]"#, "[]"],
    ));
    let t = Instant::now();
    let a = ip("192.0.2.1");
    let on = |route| Ask {
        route,
        ..Ask::at(t)
    };
    assert_eq!(on(0).check(&l, LimitKey::ClientIp, &a).result, Ok(()));
    assert_eq!(on(1).check(&l, LimitKey::ClientIp, &a).result, Ok(()));
    assert!(on(0).check(&l, LimitKey::ClientIp, &a).result.is_err());
    assert!(on(1).check(&l, LimitKey::ClientIp, &a).result.is_err());
    for _ in 0..10 {
        assert_eq!(on(2).check(&l, LimitKey::ClientIp, &a).result, Ok(()));
    }
}

#[test]
fn only_the_listed_methods_count() {
    let text = format!("{PER_CLIENT}methods = [\"POST\", \"PUT\"]\n");
    let l = RequestLimits::from_config(&config(&text, &[r#"["client"]"#]));
    let t = Instant::now();
    let a = ip("192.0.2.1");
    let with = |method| Ask {
        method,
        ..Ask::at(t)
    };
    for _ in 0..5 {
        let r = with(Method::GET).check(&l, LimitKey::ClientIp, &a).result;
        assert_eq!(r, Ok(()));
    }
    for m in [Method::POST, Method::PUT] {
        assert_eq!(with(m).check(&l, LimitKey::ClientIp, &a).result, Ok(()));
    }
    let r = with(Method::POST).check(&l, LimitKey::ClientIp, &a).result;
    assert!(r.is_err());
}

#[test]
fn observing_reports_and_refuses_nothing() {
    let text = format!(
        "{}action = \"observe\"\n{}",
        PER_CLIENT.replace("\"client\"", "\"seen\""),
        PER_CLIENT.replace("burst = 2", "burst = 3")
    );
    let l = RequestLimits::from_config(&config(&text, &[r#"["seen", "client"]"#]));
    let ask = Ask::at(Instant::now());
    let a = ip("192.0.2.1");
    for _ in 0..2 {
        assert!(
            ask.check(&l, LimitKey::ClientIp, &a).reached.is_empty(),
            "within both"
        );
    }
    let c = ask.check(&l, LimitKey::ClientIp, &a);
    assert_eq!(c.result, Ok(()));
    assert_eq!(c.reached, [("seen".to_owned(), LimitAction::Observe)]);
    let c = ask.check(&l, LimitKey::ClientIp, &a);
    assert!(c.result.is_err(), "the enforced limit still refuses");
    assert_eq!(c.reached.len(), 2);
}

#[test]
fn total_is_divided_by_the_replicas_and_the_others_are_not() {
    let text = format!(
        "{}{}",
        PER_CLIENT.replace("burst = 2", "burst = 9"),
        PER_CLIENT
            .replace("\"client\"", "\"all\"")
            .replace("client_ip", "total")
            .replace("burst = 2", "burst = 9")
    );
    let l = RequestLimits::from_config(&config_with(3, &text, &[r#"["client", "all"]"#]));
    let t = Instant::now();
    let count = |key, caller: &Caller, now| {
        (0..100)
            .take_while(|_| Ask::at(now).check(&l, key, caller).result.is_ok())
            .count()
    };
    let a = ip("192.0.2.1");
    assert_eq!(count(LimitKey::ClientIp, &a, t), 9);
    assert_eq!(count(LimitKey::ClientIp, &a, t + 6 * S), 6);
    assert_eq!(count(LimitKey::Total, &Caller::Everyone, t), 3);
    // 60 per minute over 3 replicas: one every 3 s here.
    assert_eq!(count(LimitKey::Total, &Caller::Everyone, t + 6 * S), 2);
}

const SLOTS: &str = r#"
[[request_limits]]
id = "slots"
key = "KEY"
concurrent = 2
"#;

#[test]
fn a_slot_is_held_until_dropped() {
    let text = SLOTS.replace("KEY", "client_ip");
    let l = RequestLimits::from_config(&config(&text, &[r#"["slots"]"#]));
    let ask = Ask::at(Instant::now());
    let (a, b) = (ip("192.0.2.1"), ip("192.0.2.2"));
    let one = ask.check(&l, LimitKey::ClientIp, &a);
    let two = ask.check(&l, LimitKey::ClientIp, &a);
    assert_eq!((one.held.len(), two.held.len()), (1, 1));
    let c = ask.check(&l, LimitKey::ClientIp, &a);
    assert_eq!(c.result, rate(CONCURRENT_RETRY_AFTER));
    assert!(c.held.is_empty());
    assert_eq!(ask.check(&l, LimitKey::ClientIp, &b).result, Ok(()));
    drop(one);
    let again = ask.check(&l, LimitKey::ClientIp, &a);
    assert_eq!(again.result, Ok(()));
    assert!(ask.check(&l, LimitKey::ClientIp, &a).result.is_err());
    drop((two, again));
    // Nobody holds a slot: nothing is remembered.
    let Counter::Concurrent(open) = &l.routes[0][0].counter else {
        panic!()
    };
    assert!(lock(&open.callers).is_empty());
}

#[test]
fn full_total_slots_are_an_overload() {
    let text = SLOTS.replace("KEY", "total");
    let l = RequestLimits::from_config(&config(&text, &[r#"["slots"]"#]));
    let ask = Ask::at(Instant::now());
    let _held: Vec<_> = (0..2)
        .map(|_| ask.check(&l, LimitKey::Total, &Caller::Everyone).held)
        .collect();
    assert_eq!(
        ask.check(&l, LimitKey::Total, &Caller::Everyone).result,
        Err(LimitReached {
            overloaded: true,
            retry_after: CONCURRENT_RETRY_AFTER
        })
    );
}

#[test]
fn an_observed_concurrent_limit_mirrors_an_enforced_one() {
    let text = format!(
        "{}action = \"observe\"\n",
        SLOTS.replace("KEY", "client_ip")
    );
    let l = RequestLimits::from_config(&config(&text, &[r#"["slots"]"#]));
    let ask = Ask::at(Instant::now());
    let a = ip("192.0.2.1");
    let mut open: Vec<_> = (0..2)
        .map(|_| ask.check(&l, LimitKey::ClientIp, &a))
        .collect();
    let third = ask.check(&l, LimitKey::ClientIp, &a);
    assert_eq!(third.result, Ok(()));
    assert_eq!(third.reached.len(), 1);
    assert!(
        third.held.is_empty(),
        "a refused request would hold nothing"
    );
    open.pop();
    assert!(ask.check(&l, LimitKey::ClientIp, &a).reached.is_empty());
}

/// The slots taken before a refusal are in the caller's hands: dropping them frees them.
#[test]
fn a_refusal_leaves_the_slots_taken_before_it_to_the_caller() {
    let text = format!(
        "{}{}",
        SLOTS.replace("KEY", "client_ip"),
        PER_CLIENT.replace("burst = 2", "burst = 1")
    );
    let l = RequestLimits::from_config(&config(&text, &[r#"["slots", "client"]"#]));
    let ask = Ask::at(Instant::now());
    let a = ip("192.0.2.1");
    drop(ask.check(&l, LimitKey::ClientIp, &a));
    for _ in 0..5 {
        let c = ask.check(&l, LimitKey::ClientIp, &a);
        assert_eq!(c.result, rate(1), "the rate, never the slots");
        assert_eq!(c.held.len(), 1);
    }
}

#[test]
fn slots_are_never_oversold_nor_lost_under_contention() {
    let text = SLOTS.replace("KEY", "total");
    let l = RequestLimits::from_config(&config(&text, &[r#"["slots"]"#]));
    let open = std::sync::atomic::AtomicU32::new(0);
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| {
                for _ in 0..2_000 {
                    let c = Ask::at(Instant::now()).check(&l, LimitKey::Total, &Caller::Everyone);
                    if c.result.is_ok() {
                        let n = open.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        assert!(n < 2, "{n}");
                        open.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                    }
                }
            });
        }
    });
    let ask = Ask::at(Instant::now());
    let all: Vec<_> = (0..3)
        .map(|_| ask.check(&l, LimitKey::Total, &Caller::Everyone))
        .collect();
    assert!(all[0].result.is_ok() && all[1].result.is_ok() && all[2].result.is_err());
}

// ---------------------------------------------------------------- shared slots

/// Answers from a script and notes what it was asked.
#[derive(Debug, Default)]
struct FakeShared {
    /// Limits without room.
    full: Vec<&'static str>,
    asked: Mutex<Vec<Vec<String>>>,
    open: Arc<()>,
}

impl SharedSlots for FakeShared {
    fn take(
        &self,
        wanted: Vec<SlotRequest>,
    ) -> Pin<Box<dyn Future<Output = SlotsTaken> + Send + '_>> {
        let mut taken = SlotsTaken::default();
        for (i, w) in wanted.iter().enumerate() {
            if !self.full.contains(&w.limit.as_str()) {
                taken.slots.push(Slot::new(Arc::clone(&self.open)));
                continue;
            }
            taken.full.push(i);
            if w.enforce {
                taken.slots.clear();
                break;
            }
        }
        lock(&self.asked).push(
            wanted
                .iter()
                .map(|w| format!("{} {} {}", w.limit, w.max, w.enforce))
                .collect(),
        );
        Box::pin(std::future::ready(taken))
    }
}

/// `user` and `total` at once, as the gate checks them.
fn check_all(l: &RequestLimits) -> Checked {
    let (mut held, mut reached) = (Vec::new(), Vec::new());
    let result = ready(l.check(
        &[LimitKey::User, LimitKey::Total],
        |key| match key {
            LimitKey::Total => Caller::Everyone,
            _ => Caller::User("someone".into()),
        },
        &LimitedRequest {
            route: RouteIndex(0),
            method: &Method::GET,
            now: Instant::now(),
        },
        &mut held,
        |id, action| reached.push((id.as_str().to_owned(), action)),
    ));
    Checked {
        result,
        held,
        reached,
    }
}

fn shared_limits(ids: &str, full: &[&'static str]) -> (RequestLimits, Arc<FakeShared>) {
    let text = r#"
[[request_limits]]
id = "all"
key = "total"
concurrent = 9
[[request_limits]]
id = "mine"
key = "user"
concurrent = 2
[[request_limits]]
id = "watched"
key = "user"
concurrent = 1
action = "observe"
[[request_limits]]
id = "rate"
key = "user"
requests = 1
per = "1h"
"#;
    let shared = Arc::new(FakeShared {
        full: full.to_vec(),
        ..FakeShared::default()
    });
    let l = RequestLimits::from_config(&config_with(2, text, &[ids]));
    assert!(l.has_concurrent());
    let l = l.shared_through(Arc::<FakeShared>::clone(&shared));
    (l, shared)
}

#[test]
fn neighbouring_shared_slots_are_asked_for_together() {
    let (l, shared) = shared_limits(r#"["all", "mine", "watched"]"#, &["watched"]);
    let c = check_all(&l);
    assert_eq!(c.result, Ok(()));
    assert_eq!(c.held.len(), 2);
    assert_eq!(c.reached, [("watched".to_owned(), LimitAction::Observe)]);
    assert_eq!(
        *lock(&shared.asked),
        [["mine 2 true", "watched 1 false", "all 9 true"]],
        "user before total"
    );
    drop(c);
    assert_eq!(Arc::strong_count(&shared.open), 1, "all given back");
}

#[test]
fn a_rate_keeps_its_place_among_shared_slots() {
    // Refused by `mine`, listed first: no token is spent and `all` is never asked.
    let ids = r#"["all", "mine", "rate"]"#;
    let (l, shared) = shared_limits(ids, &["mine"]);
    for _ in 0..3 {
        let c = check_all(&l);
        assert_eq!(c.result, rate(CONCURRENT_RETRY_AFTER));
        assert!(c.held.is_empty());
    }
    assert_eq!(*lock(&shared.asked), [["mine 2 true"]; 3]);

    // Refused by the rate: the slot taken before it is in the caller's hands.
    let (l, shared) = shared_limits(ids, &[]);
    assert_eq!(check_all(&l).held.len(), 2);
    let c = check_all(&l);
    assert!(c.result.is_err_and(|r| r.retry_after > 3_000));
    assert_eq!(c.held.len(), 1);
    assert_eq!(lock(&shared.asked).len(), 3);
    drop(c.held);
    assert_eq!(Arc::strong_count(&shared.open), 1);

    let (l, _) = shared_limits(ids, &["all"]);
    assert!(check_all(&l).result.is_err_and(|r| r.overloaded), "503");
}

// ---------------------------------------------------------------- the bounded table

fn v4(i: u32) -> Caller {
    IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + i)).into()
}

/// The index and the entries agree.
fn assert_consistent(b: &Buckets) {
    assert_eq!(b.index.len(), b.entries.len());
    for (i, e) in b.entries.iter().enumerate() {
        assert_eq!(b.index.get(&e.caller), Some(&i));
    }
}

#[test]
fn the_table_is_bounded_and_newcomers_are_admitted() {
    // A client with a whole /48 sends one request from each of its /64 prefixes: other
    // visitors must still get in (ADR 0016).
    let rate = Rate::new(60, 60 * S, 60);
    let mut b = Buckets::new(1_000);
    let t = Instant::now();
    for i in 0..5_000u128 {
        let prefix = IpAddr::V6(Ipv6Addr::from((0x2001_0db8 << 96) | (i << 64)));
        assert_eq!(b.take(&rate, prefix.into(), t), Ok(()));
    }
    assert_eq!(b.entries.len(), 1_000);
    assert_consistent(&b);
    assert_eq!(b.take(&rate, v4(1), t), Ok(()));
}

#[test]
fn eviction_spares_heavy_callers() {
    let rate = Rate::new(60, 60 * S, 60);
    let mut b = Buckets::new(1_000);
    let t = Instant::now();
    let heavy = v4(0);
    while b.take(&rate, heavy.clone(), t).is_ok() {}
    for i in 1..20_000 {
        assert_eq!(b.take(&rate, v4(i), t), Ok(()));
    }
    assert_eq!(b.entries.len(), 1_000);
    // Evicted only if all 8 random picks are the same entry out of 1,000.
    assert!(b.take(&rate, heavy, t).is_err(), "still empty");
}

#[test]
fn refilled_buckets_are_dropped() {
    let rate = Rate::new(60, 60 * S, 1);
    let mut b = Buckets::new(1_000);
    let t = Instant::now();
    for i in 0..1_000 {
        assert_eq!(b.take(&rate, v4(i), t), Ok(()));
    }
    // Everyone has refilled a second later. Each newcomer clears two of them.
    for i in 0..1_000 {
        let _ = b.take(&rate, v4(10_000 + i), t + 2 * S);
        assert!(b.entries.len() <= 1_000);
    }
    assert_eq!(b.entries.len(), 1_000, "only the newcomers are left");
    assert_consistent(&b);
    let _ = b.take(&rate, v4(50_000), t + 10 * S);
    assert_eq!(b.entries.len(), 999, "and they go in turn");
    assert_consistent(&b);
}

#[test]
fn an_invalid_limit_is_skipped_not_enforced_wrongly() {
    // Validation refuses this file; the constructor must not panic on it (fuzzing).
    let text = r#"
[[request_limits]]
id = "both"
key = "total"
requests = 1
per = "1s"
concurrent = 1
"#;
    let l = RequestLimits::from_config(&config(text, &[r#"["both", "unknown"]"#]));
    assert!(l.routes[0].is_empty());
}

/// The cost of what a request on a limited route does, alone and with every thread
/// counting the same caller.
#[test]
#[ignore = "benchmark: run with --release and --nocapture"]
fn check_timings() {
    const ROUNDS: u32 = 300_000;
    let text = r#"
        [[request_limits]]
        id = "ip"
        key = "client_ip"
        requests = 1000000
        per = "1s"
        [[request_limits]]
        id = "user"
        key = "user"
        requests = 1000000
        per = "1s"
        [[request_limits]]
        id = "slots"
        key = "user"
        concurrent = 10000
    "#;
    let l = RequestLimits::from_config(&config(text, &[r#"["ip", "user", "slots"]"#]));
    let client = ip("192.0.2.1");
    let sub = Subject("9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15".to_owned());
    let once = || {
        let mut held = Vec::new();
        let req = LimitedRequest {
            route: RouteIndex(0),
            method: &Method::GET,
            now: Instant::now(),
        };
        let _ = ready(l.check(
            &[LimitKey::ClientIp],
            |_| client.clone(),
            &req,
            &mut held,
            |_, _| (),
        ));
        let _ = ready(l.check(
            &[LimitKey::User],
            |_| Caller::from(&sub),
            &req,
            &mut held,
            |_, _| (),
        ));
        drop(std::hint::black_box(held));
    };
    for threads in [1, 4] {
        let start = Instant::now();
        std::thread::scope(|s| {
            for _ in 0..threads {
                s.spawn(|| (0..ROUNDS).for_each(|_| once()));
            }
        });
        let each = start.elapsed() / ROUNDS;
        eprintln!("{threads} thread(s): {each:?} per request");
    }
}
