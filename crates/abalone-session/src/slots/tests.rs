//! Shared slots against a real Redis when `ABALONE_TEST_REDIS_URL` is set (ADR 0016). A
//! replica is a [`RedisSlots`] with its own connection, sometimes through a [`Relay`] that
//! can fail.
#![allow(clippy::arithmetic_side_effects)]

use std::sync::atomic::{AtomicU8, Ordering};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::*;
use crate::tests::{redis_url, unique_prefix};
use crate::{Backend, RedisBackend, RedisSettings, StoreKey};

const TIMES: SlotTimes = SlotTimes {
    expiry: Duration::from_millis(1_500),
    renewal: Duration::from_millis(400),
    retry: Duration::from_millis(200),
};

fn backend(url: &str) -> RedisBackend {
    backend_as(url, None)
}

fn backend_as(url: &str, user: Option<(&str, &str)>) -> RedisBackend {
    RedisBackend::new(RedisSettings {
        url: url.to_owned(),
        username: user.map(|(name, _)| name.to_owned()),
        password: user.map(|(_, p)| abalone_core::secret::SecretString::new(p.to_owned())),
        ca_pem: None,
        timeout: Duration::from_millis(500),
    })
    .unwrap()
}

type Changes = Arc<Mutex<Vec<Option<StoreError>>>>;

fn replica_on(backend: &RedisBackend, prefix: &str) -> (RedisSlots, Changes) {
    let changes = Changes::default();
    let log = Arc::clone(&changes);
    let slots = RedisSlots::new(
        backend.slot_store().unwrap(),
        TIMES,
        prefix,
        &Key32::new([7; 32]),
        Box::new(move |c| log.lock().unwrap().push(c)),
    );
    (slots, changes)
}

fn replica(url: &str, prefix: &str) -> RedisSlots {
    replica_on(&backend(url), prefix).0
}

fn want(limit: &str, max: u32) -> SlotRequest {
    SlotRequest {
        limit: limit.parse().unwrap(),
        caller: Caller::User("alice-subject".into()),
        max,
        enforce: true,
    }
}

/// A slot of `limit`, or `None` if it is full.
async fn take(r: &RedisSlots, limit: &str, max: u32) -> Option<Slot> {
    let mut taken = r.take(vec![want(limit, max)]).await;
    assert_eq!(taken.slots.len() + taken.full.len(), 1);
    taken.slots.pop()
}

/// Polls until `f` answers `true`; how long that took.
async fn eventually(what: &str, mut f: impl AsyncFnMut() -> bool) -> Duration {
    let start = Instant::now();
    while !f().await {
        assert!(start.elapsed() < Duration::from_secs(10), "never: {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    start.elapsed()
}

async fn int(b: &RedisBackend, cmd: &mut Cmd) -> i64 {
    match b.raw_command(cmd).await.unwrap() {
        redis::Value::Int(n) => n,
        v => panic!("{v:?}"),
    }
}

/// The names of the slot keys and how many slots each has.
async fn stored(b: &RedisBackend, prefix: &str) -> Vec<(String, i64)> {
    let mut all = Vec::new();
    for StoreKey(k) in b.scan_prefix(prefix.as_bytes(), 1_000).await.unwrap() {
        let n = int(b, redis::cmd("ZCARD").arg(&k)).await;
        all.push((String::from_utf8(k).unwrap(), n));
    }
    all
}

const PASS: u8 = 0;
/// Nothing gets through, and nothing is closed.
const STALL: u8 = 1;
/// Connections are closed, new ones too.
const CUT: u8 = 2;

/// A TCP relay to Redis that can fail.
struct Relay {
    url: String,
    mode: Arc<AtomicU8>,
}

impl Relay {
    async fn start(url: &str) -> Self {
        let target = url
            .trim_start_matches("redis://")
            .trim_end_matches('/')
            .to_owned();
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("redis://{}", l.local_addr().unwrap());
        let mode = Arc::new(AtomicU8::new(PASS));
        let m = Arc::clone(&mode);
        tokio::spawn(async move {
            while let Ok((client, _)) = l.accept().await {
                if m.load(Ordering::SeqCst) == CUT {
                    continue;
                }
                let server = TcpStream::connect(&target).await.unwrap();
                let (cr, cw) = client.into_split();
                let (sr, sw) = server.into_split();
                tokio::spawn(pump(cr, sw, Arc::clone(&m)));
                tokio::spawn(pump(sr, cw, Arc::clone(&m)));
            }
        });
        Self { url, mode }
    }

    fn set(&self, mode: u8) {
        self.mode.store(mode, Ordering::SeqCst);
    }
}

async fn pump(
    mut from: tokio::net::tcp::OwnedReadHalf,
    mut to: tokio::net::tcp::OwnedWriteHalf,
    mode: Arc<AtomicU8>,
) {
    let mut buf = vec![0u8; 16 * 1024];
    let cut = async || {
        while mode.load(Ordering::SeqCst) != CUT {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    loop {
        let n = tokio::select! {
            n = from.read(&mut buf) => n.unwrap_or(0),
            () = cut() => 0,
        };
        while mode.load(Ordering::SeqCst) == STALL {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        if n == 0 || mode.load(Ordering::SeqCst) == CUT || to.write_all(&buf[..n]).await.is_err() {
            return;
        }
    }
}

#[tokio::test]
async fn two_replicas_share_one_limit() {
    let Some(url) = redis_url() else { return };
    let prefix = unique_prefix();
    let (a, b) = (replica(&url, &prefix), replica(&url, &prefix));
    let one = take(&a, "l", 2).await.unwrap();
    let two = take(&b, "l", 2).await.unwrap();
    assert!(take(&a, "l", 2).await.is_none());
    assert!(take(&b, "l", 2).await.is_none());
    // Each replica applies its own maximum to the shared count (a rolling update).
    let three = take(&b, "l", 3).await.unwrap();
    assert!(take(&a, "l", 2).await.is_none());
    // Another limit and another caller have their own count.
    assert!(take(&a, "other", 1).await.is_some());
    let mut someone_else = want("l", 1);
    someone_else.caller = Caller::User("bob".into());
    assert_eq!(a.take(vec![someone_else]).await.slots.len(), 1);
    drop((one, three));
    let took = eventually("a slot of the other replica is free", async || {
        take(&b, "l", 2).await.is_some()
    })
    .await;
    assert!(took < TIMES.renewal, "released, not expired: {took:?}");
    drop(two);
    let store = backend(&url);
    eventually("nothing is left in Redis", async || {
        stored(&store, &prefix).await.is_empty()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shared_slots_are_never_oversold() {
    let Some(url) = redis_url() else { return };
    let prefix = unique_prefix();
    let replicas = [
        Arc::new(replica(&url, &prefix)),
        Arc::new(replica(&url, &prefix)),
    ];
    for _ in 0..5 {
        let tasks: Vec<_> = (0..200)
            .map(|i| {
                let r = Arc::clone(&replicas[i % 2]);
                tokio::spawn(async move { take(&r, "l", 7).await })
            })
            .collect();
        let mut held = Vec::new();
        for t in tasks {
            held.extend(t.await.unwrap());
        }
        assert_eq!(held.len(), 7);
        drop(held);
        for r in &replicas {
            eventually("released", async || r.inner.state().releases == 0).await;
        }
    }
}

/// A caller with one slot sends one request after the other: the next one must not overtake
/// the release of the last.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_released_slot_is_free_for_the_next_request() {
    let Some(url) = redis_url() else { return };
    let r = replica(&url, &unique_prefix());
    for i in 0..1_000 {
        assert!(take(&r, "l", 1).await.is_some(), "{i}");
    }
}

#[tokio::test]
async fn the_slots_of_a_crashed_replica_expire() {
    let Some(url) = redis_url() else { return };
    let prefix = unique_prefix();
    let (a, b) = (replica(&url, &prefix), replica(&url, &prefix));
    let _held = take(&a, "l", 1).await.unwrap();
    // No renewal and no release any more.
    drop(a);
    let took = eventually("expired", async || take(&b, "l", 1).await.is_some()).await;
    assert!(took > TIMES.expiry / 2, "{took:?}");
    assert!(took < TIMES.expiry * 2, "{took:?}");
}

#[tokio::test]
async fn an_abandoned_key_disappears() {
    let Some(url) = redis_url() else { return };
    let prefix = unique_prefix();
    let store = backend(&url);
    let a = replica(&url, &prefix);
    let _held = take(&a, "l", 1).await.unwrap();
    drop(a);
    assert_eq!(stored(&store, &prefix).await.len(), 1);
    eventually("the key expired", async || {
        stored(&store, &prefix).await.is_empty()
    })
    .await;
}

#[tokio::test]
async fn a_long_request_stays_counted() {
    let Some(url) = redis_url() else { return };
    let prefix = unique_prefix();
    let (a, b) = (replica(&url, &prefix), replica(&url, &prefix));
    let held = take(&a, "l", 1).await.unwrap();
    let start = Instant::now();
    while start.elapsed() < TIMES.expiry * 2 {
        assert!(take(&b, "l", 1).await.is_none(), "{:?}", start.elapsed());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    drop(held);
    eventually("released", async || take(&b, "l", 1).await.is_some()).await;
}

/// Redis lost its data, or the replica was suspended for longer than the expiry: the slot
/// comes back, even over the maximum, since its request is still open.
#[tokio::test]
async fn a_lost_slot_is_put_back() {
    let Some(url) = redis_url() else { return };
    let prefix = unique_prefix();
    let store = backend(&url);
    let (a, b) = (replica(&url, &prefix), replica(&url, &prefix));
    let first = take(&a, "l", 1).await.unwrap();
    let keys = store.scan_prefix(prefix.as_bytes(), 10).await.unwrap();
    store.delete_many(&keys).await.unwrap();
    let second = take(&b, "l", 1).await.unwrap();
    eventually("both are counted", async || {
        stored(&store, &prefix).await.iter().any(|(_, n)| *n == 2)
    })
    .await;
    drop(second);
    assert!(take(&b, "l", 1).await.is_none(), "the first is still open");
    drop(first);
    eventually("released", async || take(&b, "l", 1).await.is_some()).await;
}

#[tokio::test]
async fn a_refusal_gives_back_the_slots_before_it() {
    let Some(url) = redis_url() else { return };
    let prefix = unique_prefix();
    let store = backend(&url);
    let r = replica(&url, &prefix);
    let _all = take(&r, "all", 1).await.unwrap();
    let taken = r.take(vec![want("mine", 5), want("all", 1)]).await;
    assert!(taken.slots.is_empty());
    assert_eq!(taken.full, [1]);
    // At once, in the same script: only `all` is left, with one slot.
    let left = stored(&store, &prefix).await;
    assert_eq!(left.len(), 1, "{left:?}");
    assert_eq!(left[0].1, 1);
}

#[tokio::test]
async fn an_observed_limit_refuses_nothing() {
    let Some(url) = redis_url() else { return };
    let prefix = unique_prefix();
    let (r, _) = replica_on(&backend(&url), &prefix);
    // The same answers from Redis and in memory.
    let (alone, _) = replica_on(&backend("redis://127.0.0.1:1"), &prefix);
    for r in [&r, &alone] {
        let _full = take(r, "watched", 1).await.unwrap();
        let mut watched = want("watched", 1);
        watched.enforce = false;
        let taken = r.take(vec![want("mine", 5), watched, want("all", 5)]).await;
        assert_eq!(taken.full, [1]);
        assert_eq!(taken.slots.len(), 2, "the others are held");
    }
}

#[tokio::test]
async fn key_names_reveal_no_caller() {
    let Some(url) = redis_url() else { return };
    let prefix = unique_prefix();
    let store = backend(&url);
    let r = replica(&url, &prefix);
    let ip: std::net::IpAddr = "192.0.2.77".parse().unwrap();
    let mut held = Vec::new();
    for limit in ["one", "two"] {
        for caller in [
            Caller::User("alice-subject".into()),
            ip.into(),
            Caller::Everyone,
        ] {
            let mut w = want(limit, 1);
            w.caller = caller;
            held.extend(r.take(vec![w]).await.slots);
        }
    }
    assert_eq!(held.len(), 6);
    let mut hashes = std::collections::HashSet::new();
    for (key, _) in stored(&store, &prefix).await {
        let rest = key.strip_prefix(&prefix).unwrap();
        let (limit, hash) = rest
            .strip_prefix("r:")
            .and_then(|k| k.split_once(':'))
            .unwrap();
        assert!(["one", "two"].contains(&limit), "{key}");
        assert_eq!(hash.len(), 64, "{key}");
        assert!(hash.bytes().all(|b| b.is_ascii_hexdigit()), "{key}");
        for plain in ["alice", "192.0.2.77", &hex(b"alice-subject"), "c000024d"] {
            assert!(!key.contains(plain), "{key}");
        }
        // Another hash per limit: nothing links a caller's keys.
        assert!(hashes.insert(hash.to_owned()), "{key}");
    }
    assert_eq!(hashes.len(), 6);
}

/// A client that goes away while Redis is asked leaves no slot behind.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_abandoned_take_is_undone() {
    let Some(url) = redis_url() else { return };
    let prefix = unique_prefix();
    let store = backend(&url);
    let relay = Relay::start(&url).await;
    let r = Arc::new(replica(&relay.url, &prefix));
    drop(take(&r, "l", 1).await.unwrap());
    relay.set(STALL);
    let asking = {
        let r = Arc::clone(&r);
        tokio::spawn(async move { take(&r, "l", 1).await })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    asking.abort();
    assert!(asking.await.is_err());
    assert!(r.inner.state().open.is_empty());
    relay.set(PASS);
    let took = eventually("released", async || {
        r.inner.state().releases == 0 && stored(&store, &prefix).await.is_empty()
    })
    .await;
    assert!(took < TIMES.expiry, "released, not expired: {took:?}");
}

/// Redis answers nothing, then recovers.
async fn outage(mode: u8) {
    let Some(url) = redis_url() else { return };
    let prefix = unique_prefix();
    let relay = Relay::start(&url).await;
    let (a, changes) = replica_on(&backend(&relay.url), &prefix);
    // Its connection does not fail.
    let b = replica(&url, &prefix);
    let before = take(&a, "l", 3).await.unwrap();
    relay.set(mode);
    // The first request finds out, and waits for one timeout at most.
    let first = take(&a, "l", 3).await.expect("never refused for Redis");
    let start = Instant::now();
    let second = take(&a, "l", 3).await.expect("never refused for Redis");
    for _ in 0..50 {
        // The slot taken before the outage counts too.
        assert!(take(&a, "l", 3).await.is_none());
    }
    assert!(start.elapsed() < Duration::from_millis(400), "no waiting");
    // Ended during the outage: free here at once, and there after the recovery.
    drop(before);
    let third = take(&a, "l", 3).await.unwrap();
    // Longer than the expiry: Redis has forgotten them all.
    tokio::time::sleep(TIMES.expiry + TIMES.retry).await;
    assert!(take(&a, "l", 3).await.is_none());
    assert_eq!(changes.lock().unwrap().len(), 1, "said once");
    relay.set(PASS);
    eventually("counted together again", async || {
        changes.lock().unwrap().len() == 2
    })
    .await;
    assert!(changes.lock().unwrap()[0].is_some());
    assert_eq!(changes.lock().unwrap()[1], None);
    // The requests let in meanwhile are known to the other replica.
    eventually("known there", async || take(&b, "l", 3).await.is_none()).await;
    drop((first, second, third));
    let mut held = Vec::new();
    eventually("all free again", async || {
        held.extend(take(&b, "l", 3).await);
        held.len() == 3
    })
    .await;
    assert!(take(&a, "l", 3).await.is_none(), "A asks Redis again");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_redis_refuses_nobody() {
    outage(STALL).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_closed_redis_refuses_nobody() {
    outage(CUT).await;
}

#[tokio::test]
async fn an_unreachable_redis_is_replaced_by_memory() {
    let (r, changes) = replica_on(&backend("redis://127.0.0.1:1"), "p:");
    let start = Instant::now();
    let one = take(&r, "l", 2).await.unwrap();
    let _two = take(&r, "l", 2).await.unwrap();
    assert!(take(&r, "l", 2).await.is_none());
    drop(one);
    let _three = take(&r, "l", 2).await.unwrap();
    let taken = r.take(vec![want("mine", 5), want("l", 2)]).await;
    assert!(taken.slots.is_empty());
    assert_eq!(taken.full, [1]);
    assert!(start.elapsed() < Duration::from_secs(1));
    // Several retries later, still said once.
    tokio::time::sleep(TIMES.retry * 5).await;
    assert_eq!(changes.lock().unwrap().len(), 1);
    r.close().await;
}

#[tokio::test]
async fn closing_releases_what_ended() {
    let Some(url) = redis_url() else { return };
    let prefix = unique_prefix();
    let store = backend(&url);
    let r = replica(&url, &prefix);
    let mut held = Vec::new();
    for _ in 0..1_200 {
        held.extend(take(&r, "l", 2_000).await);
    }
    assert_eq!(held.len(), 1_200);
    drop(held);
    r.close().await;
    assert_eq!(stored(&store, &prefix).await, []);
}

/// The commands docs/deployment.md §4 lists are enough, and the older list without those of
/// the slots means counting per replica, not a refusal.
#[tokio::test]
async fn the_documented_acl_is_enough() {
    let Some(url) = redis_url() else { return };
    let guide = include_str!("../../../../docs/deployment.md");
    let line = guide
        .lines()
        .find(|l| l.trim_start().starts_with("ACL SETUSER abalone "))
        .unwrap();
    let commands: Vec<&str> = line
        .split_whitespace()
        .filter(|w| w.starts_with('+') || w.starts_with("-@"))
        .collect();
    let admin = backend(&url);
    let older = [
        "-@all", "+get", "+set", "+del", "+mget", "+eval", "+scan", "+wait",
    ];
    for (rules, enough) in [(&commands[..], true), (&older[..], false)] {
        let prefix = unique_prefix();
        let user = prefix.replace(':', "-");
        let mut cmd = redis::cmd("ACL");
        cmd.arg("SETUSER")
            .arg(&user)
            .arg("on")
            .arg(">pw")
            .arg("resetkeys")
            .arg(format!("~{prefix}*"))
            .arg("resetchannels");
        for r in rules {
            cmd.arg(*r);
        }
        admin.raw_command(&cmd).await.unwrap();
        let limited = backend_as(&url, Some((&user, "pw")));
        let (r, changes) = replica_on(&limited, &prefix);
        let held = take(&r, "l", 1).await.unwrap();
        assert!(take(&r, "l", 1).await.is_none());
        tokio::time::sleep(TIMES.renewal * 3).await;
        assert!(take(&r, "l", 1).await.is_none());
        drop(held);
        eventually("released", async || take(&r, "l", 1).await.is_some()).await;
        let changes = changes.lock().unwrap().clone();
        if enough {
            assert_eq!(changes, []);
        } else {
            assert_eq!(changes, [Some(StoreError::Protocol)], "no flapping");
        }
        admin
            .raw_command(redis::cmd("ACL").arg("DELUSER").arg(&user))
            .await
            .unwrap();
    }
}

#[test]
fn pending_releases_are_bounded() {
    let mut state = State::default();
    let ask = |n: usize| {
        let mut id = [0; 16];
        id[..8].copy_from_slice(&n.to_be_bytes());
        Ask {
            key: b"k"[..].into(),
            id,
            max: u32::MAX,
            enforce: true,
        }
    };
    for n in 0..MAX_RELEASES + 100 {
        let ask = ask(n);
        state.enter(&ask, true);
        state.admit(&ask);
        state.leave(&ask.key, &ask.id);
    }
    assert!(state.open.is_empty());
    assert_eq!(state.releases, MAX_RELEASES);
    let batch = state.some_gone();
    assert_eq!(batch.iter().map(|(_, ids)| ids.len()).sum::<usize>(), BATCH);
    state.released(&batch);
    state.released(&batch);
    assert_eq!(state.releases, MAX_RELEASES - BATCH);
    // One Redis never heard of needs no release.
    let ask = ask(0);
    state.enter(&ask, false);
    assert!(!state.leave(&ask.key, &ask.id));
    assert_eq!(state.releases, MAX_RELEASES - BATCH);
}
