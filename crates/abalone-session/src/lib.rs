//! Session store: the sealed records of endpoints.md §7, behind one backend trait with an
//! in-memory and a Redis implementation (track 3).
//!
//! Layering (resolution F11): a backend ([`Backend`]) stores opaque sealed bytes and
//! offers the few atomic operations below; [`Sessions`] owns sealing, record encoding,
//! expiry checks from the sealed content and the keyed indexes, so both backends behave
//! identically.

pub mod memory;
pub mod records;
pub mod redis_backend;
pub mod seal;
pub mod slots;
mod wire;

use std::future::Future;
use std::time::Duration;

use abalone_core::config::Config;
use abalone_core::policy::{
    Principal, PrincipalKind, SessionDigest, SessionState, SessionView, UnixTime,
};
use abalone_core::secret::REDACTED;
use abalone_core::units::Id;
use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::digest;
use serde::Serialize;

pub use memory::MemoryBackend;
pub use records::*;
pub use redis_backend::{
    LeasedConnection, REVOCATION_CONNECTIONS, RedisBackend, RedisSettings, RedisSetupError,
};
pub use seal::{Sealer, StoreKeys};
pub use slots::{RedisSlots, SlotStore, SlotTimes};

use wire::{
    Blob, BlobWire, CentralWire, CodeWire, FlowWire, HopWire, Index, IndexWire, OriginWire,
    SidMapWire,
};

/// A sealed logout callback. Digests identify only sessions revoked by this POST.
#[derive(serde::Deserialize, Serialize, PartialEq, Eq)]
pub struct LogoutFlow {
    pub host: String,
    pub uri: Option<String>,
    pub targets: Vec<(String, [u8; 32])>,
}

impl std::fmt::Debug for LogoutFlow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(REDACTED)
    }
}

/// A store failure. Reasons match `store.unavailable` (audit-events.md §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    #[error("store timeout")]
    Timeout,
    #[error("store connection")]
    Connection,
    #[error("store protocol")]
    Protocol,
    /// A record failed to open (endpoints.md §7.2). Reads of a single record treat it as
    /// absent, which refuses whatever it would have allowed; on session records this also
    /// emits `store.unavailable` with reason `integrity`. A revocation index, or the
    /// central record of one of its members, that fails to open is never read as absent:
    /// the revocation, or the login adding to that index, fails with this error (§7.3).
    #[error("store integrity")]
    Integrity,
    /// `WAIT` reached fewer replicas than `redis_replicas_ack` (ADR 0005).
    #[error("replication not confirmed")]
    ReplicationShort,
    /// A central session already lists [`MAX_DERIVED_RECORDS`] live derived records: the
    /// new one is refused rather than growing the index (endpoints.md §7.1).
    #[error("too many derived records")]
    Limit,
    /// Not a store failure: the provider logged this identity out by back-channel after
    /// it issued the ID token of the login being completed, and the login's new central
    /// session was revoked again ([`Sessions::login_central`], endpoints.md §3.3).
    #[error("logged out during login")]
    LoggedOut,
}

impl From<RandomError> for StoreError {
    fn from(_: RandomError) -> Self {
        Self::Protocol
    }
}

impl StoreError {
    /// The audit reason code, where one exists.
    #[must_use]
    pub const fn audit_reason(self) -> Option<&'static str> {
        match self {
            Self::Timeout => Some("timeout"),
            Self::Connection => Some("connection"),
            Self::ReplicationShort => Some("replication"),
            Self::Protocol => Some("protocol"),
            Self::Integrity => Some("integrity"),
            Self::Limit => Some("limit"),
            Self::LoggedOut => None,
        }
    }
}

/// A full store key, `key_prefix` included (endpoints.md §7.1). Contains digests, never
/// raw identifiers, but is still not logged.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct StoreKey(pub Vec<u8>);

impl std::fmt::Debug for StoreKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(REDACTED)
    }
}

/// A position in a [`Backend::scan_page`] walk (on Redis, the `SCAN` cursor).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScanCursor(pub u64);

impl ScanCursor {
    /// The start of a walk.
    pub const START: Self = Self(0);
}

/// A revocation that failed ([`Sessions::revoke_central_checked`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RevokeFailure {
    pub error: StoreError,
    /// The deletions were applied (on Redis, by the primary) before the failure: the
    /// central session no longer exists there, and only what follows the deletions
    /// failed (`WAIT` reached too few replicas or lost its connection, or `idx-derived`
    /// failed to open, endpoints.md §7.3). `false`: the store failed before the deletions
    /// or while running them, so the session may still be valid (CX-FN-01).
    pub deleted: bool,
}

/// A sealed value: `0x01 || salt || nonce || ciphertext || tag` (endpoints.md §7.2).
#[derive(Clone, PartialEq, Eq)]
pub struct Sealed(pub Vec<u8>);

impl std::fmt::Debug for Sealed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Sealed({} bytes)", self.0.len())
    }
}

/// Storage of sealed values. Implemented by the memory and Redis backends; nothing above
/// this trait knows which one runs. Every operation is bounded by the store timeout and
/// fails closed.
pub trait Backend: Send + Sync + 'static {
    /// Stores `value` under `key` with a TTL, replacing any value.
    fn put(
        &self,
        key: &StoreKey,
        value: Sealed,
        ttl: Duration,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// Stores only if absent (SET NX). `Ok(false)` if the key existed (`jti` replay).
    fn put_if_absent(
        &self,
        key: &StoreKey,
        value: Sealed,
        ttl: Duration,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// Reads several keys in one round trip (origin + central session, endpoints.md §7.3).
    fn get_many(
        &self,
        keys: &[StoreKey],
    ) -> impl Future<Output = Result<Vec<Option<Sealed>>, StoreError>> + Send;

    /// Atomically reads and deletes every key (single use: code + hop, flow). Either all
    /// are deleted or none; values that did not exist are `None`.
    fn take_many(
        &self,
        keys: &[StoreKey],
    ) -> impl Future<Output = Result<Vec<Option<Sealed>>, StoreError>> + Send;

    /// Replaces the value only if it still equals `expected` (`last_seen` updates, index
    /// sets). `Ok(false)` if it changed or vanished. Keeps or sets `ttl`.
    fn compare_and_set(
        &self,
        key: &StoreKey,
        expected: &Sealed,
        new: Sealed,
        ttl: Duration,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// Deletes keys; missing keys are ignored.
    fn delete_many(&self, keys: &[StoreKey])
    -> impl Future<Output = Result<(), StoreError>> + Send;

    /// Keys starting with `prefix`, at most `limit` of them (administration CLI only:
    /// `sessions list` and `revoke --session`, never on the request path). Redis walks the
    /// keyspace with `SCAN`, which does not block the server.
    fn scan_prefix(
        &self,
        prefix: &[u8],
        limit: usize,
    ) -> impl Future<Output = Result<Vec<StoreKey>, StoreError>> + Send;

    /// One page of a complete walk over the keys starting with `prefix`, without a cap
    /// (administration CLI only: `sessions revoke --all` and `--session`, never on the
    /// request path; red-team RF-02). Start with [`ScanCursor::START`] and pass each
    /// returned cursor back until it is `None`. Every key present for the whole walk is
    /// returned at least once, possibly more than once; a page may be empty before the
    /// walk is complete. Redis runs one `SCAN` step per page, which does not block the
    /// server. This default returns every key in one page, for backends small enough to
    /// list at once (the memory backend, tests). A backend that forwards to another must
    /// forward this too.
    fn scan_page(
        &self,
        prefix: &[u8],
        cursor: ScanCursor,
    ) -> impl Future<Output = Result<(Vec<StoreKey>, Option<ScanCursor>), StoreError>> + Send {
        let _ = cursor;
        async move { Ok((self.scan_prefix(prefix, usize::MAX).await?, None)) }
    }

    /// Waits until earlier writes reached `replicas` replicas (Redis `WAIT`). The memory
    /// backend returns `Ok(())` at once. `replicas = 0` skips the wait. Revocations call
    /// it through their [`Lease`]; Redis refuses it on its shared connection.
    fn wait_replicated(
        &self,
        replicas: u32,
        timeout: Duration,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// The connection one revocation runs on ([`Lease`]). `replicas` is the
    /// `redis_replicas_ack` its `WAIT` will ask for. Redis leases a connection of its own
    /// when it is above 0; this default, for backends without a `WAIT` of their own, runs
    /// on the backend itself. A backend that forwards to another must forward this too.
    fn lease(
        &self,
        replicas: u32,
    ) -> impl Future<Output = Result<Lease<'_, Self>, StoreError>> + Send {
        let _ = replicas;
        std::future::ready(Ok(Lease::shared(self)))
    }

    /// Where concurrent request limits are counted with the other replicas (ADR 0016), on
    /// Redis. A backend that forwards to another must forward this too.
    fn slot_store(&self) -> Option<SlotStore> {
        None
    }
}

/// The connection one revocation runs on (ADR 0005, configuration.md §2.5). Its reads,
/// its writes and its `WAIT` all go through the lease, so `WAIT` acknowledges exactly the
/// writes of this revocation and blocks no other request. On Redis with `WAIT` enabled
/// the lease holds a connection of its own, taken from a pool of at most
/// [`REVOCATION_CONNECTIONS`] that serves nothing else, and returned to it only after a
/// command completed cleanly; if that connection is lost between the writes and `WAIT`,
/// the operation fails, it never asks another connection. Otherwise the lease is the
/// backend itself.
pub struct Lease<'a, B: ?Sized> {
    backend: &'a B,
    conn: Option<LeasedConnection>,
}

impl<B: ?Sized> std::fmt::Debug for Lease<'_, B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Lease")
            .field("exclusive", &self.conn.is_some())
            .finish_non_exhaustive()
    }
}

impl<'a, B: Backend + ?Sized> Lease<'a, B> {
    /// A lease that runs on `backend` itself (no connection of its own).
    #[must_use]
    pub fn shared(backend: &'a B) -> Self {
        Self {
            backend,
            conn: None,
        }
    }

    pub(crate) fn exclusive(backend: &'a B, conn: LeasedConnection) -> Self {
        Self {
            backend,
            conn: Some(conn),
        }
    }

    /// The same lease, for a backend that forwards to `B` (the backend chosen at runtime
    /// from the configuration).
    #[must_use]
    pub fn rebind<C: ?Sized>(self, backend: &'a C) -> Lease<'a, C> {
        Lease {
            backend,
            conn: self.conn,
        }
    }

    /// The connection of its own, if the lease has one (tests).
    #[must_use]
    pub fn connection(&self) -> Option<&LeasedConnection> {
        self.conn.as_ref()
    }

    /// [`Backend::get_many`] on the lease.
    pub async fn get_many(&self, keys: &[StoreKey]) -> Result<Vec<Option<Sealed>>, StoreError> {
        match &self.conn {
            Some(c) => c.get_many(keys).await,
            None => self.backend.get_many(keys).await,
        }
    }

    /// [`Backend::take_many`] on the lease.
    pub async fn take_many(&self, keys: &[StoreKey]) -> Result<Vec<Option<Sealed>>, StoreError> {
        match &self.conn {
            Some(c) => c.take_many(keys).await,
            None => self.backend.take_many(keys).await,
        }
    }

    /// [`Backend::put_if_absent`] on the lease.
    pub async fn put_if_absent(
        &self,
        key: &StoreKey,
        value: Sealed,
        ttl: Duration,
    ) -> Result<bool, StoreError> {
        match &self.conn {
            Some(c) => c.put_if_absent(key, value, ttl).await,
            None => self.backend.put_if_absent(key, value, ttl).await,
        }
    }

    /// [`Backend::compare_and_set`] on the lease.
    pub async fn compare_and_set(
        &self,
        key: &StoreKey,
        expected: &Sealed,
        new: Sealed,
        ttl: Duration,
    ) -> Result<bool, StoreError> {
        match &self.conn {
            Some(c) => c.compare_and_set(key, expected, new, ttl).await,
            None => self.backend.compare_and_set(key, expected, new, ttl).await,
        }
    }

    /// [`Backend::wait_replicated`] on the lease: on a connection of its own, `WAIT`
    /// acknowledges the writes made through this lease and nothing else.
    pub async fn wait_replicated(
        &self,
        replicas: u32,
        timeout: Duration,
    ) -> Result<(), StoreError> {
        match &self.conn {
            Some(c) => c.wait_replicated(replicas, timeout).await,
            None => self.backend.wait_replicated(replicas, timeout).await,
        }
    }
}

/// Why sessions are revoked (`session.revoked` reasons).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevokeReason {
    UserLogout,
    Admin,
    ProviderBackchannel,
    SubjectChanged,
    /// A new login in the same browser, for the same provider and identity, replaced the
    /// central session (endpoints.md §3.3, success).
    Superseded,
}

impl RevokeReason {
    /// The audit reason code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::UserLogout => "user_logout",
            Self::Admin => "admin",
            Self::ProviderBackchannel => "provider_backchannel",
            Self::SubjectChanged => "subject_changed",
            Self::Superseded => "superseded",
        }
    }
}

/// Sessions a login revoked (endpoints.md §3.3, success), for `session.revoked`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Revoked {
    /// Sessions revoked, central plus derived.
    pub count: u32,
    pub reason: RevokeReason,
}

/// Outcome of redeeming a sign-in code at `/.abalone/callback` (endpoints.md §2.3).
#[derive(Debug)]
pub enum Redemption {
    /// New origin session; set its cookie and redirect to `return_path`.
    Created {
        origin_id: SessionId,
        return_path: String,
        /// Inherited from the central session.
        absolute_expiry: UnixTime,
    },
    /// Refused; the value is the `auth.signin_hop.failed` reason code.
    Refused(&'static str),
}

/// Outcome of the first visit of a hop at the auth origin (endpoints.md §3.1).
#[derive(Debug)]
pub enum HopVisit {
    /// First visit within 30 s; the record is now marked visited.
    First(HopRecord),
    /// Unknown, undecryptable or already taken: `hop_unknown`.
    Unknown,
    /// First visit later than 30 s after creation, or past `signin_hop_ttl`: `hop_expired`.
    Expired,
    /// Visited before: `hop_revisited`.
    Revisited,
}

impl HopVisit {
    /// The `auth.signin_hop.failed` reason, if refused.
    #[must_use]
    pub const fn refusal(&self) -> Option<&'static str> {
        match self {
            Self::First(_) => None,
            Self::Unknown => Some("hop_unknown"),
            Self::Expired => Some("hop_expired"),
            Self::Revisited => Some("hop_revisited"),
        }
    }
}

/// Outcome of taking a flow record (endpoints.md §3.3).
#[derive(Debug)]
pub enum FlowTake {
    Found(FlowRecord),
    /// Absent: never created, already used, or undecryptable (`flow_replayed`).
    Missing,
    /// Present but older than `login_flow_ttl` (`flow_expired`). Deleted all the same.
    Expired,
}

/// Why a request session check ended without a valid session, for `session.expired`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExpiryKind {
    Idle,
    Absolute,
}

/// The full outcome of [`Sessions::check_request`].
#[derive(Debug)]
pub struct RequestSession {
    pub state: SessionState,
    /// Set when the session existed but has expired (`session.expired`).
    pub expired: Option<ExpiryKind>,
    /// A record failed to open (`store.unavailable` reason `integrity`).
    pub integrity_failure: bool,
}

/// Lifetimes and store settings (configuration.md §2.4, §2.5).
#[derive(Clone, Debug)]
pub struct SessionSettings {
    pub key_prefix: String,
    pub idle_timeout: Duration,
    pub absolute_timeout: Duration,
    pub login_flow_ttl: Duration,
    pub signin_hop_ttl: Duration,
    pub signin_code_ttl: Duration,
    /// `redis_replicas_ack`; 0 disables `WAIT`.
    pub replicas_ack: u32,
    /// Bound of `WAIT`: half the store timeout ([`redis_backend::wait_bound`]), so a
    /// replica shortfall is reported as such before the operation times out.
    pub wait_timeout: Duration,
}

impl Default for SessionSettings {
    fn default() -> Self {
        Self {
            key_prefix: "abalone:".to_owned(),
            idle_timeout: Duration::from_secs(2 * 3_600),
            absolute_timeout: Duration::from_secs(24 * 3_600),
            login_flow_ttl: Duration::from_secs(600),
            signin_hop_ttl: Duration::from_secs(300),
            signin_code_ttl: Duration::from_secs(30),
            replicas_ack: 0,
            wait_timeout: redis_backend::wait_bound(Duration::from_millis(500)),
        }
    }
}

impl SessionSettings {
    /// From the configuration.
    #[must_use]
    pub fn from_config(config: &Config) -> Self {
        let a = &config.auth;
        let s = &config.session_store;
        let redis = s.backend == abalone_core::config::StoreBackend::Redis;
        Self {
            key_prefix: s.key_prefix.clone(),
            idle_timeout: a.session_idle_timeout.get(),
            absolute_timeout: a.session_absolute_timeout.get(),
            login_flow_ttl: a.login_flow_ttl.get(),
            signin_hop_ttl: a.signin_hop_ttl.get(),
            signin_code_ttl: a.signin_code_ttl.get(),
            replicas_ack: if redis { s.redis_replicas_ack } else { 0 },
            wait_timeout: redis_backend::wait_bound(s.redis_timeout.get()),
        }
    }
}

/// A hop may be visited for the first time only this long after creation (endpoints.md
/// §3.1).
pub const HOP_FIRST_VISIT_SECS: u64 = 30;
/// `last_seen` is written at most this often (endpoints.md §7.3).
pub const TOUCH_INTERVAL_SECS: u64 = 60;
/// Back-channel `jti` replay window (endpoints.md §3.4).
pub const JTI_TTL: Duration = Duration::from_secs(600);
/// Compare-and-set retries for index updates.
const INDEX_RETRIES: usize = 16;
/// Live records (origin sessions, `sidmap`, `picture`) one central session may list in
/// its `idx-derived`. Real use stays in the tens; the cap bounds what one session's holder
/// can make every later sign-in and the revocation of that session rewrite.
pub const MAX_DERIVED_RECORDS: usize = 1_000;

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// The 32 bytes of a 64-character lowercase hex string.
fn unhex32(hex: &[u8]) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let nibble = |c: u8| match c {
        b'0'..=b'9' => Some(c.wrapping_sub(b'0')),
        b'a'..=b'f' => Some(c.wrapping_sub(b'a').wrapping_add(10)),
        _ => None,
    };
    let mut out = [0u8; 32];
    for (o, pair) in out.iter_mut().zip(hex.as_chunks::<2>().0) {
        let (h, l) = (pair.first()?, pair.get(1)?);
        *o = (nibble(*h)? << 4) | nibble(*l)?;
    }
    Some(out)
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let d = digest::digest(&digest::SHA256, bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

fn secs_until(expiry: UnixTime, now: UnixTime) -> Duration {
    Duration::from_secs(expiry.0.saturating_sub(now.0))
}

fn add(t: UnixTime, d: Duration) -> UnixTime {
    UnixTime(t.0.saturating_add(d.as_secs()))
}

/// The typed session API used by the proxy, the OIDC flow and the CLI.
#[derive(Debug)]
pub struct Sessions<B: Backend> {
    backend: B,
    sealer: Sealer,
    settings: SessionSettings,
}

impl<B: Backend> Sessions<B> {
    /// Wraps a backend with default settings.
    pub fn new(backend: B, sealer: Sealer) -> Self {
        Self::with_settings(backend, sealer, SessionSettings::default())
    }

    /// Wraps a backend.
    pub fn with_settings(backend: B, sealer: Sealer, settings: SessionSettings) -> Self {
        Self {
            backend,
            sealer,
            settings,
        }
    }

    /// The backend (admin CLI, tests).
    pub fn backend(&self) -> &B {
        &self.backend
    }

    /// The sealer.
    pub fn sealer(&self) -> &Sealer {
        &self.sealer
    }

    /// The settings.
    pub fn settings(&self) -> &SessionSettings {
        &self.settings
    }

    // ---- keys and sealed records -------------------------------------------------------

    /// The full store key of a record: `key_prefix` + type prefix + suffix.
    #[must_use]
    pub fn key(&self, record_type: RecordType, suffix: &str) -> StoreKey {
        let mut k = Vec::with_capacity(
            self.settings
                .key_prefix
                .len()
                .saturating_add(suffix.len())
                .saturating_add(4),
        );
        k.extend_from_slice(self.settings.key_prefix.as_bytes());
        k.extend_from_slice(record_type.key_prefix().as_bytes());
        k.extend_from_slice(suffix.as_bytes());
        StoreKey(k)
    }

    /// Store key of a central session.
    #[must_use]
    pub fn central_key(&self, central: &SessionDigest) -> StoreKey {
        self.key(RecordType::Central, &hex(&central.0))
    }

    /// Store key of an origin session.
    #[must_use]
    pub fn origin_key(&self, origin: &SessionDigest) -> StoreKey {
        self.key(RecordType::Origin, &hex(&origin.0))
    }

    fn hop_key(&self, hop: &HopId) -> StoreKey {
        self.key(RecordType::Hop, &hex(&hop.0))
    }

    fn code_key(&self, code: &OneTimeCode) -> StoreKey {
        self.key(RecordType::Code, &hex(&sha256(code.expose())))
    }

    fn flow_key(&self, state: &[u8]) -> StoreKey {
        self.key(RecordType::Flow, &hex(&sha256(state)))
    }

    fn derived_key(&self, central: &SessionDigest) -> StoreKey {
        self.key(RecordType::IdxDerived, &hex(&central.0))
    }

    fn picture_key(&self, central: &SessionDigest) -> StoreKey {
        self.key(RecordType::Picture, &hex(&central.0))
    }

    fn sidmap_key(&self, sid: &str) -> StoreKey {
        self.key(RecordType::SidMap, &hex(sid.as_bytes()))
    }

    fn seal<T: Serialize>(
        &self,
        t: RecordType,
        key: &StoreKey,
        value: &T,
    ) -> Result<Sealed, StoreError> {
        let plain = wire::to_bytes(value)?;
        self.sealer.seal(t, key, &plain)
    }

    /// Opens and decodes a value read from the store: the one read path of every record
    /// type, whichever backend stored it (resolution F11). A value that fails to decrypt,
    /// to decode or to convert is an integrity failure: counted under its type
    /// (`abalone_store_integrity_failures_total{type}`, endpoints.md §7.2) and read as
    /// `None`.
    fn open_as<W, R>(&self, t: RecordType, key: &StoreKey, value: &Sealed) -> Option<R>
    where
        W: for<'a> serde::Deserialize<'a>,
        R: TryFrom<W>,
    {
        // `Sealer::open` counts what fails to decrypt; what decrypts but is not a valid
        // record of its type is counted here.
        let plain = self.sealer.open(t, key, value).ok()?;
        let record = wire::from_bytes::<W>(&plain)
            .ok()
            .and_then(|w| R::try_from(w).ok());
        if record.is_none() {
            self.sealer.count_failure(t);
        }
        record
    }

    /// [`Self::open_as`] for a read that may have found nothing.
    fn open<W, R>(&self, t: RecordType, key: &StoreKey, value: Option<&Sealed>) -> Opened<R>
    where
        W: for<'a> serde::Deserialize<'a>,
        R: TryFrom<W>,
    {
        match value {
            None => Opened::Absent,
            Some(v) => self
                .open_as::<W, R>(t, key, v)
                .map_or(Opened::Integrity, Opened::Value),
        }
    }

    /// [`Self::open`] for an index, which also checks that every member is one the index
    /// may hold: a central digest (32 bytes) in `idx-psid` and `idx-sub`, the full key of
    /// an origin, `sidmap` or `picture` record in `idx-derived`. Revocation deletes what
    /// `idx-derived` names, so a member naming anything else (another session's central
    /// record) makes the whole index an integrity failure, counted under its type.
    fn open_index(&self, t: RecordType, key: &StoreKey, value: Option<&Sealed>) -> Opened<Index> {
        let index = match self.open::<IndexWire, Index>(t, key, value) {
            Opened::Value(i) => i,
            other => return other,
        };
        let derived = [RecordType::Origin, RecordType::SidMap, RecordType::Picture]
            .map(|rt| self.key(rt, "").0);
        let valid = |m: &[u8]| match t {
            RecordType::IdxDerived => derived
                .iter()
                .any(|p| m.len() > p.len() && m.starts_with(p)),
            _ => m.len() == 32,
        };
        if index.members().all(valid) {
            Opened::Value(index)
        } else {
            self.sealer.count_failure(t);
            Opened::Integrity
        }
    }

    /// [`Self::open`] for a payload record. A `jti` marker carries no bytes, a logout
    /// marker exactly 8 (the logout token's `iat`, big-endian).
    fn open_blob(&self, t: RecordType, key: &StoreKey, value: Option<&Sealed>) -> Opened<Blob> {
        match self.open::<BlobWire, Blob>(t, key, value) {
            Opened::Value(b) if t == RecordType::Jti && !b.bytes.is_empty() => {
                self.sealer.count_failure(t);
                Opened::Integrity
            }
            Opened::Value(b) if t == RecordType::LogoutMark && b.bytes.len() != 8 => {
                self.sealer.count_failure(t);
                Opened::Integrity
            }
            other => other,
        }
    }

    async fn get_one(&self, key: &StoreKey) -> Result<Option<Sealed>, StoreError> {
        let mut v = self.backend.get_many(std::slice::from_ref(key)).await?;
        Ok(v.pop().flatten())
    }

    async fn lease_get_one(
        lease: &Lease<'_, B>,
        key: &StoreKey,
    ) -> Result<Option<Sealed>, StoreError> {
        let mut v = lease.get_many(std::slice::from_ref(key)).await?;
        Ok(v.pop().flatten())
    }

    async fn take_one(&self, key: &StoreKey) -> Result<Option<Sealed>, StoreError> {
        let mut v = self.backend.take_many(std::slice::from_ref(key)).await?;
        Ok(v.pop().flatten())
    }

    fn central_ttl(&self, record: &CentralRecord, now: UnixTime) -> Duration {
        let idle_end = add(record.last_seen, self.settings.idle_timeout);
        secs_until(idle_end.min(record.absolute_expiry), now)
    }

    /// Expiry state of a central record at `now`.
    fn central_expired(&self, record: &CentralRecord, now: UnixTime) -> Option<ExpiryKind> {
        if now >= record.absolute_expiry {
            Some(ExpiryKind::Absolute)
        } else if now >= add(record.last_seen, self.settings.idle_timeout) {
            Some(ExpiryKind::Idle)
        } else {
            None
        }
    }

    /// Absolute expiry for a central session created at `now`.
    #[must_use]
    pub fn central_absolute_expiry(&self, now: UnixTime) -> UnixTime {
        add(now, self.settings.absolute_timeout)
    }

    // ---- request path -----------------------------------------------------------------

    /// Reads origin + central session for a `browser` request, checks both, the provider
    /// match and expiry from the sealed content, and updates `last_seen` at most once per
    /// 60 s by compare-and-set (endpoints.md §7.3).
    pub async fn load_for_request(
        &self,
        origin_id: &SessionId,
        origin: &str,
        now: UnixTime,
    ) -> SessionState {
        self.check_request(origin_id, origin, now).await.state
    }

    /// [`Self::load_for_request`] with the details the caller audits.
    pub async fn check_request(
        &self,
        origin_id: &SessionId,
        origin: &str,
        now: UnixTime,
    ) -> RequestSession {
        let absent = |expired, integrity_failure| RequestSession {
            state: SessionState::Absent,
            expired,
            integrity_failure,
        };
        let unavailable = RequestSession {
            state: SessionState::StoreUnavailable,
            expired: None,
            integrity_failure: false,
        };
        // Two reads: the central digest is inside the sealed origin record, so the pair
        // cannot be fetched in one round trip (contract note, endpoints.md §7.3).
        let okey = self.origin_key(&origin_id.digest());
        let Ok(ov) = self.get_one(&okey).await else {
            return unavailable;
        };
        let o: OriginRecord =
            match self.open::<OriginWire, _>(RecordType::Origin, &okey, ov.as_ref()) {
                Opened::Value(o) => o,
                Opened::Absent => return absent(None, false),
                Opened::Integrity => return absent(None, true),
            };
        if o.origin != origin {
            return absent(None, false);
        }
        if now >= o.absolute_expiry {
            return absent(Some(ExpiryKind::Absolute), false);
        }
        let ckey = self.central_key(&o.central);
        let Ok(cv) = self.get_one(&ckey).await else {
            return unavailable;
        };
        let c: CentralRecord =
            match self.open::<CentralWire, _>(RecordType::Central, &ckey, cv.as_ref()) {
                Opened::Value(c) => c,
                Opened::Absent => return absent(None, false),
                Opened::Integrity => return absent(None, true),
            };
        if c.provider != o.provider {
            return absent(None, false);
        }
        if let Some(kind) = self.central_expired(&c, now) {
            return absent(Some(kind), false);
        }
        if let Some(old) = cv {
            self.touch(&ckey, &old, &c, now).await;
        }
        let principal = Principal {
            sub: abalone_jwt::derive_subject(&c.identity),
            idp: c.identity.clone(),
            kind: PrincipalKind::User,
        };
        RequestSession {
            state: SessionState::Valid(Box::new(SessionView {
                central: o.central,
                provider: c.provider,
                principal,
                auth_time: c.auth_time,
                auth_time_asserted: c.auth_time_asserted,
                groups: c.groups,
                claims: c.claims,
                absolute_expiry: c.absolute_expiry,
            })),
            expired: None,
            integrity_failure: false,
        }
    }

    /// Idle touch: compare-and-set on the exact value read, so concurrent touches from
    /// several replicas cannot extend anything beyond one write; `absolute_expiry` is
    /// copied unchanged. Failures are ignored (the session was valid when read).
    async fn touch(&self, key: &StoreKey, old: &Sealed, c: &CentralRecord, now: UnixTime) {
        if now < UnixTime(c.last_seen.0.saturating_add(TOUCH_INTERVAL_SECS)) {
            return;
        }
        let mut updated = c.clone();
        updated.last_seen = now;
        let ttl = self.central_ttl(&updated, now);
        let Ok(sealed) = self.seal(RecordType::Central, key, &CentralWire::from(&updated)) else {
            return;
        };
        let _ = self.backend.compare_and_set(key, old, sealed, ttl).await;
    }

    // ---- central sessions -------------------------------------------------------------

    /// Creates a central session after a successful callback; returns the new identifier
    /// (never one sent by the browser).
    pub async fn create_central(&self, record: CentralRecord) -> Result<SessionId, StoreError> {
        let now = record.last_seen;
        let id = SessionId::generate()?;
        let digest = id.digest();
        let key = self.central_key(&digest);
        let ttl = self.central_ttl(&record, now);
        if ttl.is_zero() {
            return Err(StoreError::Protocol);
        }
        let sealed = self.seal(RecordType::Central, &key, &CentralWire::from(&record))?;
        self.backend.put(&key, sealed, ttl).await?;
        let indexed = self.index_central(&record, &digest, now).await;
        if let Err(e) = indexed {
            // A session the revocation indexes do not list is never handed out; the
            // deletion is best effort (nobody holds the id, and the record expires).
            let _ = self.backend.delete_many(std::slice::from_ref(&key)).await;
            return Err(e);
        }
        Ok(id)
    }

    /// Adds a new central session to `idx-sub` and, with a provider `sid`, `idx-psid`.
    async fn index_central(
        &self,
        record: &CentralRecord,
        digest: &SessionDigest,
        now: UnixTime,
    ) -> Result<(), StoreError> {
        let iss = &record.identity.iss;
        if let Some(name) = self.sealer.index_names(iss, &record.identity.sub).first() {
            let k = self.key(RecordType::IdxSubject, &hex(name));
            self.index_add(
                RecordType::IdxSubject,
                &k,
                &digest.0,
                record.absolute_expiry,
                now,
            )
            .await?;
        }
        if let Some(psid) = &record.provider_sid
            && let Some(name) = self.sealer.index_names(iss, psid).first()
        {
            let k = self.key(RecordType::IdxProviderSid, &hex(name));
            self.index_add(
                RecordType::IdxProviderSid,
                &k,
                &digest.0,
                record.absolute_expiry,
                now,
            )
            .await?;
        }
        Ok(())
    }

    /// Login completion (endpoints.md §3.3, success): if the browser holds a valid central
    /// session `previous` for the same provider, it is revoked with its derived sessions
    /// first, so a central cookie never outlives a new login in its browser. The reason is
    /// `subject_changed` for another (`iss`, `sub`), `superseded` for the same identity.
    /// Returns the new id and what was revoked, if anything.
    ///
    /// `issued_at` is the ID token's `iat`. Once the new session is written and indexed,
    /// the logout markers of its identity are read (§3.4): if the provider logged it out
    /// by back-channel at or after `issued_at`, the logout may have scanned the indexes
    /// before this session was in them, so the session is revoked again and the result is
    /// [`StoreError::LoggedOut`]. The logout writes its marker before it scans, so one of
    /// the two always sees the other. Both times come from the provider's clock.
    pub async fn login_central(
        &self,
        record: CentralRecord,
        previous: Option<&SessionId>,
        issued_at: UnixTime,
    ) -> Result<(SessionId, Option<Revoked>), StoreError> {
        let now = record.last_seen;
        let mut revoked = None;
        if let Some(prev) = previous
            && let Some(old) = self.central_by_id(prev, now).await?
            && old.provider == record.provider
        {
            let reason = if old.identity == record.identity {
                RevokeReason::Superseded
            } else {
                RevokeReason::SubjectChanged
            };
            let count = self.revoke_central(&prev.digest(), reason).await?;
            revoked = (count > 0).then_some(Revoked { count, reason });
        }
        let marks = self.logout_mark_keys(
            record.provider.as_str(),
            &record.identity.iss,
            &record.identity.sub,
            record.provider_sid.as_deref(),
        );
        let id = self.create_central(record).await?;
        let logged_out = match self.logged_out_since(&marks, issued_at).await {
            Ok(l) => l,
            Err(e) => {
                // Fail closed: the session is not handed out.
                let _ = self
                    .revoke_central(&id.digest(), RevokeReason::ProviderBackchannel)
                    .await;
                return Err(e);
            }
        };
        if logged_out {
            self.revoke_central(&id.digest(), RevokeReason::ProviderBackchannel)
                .await?;
            return Err(StoreError::LoggedOut);
        }
        Ok((id, revoked))
    }

    /// The valid central session for a cookie value, if any (hop at the auth origin).
    pub async fn central_by_id(
        &self,
        id: &SessionId,
        now: UnixTime,
    ) -> Result<Option<CentralRecord>, StoreError> {
        self.central_by_digest(&id.digest(), now).await
    }

    /// The valid central session with this digest, if any (logout `id_token_hint`, lookup).
    pub async fn central_by_digest(
        &self,
        digest: &SessionDigest,
        now: UnixTime,
    ) -> Result<Option<CentralRecord>, StoreError> {
        let key = self.central_key(digest);
        let v = self.get_one(&key).await?;
        Ok(
            match self.open::<CentralWire, CentralRecord>(RecordType::Central, &key, v.as_ref()) {
                Opened::Value(c) if self.central_expired(&c, now).is_none() => Some(c),
                _ => None,
            },
        )
    }

    /// Every valid central session (administration CLI), at most `limit`: the digest and
    /// the record. Records that fail to open or have expired are skipped.
    pub async fn list_central(
        &self,
        limit: usize,
        now: UnixTime,
    ) -> Result<Vec<(SessionDigest, CentralRecord)>, StoreError> {
        let prefix = self.key(RecordType::Central, "");
        let keys = self.backend.scan_prefix(&prefix.0, limit).await?;
        self.open_centrals(&prefix, &keys, now).await
    }

    /// Administrative revocation must reach records sealed by other replicas
    /// during key rotation. Use only canonical keys in this deployment, never
    /// the result of a listing that filters by readability or local time.
    pub async fn central_digest_page(
        &self,
        cursor: ScanCursor,
    ) -> Result<(Vec<SessionDigest>, Option<ScanCursor>), StoreError> {
        let prefix = self.key(RecordType::Central, "");
        let (keys, next) = self.backend.scan_page(&prefix.0, cursor).await?;
        let digests = keys
            .iter()
            .filter_map(|key| key.0.strip_prefix(prefix.0.as_slice()).and_then(unhex32))
            .map(SessionDigest)
            .collect();
        Ok((digests, next))
    }

    /// One page of a complete walk over the central sessions, with no cap
    /// ([`Backend::scan_page`]):
    /// the valid sessions of the page, read as [`Self::list_central`] reads them, and the
    /// cursor of the next page, `None` once the walk is complete. A session may appear in
    /// two pages.
    pub async fn central_page(
        &self,
        cursor: ScanCursor,
        now: UnixTime,
    ) -> Result<(Vec<(SessionDigest, CentralRecord)>, Option<ScanCursor>), StoreError> {
        let prefix = self.key(RecordType::Central, "");
        let (keys, next) = self.backend.scan_page(&prefix.0, cursor).await?;
        Ok((self.open_centrals(&prefix, &keys, now).await?, next))
    }

    /// The valid central sessions among `keys` (all under `prefix`): records that fail to
    /// open or have expired are skipped.
    async fn open_centrals(
        &self,
        prefix: &StoreKey,
        keys: &[StoreKey],
        now: UnixTime,
    ) -> Result<Vec<(SessionDigest, CentralRecord)>, StoreError> {
        let mut out = Vec::new();
        for chunk in keys.chunks(64) {
            let values = self.backend.get_many(chunk).await?;
            for (key, value) in chunk.iter().zip(values) {
                let Some(digest) = key
                    .0
                    .get(prefix.0.len()..)
                    .and_then(unhex32)
                    .map(SessionDigest)
                else {
                    continue;
                };
                if let Opened::Value(c) = self.open::<CentralWire, CentralRecord>(
                    RecordType::Central,
                    key,
                    value.as_ref(),
                ) && self.central_expired(&c, now).is_none()
                {
                    out.push((digest, c));
                }
            }
        }
        Ok(out)
    }

    // ---- indexes ----------------------------------------------------------------------

    /// Adds `member` by compare-and-set. An index that fails to open is never overwritten
    /// (that would drop the members it holds, which a later revocation would then miss):
    /// the operation fails with [`StoreError::Integrity`].
    async fn index_add(
        &self,
        t: RecordType,
        key: &StoreKey,
        member: &[u8],
        expiry: UnixTime,
        now: UnixTime,
    ) -> Result<(), StoreError> {
        for _ in 0..INDEX_RETRIES {
            let current = self.get_one(key).await?;
            let mut idx = match self.open_index(t, key, current.as_ref()) {
                Opened::Value(i) => i,
                Opened::Absent => Index::default(),
                Opened::Integrity => return Err(StoreError::Integrity),
            };
            idx.insert(member, expiry, now);
            if t == RecordType::IdxDerived && idx.len() > MAX_DERIVED_RECORDS {
                return Err(StoreError::Limit);
            }
            let ttl = secs_until(UnixTime(idx.longest()), now);
            let sealed = self.seal(t, key, &IndexWire::from(&idx))?;
            let done = match &current {
                Some(old) => self.backend.compare_and_set(key, old, sealed, ttl).await?,
                None => self.backend.put_if_absent(key, sealed, ttl).await?,
            };
            if done {
                return Ok(());
            }
        }
        Err(StoreError::Protocol)
    }

    /// Removes `gone` from an index by compare-and-set on the sealed value (the loop of
    /// [`Self::index_add`]), so a member added concurrently is kept. An index left empty is
    /// written with a zero TTL, which expires it at once. An index that fails to open is
    /// left as it is and reported ([`StoreError::Integrity`]).
    async fn index_remove(
        &self,
        lease: &Lease<'_, B>,
        t: RecordType,
        key: &StoreKey,
        gone: &[Vec<u8>],
        now: UnixTime,
    ) -> Result<(), StoreError> {
        if gone.is_empty() {
            return Ok(());
        }
        for _ in 0..INDEX_RETRIES {
            let Some(current) = Self::lease_get_one(lease, key).await? else {
                return Ok(());
            };
            let mut idx = match self.open_index(t, key, Some(&current)) {
                Opened::Value(i) => i,
                Opened::Absent => return Ok(()),
                Opened::Integrity => return Err(StoreError::Integrity),
            };
            idx.remove(gone, now);
            let ttl = secs_until(UnixTime(idx.longest()), now);
            let sealed = self.seal(t, key, &IndexWire::from(&idx))?;
            if lease.compare_and_set(key, &current, sealed, ttl).await? {
                return Ok(());
            }
        }
        Err(StoreError::Protocol)
    }

    /// The members of a revocation index. An absent index has none; one that fails to open
    /// is [`StoreError::Integrity`], never "no members" (CX-ST-01): it may list sessions
    /// that are still live.
    async fn index_members(
        &self,
        lease: &Lease<'_, B>,
        t: RecordType,
        key: &StoreKey,
    ) -> Result<Vec<Vec<u8>>, StoreError> {
        let v = Self::lease_get_one(lease, key).await?;
        match self.open_index(t, key, v.as_ref()) {
            Opened::Value(i) => Ok(i.members().map(<[u8]>::to_vec).collect()),
            Opened::Absent => Ok(Vec::new()),
            Opened::Integrity => Err(StoreError::Integrity),
        }
    }

    /// Writes a record derived from `central` (origin, `sidmap`, `picture`) and adds it to
    /// the central session's `idx-derived`. If it cannot be indexed, revocation would not
    /// find it: the record is deleted again (best effort) and the error returned.
    async fn put_derived(
        &self,
        central: &SessionDigest,
        key: &StoreKey,
        sealed: Sealed,
        expiry: UnixTime,
        now: UnixTime,
    ) -> Result<(), StoreError> {
        self.backend
            .put(key, sealed, secs_until(expiry, now))
            .await?;
        let k = self.derived_key(central);
        let indexed = self
            .index_add(RecordType::IdxDerived, &k, &key.0, expiry, now)
            .await;
        if indexed.is_err() {
            let _ = self.backend.delete_many(std::slice::from_ref(key)).await;
        }
        indexed
    }

    // ---- hop, code, flow --------------------------------------------------------------

    /// Stores a hop record (endpoints.md §2.1).
    pub async fn create_hop(&self, record: HopRecord) -> Result<(), StoreError> {
        let key = self.hop_key(&record.hop_id);
        let sealed = self.seal(RecordType::Hop, &key, &HopWire::from(&record))?;
        self.backend
            .put(&key, sealed, self.settings.signin_hop_ttl)
            .await
    }

    /// First visit of a hop at the auth origin: within 30 s of creation, marks it visited
    /// (endpoints.md §3.1). Later visits are refused.
    pub async fn visit_hop(&self, hop_id: &HopId, now: UnixTime) -> Result<HopVisit, StoreError> {
        let key = self.hop_key(hop_id);
        let Some(old) = self.get_one(&key).await? else {
            return Ok(HopVisit::Unknown);
        };
        let hop: HopRecord = match self.open::<HopWire, _>(RecordType::Hop, &key, Some(&old)) {
            Opened::Value(h) => h,
            _ => return Ok(HopVisit::Unknown),
        };
        if hop.hop_id != *hop_id {
            return Ok(HopVisit::Unknown);
        }
        if hop.visited {
            return Ok(HopVisit::Revisited);
        }
        let first_visit_end = UnixTime(hop.created_at.0.saturating_add(HOP_FIRST_VISIT_SECS));
        if now > first_visit_end || now >= add(hop.created_at, self.settings.signin_hop_ttl) {
            return Ok(HopVisit::Expired);
        }
        let mut visited = hop.clone();
        visited.visited = true;
        let ttl = secs_until(add(hop.created_at, self.settings.signin_hop_ttl), now);
        let sealed = self.seal(RecordType::Hop, &key, &HopWire::from(&visited))?;
        if self
            .backend
            .compare_and_set(&key, &old, sealed, ttl)
            .await?
        {
            Ok(HopVisit::First(visited))
        } else {
            Ok(HopVisit::Revisited)
        }
    }

    /// Reads a hop that is still within `signin_hop_ttl`, without visit rules: the OIDC
    /// callback continues the hop it started from (endpoints.md §3.3, success).
    pub async fn get_hop(
        &self,
        hop_id: &HopId,
        now: UnixTime,
    ) -> Result<Option<HopRecord>, StoreError> {
        let key = self.hop_key(hop_id);
        let v = self.get_one(&key).await?;
        Ok(
            match self.open::<HopWire, HopRecord>(RecordType::Hop, &key, v.as_ref()) {
                Opened::Value(h)
                    if h.hop_id == *hop_id
                        && now < add(h.created_at, self.settings.signin_hop_ttl) =>
                {
                    Some(h)
                }
                _ => None,
            },
        )
    }

    /// Deletes an origin session record (a cookie being replaced on its origin).
    pub async fn delete_origin(&self, origin_id: &SessionId) -> Result<(), StoreError> {
        self.backend
            .delete_many(&[self.origin_key(&origin_id.digest())])
            .await
    }

    /// Stores a one-time code and returns it (endpoints.md §3.1).
    pub async fn create_code(&self, record: CodeRecord) -> Result<OneTimeCode, StoreError> {
        let code = OneTimeCode::generate()?;
        let key = self.code_key(&code);
        let sealed = self.seal(RecordType::Code, &key, &CodeWire::from(&record))?;
        self.backend
            .put(&key, sealed, self.settings.signin_code_ttl)
            .await?;
        Ok(code)
    }

    /// Redeems a code: code and hop deleted atomically on first use, success or failure
    /// (endpoints.md §2.3).
    pub async fn redeem_code(
        &self,
        code: &OneTimeCode,
        hop_id: &HopId,
        hop_state: &[u8],
        origin: &str,
        now: UnixTime,
    ) -> Result<Redemption, StoreError> {
        let ckey = self.code_key(code);
        let hkey = self.hop_key(hop_id);
        let taken = self
            .backend
            .take_many(&[ckey.clone(), hkey.clone()])
            .await?;
        let mut taken = taken.into_iter();
        let (cv, hv) = (taken.next().flatten(), taken.next().flatten());
        let refused = |r| Ok(Redemption::Refused(r));

        let hop: HopRecord = match self.open::<HopWire, _>(RecordType::Hop, &hkey, hv.as_ref()) {
            Opened::Value(h) => h,
            _ => return refused("hop_unknown"),
        };
        if hop.hop_id != *hop_id {
            return refused("hop_unknown");
        }
        if now >= add(hop.created_at, self.settings.signin_hop_ttl) {
            return refused("hop_expired");
        }
        if verify_slices_are_equal(&sha256(hop_state), &hop.state_digest).is_err() {
            return refused("state_mismatch");
        }
        let c: CodeRecord = match self.open::<CodeWire, _>(RecordType::Code, &ckey, cv.as_ref()) {
            Opened::Value(c) => c,
            _ => return refused("code_invalid"),
        };
        if c.hop_id != *hop_id || !hop.visited {
            return refused("code_invalid");
        }
        if now >= c.expires {
            return refused("code_expired");
        }
        if c.target_origin != origin || hop.target_origin != origin {
            return refused("origin_mismatch");
        }
        if c.provider != hop.provider {
            return refused("provider_mismatch");
        }
        let Some(central) = self.central_by_digest(&c.central, now).await? else {
            return refused("session_invalid");
        };
        if central.provider != c.provider {
            return refused("session_invalid");
        }
        let origin_id = SessionId::generate()?;
        let okey = self.origin_key(&origin_id.digest());
        let record = OriginRecord {
            central: c.central,
            provider: c.provider,
            origin: origin.to_owned(),
            created_at: now,
            absolute_expiry: central.absolute_expiry,
        };
        let sealed = self.seal(RecordType::Origin, &okey, &OriginWire::from(&record))?;
        self.put_derived(&c.central, &okey, sealed, record.absolute_expiry, now)
            .await?;
        Ok(Redemption::Created {
            origin_id,
            return_path: hop.return_path,
            absolute_expiry: record.absolute_expiry,
        })
    }

    /// Store an encrypted, single-use logout continuation in a separate flow
    /// namespace. Only the random state travels through the provider.
    pub async fn create_logout_flow(
        &self,
        state: &[u8],
        flow: &LogoutFlow,
        now: UnixTime,
    ) -> Result<(), StoreError> {
        let key = self.logout_flow_key(state);
        let ttl = Duration::from_secs(300);
        let value = self.seal(RecordType::Flow, &key, &(flow, add(now, ttl).0))?;
        self.backend.put(&key, value, ttl).await
    }

    fn logout_flow_key(&self, state: &[u8]) -> StoreKey {
        self.key(
            RecordType::Flow,
            &format!("logout-v2-{}", hex(&sha256(state))),
        )
    }

    /// A missing, already consumed or expired state cannot select a destination.
    pub async fn take_logout_flow(
        &self,
        state: &[u8],
        now: UnixTime,
    ) -> Result<Option<LogoutFlow>, StoreError> {
        let key = self.logout_flow_key(state);
        let value = self.take_one(&key).await?;
        type Destination = (LogoutFlow, u64);
        Ok(
            match self.open::<Destination, Destination>(RecordType::Flow, &key, value.as_ref()) {
                Opened::Value((flow, expiry)) if now.0 < expiry => Some(flow),
                _ => None,
            },
        )
    }

    /// Stores an OIDC flow record keyed by the SHA-256 of `state` (endpoints.md §3.2).
    pub async fn create_flow(&self, state: &[u8], record: FlowRecord) -> Result<(), StoreError> {
        let key = self.flow_key(state);
        let sealed = self.seal(RecordType::Flow, &key, &FlowWire::from(&record))?;
        self.backend
            .put(&key, sealed, self.settings.login_flow_ttl)
            .await
    }

    /// Takes the flow for `state` (deleted atomically on first use).
    pub async fn take_flow(&self, state: &[u8], now: UnixTime) -> Result<FlowTake, StoreError> {
        let key = self.flow_key(state);
        let v = self.take_one(&key).await?;
        Ok(
            match self.open::<FlowWire, FlowRecord>(RecordType::Flow, &key, v.as_ref()) {
                Opened::Value(f) if now >= add(f.requested_at, self.settings.login_flow_ttl) => {
                    FlowTake::Expired
                }
                Opened::Value(f) => FlowTake::Found(f),
                _ => FlowTake::Missing,
            },
        )
    }

    // ---- sid map and picture (lookup API) -----------------------------------------------

    /// Records the `sid` → central session mapping when an assertion is first issued.
    pub async fn record_sid(&self, record: SidMapRecord, now: UnixTime) -> Result<(), StoreError> {
        let key = self.sidmap_key(&record.sid);
        let sealed = self.seal(RecordType::SidMap, &key, &SidMapWire::from(&record))?;
        self.put_derived(&record.central, &key, sealed, record.expires, now)
            .await
    }

    /// Resolves a `sid` for the lookup API (lookup-api.md §2 item 3): the mapping must be
    /// for `audience`, unexpired, and its central session still valid.
    pub async fn resolve_sid(
        &self,
        sid: &str,
        audience: &str,
        now: UnixTime,
    ) -> Result<Option<SessionDigest>, StoreError> {
        let key = self.sidmap_key(sid);
        let v = self.get_one(&key).await?;
        let m: SidMapRecord = match self.open::<SidMapWire, _>(RecordType::SidMap, &key, v.as_ref())
        {
            Opened::Value(m) => m,
            _ => return Ok(None),
        };
        if m.sid != sid || m.audience != audience || now >= m.expires {
            return Ok(None);
        }
        Ok(self
            .central_by_digest(&m.central, now)
            .await?
            .map(|_| m.central))
    }

    async fn put_blob(
        &self,
        t: RecordType,
        key: &StoreKey,
        central: &SessionDigest,
        bytes: &[u8],
        expires: UnixTime,
        now: UnixTime,
    ) -> Result<(), StoreError> {
        let sealed = self.seal(t, key, &BlobWire::new(bytes, expires))?;
        self.put_derived(central, key, sealed, expires, now).await
    }

    async fn get_blob(
        &self,
        t: RecordType,
        key: &StoreKey,
        now: UnixTime,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        let v = self.get_one(key).await?;
        Ok(match self.open_blob(t, key, v.as_ref()) {
            Opened::Value(blob) if now < blob.expires => Some(blob.bytes),
            _ => None,
        })
    }

    /// Stores a profile picture (type and bytes, encoded by the caller).
    pub async fn put_picture(
        &self,
        central: &SessionDigest,
        picture: &[u8],
        expires: UnixTime,
        now: UnixTime,
    ) -> Result<(), StoreError> {
        let key = self.picture_key(central);
        self.put_blob(RecordType::Picture, &key, central, picture, expires, now)
            .await
    }

    /// Reads a profile picture.
    pub async fn get_picture(
        &self,
        central: &SessionDigest,
        now: UnixTime,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        let key = self.picture_key(central);
        self.get_blob(RecordType::Picture, &key, now).await
    }

    // ---- revocation -------------------------------------------------------------------

    /// Deletes a central session and everything in its derived index, through `lease`;
    /// returns how many sessions (central plus origin) existed. No `WAIT`. If the derived
    /// index fails to open, the central record, its `picture` and the unreadable index are
    /// deleted all the same (the central record is authoritative, so every derived session
    /// ends on its next request) and the result says so.
    async fn revoke_inner(
        &self,
        lease: &Lease<'_, B>,
        central: &SessionDigest,
    ) -> Result<Swept, StoreError> {
        let ckey = self.central_key(central);
        let dkey = self.derived_key(central);
        let (derived, integrity) = match self
            .index_members(lease, RecordType::IdxDerived, &dkey)
            .await
        {
            Ok(m) => (m, false),
            Err(StoreError::Integrity) => (Vec::new(), true),
            Err(e) => return Err(e),
        };
        let origin_prefix = self.key(RecordType::Origin, "").0;
        let mut keys = vec![ckey.clone(), dkey, self.picture_key(central)];
        keys.extend(derived.into_iter().map(StoreKey));
        let taken = lease.take_many(&keys).await?;
        let mut count: u32 = 0;
        for (k, v) in keys.iter().zip(taken) {
            let is_session = *k == ckey || k.0.starts_with(&origin_prefix);
            if is_session && v.is_some() {
                count = count.saturating_add(1);
            }
        }
        Ok(Swept { count, integrity })
    }

    /// `WAIT` on the revocation's lease, then the outcome: a `WAIT` failure first (the
    /// deletions may not survive a failover), then an integrity failure met on the way.
    async fn finish_revocation(
        &self,
        lease: &Lease<'_, B>,
        swept: Swept,
    ) -> Result<u32, StoreError> {
        lease
            .wait_replicated(self.settings.replicas_ack, self.settings.wait_timeout)
            .await?;
        if swept.integrity {
            return Err(StoreError::Integrity);
        }
        Ok(swept.count)
    }

    /// Revokes a central session and everything derived from it, then `WAIT`s, all on one
    /// [`Lease`]. Returns the number of sessions revoked (central plus origin). Derived
    /// sessions also end on their next request because the central record is gone
    /// (endpoints.md §7.3). If the derived index fails to open, the central session is
    /// revoked all the same and the result is [`StoreError::Integrity`].
    pub async fn revoke_central(
        &self,
        central: &SessionDigest,
        reason: RevokeReason,
    ) -> Result<u32, StoreError> {
        self.revoke_central_checked(central, reason)
            .await
            .map_err(|f| f.error)
    }

    /// [`Self::revoke_central`], saying on failure whether the deletions were applied
    /// ([`RevokeFailure::deleted`]). Before them: no lease within the store timeout (every
    /// revocation connection busy), or a store error while reading `idx-derived` or
    /// running the deletion; the session may still be valid. After them: a `WAIT` failure,
    /// or an `idx-derived` that failed to open (integrity), met once the central record
    /// was deleted. Logout uses the difference (CX-FN-01, endpoints.md §2.5).
    pub async fn revoke_central_checked(
        &self,
        central: &SessionDigest,
        reason: RevokeReason,
    ) -> Result<u32, RevokeFailure> {
        let _ = reason;
        let before = |error| RevokeFailure {
            error,
            deleted: false,
        };
        let lease = self
            .backend
            .lease(self.settings.replicas_ack)
            .await
            .map_err(before)?;
        let swept = self.revoke_inner(&lease, central).await.map_err(before)?;
        self.finish_revocation(&lease, swept)
            .await
            .map_err(|error| RevokeFailure {
                error,
                deleted: true,
            })
    }

    /// Back-channel logout (endpoints.md §3.4): every central session *of this provider*
    /// through `idx-psid` when `sid` is given, else `idx-sub`, scoped to the provider id and
    /// its issuer. Two providers may share an issuer (two clients of one tenant); a logout
    /// token for one never revokes the other's sessions.
    pub async fn revoke_for_provider(
        &self,
        provider: &Id,
        issuer: &str,
        sub: Option<&str>,
        provider_sid: Option<&str>,
        reason: RevokeReason,
    ) -> Result<u32, StoreError> {
        let _ = reason;
        self.revoke_marked(Some(provider), issuer, sub, provider_sid, None)
            .await
    }

    /// Back-channel logout (endpoints.md §3.4): [`Self::revoke_for_provider`], after a
    /// logout marker for the token's `sid` (or, without one, its `sub`) holding its `iat`
    /// is written on the same connection. A login whose ID token was issued at or before
    /// that `iat` and whose session the scan below missed finds the marker
    /// ([`Self::login_central`]).
    pub async fn revoke_for_logout(
        &self,
        provider: &Id,
        issuer: &str,
        sub: Option<&str>,
        provider_sid: Option<&str>,
        issued_at: UnixTime,
    ) -> Result<u32, StoreError> {
        self.revoke_marked(Some(provider), issuer, sub, provider_sid, Some(issued_at))
            .await
    }

    /// `sessions revoke --user`: like [`Self::revoke_for_provider`] for every provider whose
    /// sessions carry this issuer.
    pub async fn revoke_by_provider(
        &self,
        issuer: &str,
        sub: Option<&str>,
        provider_sid: Option<&str>,
        reason: RevokeReason,
    ) -> Result<u32, StoreError> {
        let _ = reason;
        self.revoke_marked(None, issuer, sub, provider_sid, None)
            .await
    }

    /// Revokes the matching members of `idx-psid` or `idx-sub`, then removes from the index
    /// only the members it revoked and those whose central session no longer exists (§7.1
    /// pruning), by compare-and-set: a login that adds itself to the index meanwhile stays
    /// findable by the next revocation. Everything runs on one [`Lease`], `WAIT` included.
    ///
    /// An index that fails to open, or a member whose central record fails to open, is
    /// not "no session" (CX-ST-01): the member stays in the index, every session that
    /// could be read is still revoked, and the result is [`StoreError::Integrity`], so
    /// back-channel logout answers 503 and the provider retries.
    async fn revoke_marked(
        &self,
        provider: Option<&Id>,
        issuer: &str,
        sub: Option<&str>,
        provider_sid: Option<&str>,
        mark: Option<UnixTime>,
    ) -> Result<u32, StoreError> {
        let (t, value) = match (provider_sid, sub) {
            (Some(sid), _) => (RecordType::IdxProviderSid, sid),
            (None, Some(sub)) => (RecordType::IdxSubject, sub),
            (None, None) => return Ok(0),
        };
        let lease = self.backend.lease(self.settings.replicas_ack).await?;
        if let (Some(p), Some(iat)) = (provider, mark) {
            self.write_logout_mark(&lease, p.as_str(), issuer, t, value, iat)
                .await?;
        }
        let now = UnixTime::now();
        let mut swept = Swept::default();
        for name in self.sealer.index_names(issuer, value) {
            let ikey = self.key(t, &hex(&name));
            let members = match self.index_members(&lease, t, &ikey).await {
                Ok(m) => m,
                Err(StoreError::Integrity) => {
                    swept.integrity = true;
                    continue;
                }
                Err(e) => return Err(e),
            };
            let mut gone = Vec::new();
            for member in members {
                // 32 bytes: checked when the index was opened.
                let Ok(d) = <[u8; 32]>::try_from(member.as_slice()) else {
                    swept.integrity = true;
                    continue;
                };
                let digest = SessionDigest(d);
                // Members are re-checked against the sealed record: provider and issuer
                // scoping do not rest on the index alone.
                let ckey = self.central_key(&digest);
                let v = Self::lease_get_one(&lease, &ckey).await?;
                let c = match self.open::<CentralWire, CentralRecord>(
                    RecordType::Central,
                    &ckey,
                    v.as_ref(),
                ) {
                    Opened::Value(c) => c,
                    Opened::Absent => {
                        gone.push(member);
                        continue;
                    }
                    Opened::Integrity => {
                        swept.integrity = true;
                        continue;
                    }
                };
                let matches = c.identity.iss == issuer
                    && provider.is_none_or(|p| c.provider == *p)
                    && match t {
                        RecordType::IdxProviderSid => c.provider_sid.as_deref() == Some(value),
                        _ => c.identity.sub == value,
                    };
                if matches {
                    let s = self.revoke_inner(&lease, &digest).await?;
                    swept.count = swept.count.saturating_add(s.count);
                    swept.integrity |= s.integrity;
                    gone.push(member);
                }
            }
            match self.index_remove(&lease, t, &ikey, &gone, now).await {
                Ok(()) => {}
                Err(StoreError::Integrity) => swept.integrity = true,
                Err(e) => return Err(e),
            }
        }
        self.finish_revocation(&lease, swept).await
    }

    /// The logout marker keys of one claim: `l:` + provider id + `p` (`sid`) or `u`
    /// (`sub`) + its keyed index name, one per index key (current first, §7.1).
    fn logout_mark_key_names(
        &self,
        provider: &str,
        issuer: &str,
        t: RecordType,
        value: &str,
    ) -> Vec<StoreKey> {
        let tag = if t == RecordType::IdxProviderSid {
            'p'
        } else {
            'u'
        };
        self.sealer
            .index_names(issuer, value)
            .iter()
            .map(|n| {
                self.key(
                    RecordType::LogoutMark,
                    &format!("{provider}:{tag}:{}", hex(n)),
                )
            })
            .collect()
    }

    /// Every logout marker that applies to a session of this identity: its `sub`, and its
    /// provider `sid` if it has one (a logout token revokes by `sid` when it names one).
    fn logout_mark_keys(
        &self,
        provider: &str,
        issuer: &str,
        sub: &str,
        provider_sid: Option<&str>,
    ) -> Vec<StoreKey> {
        let mut keys = self.logout_mark_key_names(provider, issuer, RecordType::IdxSubject, sub);
        if let Some(sid) = provider_sid {
            keys.extend(self.logout_mark_key_names(
                provider,
                issuer,
                RecordType::IdxProviderSid,
                sid,
            ));
        }
        keys
    }

    /// Writes or raises a logout marker to `iat`, never lowering it; its TTL restarts at
    /// [`JTI_TTL`], longer than any ID token stays acceptable (§3.3: `iat` within the
    /// last 5 minutes plus leeway).
    async fn write_logout_mark(
        &self,
        lease: &Lease<'_, B>,
        provider: &str,
        issuer: &str,
        t: RecordType,
        value: &str,
        iat: UnixTime,
    ) -> Result<(), StoreError> {
        let Some(key) = self
            .logout_mark_key_names(provider, issuer, t, value)
            .into_iter()
            .next()
        else {
            return Err(StoreError::Protocol);
        };
        for _ in 0..INDEX_RETRIES {
            let old = Self::lease_get_one(lease, &key).await?;
            let stored = match self.open_blob(RecordType::LogoutMark, &key, old.as_ref()) {
                Opened::Value(b) => Some(mark_iat(&b)),
                Opened::Absent | Opened::Integrity => None,
            };
            let raised = stored.map_or(iat.0, |s| s.max(iat.0));
            let expires = add(UnixTime::now(), JTI_TTL);
            let sealed = self.seal(
                RecordType::LogoutMark,
                &key,
                &BlobWire::new(&raised.to_be_bytes(), expires),
            )?;
            let written = match old {
                None => lease.put_if_absent(&key, sealed, JTI_TTL).await?,
                Some(old) => lease.compare_and_set(&key, &old, sealed, JTI_TTL).await?,
            };
            if written {
                return Ok(());
            }
        }
        Err(StoreError::Protocol)
    }

    /// Whether any of these logout markers is live and its `iat` is at or after
    /// `issued_at`. A marker that fails to open fails the check (the login is refused).
    async fn logged_out_since(
        &self,
        keys: &[StoreKey],
        issued_at: UnixTime,
    ) -> Result<bool, StoreError> {
        let values = self.backend.get_many(keys).await?;
        let now = UnixTime::now();
        let mut out = false;
        for (key, v) in keys.iter().zip(values) {
            match self.open_blob(RecordType::LogoutMark, key, v.as_ref()) {
                Opened::Value(b) => out |= now < b.expires && mark_iat(&b) >= issued_at.0,
                Opened::Absent => {}
                Opened::Integrity => return Err(StoreError::Integrity),
            }
        }
        Ok(out)
    }

    fn jti_key(&self, provider: &str, jti: &str) -> StoreKey {
        self.key(
            RecordType::Jti,
            &format!("{provider}:{}", hex(&sha256(jti.as_bytes()))),
        )
    }

    /// Whether a back-channel `jti` was recorded in the last 10 minutes. Read-only: the
    /// endpoint checks it before revoking and records the `jti` only once the revocation
    /// succeeded, so a logout that failed on the store can be retried (endpoints.md §3.4).
    /// A marker that fails to open, or whose sealed expiry has passed, is not a sighting:
    /// the logout then runs its revocation again, which is idempotent, rather than being
    /// refused as a replay while the sessions stay live. The failure is counted under
    /// `jti`.
    pub async fn logout_jti_seen(&self, provider: &str, jti: &str) -> Result<bool, StoreError> {
        let key = self.jti_key(provider, jti);
        let v = self.get_one(&key).await?;
        Ok(match self.open_blob(RecordType::Jti, &key, v.as_ref()) {
            Opened::Value(marker) => UnixTime::now() < marker.expires,
            Opened::Absent | Opened::Integrity => false,
        })
    }

    /// Records a back-channel `jti`: `Ok(false)` if it was already recorded in the last 10
    /// minutes.
    pub async fn record_logout_jti(&self, provider: &str, jti: &str) -> Result<bool, StoreError> {
        let key = self.jti_key(provider, jti);
        let expires = add(UnixTime::now(), JTI_TTL);
        let sealed = self.seal(RecordType::Jti, &key, &BlobWire::new(&[], expires))?;
        self.backend.put_if_absent(&key, sealed, JTI_TTL).await
    }
}

/// The `iat` a logout marker holds (8 bytes, checked when it was opened).
fn mark_iat(b: &Blob) -> u64 {
    <[u8; 8]>::try_from(b.bytes.as_slice()).map_or(u64::MAX, u64::from_be_bytes)
}

enum Opened<R> {
    Value(R),
    Absent,
    Integrity,
}

/// What a revocation swept: sessions revoked (central plus origin), and whether a record
/// it needed failed to open on the way.
#[derive(Clone, Copy, Debug, Default)]
struct Swept {
    count: u32,
    integrity: bool,
}

#[cfg(test)]
mod tests;
