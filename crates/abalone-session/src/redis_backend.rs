//! Redis backend (redis-rs, dependencies.md): ACL user and password, optional TLS with a
//! private CA, one multiplexed connection through the connection manager for ordinary
//! reads and writes, atomic take and compare-and-set through Lua. Every operation is
//! bounded by `redis_timeout` and fails closed.
//!
//! Revocations with `WAIT` (ADR 0005) run on connections of their own (CX-ST-02): `WAIT`
//! blocks the connection it is sent on and acknowledges only that connection's writes, so
//! each revocation leases one connection from a small pool ([`REVOCATION_CONNECTIONS`]),
//! sends its writes and its `WAIT` on it, and returns it. Waiting for a lease counts
//! against `redis_timeout`; `WAIT` itself is bounded by half of it ([`wait_bound`]).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use abalone_core::secret::SecretString;
use redis::aio::{ConnectionManager, ConnectionManagerConfig, MultiplexedConnection};
use redis::{
    AsyncConnectionConfig, Client, Cmd, FromRedisValue, IntoConnectionInfo, RedisError,
    TlsCertificates,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::{Backend, Lease, ScanCursor, Sealed, SlotStore, StoreError, StoreKey};

/// Connection settings (configuration.md §2.5).
#[derive(Debug)]
pub struct RedisSettings {
    /// `redis://` or `rediss://`, host, port and database only.
    pub url: String,
    pub username: Option<String>,
    pub password: Option<SecretString>,
    /// PEM CA bundle for `rediss://`.
    pub ca_pem: Option<Vec<u8>>,
    pub timeout: Duration,
}

/// Why the backend could not be built.
#[derive(Debug, thiserror::Error)]
pub enum RedisSetupError {
    #[error("invalid redis_url")]
    Url,
    #[error("credentials in redis_url are refused")]
    CredentialsInUrl,
    #[error("redis client setup failed")]
    Client,
}

/// Connections leased to revocations, per replica (configuration.md §2.5), apart from
/// the shared connection: at most this many revocations wait on `WAIT` at once. A
/// revocation holds its lease for its writes and its `WAIT` (at most half of
/// `redis_timeout` while replicas lag behind); one that finds every lease taken waits for
/// one, within `redis_timeout`, then fails with a timeout.
pub const REVOCATION_CONNECTIONS: usize = 8;

// Each key is deleted on its own: `unpack(KEYS)` fails past about 8,000 keys in Redis's
// Lua, and a revocation sweeping a large derived index would then delete nothing.
const TAKE_MANY: &str = r"
local r = {}
for i, k in ipairs(KEYS) do
  r[i] = redis.call('GET', k)
  redis.call('DEL', k)
end
return r
";

const COMPARE_AND_SET: &str = r"
if redis.call('GET', KEYS[1]) == ARGV[1] then
  redis.call('SET', KEYS[1], ARGV[2], 'PX', ARGV[3])
  return 1
end
return 0
";

/// The Redis store.
pub struct RedisBackend {
    conn: ConnectionManager,
    leases: Arc<LeasePool>,
    timeout: Duration,
}

impl std::fmt::Debug for RedisBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedisBackend")
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

/// The revocation connections: the client that opens them (same address, credentials and
/// TLS as the shared connection), a permit per lease, and the connections returned clean.
struct LeasePool {
    client: Client,
    permits: Arc<Semaphore>,
    idle: Mutex<Vec<MultiplexedConnection>>,
}

fn map_err(e: &RedisError) -> StoreError {
    if e.is_timeout() {
        StoreError::Timeout
    } else if e.is_io_error() || e.is_connection_dropped() || e.is_connection_refusal() {
        StoreError::Connection
    } else {
        StoreError::Protocol
    }
}

pub(crate) fn millis(ttl: Duration) -> u64 {
    u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX).max(1)
}

/// The longest `WAIT` may block (configuration.md §2.5): half the per-operation timeout.
/// `WAIT` then answers with the number of replicas it reached before the connection's
/// response timeout fires, so a shortfall is reported as [`StoreError::ReplicationShort`]
/// and not as a timeout; the other half covers the round trip and Redis's timer, which
/// checks blocked clients `hz` times a second (by default every 100 ms, so `WAIT` answers
/// up to 100 ms after its own timeout; hence the minimum `redis_timeout` of 400 ms).
/// `WAIT` runs on the revocation's own leased connection, so it delays no other request.
#[must_use]
pub fn wait_bound(operation_timeout: Duration) -> Duration {
    operation_timeout.checked_div(2).unwrap_or(Duration::ZERO)
}

pub(crate) async fn bounded<T>(
    timeout: Duration,
    f: impl Future<Output = Result<T, RedisError>>,
) -> Result<T, StoreError> {
    match tokio::time::timeout(timeout, f).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(map_err(&e)),
        Err(_) => Err(StoreError::Timeout),
    }
}

fn mget_cmd(keys: &[StoreKey]) -> Cmd {
    let mut cmd = redis::cmd("MGET");
    for k in keys {
        cmd.arg(&k.0);
    }
    cmd
}

fn take_many_cmd(keys: &[StoreKey]) -> Cmd {
    // EVAL rather than EVALSHA: redis-rs's `script` feature is not enabled
    // (dependencies.md) and the scripts are a few hundred bytes.
    let mut cmd = redis::cmd("EVAL");
    cmd.arg(TAKE_MANY).arg(keys.len());
    for k in keys {
        cmd.arg(&k.0);
    }
    cmd
}

fn compare_and_set_cmd(key: &StoreKey, expected: &Sealed, new: Sealed, ttl: Duration) -> Cmd {
    let mut cmd = redis::cmd("EVAL");
    cmd.arg(COMPARE_AND_SET)
        .arg(1)
        .arg(&key.0)
        .arg(&expected.0)
        .arg(new.0)
        .arg(millis(ttl));
    cmd
}

/// One value per key, in order, or a protocol error.
fn values(r: Vec<Option<Vec<u8>>>, keys: &[StoreKey]) -> Result<Vec<Option<Sealed>>, StoreError> {
    if r.len() != keys.len() {
        return Err(StoreError::Protocol);
    }
    Ok(r.into_iter().map(|v| v.map(Sealed)).collect())
}

impl RedisBackend {
    /// Builds the backend. Connects lazily: Redis being down at startup does not stop
    /// Abalone (readiness does not depend on the store, endpoints.md §6); requests needing
    /// it fail closed until it is back.
    pub fn new(settings: RedisSettings) -> Result<Self, RedisSetupError> {
        let info = settings
            .url
            .as_str()
            .into_connection_info()
            .map_err(|_| RedisSetupError::Url)?;
        let mut rs = info.redis_settings().clone();
        if rs.username().is_some() || rs.password().is_some() {
            return Err(RedisSetupError::CredentialsInUrl);
        }
        if abalone_core::validate::check_redis_url(&settings.url, true).is_err() {
            return Err(RedisSetupError::Url);
        }
        if let Some(u) = &settings.username {
            rs = rs.set_username(u);
        }
        if let Some(p) = &settings.password {
            rs = rs.set_password(p.expose());
        }
        let info = info.set_redis_settings(rs);
        let client = match settings.ca_pem {
            Some(ca) => Client::build_with_tls(
                info,
                TlsCertificates {
                    client_tls: None,
                    root_cert: Some(ca),
                },
            ),
            None => Client::open(info),
        }
        .map_err(|_| RedisSetupError::Client)?;
        let config = ConnectionManagerConfig::new()
            .set_response_timeout(Some(settings.timeout))
            .set_connection_timeout(Some(settings.timeout))
            .set_number_of_retries(1);
        let conn = ConnectionManager::new_lazy_with_config(client.clone(), config)
            .map_err(|_| RedisSetupError::Client)?;
        Ok(Self {
            conn,
            leases: Arc::new(LeasePool {
                client,
                permits: Arc::new(Semaphore::new(REVOCATION_CONNECTIONS)),
                idle: Mutex::new(Vec::new()),
            }),
            timeout: settings.timeout,
        })
    }

    async fn shared<T: FromRedisValue>(&self, cmd: &Cmd) -> Result<T, StoreError> {
        let mut c = self.conn.clone();
        bounded(self.timeout, cmd.query_async(&mut c)).await
    }

    /// Raw access for tests that tamper with stored values or dump the store.
    pub async fn raw_command(&self, cmd: &redis::Cmd) -> Result<redis::Value, StoreError> {
        self.shared(cmd).await
    }

    /// One `SCAN` step for keys starting with `prefix`: the keys it returned and the next
    /// cursor, `None` when the walk is complete.
    async fn scan_step(
        &self,
        prefix: &[u8],
        cursor: ScanCursor,
    ) -> Result<(Vec<StoreKey>, Option<ScanCursor>), StoreError> {
        // The prefix is matched literally: glob metacharacters are escaped.
        let mut pattern = Vec::with_capacity(prefix.len().saturating_add(1));
        for b in prefix {
            if matches!(b, b'*' | b'?' | b'[' | b']' | b'\\') {
                pattern.push(b'\\');
            }
            pattern.push(*b);
        }
        pattern.push(b'*');
        let mut cmd = redis::cmd("SCAN");
        cmd.arg(cursor.0)
            .arg("MATCH")
            .arg(&pattern)
            .arg("COUNT")
            .arg(1000);
        let (next, keys): (u64, Vec<Vec<u8>>) = self.shared(&cmd).await?;
        let keys = keys
            .into_iter()
            .filter(|k| k.starts_with(prefix))
            .map(StoreKey)
            .collect();
        Ok((keys, (next != 0).then_some(ScanCursor(next))))
    }

    /// A revocation connection: a permit, then an idle connection that still answers
    /// `PING`, or a new one. All of it within `redis_timeout`.
    async fn lease_connection(&self) -> Result<LeasedConnection, StoreError> {
        let acquire = async {
            let permit = Arc::clone(&self.leases.permits)
                .acquire_owned()
                .await
                .map_err(|_| StoreError::Protocol)?;
            let idle = self.leases.idle.lock().ok().and_then(|mut v| v.pop());
            let mut reused = None;
            if let Some(mut c) = idle
                && redis::cmd("PING").query_async::<()>(&mut c).await.is_ok()
            {
                reused = Some(c);
            }
            let conn = match reused {
                Some(c) => c,
                None => {
                    let config = AsyncConnectionConfig::new()
                        .set_connection_timeout(Some(self.timeout))
                        .set_response_timeout(Some(self.timeout));
                    self.leases
                        .client
                        .get_multiplexed_async_connection_with_config(&config)
                        .await
                        .map_err(|e| map_err(&e))?
                }
            };
            Ok(LeasedConnection {
                conn,
                pool: Arc::clone(&self.leases),
                timeout: self.timeout,
                clean: AtomicBool::new(true),
                _permit: permit,
            })
        };
        tokio::time::timeout(self.timeout, acquire)
            .await
            .unwrap_or(Err(StoreError::Timeout))
    }
}

impl Backend for RedisBackend {
    async fn put(&self, key: &StoreKey, value: Sealed, ttl: Duration) -> Result<(), StoreError> {
        let mut cmd = redis::cmd("SET");
        cmd.arg(&key.0).arg(value.0).arg("PX").arg(millis(ttl));
        self.shared::<()>(&cmd).await
    }

    async fn put_if_absent(
        &self,
        key: &StoreKey,
        value: Sealed,
        ttl: Duration,
    ) -> Result<bool, StoreError> {
        let mut cmd = redis::cmd("SET");
        cmd.arg(&key.0)
            .arg(value.0)
            .arg("NX")
            .arg("PX")
            .arg(millis(ttl));
        let r: Option<String> = self.shared(&cmd).await?;
        Ok(r.is_some())
    }

    async fn get_many(&self, keys: &[StoreKey]) -> Result<Vec<Option<Sealed>>, StoreError> {
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        values(self.shared(&mget_cmd(keys)).await?, keys)
    }

    async fn take_many(&self, keys: &[StoreKey]) -> Result<Vec<Option<Sealed>>, StoreError> {
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        values(self.shared(&take_many_cmd(keys)).await?, keys)
    }

    async fn compare_and_set(
        &self,
        key: &StoreKey,
        expected: &Sealed,
        new: Sealed,
        ttl: Duration,
    ) -> Result<bool, StoreError> {
        let r: i64 = self
            .shared(&compare_and_set_cmd(key, expected, new, ttl))
            .await?;
        Ok(r == 1)
    }

    async fn delete_many(&self, keys: &[StoreKey]) -> Result<(), StoreError> {
        if keys.is_empty() {
            return Ok(());
        }
        let mut cmd = redis::cmd("DEL");
        for k in keys {
            cmd.arg(&k.0);
        }
        self.shared::<i64>(&cmd).await.map(drop)
    }

    async fn scan_prefix(&self, prefix: &[u8], limit: usize) -> Result<Vec<StoreKey>, StoreError> {
        let mut out = Vec::new();
        let mut cursor = ScanCursor::START;
        loop {
            let (keys, next) = self.scan_step(prefix, cursor).await?;
            out.extend(keys);
            match next {
                Some(next) if out.len() < limit => cursor = next,
                _ => break,
            }
        }
        out.truncate(limit);
        Ok(out)
    }

    async fn scan_page(
        &self,
        prefix: &[u8],
        cursor: ScanCursor,
    ) -> Result<(Vec<StoreKey>, Option<ScanCursor>), StoreError> {
        self.scan_step(prefix, cursor).await
    }

    /// Refused on the shared connection when `replicas > 0`: `WAIT` would block every
    /// request queued behind it there and acknowledge other requests' writes. Revocations
    /// send it on their [`Lease`] ([`LeasedConnection`]).
    async fn wait_replicated(&self, replicas: u32, timeout: Duration) -> Result<(), StoreError> {
        let _ = timeout;
        if replicas == 0 {
            return Ok(());
        }
        Err(StoreError::Protocol)
    }

    /// With `replicas > 0`, a connection of its own from the revocation pool; otherwise
    /// the shared connection (no `WAIT` to isolate).
    async fn lease(&self, replicas: u32) -> Result<Lease<'_, Self>, StoreError> {
        if replicas == 0 {
            return Ok(Lease::shared(self));
        }
        let conn = self.lease_connection().await?;
        Ok(Lease::exclusive(self, conn))
    }

    /// On the shared connection: the slot scripts are short and never block it.
    fn slot_store(&self) -> Option<SlotStore> {
        Some(SlotStore::new(self.conn.clone(), self.timeout))
    }
}

/// A Redis connection leased to one revocation ([`Lease`]): nothing else sends commands
/// on it while it is leased. Every command is bounded by `redis_timeout`. The connection
/// does not reconnect: if it is lost, every later command on the lease fails, `WAIT`
/// included. It goes back to the pool only if its last command completed cleanly; after
/// an error, or if the revocation was cancelled with a command outstanding (a `WAIT` may
/// still be blocking on the server), it is closed instead.
pub struct LeasedConnection {
    conn: MultiplexedConnection,
    pool: Arc<LeasePool>,
    timeout: Duration,
    clean: AtomicBool,
    /// Released after `Drop::drop` returned the connection, so the next lease finds it.
    _permit: OwnedSemaphorePermit,
}

impl std::fmt::Debug for LeasedConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LeasedConnection")
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl Drop for LeasedConnection {
    fn drop(&mut self) {
        if self.clean.load(Ordering::Acquire)
            && let Ok(mut idle) = self.pool.idle.lock()
        {
            idle.push(self.conn.clone());
        }
    }
}

impl LeasedConnection {
    async fn query<T: FromRedisValue>(&self, cmd: &Cmd) -> Result<T, StoreError> {
        self.clean.store(false, Ordering::Release);
        let mut c = self.conn.clone();
        let r = bounded(self.timeout, cmd.query_async(&mut c)).await;
        if r.is_ok() {
            self.clean.store(true, Ordering::Release);
        }
        r
    }

    /// Raw access on the leased connection, for tests (`CLIENT ID`, …).
    pub async fn raw_command(&self, cmd: &redis::Cmd) -> Result<redis::Value, StoreError> {
        self.query(cmd).await
    }

    pub(crate) async fn get_many(
        &self,
        keys: &[StoreKey],
    ) -> Result<Vec<Option<Sealed>>, StoreError> {
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        values(self.query(&mget_cmd(keys)).await?, keys)
    }

    pub(crate) async fn take_many(
        &self,
        keys: &[StoreKey],
    ) -> Result<Vec<Option<Sealed>>, StoreError> {
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        values(self.query(&take_many_cmd(keys)).await?, keys)
    }

    pub(crate) async fn put_if_absent(
        &self,
        key: &StoreKey,
        value: Sealed,
        ttl: Duration,
    ) -> Result<bool, StoreError> {
        let mut cmd = redis::cmd("SET");
        cmd.arg(&key.0)
            .arg(value.0)
            .arg("NX")
            .arg("PX")
            .arg(millis(ttl));
        let r: Option<String> = self.query(&cmd).await?;
        Ok(r.is_some())
    }

    pub(crate) async fn compare_and_set(
        &self,
        key: &StoreKey,
        expected: &Sealed,
        new: Sealed,
        ttl: Duration,
    ) -> Result<bool, StoreError> {
        let r: i64 = self
            .query(&compare_and_set_cmd(key, expected, new, ttl))
            .await?;
        Ok(r == 1)
    }

    /// `WAIT` for the writes sent on this connection. Its own timeout stays at most half
    /// of the per-command timeout ([`wait_bound`]), so the reply (the number of replicas
    /// reached) arrives before the command times out and a shortfall is reported as
    /// [`StoreError::ReplicationShort`] (it used to fail with `store timeout`
    /// when both were `redis_timeout`).
    pub(crate) async fn wait_replicated(
        &self,
        replicas: u32,
        timeout: Duration,
    ) -> Result<(), StoreError> {
        if replicas == 0 {
            return Ok(());
        }
        let mut cmd = redis::cmd("WAIT");
        cmd.arg(replicas)
            .arg(millis(timeout.min(wait_bound(self.timeout))));
        let reached: i64 = self.query(&cmd).await?;
        if reached < i64::from(replicas) {
            return Err(StoreError::ReplicationShort);
        }
        Ok(())
    }
}
