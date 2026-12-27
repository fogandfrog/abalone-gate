//! Reading the configuration file and the secret files, and building the session store.
//! Error messages name files and problems, never contents (configuration.md §1).

use std::path::Path;
use std::sync::Arc;

use abalone_core::config::{self, Config, StoreBackend};
use abalone_core::request_limit::RequestLimits;
use abalone_core::secret::{Key32, SecretString, read_key32, read_secret_file};
use abalone_session::seal::derive_subkey;
use abalone_session::slots::OnChange;
use abalone_session::{
    MemoryBackend, RedisBackend, RedisSettings, RedisSlots, Sealer, SessionSettings, Sessions,
    SlotTimes, StoreKeys,
};

use crate::backend::AnyBackend;

/// The configuration file: parsed, and its bytes' SHA-256 (`config.loaded`).
#[derive(Debug)]
pub struct LoadedConfig {
    pub config: Config,
    pub sha256: String,
}

/// Lowercase hex.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Reads the configuration file as a trusted file (not group- or world-writable, a regular
/// file; configuration.md §1). A relative `--config` path is resolved against the working
/// directory first.
pub fn read_config_file(path: &Path) -> Result<Vec<u8>, String> {
    let absolute = std::path::absolute(path)
        .map_err(|e| format!("cannot read {}: {}", path.display(), e.kind()))?;
    abalone_core::secret::read_trusted_file(&absolute)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))
}

/// Reads the configuration and reports parse positions without quoting input.
pub fn load(path: &Path) -> Result<LoadedConfig, String> {
    let bytes = read_config_file(path)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| format!("{}: not UTF-8", path.display()))?;
    let config = config::parse(text).map_err(|e| format!("{}: {e}", path.display()))?;
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &bytes);
    Ok(LoadedConfig {
        config,
        sha256: hex(digest.as_ref()),
    })
}

/// The `[secrets]` keys (configuration.md §2.6).
#[derive(Debug)]
pub struct Secrets {
    pub session_encryption_key: Key32,
    pub session_encryption_key_previous: Option<Key32>,
    pub sid_key: Key32,
    pub log_hash_key: Key32,
}

fn key(path: &Path, what: &str) -> Result<Key32, String> {
    read_key32(path).map_err(|e| format!("secrets.{what} ({}): {e}", path.display()))
}

/// Reads the `[secrets]` files.
pub fn secrets(c: &Config) -> Result<Secrets, String> {
    let s = &c.secrets;
    let loaded = Secrets {
        session_encryption_key: key(
            &s.session_encryption_key_file.0,
            "session_encryption_key_file",
        )?,
        session_encryption_key_previous: s
            .session_encryption_key_previous_file
            .as_ref()
            .map(|f| key(&f.0, "session_encryption_key_previous_file"))
            .transpose()?,
        sid_key: key(&s.sid_key_file.0, "sid_key_file")?,
        log_hash_key: key(&s.log_hash_key_file.0, "log_hash_key_file")?,
    };
    // The mounted files can rotate between validation and this read.
    abalone_core::secret::check_key_roles(
        Some(&loaded.session_encryption_key),
        loaded.session_encryption_key_previous.as_ref(),
        Some(&loaded.sid_key),
        Some(&loaded.log_hash_key),
    )?;
    Ok(loaded)
}

/// The logout CSRF subkey (configuration.md §2.6).
pub fn logout_csrf_key(s: &Secrets) -> Result<Key32, String> {
    derive_subkey(
        &s.session_encryption_key,
        abalone_session::seal::INFO_LOGOUT_CSRF,
    )
    .map_err(|_| "cannot derive the logout CSRF key".to_owned())
}

/// Concurrent request limits counted with the other replicas (ADR 0016), if there are any
/// replicas, any such limit and a Redis to count in. `None`: counted in memory.
pub fn shared_slots<B: abalone_session::Backend>(
    c: &Config,
    s: &Secrets,
    limits: &RequestLimits,
    backend: &B,
    on_change: OnChange,
) -> Result<Option<Arc<RedisSlots>>, String> {
    if c.session_store.replicas_hint <= 1 || !limits.has_concurrent() {
        return Ok(None);
    }
    let Some(store) = backend.slot_store() else {
        return Ok(None);
    };
    let key = derive_subkey(
        &s.session_encryption_key,
        abalone_session::seal::INFO_STORE_SLOTS,
    )
    .map_err(|_| "cannot derive the request slot key".to_owned())?;
    Ok(Some(Arc::new(RedisSlots::new(
        store,
        SlotTimes::default(),
        &c.session_store.key_prefix,
        &key,
        on_change,
    ))))
}

/// The configured backend. Redis connects lazily: the gateway starts while Redis is down
/// (readiness does not depend on it, endpoints.md §6).
pub fn backend(c: &Config) -> Result<AnyBackend, String> {
    let s = &c.session_store;
    match s.backend {
        StoreBackend::Memory => Ok(AnyBackend::Memory(MemoryBackend::new())),
        StoreBackend::Redis => {
            let url = s
                .redis_url
                .clone()
                .ok_or("session_store.redis_url is required for redis")?;
            // Administrative commands also enter here without full config validation.
            let allow_plaintext = cfg!(debug_assertions) && c.development.allow_insecure;
            abalone_core::validate::check_redis_url(&url, allow_plaintext)
                .map_err(|e| format!("session_store.redis_url: {e}"))?;
            let password = s
                .redis_password_file
                .as_ref()
                .map(|f| {
                    let bytes = read_secret_file(&f.0).map_err(|e| {
                        format!("session_store.redis_password_file ({}): {e}", f.0.display())
                    })?;
                    let text = std::str::from_utf8(bytes.expose())
                        .map_err(|_| "session_store.redis_password_file: not UTF-8".to_owned())?;
                    Ok::<_, String>(SecretString::new(
                        text.trim_end_matches(['\n', '\r']).to_owned(),
                    ))
                })
                .transpose()?;
            let ca_pem = s
                .redis_ca_file
                .as_ref()
                .map(|p| {
                    abalone_core::secret::read_trusted_file(p)
                        .map_err(|e| format!("session_store.redis_ca_file ({}): {e}", p.display()))
                })
                .transpose()?;
            RedisBackend::new(RedisSettings {
                url,
                username: s.redis_username.clone(),
                password,
                ca_pem,
                timeout: s.redis_timeout.get(),
            })
            .map(AnyBackend::Redis)
            .map_err(|e| format!("session_store: {e}"))
        }
    }
}

/// The session store over `backend`, with the configured lifetimes.
pub fn sessions<B: abalone_session::Backend>(
    c: &Config,
    s: &Secrets,
    backend: B,
) -> Result<Arc<Sessions<B>>, String> {
    let keys = StoreKeys::derive(
        &s.session_encryption_key,
        s.session_encryption_key_previous.as_ref(),
    )
    .map_err(|_| "cannot derive the store keys".to_owned())?;
    Ok(Arc::new(Sessions::with_settings(
        backend,
        Sealer::new(keys),
        SessionSettings::from_config(c),
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redis_policy_precedes_password_file_access() {
        let mut c = config::parse(
            r#"
version = 1
[auth]
origin = "https://auth.example.com"
[session_store]
backend = "redis"
redis_url = "redis://redis/0"
redis_password_file = "/nonexistent/redis-password"
[secrets]
session_encryption_key_file = "/s/a"
sid_key_file = "/s/b"
log_hash_key_file = "/s/c"
"#,
        )
        .unwrap();
        let error = |c: &Config| backend(c).err().unwrap();
        assert!(error(&c).contains("plaintext redis://"));
        c.development.allow_insecure = true;
        if cfg!(debug_assertions) {
            assert!(error(&c).contains("redis_password_file"));
        } else {
            assert!(error(&c).contains("plaintext redis://"));
        }
        c.session_store.redis_url = Some("rediss://redis/0#insecure".into());
        assert!(error(&c).starts_with("session_store.redis_url:"));
    }
}
