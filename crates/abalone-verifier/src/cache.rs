use super::*;
use abalone_verify::{MAX_JWKS_BYTES, VerifyError};
use aws_lc_rs::digest::{SHA256, digest};
use hyper::HeaderMap;
use net::Endpoint;
use serde::Serialize;
use std::{
    fs::{File, OpenOptions},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::Path,
};

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    keys: Vec<String>,
    fetched: u64,
    fresh: u64,
    hard: u64,
}
impl Snapshot {
    fn usable(&self, t: u64) -> bool {
        self.fetched <= t && t < self.hard && !self.keys.is_empty()
    }
    fn remote(c: &Config, keys: Vec<String>, headers: &HeaderMap, t: u64) -> Result<Self> {
        let mut ttl: Option<u64> = None;
        let mut strict = false;
        for h in headers.get_all("cache-control") {
            for part in h.to_str().map_err(|_| Unavailable)?.split(',') {
                let lower = part.trim().to_ascii_lowercase();
                let (name, arg) = lower.split_once('=').unwrap_or((&lower, ""));
                match name.trim() {
                    "max-age" if ttl.is_none() => {
                        ttl = Some(
                            arg.trim()
                                .trim_matches('"')
                                .parse::<u64>()
                                .map_err(|_| Unavailable)?,
                        )
                    }
                    "max-age" => return Err(Unavailable),
                    "no-store" | "no-cache" => return Ok(Self::default()),
                    "must-revalidate" | "proxy-revalidate" => strict = true,
                    _ => {}
                }
            }
        }
        let age = headers
            .get("age")
            .map(|v| {
                v.to_str()
                    .ok()
                    .and_then(|s| s.parse::<u64>().ok())
                    .ok_or(Unavailable)
            })
            .transpose()?
            .unwrap_or_default();
        let date = headers
            .get("date")
            .and_then(|h| httpdate::parse_http_date(h.to_str().ok()?).ok())
            .and_then(|x| x.duration_since(UNIX_EPOCH).ok())
            .map_or(t, |d| d.as_secs());
        let age = age.max(t.saturating_sub(date));
        let hard = t.saturating_add(c.limit()?.saturating_sub(age));
        let fresh = t
            .saturating_add(ttl.unwrap_or(300).saturating_sub(age))
            .min(hard);
        Ok(Self {
            keys,
            fetched: t,
            fresh,
            hard: if strict { fresh } else { hard },
        })
    }
}

// Only the verifier UID may write this directory. The lock inode never moves.
// A separate attempt record survives process death while the fetch is in flight.
fn fingerprint(bytes: &[u8]) -> String {
    use std::fmt::Write;
    digest(&SHA256, bytes)
        .as_ref()
        .iter()
        .fold(String::new(), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}
struct Disk {
    path: PathBuf,
}
fn open(p: &Path, write: bool) -> std::io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(write)
        .create(write)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(p)
}
fn bounded(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    let file = open(path, false)?;
    if !file.metadata()?.is_file() {
        return Err(Unavailable);
    }
    file.take(
        u64::try_from(limit)
            .map_err(|_| Unavailable)?
            .saturating_add(1),
    )
    .read_to_end(&mut buf)?;
    if buf.len() > limit {
        return Err(Unavailable);
    }
    Ok(buf)
}
impl Disk {
    fn new(c: &Config, endpoint: &Endpoint) -> Result<Self> {
        let dir = c
            .cache_dir
            .clone()
            .unwrap_or_else(|| PathBuf::from("/var/cache/abalone"));
        if !dir.is_absolute() {
            return Err(Unavailable);
        }
        if !dir.exists() {
            fs::DirBuilder::new()
                .mode(0o700)
                .recursive(true)
                .create(&dir)?;
        }
        let meta = fs::symlink_metadata(&dir)?;
        if !meta.is_dir()
            || meta.mode() & 0o077 != 0
            || meta.uid() != fs::metadata("/proc/self")?.uid()
        {
            return Err(Unavailable);
        }
        let cfg = serde_json::to_vec(&(
            "v1",
            &c.issuer,
            &c.audience,
            &c.algorithm,
            &c.format,
            &c.jwks_url,
            c.limit()?,
            digest(&SHA256, &endpoint.trust).as_ref(),
        ))
        .map_err(|_| Unavailable)?;
        let hash = fingerprint(&cfg);
        Ok(Self {
            path: dir.join(hash),
        })
    }
    async fn lock(&self) -> Result<File> {
        let file = open(&self.path.with_extension("lock"), true)?;
        if !file.metadata()?.is_file() {
            return Err(Unavailable);
        }
        timeout(Duration::from_secs(3), async {
            loop {
                match file.try_lock() {
                    Ok(()) => return Ok(file),
                    Err(fs::TryLockError::WouldBlock) => {
                        tokio::time::sleep(Duration::from_millis(5)).await
                    }
                    Err(_) => return Err(Unavailable),
                }
            }
        })
        .await
        .map_err(|_| Unavailable)?
    }
    fn load(&self) -> Record {
        let path = self.path.with_extension("json");
        bounded(&path, 2 * MAX_JWKS_BYTES)
            .ok()
            .and_then(|b| {
                let (sum, data) = b.split_at_checked(64)?;
                (fingerprint(data).as_bytes() == sum)
                    .then(|| serde_json::from_slice(data).ok())
                    .flatten()
            })
            .unwrap_or_default()
    }
    fn save(&self, data: &Record) -> Result<()> {
        let tmp = self.path.with_extension("tmp");
        match fs::remove_file(&tmp) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(Unavailable),
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        let buf = serde_json::to_vec(data).map_err(|_| Unavailable)?;
        file.write_all(fingerprint(&buf).as_bytes())?;
        file.write_all(&buf)?;
        file.sync_all()?;
        fs::rename(tmp, self.path.with_extension("json"))?;
        Ok(())
    }
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    snapshot: Snapshot,
    attempt: u64,
}
pub struct Keys {
    record: Record,
    remote: Option<Endpoint>,
    disk: Option<Disk>,
    verifier: Option<Verifier>,
}
fn parse(c: &Config, bytes: &[u8]) -> Result<Vec<String>> {
    Ok(PublicJwk::snapshot(bytes, c.algorithm()?)
        .map_err(|_| Unavailable)?
        .into_iter()
        .map(|k| k.0)
        .collect())
}
impl Keys {
    pub fn new(c: &Config, cli: bool) -> Result<Self> {
        let mut state = Self {
            record: Record::default(),
            remote: None,
            disk: None,
            verifier: None,
        };
        if let Some(path) = &c.jwks_file {
            let mut input = Vec::new();
            File::open(path)?.take(1_048_577).read_to_end(&mut input)?;
            let keys = parse(c, &input)?;
            state.verifier = Some(c.verifier(&keys)?);
        } else {
            let ep = Endpoint::new(
                c.jwks_url.as_deref().ok_or(Unavailable)?,
                c.ca_file.as_ref(),
                None,
            )?;
            if cli {
                state.disk = Some(Disk::new(c, &ep)?)
            }
            state.remote = Some(ep);
        }
        Ok(state)
    }
    fn verify(
        &self,
        input: Option<&[u8]>,
        t: u64,
    ) -> std::result::Result<Option<Identity>, VerifyError> {
        let v = self.verifier.as_ref().ok_or(VerifyError::Fetch)?;
        input.map(|b| v.verify(&[b], t)).transpose()
    }
    pub async fn check(&mut self, c: &Config, input: Option<&[u8]>) -> Result<Option<Identity>> {
        let Some(ep) = &self.remote else {
            return self.verify(input, now()?).map_err(|_| Invalid);
        };
        let _lock = if let Some(d) = &self.disk {
            // No lock or network on the common path. Atomic rename gives one complete generation.
            let cached = d.load();
            let t = now()?;
            let s = &cached.snapshot;
            if s.usable(t)
                && t < s.fresh
                && s.fresh <= s.hard
                && s.hard <= s.fetched.saturating_add(c.limit()?)
                && let Ok(v) = c.verifier(&s.keys)
                && let Some(token) = input
            {
                match v.verify(&[token], t) {
                    Err(VerifyError::UnknownKid) => {}
                    other => return other.map(Some).map_err(|_| Invalid),
                }
            }
            let guard = d.lock().await?;
            self.record = d.load();
            let s = &self.record.snapshot;
            if s.hard > s.fetched.saturating_add(c.limit()?)
                || s.fresh > s.hard
                || s.fetched > now()?
                || self.record.attempt > now()?
            {
                return Err(Unavailable);
            }
            self.verifier = c.verifier(&s.keys).ok();
            Some(guard)
        } else {
            None
        };
        let t = now()?;
        let s = &self.record.snapshot;
        if s.usable(t) && t < s.fresh && self.verifier.is_some() {
            match self.verify(input, t) {
                Err(VerifyError::UnknownKid) => {}
                r => return r.map_err(|_| Invalid),
            }
        }
        if t >= self.record.attempt.saturating_add(30) {
            self.record.attempt = t;
            if let Some(d) = &self.disk {
                d.save(&self.record)?;
            }
            let update = async {
                let (h, b) = ep.get(None, MAX_JWKS_BYTES).await?;
                Snapshot::remote(c, parse(c, &b)?, &h, now()?)
            }
            .await;
            if let Ok(next) = update {
                // Empty key sets are authoritative removals too.
                self.verifier = c.verifier(&next.keys).ok();
                self.record.snapshot = next;
                if let Some(d) = &self.disk
                    && d.save(&self.record).is_err()
                {
                    let _ = fs::remove_file(d.path.with_extension("json"));
                    return Err(Unavailable);
                }
            }
        }
        let t = now()?;
        if !self.record.snapshot.usable(t) || self.verifier.is_none() {
            return Err(Unavailable);
        }
        self.verify(input, t).map_err(|_| Invalid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn config() -> Config {
        toml::from_str(
            "issuer='i'\naudience='a'\nalgorithm='ML-DSA-65'\njwks_url='https://issuer/keys'",
        )
        .unwrap()
    }
    #[test]
    fn freshness_and_absolute_expiry() {
        let mut h = HeaderMap::new();
        let mut c = config();
        let load =
            |c: &Config, h: &HeaderMap| Snapshot::remote(c, vec!["key".into()], h, 1000).unwrap();
        let s = load(&c, &h);
        assert_eq!((s.fresh, s.hard), (1300, 1600));
        assert!(s.usable(1599));
        assert!(!s.usable(1600));
        assert!(!s.usable(999));
        h.insert("age", "15".parse().unwrap());
        h.insert("cache-control", "public, max-age=60".parse().unwrap());
        let s = load(&c, &h);
        assert_eq!((s.fresh, s.hard), (1045, 1585));
        c.cache_max_age = Some("30s".into());
        assert_eq!(load(&c, &h).fresh, 1015);
        c.cache_max_age = Some("11m".into());
        assert!(c.limit().is_err());
    }
    #[test]
    fn strict_revalidation() {
        for (header, hard) in [
            ("no-store", 0),
            ("no-cache", 0),
            ("max-age=60, must-revalidate", 1060),
            ("max-age=9999", 1600),
        ] {
            let mut h = HeaderMap::new();
            h.insert("cache-control", header.parse().unwrap());
            assert_eq!(
                Snapshot::remote(&config(), vec![], &h, 1000).unwrap().hard,
                hard
            );
        }
    }
    #[test]
    fn malformed_or_private_sets_are_refused() {
        for bytes in [
            r#"{"keys":[{"kty":"AKP"}]}"#,
            r#"{"keys":[{"priv":"private"}]}"#,
            r#"{"keys":[],"keys":[]}"#,
        ] {
            assert!(parse(&config(), bytes.as_bytes()).is_err())
        }
    }
}
