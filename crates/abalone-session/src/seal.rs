//! Sealing of every stored value (endpoints.md §7.2): HKDF-SHA256 per-record key from the
//! store AEAD master with a random 32-byte salt, AES-256-GCM, associated data
//! `"abalone-store-v1" || 0 || type || 0 || full store key`. One pair of functions used by
//! both backends (resolution F11).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use abalone_core::secret::Key32;
use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use aws_lc_rs::hkdf::{self, HKDF_SHA256, KeyType};
use aws_lc_rs::hmac;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use zeroize::Zeroizing;

use crate::records::RecordType;
use crate::{Sealed, StoreError, StoreKey};

/// Version byte of the sealed format.
pub const SEAL_VERSION: u8 = 0x01;

/// Length of the per-record HKDF salt.
pub const SALT_LEN: usize = 32;

/// AES-GCM tag length.
pub const TAG_LEN: usize = 16;

/// Smallest well-formed sealed value (empty plaintext).
pub const MIN_SEALED_LEN: usize = 1 + SALT_LEN + NONCE_LEN + TAG_LEN;

const RECORD_INFO: &[u8] = b"abalone-store-record-v1";
const AAD_LABEL: &[u8] = b"abalone-store-v1";

/// HKDF `info` labels of configuration.md §2.6.
pub const INFO_STORE_AEAD: &[u8] = b"abalone-store-aead-v1";
pub const INFO_STORE_INDEX: &[u8] = b"abalone-store-index-v1";
pub const INFO_LOGOUT_CSRF: &[u8] = b"abalone-logout-csrf-v1";
pub const INFO_STORE_SLOTS: &[u8] = b"abalone-store-slots-v1";

struct Len32;

impl KeyType for Len32 {
    fn len(&self) -> usize {
        32
    }
}

/// HKDF-SHA256 with `salt` and `info`, 32 bytes out.
fn hkdf32(ikm: &[u8], salt: &[u8], info: &[u8]) -> Result<Key32, StoreError> {
    let prk = hkdf::Salt::new(HKDF_SHA256, salt).extract(ikm);
    let info = [info];
    let okm = prk
        .expand(&info, Len32)
        .map_err(|_| StoreError::Integrity)?;
    let mut out = Zeroizing::new([0u8; 32]);
    okm.fill(out.as_mut()).map_err(|_| StoreError::Integrity)?;
    Ok(Key32::new(*out))
}

/// Derives a purpose subkey from `session_encryption_key` (configuration.md §2.6: HKDF-SHA256,
/// empty salt, `info` = the label).
pub fn derive_subkey(session_encryption_key: &Key32, info: &[u8]) -> Result<Key32, StoreError> {
    hkdf32(session_encryption_key.expose(), &[], info)
}

/// Keys derived from `session_encryption_key` (configuration.md §2.6), current and
/// previous (rotation: write with current, read with both).
#[derive(Debug)]
pub struct StoreKeys {
    /// HKDF `info = "abalone-store-aead-v1"`.
    pub aead_master: Key32,
    pub aead_master_previous: Option<Key32>,
    /// HKDF `info = "abalone-store-index-v1"`.
    pub index_key: Key32,
    pub index_key_previous: Option<Key32>,
}

impl StoreKeys {
    /// Derives every store key from the configured key files' contents.
    pub fn derive(current: &Key32, previous: Option<&Key32>) -> Result<Self, StoreError> {
        Ok(Self {
            aead_master: derive_subkey(current, INFO_STORE_AEAD)?,
            aead_master_previous: previous
                .map(|p| derive_subkey(p, INFO_STORE_AEAD))
                .transpose()?,
            index_key: derive_subkey(current, INFO_STORE_INDEX)?,
            index_key_previous: previous
                .map(|p| derive_subkey(p, INFO_STORE_INDEX))
                .transpose()?,
        })
    }
}

/// Integrity failures per record type (`abalone_store_integrity_failures_total{type}`).
#[derive(Debug, Default)]
pub struct IntegrityCounters([AtomicU64; RecordType::ALL.len()]);

impl IntegrityCounters {
    fn bump(&self, record_type: RecordType) {
        if let Some(c) = self.0.get(record_type.index()) {
            c.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Current count for a type.
    #[must_use]
    pub fn get(&self, record_type: RecordType) -> u64 {
        self.0
            .get(record_type.index())
            .map_or(0, |c| c.load(Ordering::Relaxed))
    }

    /// Every record type's count, in [`RecordType::ALL`] order, by type name (the
    /// `type` label of the metric).
    #[must_use]
    pub fn totals(&self) -> Vec<(&'static str, u64)> {
        RecordType::ALL
            .iter()
            .map(|t| (t.name(), self.get(*t)))
            .collect()
    }
}

/// Seals and opens store values.
#[derive(Debug)]
pub struct Sealer {
    keys: StoreKeys,
    integrity: Arc<IntegrityCounters>,
}

fn associated_data(record_type: RecordType, key: &StoreKey) -> Vec<u8> {
    let name = record_type.name().as_bytes();
    let mut aad = Vec::with_capacity(
        AAD_LABEL
            .len()
            .saturating_add(name.len())
            .saturating_add(key.0.len())
            .saturating_add(2),
    );
    aad.extend_from_slice(AAD_LABEL);
    aad.push(0);
    aad.extend_from_slice(name);
    aad.push(0);
    aad.extend_from_slice(&key.0);
    aad
}

fn record_key(master: &Key32, salt: &[u8]) -> Result<LessSafeKey, StoreError> {
    let k = hkdf32(master.expose(), salt, RECORD_INFO)?;
    let unbound = UnboundKey::new(&AES_256_GCM, k.expose()).map_err(|_| StoreError::Integrity)?;
    Ok(LessSafeKey::new(unbound))
}

/// The parts of a sealed value, without decrypting. Public for the fuzz target.
#[derive(Debug, PartialEq, Eq)]
pub struct SealedParts<'a> {
    pub salt: &'a [u8],
    pub nonce: [u8; NONCE_LEN],
    /// Ciphertext followed by the tag.
    pub ciphertext_and_tag: &'a [u8],
}

/// Splits a sealed value: version byte, salt, nonce, ciphertext and tag. `None` if malformed.
#[must_use]
pub fn parse_sealed(value: &[u8]) -> Option<SealedParts<'_>> {
    if value.len() < MIN_SEALED_LEN {
        return None;
    }
    let (version, rest) = value.split_first()?;
    if *version != SEAL_VERSION {
        return None;
    }
    let (salt, rest) = rest.split_at_checked(SALT_LEN)?;
    let (nonce, ciphertext_and_tag) = rest.split_at_checked(NONCE_LEN)?;
    let nonce: [u8; NONCE_LEN] = nonce.try_into().ok()?;
    if ciphertext_and_tag.len() < TAG_LEN {
        return None;
    }
    Some(SealedParts {
        salt,
        nonce,
        ciphertext_and_tag,
    })
}

impl Sealer {
    #[must_use]
    pub fn new(keys: StoreKeys) -> Self {
        Self {
            keys,
            integrity: Arc::default(),
        }
    }

    /// Integrity failure counters, for the metrics exporter.
    #[must_use]
    pub fn integrity_failures(&self) -> &IntegrityCounters {
        &self.integrity
    }

    /// The same counters, shared: the metrics exporter reads them at every collection.
    #[must_use]
    pub fn shared_integrity_failures(&self) -> Arc<IntegrityCounters> {
        Arc::clone(&self.integrity)
    }

    /// Seals `plaintext` as a record of `record_type` stored under `key`.
    pub fn seal(
        &self,
        record_type: RecordType,
        key: &StoreKey,
        plaintext: &[u8],
    ) -> Result<Sealed, StoreError> {
        let rng = SystemRandom::new();
        let mut salt = [0u8; SALT_LEN];
        let mut nonce = [0u8; NONCE_LEN];
        rng.fill(&mut salt).map_err(|_| StoreError::Protocol)?;
        rng.fill(&mut nonce).map_err(|_| StoreError::Protocol)?;
        let aead = record_key(&self.keys.aead_master, &salt).map_err(|_| StoreError::Protocol)?;
        let mut buf = Vec::with_capacity(MIN_SEALED_LEN.saturating_add(plaintext.len()));
        buf.push(SEAL_VERSION);
        buf.extend_from_slice(&salt);
        buf.extend_from_slice(&nonce);
        let mut body = plaintext.to_vec();
        aead.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(associated_data(record_type, key)),
            &mut body,
        )
        .map_err(|_| StoreError::Protocol)?;
        buf.extend_from_slice(&body);
        Ok(Sealed(buf))
    }

    /// Counts a value of `record_type` that opened but is not a valid record of its type:
    /// for the metric it is an integrity failure like one that did not open.
    pub(crate) fn count_failure(&self, record_type: RecordType) {
        self.integrity.bump(record_type);
    }

    /// Opens a value; any failure is [`StoreError::Integrity`] (treated as absent and
    /// counted in `abalone_store_integrity_failures_total{type}`).
    pub fn open(
        &self,
        record_type: RecordType,
        key: &StoreKey,
        value: &Sealed,
    ) -> Result<Zeroizing<Vec<u8>>, StoreError> {
        let opened = self.try_open(record_type, key, value);
        if opened.is_none() {
            self.integrity.bump(record_type);
        }
        opened.ok_or(StoreError::Integrity)
    }

    fn try_open(
        &self,
        record_type: RecordType,
        key: &StoreKey,
        value: &Sealed,
    ) -> Option<Zeroizing<Vec<u8>>> {
        let parts = parse_sealed(&value.0)?;
        let aad = associated_data(record_type, key);
        let masters =
            std::iter::once(&self.keys.aead_master).chain(self.keys.aead_master_previous.as_ref());
        for master in masters {
            let Ok(aead) = record_key(master, parts.salt) else {
                continue;
            };
            let mut buf = Zeroizing::new(parts.ciphertext_and_tag.to_vec());
            if let Ok(plain) = aead.open_in_place(
                Nonce::assume_unique_for_key(parts.nonce),
                Aad::from(aad.as_slice()),
                buf.as_mut_slice(),
            ) {
                return Some(Zeroizing::new(plain.to_vec()));
            }
        }
        None
    }

    /// Keyed index name: HMAC(index key, `iss || 0 || value`) (endpoints.md §7.1). Returns
    /// one name per index key (current first), for lookups during rotation.
    #[must_use]
    pub fn index_names(&self, issuer: &str, value: &str) -> Vec<[u8; 32]> {
        std::iter::once(&self.keys.index_key)
            .chain(self.keys.index_key_previous.as_ref())
            .map(|k| {
                let key = hmac::Key::new(hmac::HMAC_SHA256, k.expose());
                let mut ctx = hmac::Context::with_key(&key);
                ctx.update(issuer.as_bytes());
                ctx.update(&[0]);
                ctx.update(value.as_bytes());
                let tag = ctx.sign();
                let mut out = [0u8; 32];
                out.copy_from_slice(tag.as_ref());
                out
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::records::SessionId;

    fn sealer(previous: Option<&Key32>) -> Sealer {
        Sealer::new(StoreKeys::derive(&Key32::new([1; 32]), previous).unwrap())
    }

    #[test]
    fn session_id_debug_is_redacted_and_digest_is_sha256() {
        let id = SessionId::from_bytes(vec![7; 32]).unwrap();
        assert_eq!(format!("{id:?}"), abalone_core::secret::REDACTED);
        assert_eq!(format!("{:?}", id.digest()), abalone_core::secret::REDACTED);
        assert_ne!(id.digest().0, [0; 32]);
        assert!(SessionId::from_bytes(vec![7; 31]).is_none());
        let a = SessionId::generate().unwrap();
        let b = SessionId::generate().unwrap();
        assert_ne!(a.expose(), b.expose());
    }

    #[test]
    fn round_trip_and_layout() {
        let s = sealer(None);
        let key = StoreKey(b"abalone:c:00".to_vec());
        let sealed = s.seal(RecordType::Central, &key, b"hello").unwrap();
        assert_eq!(sealed.0.len(), MIN_SEALED_LEN + 5);
        assert_eq!(sealed.0[0], SEAL_VERSION);
        assert!(!sealed.0.windows(5).any(|w| w == b"hello"));
        assert_eq!(
            s.open(RecordType::Central, &key, &sealed)
                .unwrap()
                .as_slice(),
            b"hello"
        );
        // Fresh salt and nonce every time.
        let again = s.seal(RecordType::Central, &key, b"hello").unwrap();
        assert_ne!(sealed, again);
    }

    #[test]
    fn moved_key_retyped_or_tampered_values_fail() {
        let s = sealer(None);
        let key = StoreKey(b"abalone:h:aa".to_vec());
        let sealed = s.seal(RecordType::Hop, &key, b"x").unwrap();
        let other = StoreKey(b"abalone:h:ab".to_vec());
        assert_eq!(
            s.open(RecordType::Hop, &other, &sealed),
            Err(StoreError::Integrity)
        );
        assert_eq!(
            s.open(RecordType::Code, &key, &sealed),
            Err(StoreError::Integrity)
        );
        for i in 0..sealed.0.len() {
            let mut t = sealed.clone();
            t.0[i] ^= 0x01;
            assert!(s.open(RecordType::Hop, &key, &t).is_err(), "byte {i}");
        }
        assert!(
            s.open(RecordType::Hop, &key, &Sealed(b"plain".to_vec()))
                .is_err()
        );
        assert!(s.open(RecordType::Hop, &key, &Sealed(Vec::new())).is_err());
        assert!(s.integrity_failures().get(RecordType::Hop) > 10);
        assert_eq!(s.integrity_failures().get(RecordType::Central), 0);
    }

    #[test]
    fn rotation_reads_previous_writes_current() {
        let old_key = Key32::new([9; 32]);
        let old = Sealer::new(StoreKeys::derive(&old_key, None).unwrap());
        let new = Sealer::new(StoreKeys::derive(&Key32::new([1; 32]), Some(&old_key)).unwrap());
        let key = StoreKey(b"k".to_vec());
        let sealed = old.seal(RecordType::Flow, &key, b"v").unwrap();
        assert_eq!(
            new.open(RecordType::Flow, &key, &sealed)
                .unwrap()
                .as_slice(),
            b"v"
        );
        let resealed = new.seal(RecordType::Flow, &key, b"v").unwrap();
        assert!(old.open(RecordType::Flow, &key, &resealed).is_err());
        let names = new.index_names("iss", "sub");
        assert_eq!(names.len(), 2);
        assert_eq!(names[1], old.index_names("iss", "sub")[0]);
        assert_ne!(names[0], names[1]);
        // The separator matters: ("a", "b\0c") and ("a\0b", "c") are distinct inputs only
        // if neither part contains 0; identifiers never do (checked at login).
        assert_ne!(new.index_names("ab", "c")[0], new.index_names("a", "bc")[0]);
    }

    #[test]
    fn subkeys_are_distinct_and_match_rfc5869_shape() {
        let k = Key32::new([3; 32]);
        let a = derive_subkey(&k, INFO_STORE_AEAD).unwrap();
        let b = derive_subkey(&k, INFO_STORE_INDEX).unwrap();
        let c = derive_subkey(&k, INFO_LOGOUT_CSRF).unwrap();
        assert_ne!(a.expose(), b.expose());
        assert_ne!(a.expose(), c.expose());
        assert_ne!(b.expose(), c.expose());
    }

    #[test]
    fn hkdf_rfc5869_test_case_1() {
        // RFC 5869 A.1, first 32 bytes of OKM.
        let ikm = [0x0b; 22];
        let salt: Vec<u8> = (0x00..=0x0c).collect();
        let info: Vec<u8> = (0xf0..=0xf9).collect();
        let okm = hkdf32(&ikm, &salt, &info).unwrap();
        let expected = [
            0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a, 0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36,
            0x2f, 0x2a, 0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c, 0x5d, 0xb0, 0x2d, 0x56,
            0xec, 0xc4, 0xc5, 0xbf,
        ];
        assert_eq!(okm.expose(), &expected);
    }

    #[test]
    fn parse_sealed_rejects_short_and_bad_version() {
        assert!(parse_sealed(&[]).is_none());
        assert!(parse_sealed(&[1; MIN_SEALED_LEN - 1]).is_none());
        assert!(parse_sealed(&[1; MIN_SEALED_LEN]).is_some());
        let mut v = vec![1; MIN_SEALED_LEN];
        v[0] = 2;
        assert!(parse_sealed(&v).is_none());
    }
}
