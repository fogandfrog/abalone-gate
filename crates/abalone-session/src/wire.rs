//! Plaintext encoding of records before sealing: JSON with short field names, bytes in
//! base64url. Private: only [`crate::Sessions`] encodes and decodes. Every wire struct is
//! converted into a validated type (`TryFrom`) inside the one open path, so a record that
//! opens but has a malformed field is an integrity failure like one that fails to open.

use abalone_core::policy::{ClaimData, ProviderIdentity, SessionDigest, UnixTime};
use abalone_core::secret::SecretBytes;
use abalone_core::units::Id;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::StoreError;
use crate::records::{
    CentralRecord, CodeRecord, FlowRecord, HopId, HopRecord, OriginRecord, SidMapRecord,
};

/// Encodes to a zeroized buffer (records carry secrets: nonce, verifier, ID token).
pub(crate) fn to_bytes<T: Serialize>(v: &T) -> Result<Zeroizing<Vec<u8>>, StoreError> {
    serde_json::to_vec(v)
        .map(Zeroizing::new)
        .map_err(|_| StoreError::Protocol)
}

pub(crate) fn from_bytes<T: for<'a> Deserialize<'a>>(b: &[u8]) -> Result<T, StoreError> {
    serde_json::from_slice(b).map_err(|_| StoreError::Integrity)
}

pub(crate) fn b64(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}

fn unb64(s: &str) -> Result<Vec<u8>, StoreError> {
    URL_SAFE_NO_PAD.decode(s).map_err(|_| StoreError::Integrity)
}

fn arr32(s: &str) -> Result<[u8; 32], StoreError> {
    unb64(s)?.try_into().map_err(|_| StoreError::Integrity)
}

fn arr16(s: &str) -> Result<[u8; 16], StoreError> {
    unb64(s)?.try_into().map_err(|_| StoreError::Integrity)
}

fn id(s: &str) -> Result<Id, StoreError> {
    s.parse().map_err(|_| StoreError::Integrity)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CentralWire {
    p: String,
    iss: String,
    sub: String,
    psid: Option<String>,
    at: u64,
    ata: bool,
    idc: serde_json::Map<String, serde_json::Value>,
    uic: Option<serde_json::Map<String, serde_json::Value>>,
    g: Vec<String>,
    idt: String,
    ca: u64,
    ls: u64,
    ax: u64,
}

impl From<&CentralRecord> for CentralWire {
    fn from(r: &CentralRecord) -> Self {
        Self {
            p: r.provider.as_str().to_owned(),
            iss: r.identity.iss.clone(),
            sub: r.identity.sub.clone(),
            psid: r.provider_sid.clone(),
            at: r.auth_time.0,
            ata: r.auth_time_asserted,
            idc: r.claims.id_token.clone(),
            uic: r.claims.userinfo.clone(),
            g: r.groups.clone(),
            idt: b64(r.id_token.expose()),
            ca: r.created_at.0,
            ls: r.last_seen.0,
            ax: r.absolute_expiry.0,
        }
    }
}

impl TryFrom<CentralWire> for CentralRecord {
    type Error = StoreError;
    fn try_from(w: CentralWire) -> Result<Self, StoreError> {
        Ok(Self {
            provider: id(&w.p)?,
            identity: ProviderIdentity {
                iss: w.iss,
                sub: w.sub,
            },
            provider_sid: w.psid,
            auth_time: UnixTime(w.at),
            auth_time_asserted: w.ata,
            claims: ClaimData {
                id_token: w.idc,
                userinfo: w.uic,
            },
            groups: w.g,
            id_token: SecretBytes::new(unb64(&w.idt)?),
            created_at: UnixTime(w.ca),
            last_seen: UnixTime(w.ls),
            absolute_expiry: UnixTime(w.ax),
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OriginWire {
    c: String,
    p: String,
    o: String,
    ca: u64,
    ax: u64,
}

impl From<&OriginRecord> for OriginWire {
    fn from(r: &OriginRecord) -> Self {
        Self {
            c: b64(&r.central.0),
            p: r.provider.as_str().to_owned(),
            o: r.origin.clone(),
            ca: r.created_at.0,
            ax: r.absolute_expiry.0,
        }
    }
}

impl TryFrom<OriginWire> for OriginRecord {
    type Error = StoreError;
    fn try_from(w: OriginWire) -> Result<Self, StoreError> {
        Ok(Self {
            central: SessionDigest(arr32(&w.c)?),
            provider: id(&w.p)?,
            origin: w.o,
            created_at: UnixTime(w.ca),
            absolute_expiry: UnixTime(w.ax),
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HopWire {
    h: String,
    p: String,
    t: String,
    r: String,
    sd: String,
    ca: u64,
    ra: bool,
    maa: Option<u64>,
    v: bool,
}

impl From<&HopRecord> for HopWire {
    fn from(r: &HopRecord) -> Self {
        Self {
            h: b64(&r.hop_id.0),
            p: r.provider.as_str().to_owned(),
            t: r.target_origin.clone(),
            r: r.return_path.clone(),
            sd: b64(&r.state_digest),
            ca: r.created_at.0,
            ra: r.reauth,
            maa: r.max_auth_age,
            v: r.visited,
        }
    }
}

impl TryFrom<HopWire> for HopRecord {
    type Error = StoreError;
    fn try_from(w: HopWire) -> Result<Self, StoreError> {
        Ok(Self {
            hop_id: HopId(arr16(&w.h)?),
            provider: id(&w.p)?,
            target_origin: w.t,
            return_path: w.r,
            state_digest: arr32(&w.sd)?,
            created_at: UnixTime(w.ca),
            reauth: w.ra,
            max_auth_age: w.maa,
            visited: w.v,
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CodeWire {
    h: String,
    p: String,
    t: String,
    c: String,
    x: u64,
}

impl From<&CodeRecord> for CodeWire {
    fn from(r: &CodeRecord) -> Self {
        Self {
            h: b64(&r.hop_id.0),
            p: r.provider.as_str().to_owned(),
            t: r.target_origin.clone(),
            c: b64(&r.central.0),
            x: r.expires.0,
        }
    }
}

impl TryFrom<CodeWire> for CodeRecord {
    type Error = StoreError;
    fn try_from(w: CodeWire) -> Result<Self, StoreError> {
        Ok(Self {
            hop_id: HopId(arr16(&w.h)?),
            provider: id(&w.p)?,
            target_origin: w.t,
            central: SessionDigest(arr32(&w.c)?),
            expires: UnixTime(w.x),
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FlowWire {
    p: String,
    n: String,
    v: String,
    h: String,
    ra: bool,
    rq: u64,
}

impl From<&FlowRecord> for FlowWire {
    fn from(r: &FlowRecord) -> Self {
        Self {
            p: r.provider.as_str().to_owned(),
            n: b64(r.nonce.expose()),
            v: b64(r.pkce_verifier.expose()),
            h: b64(&r.hop_id.0),
            ra: r.reauth,
            rq: r.requested_at.0,
        }
    }
}

impl TryFrom<FlowWire> for FlowRecord {
    type Error = StoreError;
    fn try_from(w: FlowWire) -> Result<Self, StoreError> {
        Ok(Self {
            provider: id(&w.p)?,
            nonce: SecretBytes::new(unb64(&w.n)?),
            pkce_verifier: SecretBytes::new(unb64(&w.v)?),
            hop_id: HopId(arr16(&w.h)?),
            reauth: w.ra,
            requested_at: UnixTime(w.rq),
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SidMapWire {
    s: String,
    c: String,
    a: String,
    x: u64,
}

impl From<&SidMapRecord> for SidMapWire {
    fn from(r: &SidMapRecord) -> Self {
        Self {
            s: r.sid.clone(),
            c: b64(&r.central.0),
            a: r.audience.clone(),
            x: r.expires.0,
        }
    }
}

impl TryFrom<SidMapWire> for SidMapRecord {
    type Error = StoreError;
    fn try_from(w: SidMapWire) -> Result<Self, StoreError> {
        Ok(Self {
            sid: w.s,
            central: SessionDigest(arr32(&w.c)?),
            audience: w.a,
            expires: UnixTime(w.x),
        })
    }
}

/// A keyed index or the derived-record index as stored: members base64url, each with the
/// expiry that bounds it. Opened only into [`Index`].
#[derive(Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(crate) struct IndexWire {
    /// (member, expiry). Members are central digests (`idx-psid`, `idx-sub`) or full
    /// store keys of derived records (`idx-derived`).
    pub(crate) m: Vec<(String, u64)>,
}

impl From<&Index> for IndexWire {
    fn from(i: &Index) -> Self {
        Self {
            m: i.m.iter().map(|(m, x)| (b64(m), *x)).collect(),
        }
    }
}

/// A decoded index (CX-ST-04): every member decoded, or the value does not open at all.
/// Which members are acceptable for which index is checked by `Sessions::open_index`.
#[derive(Default, Clone, PartialEq, Eq, Debug)]
pub(crate) struct Index {
    m: Vec<(Vec<u8>, u64)>,
}

impl TryFrom<IndexWire> for Index {
    type Error = StoreError;
    fn try_from(w: IndexWire) -> Result<Self, StoreError> {
        let m =
            w.m.into_iter()
                .map(|(m, x)| unb64(&m).map(|m| (m, x)))
                .collect::<Result<_, _>>()?;
        Ok(Self { m })
    }
}

impl Index {
    pub(crate) fn members(&self) -> impl Iterator<Item = &[u8]> + '_ {
        self.m.iter().map(|(m, _)| m.as_slice())
    }

    pub(crate) fn insert(&mut self, member: &[u8], expiry: UnixTime, now: UnixTime) {
        self.m.retain(|(m, x)| *x > now.0 && m.as_slice() != member);
        self.m.push((member.to_vec(), expiry.0));
    }

    /// Drops `gone` and every expired member.
    pub(crate) fn remove(&mut self, gone: &[Vec<u8>], now: UnixTime) {
        self.m.retain(|(m, x)| *x > now.0 && !gone.contains(m));
    }

    pub(crate) fn len(&self) -> usize {
        self.m.len()
    }

    pub(crate) fn longest(&self) -> u64 {
        self.m.iter().map(|(_, x)| *x).max().unwrap_or(0)
    }
}

/// Opaque payload records (`picture`, `jti`) as stored: bytes base64url, plus an expiry.
/// Opened only into [`Blob`].
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BlobWire {
    pub(crate) b: String,
    pub(crate) x: u64,
}

impl BlobWire {
    pub(crate) fn new(bytes: &[u8], expires: UnixTime) -> Self {
        Self {
            b: b64(bytes),
            x: expires.0,
        }
    }
}

/// A decoded payload record (CX-ST-04): a payload that is not base64url does not open.
pub(crate) struct Blob {
    pub(crate) bytes: Vec<u8>,
    pub(crate) expires: UnixTime,
}

impl TryFrom<BlobWire> for Blob {
    type Error = StoreError;
    fn try_from(w: BlobWire) -> Result<Self, StoreError> {
        Ok(Self {
            bytes: unb64(&w.b)?,
            expires: UnixTime(w.x),
        })
    }
}
