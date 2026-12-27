//! Identifiers and record contents (endpoints.md §7.1).

use std::fmt;

use abalone_core::policy::{ClaimData, ProviderIdentity, SessionDigest, UnixTime};
use abalone_core::secret::{REDACTED, SecretBytes};
use abalone_core::units::Id;
use aws_lc_rs::digest;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};

/// Record types. The name is part of the sealing associated data (endpoints.md §7.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RecordType {
    Central,
    Origin,
    Hop,
    Code,
    Flow,
    SidMap,
    Picture,
    Jti,
    IdxProviderSid,
    IdxSubject,
    IdxDerived,
    /// A back-channel logout seen recently (endpoints.md §3.4, §7.1).
    LogoutMark,
}

impl RecordType {
    /// Every record type.
    pub const ALL: [Self; 12] = [
        Self::Central,
        Self::Origin,
        Self::Hop,
        Self::Code,
        Self::Flow,
        Self::SidMap,
        Self::Picture,
        Self::Jti,
        Self::IdxProviderSid,
        Self::IdxSubject,
        Self::IdxDerived,
        Self::LogoutMark,
    ];

    /// Position in [`Self::ALL`].
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::Central => 0,
            Self::Origin => 1,
            Self::Hop => 2,
            Self::Code => 3,
            Self::Flow => 4,
            Self::SidMap => 5,
            Self::Picture => 6,
            Self::Jti => 7,
            Self::IdxProviderSid => 8,
            Self::IdxSubject => 9,
            Self::IdxDerived => 10,
            Self::LogoutMark => 11,
        }
    }

    /// The type name used in associated data and metrics labels.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Central => "central",
            Self::Origin => "origin",
            Self::Hop => "hop",
            Self::Code => "code",
            Self::Flow => "flow",
            Self::SidMap => "sidmap",
            Self::Picture => "picture",
            Self::Jti => "jti",
            Self::IdxProviderSid => "idx-psid",
            Self::IdxSubject => "idx-sub",
            Self::IdxDerived => "idx-derived",
            Self::LogoutMark => "logout",
        }
    }

    /// Key prefix after `key_prefix` (endpoints.md §7.1).
    #[must_use]
    pub const fn key_prefix(self) -> &'static str {
        match self {
            Self::Central => "c:",
            Self::Origin => "o:",
            Self::Hop => "h:",
            Self::Code => "k:",
            Self::Flow => "f:",
            Self::SidMap => "s:",
            Self::Picture => "p:",
            Self::Jti => "j:",
            Self::IdxProviderSid => "x:p:",
            Self::IdxSubject => "x:u:",
            Self::IdxDerived => "x:d:",
            Self::LogoutMark => "l:",
        }
    }
}

/// Error from the system random generator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("random generator failure")]
pub struct RandomError;

fn random<const N: usize>() -> Result<[u8; N], RandomError> {
    let mut buf = [0u8; N];
    SystemRandom::new()
        .fill(&mut buf)
        .map_err(|_| RandomError)?;
    Ok(buf)
}

/// A 256-bit session identifier (central or origin): the cookie value. Secret.
#[derive(Clone, PartialEq, Eq)]
pub struct SessionId(SecretBytes);

impl SessionId {
    /// A fresh identifier from the system CSPRNG.
    pub fn generate() -> Result<Self, RandomError> {
        Ok(Self(SecretBytes::new(random::<32>()?.to_vec())))
    }

    /// Wraps decoded cookie bytes; `None` unless exactly 32 bytes.
    #[must_use]
    pub fn from_bytes(bytes: Vec<u8>) -> Option<Self> {
        (bytes.len() == 32).then(|| Self(SecretBytes::new(bytes)))
    }

    /// The raw bytes (for the cookie encoding only).
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        self.0.expose()
    }

    /// SHA-256 of the identifier: the store key and the input of `sid` (ADR 0005).
    #[must_use]
    pub fn digest(&self) -> SessionDigest {
        let d = digest::digest(&digest::SHA256, self.0.expose());
        let mut out = [0u8; 32];
        out.copy_from_slice(d.as_ref());
        SessionDigest(out)
    }
}

impl fmt::Debug for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

/// Hop identifier, 128 random bits (endpoints.md §2.1). Appears in URLs; not a credential
/// alone (the hop cookie is), but still not logged.
#[derive(Clone, PartialEq, Eq)]
pub struct HopId(pub [u8; 16]);

impl HopId {
    /// A fresh hop id.
    pub fn generate() -> Result<Self, RandomError> {
        random::<16>().map(Self)
    }
}

impl fmt::Debug for HopId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

/// One-time sign-in code, 256 random bits (endpoints.md §3.1). Secret.
#[derive(Clone, PartialEq, Eq)]
pub struct OneTimeCode(SecretBytes);

impl OneTimeCode {
    /// A fresh code.
    pub fn generate() -> Result<Self, RandomError> {
        Ok(Self(SecretBytes::new(random::<32>()?.to_vec())))
    }

    /// Wraps decoded bytes; `None` unless exactly 32 bytes.
    #[must_use]
    pub fn from_bytes(bytes: Vec<u8>) -> Option<Self> {
        (bytes.len() == 32).then(|| Self(SecretBytes::new(bytes)))
    }

    #[must_use]
    pub fn expose(&self) -> &[u8] {
        self.0.expose()
    }
}

impl fmt::Debug for OneTimeCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

/// `central`: one login with one provider.
#[derive(Clone, Debug)]
pub struct CentralRecord {
    pub provider: Id,
    pub identity: ProviderIdentity,
    /// The provider's own `sid`, for back-channel logout only; never emitted.
    pub provider_sid: Option<String>,
    pub auth_time: UnixTime,
    pub auth_time_asserted: bool,
    pub claims: ClaimData,
    pub groups: Vec<String>,
    /// Kept solely for `id_token_hint` at logout.
    pub id_token: SecretBytes,
    pub created_at: UnixTime,
    pub last_seen: UnixTime,
    pub absolute_expiry: UnixTime,
}

/// `origin`: a session on one app origin, derived from a central session.
#[derive(Clone, Debug)]
pub struct OriginRecord {
    pub central: SessionDigest,
    pub provider: Id,
    /// Canonical origin, `https://host[:port]`.
    pub origin: String,
    pub created_at: UnixTime,
    /// Copied from the central session; never later.
    pub absolute_expiry: UnixTime,
}

/// `hop` (endpoints.md §2.1).
#[derive(Clone, Debug)]
pub struct HopRecord {
    pub hop_id: HopId,
    pub provider: Id,
    pub target_origin: String,
    pub return_path: String,
    /// SHA-256 of the hop `state` (the hop cookie).
    pub state_digest: [u8; 32],
    pub created_at: UnixTime,
    pub reauth: bool,
    pub max_auth_age: Option<u64>,
    pub visited: bool,
}

/// `code` (endpoints.md §3.1). Keyed by the code's SHA-256.
#[derive(Clone, Debug)]
pub struct CodeRecord {
    pub hop_id: HopId,
    pub provider: Id,
    pub target_origin: String,
    pub central: SessionDigest,
    pub expires: UnixTime,
}

/// `flow` (endpoints.md §3.2). Keyed by the SHA-256 of `state`.
#[derive(Clone, Debug)]
pub struct FlowRecord {
    pub provider: Id,
    pub nonce: SecretBytes,
    pub pkce_verifier: SecretBytes,
    pub hop_id: HopId,
    pub reauth: bool,
    pub requested_at: UnixTime,
}

/// `sidmap` (lookup-api.md §2).
#[derive(Clone, Debug)]
pub struct SidMapRecord {
    /// The `sid` claim value (`s1.…`).
    pub sid: String,
    pub central: SessionDigest,
    pub audience: String,
    pub expires: UnixTime,
}
