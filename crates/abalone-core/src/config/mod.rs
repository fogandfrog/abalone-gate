//! The configuration file schema (docs/contracts/configuration.md §2).
//!
//! Every table refuses unknown keys. Secrets appear only as `*_file` paths
//! ([`SecretFile`]); no key takes a secret value, so an inline secret is an unknown key.
//! Parsing checks types and value syntax; [`crate::validate`] checks the rules of §4.

pub mod net;

use std::collections::BTreeMap;
use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::str::FromStr;

use http::{HeaderMap, HeaderName, HeaderValue};
use serde::{Deserialize, Deserializer, de};

pub use self::net::Cidr;
use crate::units::{ByteSize, ConfigDuration, Id};

/// Error reading the configuration text (syntax, types, unknown keys).
#[derive(Debug, thiserror::Error)]
#[error("configuration parse error at line {line}, column {column}")]
pub struct ParseError {
    line: usize,
    column: usize,
}

/// Parses configuration text. Does not validate (§4) and reads no file it names.
pub fn parse(text: &str) -> Result<Config, ParseError> {
    // Even the parser's message can contain an invalid value. Retain only
    // the position so Debug and error chains cannot expose rejected secrets.
    toml::from_str(text).map_err(|error| {
        let offset = error.span().map_or(0, |span| span.start);
        let before = text.get(..offset).unwrap_or_default();
        ParseError {
            line: before
                .bytes()
                .filter(|&b| b == b'\n')
                .count()
                .saturating_add(1),
            column: before
                .rsplit('\n')
                .next()
                .unwrap_or_default()
                .chars()
                .count()
                .saturating_add(1),
        }
    })
}

/// Path to a file holding a secret (configuration.md §3). The path itself is not secret.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(transparent)]
pub struct SecretFile(pub PathBuf);

/// The whole file.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Must be `1`.
    pub version: u32,
    #[serde(default)]
    pub listeners: Listeners,
    #[serde(default)]
    pub trusted_proxies: TrustedProxies,
    #[serde(default)]
    pub proxy: Proxy,
    pub auth: Auth,
    pub session_store: SessionStore,
    pub secrets: Secrets,
    #[serde(default)]
    pub providers: Vec<Provider>,
    #[serde(default)]
    pub keys: Vec<SigningKey>,
    #[serde(default)]
    pub applications: Vec<Application>,
    #[serde(default)]
    pub upstreams: Vec<Upstream>,
    #[serde(default)]
    pub routes: Vec<Route>,
    #[serde(default)]
    pub request_limits: Vec<RequestLimit>,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub telemetry: Telemetry,
    #[serde(default)]
    pub pages: Pages,
    #[serde(default)]
    pub development: Development,
    // `[[outer_issuers]]` and `mode = "nested"` (ADR 0010, proposed) are deliberately not
    // part of the schema yet: they are refused as unknown until nested mode is decided.
}

/// Global proxy behavior (§2.17).
#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Proxy {
    pub response_via: bool,
}

impl Default for Proxy {
    fn default() -> Self {
        Self { response_via: true }
    }
}

macro_rules! default_fn {
    ($($name:ident: $ty:ty = $value:expr;)*) => {$(
        fn $name() -> $ty { $value }
    )*};
}

default_fn! {
    d_public: SocketAddr = SocketAddr::from(([0, 0, 0, 0], 8080));
    d_internal: SocketAddr = SocketAddr::from(([0, 0, 0, 0], 9090));
    d_external_port: u16 = 443;
    d_true: bool = true;
    d_one: u32 = 1;
    d_idle: ConfigDuration = ConfigDuration::from_secs(2 * 3_600);
    d_absolute: ConfigDuration = ConfigDuration::from_secs(24 * 3_600);
    d_flow_ttl: ConfigDuration = ConfigDuration::from_secs(600);
    d_hop_ttl: ConfigDuration = ConfigDuration::from_secs(300);
    d_code_ttl: ConfigDuration = ConfigDuration::from_secs(30);
    d_recheck: ConfigDuration = ConfigDuration::from_secs(60);
    d_nesting: u32 = 2;
    d_redis_timeout: ConfigDuration = ConfigDuration::from_millis(500);
    d_key_prefix: String = "abalone:".to_owned();
    d_scopes: Vec<String> = vec!["openid".to_owned(), "email".to_owned(), "profile".to_owned()];
    d_ident_len: u32 = 255;
    d_token_lifetime: ConfigDuration = ConfigDuration::from_secs(60);
    d_assertion_bytes: ByteSize = ByteSize::bytes(7_680);
    d_lookup_rate: u32 = 50;
    d_upstream_head: ByteSize = ByteSize::kib(16);
    d_connect_timeout: ConfigDuration = ConfigDuration::from_secs(5);
    d_response_header_timeout: ConfigDuration = ConfigDuration::from_secs(60);
    d_pool_idle: ConfigDuration = ConfigDuration::from_secs(90);
    d_max_idle: u32 = 32;
    d_max_upgrades: u32 = 100;
    d_max_body: ByteSize = ByteSize::mib(10);
    d_body_read_timeout: ConfigDuration = ConfigDuration::from_secs(30);
    d_request_timeout: ConfigDuration = ConfigDuration::from_secs(300);
    d_stream_max: ConfigDuration = ConfigDuration::from_secs(24 * 3_600);
    d_max_header_bytes: ByteSize = ByteSize::kib(32);
    d_max_headers: u32 = 100;
    d_max_uri: ByteSize = ByteSize::kib(8);
    d_header_read_timeout: ConfigDuration = ConfigDuration::from_secs(10);
    d_idle_timeout: ConfigDuration = ConfigDuration::from_secs(120);
    d_max_connections: u32 = 10_000;
    d_login_starts: u32 = 30;
    d_pending_logins: u32 = 100_000;
    d_h2_streams: u32 = 200;
    d_shutdown_grace: ConfigDuration = ConfigDuration::from_secs(25);
}

/// §2.2.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Listeners {
    #[serde(default = "d_public")]
    pub public: SocketAddr,
    #[serde(default = "d_internal")]
    pub internal: SocketAddr,
    #[serde(default)]
    pub internal_tls: Option<SocketAddr>,
    #[serde(default)]
    pub internal_tls_cert_file: Option<PathBuf>,
    #[serde(default)]
    pub internal_tls_key_file: Option<SecretFile>,
    #[serde(default)]
    pub external_scheme: ExternalScheme,
    #[serde(default = "d_external_port")]
    pub external_port: u16,
}

impl Default for Listeners {
    fn default() -> Self {
        Self {
            public: d_public(),
            internal: d_internal(),
            internal_tls: None,
            internal_tls_cert_file: None,
            internal_tls_key_file: None,
            external_scheme: ExternalScheme::default(),
            external_port: d_external_port(),
        }
    }
}

/// Scheme browsers use. `http` only with `[development] allow_insecure`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExternalScheme {
    #[default]
    Https,
    Http,
}

/// §2.3.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedProxies {
    /// Direct peers only. Omitted inherits cidrs, explicit [] trusts nobody.
    pub peer_cidrs: Option<Vec<Cidr>>,
    #[serde(default)]
    pub cidrs: Vec<Cidr>,
    #[serde(default)]
    pub skip_cidrs: Vec<Cidr>,
    #[serde(default)]
    pub client_ip_header: ClientIpHeader,
    /// Lowercase header name; default `x-forwarded-proto`.
    #[serde(default)]
    pub proto_header: Option<String>,
}

impl TrustedProxies {
    /// The configured proto header, or its default.
    #[must_use]
    pub fn proto_header(&self) -> &str {
        self.proto_header.as_deref().unwrap_or("x-forwarded-proto")
    }
}

/// Where a trusted peer puts the client address (routing.md §7).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ClientIpHeader {
    #[default]
    XForwardedFor,
    CfConnectingIp,
    Forwarded,
}

/// §2.4.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Auth {
    /// `https://host`, no path. Also the JWT `iss`.
    pub origin: String,
    #[serde(default = "d_idle")]
    pub session_idle_timeout: ConfigDuration,
    #[serde(default = "d_absolute")]
    pub session_absolute_timeout: ConfigDuration,
    #[serde(default = "d_flow_ttl")]
    pub login_flow_ttl: ConfigDuration,
    #[serde(default = "d_hop_ttl")]
    pub signin_hop_ttl: ConfigDuration,
    #[serde(default = "d_code_ttl")]
    pub signin_code_ttl: ConfigDuration,
    #[serde(default = "d_recheck")]
    pub long_lived_recheck_interval: ConfigDuration,
    /// Reserved for nested mode (ADR 0010); range 0–4.
    #[serde(default = "d_nesting")]
    pub max_nesting_depth: u32,
}

/// §2.5.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionStore {
    pub backend: StoreBackend,
    #[serde(default = "d_one")]
    pub replicas_hint: u32,
    #[serde(default)]
    pub redis_url: Option<String>,
    #[serde(default)]
    pub redis_username: Option<String>,
    #[serde(default)]
    pub redis_password_file: Option<SecretFile>,
    #[serde(default)]
    pub redis_ca_file: Option<PathBuf>,
    #[serde(default = "d_one")]
    pub redis_replicas_ack: u32,
    #[serde(default = "d_redis_timeout")]
    pub redis_timeout: ConfigDuration,
    #[serde(default = "d_key_prefix")]
    pub key_prefix: String,
}

/// Session store backend.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StoreBackend {
    Redis,
    Memory,
}

/// §2.6. All required.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Secrets {
    pub session_encryption_key_file: SecretFile,
    #[serde(default)]
    pub session_encryption_key_previous_file: Option<SecretFile>,
    pub sid_key_file: SecretFile,
    pub log_hash_key_file: SecretFile,
}

/// §2.7.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provider {
    pub id: Id,
    #[serde(default)]
    pub kind: ProviderKind,
    pub issuer: String,
    pub endpoint_hosts: Vec<String>,
    /// Ports discovered endpoints may use besides the issuer's own (endpoints.md §3.3).
    #[serde(default)]
    pub endpoint_ports: Vec<u16>,
    #[serde(default)]
    pub allow_private_addresses: bool,
    pub client_id: String,
    pub client_secret_file: SecretFile,
    #[serde(default = "d_scopes")]
    pub scopes: Vec<String>,
    pub id_token_algorithms: Vec<IdTokenAlg>,
    #[serde(default)]
    pub fetch_userinfo: bool,
    #[serde(default)]
    pub groups_claim: Option<ProviderClaim>,
    #[serde(default)]
    pub extra_authorize_params: BTreeMap<String, String>,
    #[serde(default)]
    pub required_claims: BTreeMap<String, ClaimValue>,
    #[serde(default = "d_true")]
    pub end_session: bool,
    #[serde(default)]
    pub backchannel_logout: bool,
    #[serde(default)]
    pub picture_hosts: Vec<String>,
    #[serde(default = "d_ident_len")]
    pub max_issuer_length: u32,
    #[serde(default = "d_ident_len")]
    pub max_subject_length: u32,
}

/// Provider behaviour profile.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProviderKind {
    #[default]
    Generic,
    Google,
}

/// ID-token signature algorithms a provider may use. `none` and `HS*` do not exist here.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize)]
pub enum IdTokenAlg {
    RS256,
    RS384,
    RS512,
    PS256,
    PS384,
    PS512,
    ES256,
    ES384,
    EdDSA,
}

impl IdTokenAlg {
    /// The JWK key type the algorithm verifies with (`RSA`, `EC` or `OKP`). A provider's
    /// algorithms share one (configuration.md §4 rule 15).
    #[must_use]
    pub const fn key_family(self) -> &'static str {
        match self {
            Self::RS256 | Self::RS384 | Self::RS512 | Self::PS256 | Self::PS384 | Self::PS512 => {
                "RSA"
            }
            Self::ES256 | Self::ES384 => "EC",
            Self::EdDSA => "OKP",
        }
    }
}

/// A claim read from the provider: `id_token:<name>` or `userinfo:<name>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProviderClaim {
    IdToken(String),
    Userinfo(String),
}

/// Malformed claim source.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("expected \"id_token:<claim>\", \"userinfo:<claim>\"{extra}")]
pub struct ClaimSourceError {
    extra: &'static str,
}

impl FromStr for ProviderClaim {
    type Err = ClaimSourceError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let err = ClaimSourceError { extra: "" };
        let (kind, name) = s.split_once(':').ok_or(err.clone())?;
        if name.is_empty() {
            return Err(err);
        }
        match kind {
            "id_token" => Ok(Self::IdToken(name.to_owned())),
            "userinfo" => Ok(Self::Userinfo(name.to_owned())),
            _ => Err(err),
        }
    }
}

/// Source of a mapped claim (identity-jwt.md §7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClaimSource {
    Provider(ProviderClaim),
    Const,
    Roles,
}

impl FromStr for ClaimSource {
    type Err = ClaimSourceError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "const" => Ok(Self::Const),
            "roles" => Ok(Self::Roles),
            _ => s.parse().map(Self::Provider).map_err(|_| ClaimSourceError {
                extra: ", \"const\" or \"roles\"",
            }),
        }
    }
}

macro_rules! deserialize_via_from_str {
    ($($ty:ty),*) => {$(
        impl<'de> Deserialize<'de> for $ty {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let s = String::deserialize(deserializer)?;
                s.parse().map_err(de::Error::custom)
            }
        }
    )*};
}

deserialize_via_from_str!(ProviderClaim, ClaimSource, RoutePath);

/// A typed configuration value: `const` claim values and `required_claims`. Floats, dates
/// and tables are not representable; JSON comparison is by type and value.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
pub enum ClaimValue {
    Bool(bool),
    Integer(i64),
    String(String),
    StringArray(Vec<String>),
}

/// §2.8.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SigningKey {
    pub alg: SigningAlg,
    pub state: KeyState,
    pub private_key_file: SecretFile,
}

/// Abalone's own signing algorithms (identity-jwt.md §8.1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Deserialize)]
pub enum SigningAlg {
    #[default]
    EdDSA,
    #[serde(rename = "ML-DSA-65")]
    MlDsa65,
    #[serde(rename = "ES384")]
    Es384,
    #[serde(rename = "ES384+ML-DSA-65")]
    Dual,
    #[serde(skip)]
    EdEs,
    #[serde(skip)]
    EdMl,
    #[serde(skip)]
    All,
}

impl SigningAlg {
    /// Normalize the configured set without treating duplicates as alternatives.
    pub fn from_list(names: &[Self]) -> Option<Self> {
        [
            Self::EdDSA,
            Self::Es384,
            Self::MlDsa65,
            Self::Dual,
            Self::EdEs,
            Self::EdMl,
            Self::All,
        ]
        .into_iter()
        .find(|p| {
            p.components().len() == names.len() && p.components().iter().all(|a| names.contains(a))
        })
    }

    /// Actual signing keys required by this policy.
    pub fn components(self) -> &'static [Self] {
        match self {
            Self::Dual => &[Self::Es384, Self::MlDsa65],
            Self::EdEs => &[Self::EdDSA, Self::Es384],
            Self::EdMl => &[Self::EdDSA, Self::MlDsa65],
            Self::All => &[Self::EdDSA, Self::Es384, Self::MlDsa65],
            Self::EdDSA => &[Self::EdDSA],
            Self::Es384 => &[Self::Es384],
            Self::MlDsa65 => &[Self::MlDsa65],
        }
    }

    /// JOSE name for a key or the display name of a set.
    #[must_use]
    pub const fn jose_name(self) -> &'static str {
        match self {
            Self::EdDSA => "EdDSA",
            Self::MlDsa65 => "ML-DSA-65",
            Self::Es384 => "ES384",
            Self::Dual => "ES384+ML-DSA-65",
            Self::EdEs => "EdDSA+ES384",
            Self::EdMl => "EdDSA+ML-DSA-65",
            Self::All => "EdDSA+ES384+ML-DSA-65",
        }
    }
}

impl fmt::Display for SigningAlg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.jose_name())
    }
}

/// Key lifecycle state (identity-jwt.md §8.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KeyState {
    Next,
    Active,
    Retired,
}

/// Wire format for the Abalone-Assertion header.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AssertionFormat {
    Jwt,
    Jws,
}

impl Application {
    /// Preserve the historic wire format when the setting is omitted.
    #[must_use]
    pub fn assertion_format(&self) -> AssertionFormat {
        self.format
            .unwrap_or(if self.algorithm.components().len() > 1 {
                AssertionFormat::Jws
            } else {
                AssertionFormat::Jwt
            })
    }
}

/// §2.9. The algorithm is normalized only after checking the original input shape.
#[derive(Clone, Debug)]
pub struct Application {
    pub id: Id,
    pub audience: String,
    /// Optional post-logout landing page and additional exact external targets.
    pub logout_redirect_uri: Option<String>,
    pub logout_redirect_uris: Vec<String>,
    pub algorithm: SigningAlg,
    pub format: Option<AssertionFormat>,
    pub token_lifetime: ConfigDuration,
    pub max_assertion_bytes: ByteSize,
    /// Reserved for nested mode (ADR 0010).
    pub accept_nested: bool,
    pub lookup: Lookup,
    /// Group → role.
    pub roles: BTreeMap<String, String>,
    pub claims: Vec<ClaimMapping>,
}

impl<'de> Deserialize<'de> for Application {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Selection {
            One(SigningAlg),
            List(Vec<SigningAlg>),
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Input {
            id: Id,
            audience: String,
            logout_redirect_uri: Option<String>,
            #[serde(default)]
            logout_redirect_uris: Vec<String>,
            #[serde(default)]
            algorithm: Option<Selection>,
            format: Option<AssertionFormat>,
            #[serde(default = "d_token_lifetime")]
            token_lifetime: ConfigDuration,
            #[serde(default = "d_assertion_bytes")]
            max_assertion_bytes: ByteSize,
            /// Reserved for nested mode (ADR 0010).
            #[serde(default)]
            accept_nested: bool,
            #[serde(default)]
            lookup: Lookup,
            /// Group → role.
            #[serde(default)]
            roles: BTreeMap<String, String>,
            #[serde(default)]
            claims: Vec<ClaimMapping>,
        }
        let input = Input::deserialize(deserializer)?;
        let algorithm = match input.algorithm {
            None => SigningAlg::default(),
            Some(Selection::One(a)) => a,
            Some(Selection::List(names)) => {
                if input.format != Some(AssertionFormat::Jws) {
                    return Err(de::Error::custom(
                        "algorithm lists require format = \"jws\"",
                    ));
                }
                SigningAlg::from_list(&names).ok_or_else(|| {
                    de::Error::custom(
                        "expected a nonempty list of distinct EdDSA, ES384 or ML-DSA-65 algorithms",
                    )
                })?
            }
        };
        if algorithm.components().len() > 1 && input.format == Some(AssertionFormat::Jwt) {
            return Err(de::Error::custom("jwt requires a single algorithm string"));
        }
        Ok(Self {
            id: input.id,
            audience: input.audience,
            logout_redirect_uri: input.logout_redirect_uri,
            logout_redirect_uris: input.logout_redirect_uris,
            algorithm,
            format: input.format,
            token_lifetime: input.token_lifetime,
            max_assertion_bytes: input.max_assertion_bytes,
            accept_nested: input.accept_nested,
            lookup: input.lookup,
            roles: input.roles,
            claims: input.claims,
        })
    }
}

/// §2.9.1.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimMapping {
    pub name: String,
    pub from: ClaimSource,
    #[serde(default)]
    pub value: Option<ClaimValue>,
    #[serde(rename = "type")]
    pub claim_type: ClaimType,
    #[serde(default)]
    pub max_length: Option<u32>,
    #[serde(default)]
    pub max_items: Option<u32>,
    #[serde(default)]
    pub max_item_length: Option<u32>,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub on_oversize: OnOversize,
}

/// Declared JSON type of a mapped claim.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimType {
    String,
    Bool,
    Integer,
    StringArray,
}

/// What to do with a claim value over its declared limits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OnOversize {
    #[default]
    Omit,
    Reject,
}

/// §2.9.2.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lookup {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub claims: Vec<ClaimMapping>,
    #[serde(default)]
    pub picture: bool,
    #[serde(default)]
    pub require_mtls: bool,
    #[serde(default)]
    pub client_ca_file: Option<PathBuf>,
    #[serde(default)]
    pub client_cert_subjects: Vec<String>,
    #[serde(default = "d_lookup_rate")]
    pub rate_limit_per_second: u32,
}

impl Default for Lookup {
    fn default() -> Self {
        Self {
            enabled: false,
            claims: Vec::new(),
            picture: false,
            require_mtls: false,
            client_ca_file: None,
            client_cert_subjects: Vec::new(),
            rate_limit_per_second: d_lookup_rate(),
        }
    }
}

/// §2.10.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Upstream {
    pub id: Id,
    pub url: String,
    /// Accept an `http://` url: `public` and `upstream-auth` routes only, and only
    /// private addresses, checked at every connection (§4 rule 8).
    #[serde(default)]
    pub allow_plaintext: bool,
    #[serde(default)]
    pub tls_ca_file: Option<PathBuf>,
    #[serde(default)]
    pub tls_server_name: Option<String>,
    /// Defaults to the upstream's `id`; use [`Upstream::trust_domain`].
    #[serde(default)]
    pub trust_domain: Option<Id>,
    #[serde(default)]
    pub path_semantics: PathSemantics,
    #[serde(default = "d_upstream_head")]
    pub max_request_header_bytes: ByteSize,
    #[serde(default)]
    pub tls_client_cert_file: Option<PathBuf>,
    #[serde(default)]
    pub tls_client_key_file: Option<SecretFile>,
    #[serde(default)]
    pub http2: bool,
    #[serde(default = "d_connect_timeout")]
    pub connect_timeout: ConfigDuration,
    #[serde(default = "d_response_header_timeout")]
    pub response_header_timeout: ConfigDuration,
    #[serde(default = "d_pool_idle")]
    pub pool_idle_timeout: ConfigDuration,
    #[serde(default = "d_max_idle")]
    pub max_idle_connections: u32,
    /// Forward request headers whose name contains `_` (routing.md §6.1); off by default.
    #[serde(default)]
    pub allow_underscore_headers: bool,
}

impl Upstream {
    /// The effective trust domain.
    #[must_use]
    pub fn trust_domain(&self) -> &Id {
        self.trust_domain.as_ref().unwrap_or(&self.id)
    }

    /// Whether requests to this upstream travel unencrypted.
    #[must_use]
    pub fn is_plaintext(&self) -> bool {
        self.url.starts_with("http://")
    }
}

/// How the upstream interprets paths (routing.md §3.1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PathSemantics {
    #[default]
    Lax,
    Strict,
}

/// Static route policy fields. The proxy also excludes these from trailers so
/// that a later field cannot contradict policy applied to the response head.
pub const ROUTE_RESPONSE_HEADERS: &[&str] = &[
    "content-security-policy",
    "strict-transport-security",
    "referrer-policy",
    "permissions-policy",
    "x-content-type-options",
    "cache-control",
    "pragma",
];

fn response_headers<'de, D: Deserializer<'de>>(d: D) -> Result<HeaderMap, D::Error> {
    let mut headers = HeaderMap::new();
    for (key, raw) in BTreeMap::<String, String>::deserialize(d)? {
        let name = HeaderName::from_bytes(key.as_bytes())
            .map_err(|_| de::Error::custom(format!("invalid response header name {key:?}")))?;
        if !ROUTE_RESPONSE_HEADERS.contains(&name.as_str()) {
            return Err(de::Error::custom(format!(
                "unsupported response header {key}"
            )));
        }
        if raw.is_empty() || raw.trim() != raw || !raw.is_ascii() {
            return Err(de::Error::custom(format!(
                "invalid response header value for {key}"
            )));
        }
        let value = HeaderValue::from_str(&raw)
            .map_err(|_| de::Error::custom(format!("invalid response header value for {key}")))?;
        if headers.insert(name, value).is_some() {
            return Err(de::Error::custom(format!(
                "duplicate response header {key}"
            )));
        }
    }
    Ok(headers)
}

/// §2.11.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    pub id: Id,
    pub host: String,
    pub path: RoutePath,
    pub mode: Mode,
    pub upstream: Id,
    #[serde(default)]
    pub application: Option<Id>,
    #[serde(default)]
    pub provider: Option<Id>,
    #[serde(default)]
    pub policy: Option<Policy>,
    #[serde(default)]
    pub allowed_origins: Vec<String>,
    #[serde(default)]
    pub allow_service_worker: bool,
    #[serde(default)]
    pub cache_control: CacheControlMode,
    #[serde(default, deserialize_with = "response_headers")]
    pub response_headers: HeaderMap,
    /// Defaults to `auth.long_lived_recheck_interval`.
    #[serde(default)]
    pub recheck_interval: Option<ConfigDuration>,
    #[serde(default = "d_max_upgrades")]
    pub max_concurrent_upgrades: u32,
    #[serde(default = "d_true")]
    pub forward_authorization: bool,
    #[serde(default = "d_true")]
    pub preserve_host: bool,
    #[serde(default)]
    pub allow_upgrade: bool,
    #[serde(default)]
    pub allow_semicolon: bool,
    #[serde(default = "d_max_body")]
    pub max_body: ByteSize,
    #[serde(default = "d_body_read_timeout")]
    pub body_read_timeout: ConfigDuration,
    #[serde(default = "d_request_timeout")]
    pub request_timeout: ConfigDuration,
    #[serde(default = "d_stream_max")]
    pub stream_max_duration: ConfigDuration,
    #[serde(default)]
    pub streaming: bool,
    #[serde(default)]
    pub strip_request_headers: Vec<String>,
    #[serde(default)]
    pub untrusted_content: bool,
    /// Forward trailers, after header hygiene (routing.md §6.2, §6.3); off by default.
    #[serde(default)]
    pub trailers: bool,
    /// Forward the upstream's `Clear-Site-Data` without `"cookies"`, `"storage"`, `"*"`
    /// (routing.md §6.3 step 3); off by default (removed).
    #[serde(default)]
    pub allow_clear_site_data: bool,
    /// Ids of `[[request_limits]]` (§2.18).
    #[serde(default)]
    pub request_limits: Vec<Id>,
}

/// A route's path: `/prefix` or `=/exact` (routing.md §3). Canonical form is checked by
/// validation rule 7.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RoutePath {
    Prefix(String),
    Exact(String),
}

impl RoutePath {
    /// The path text without the `=` marker.
    #[must_use]
    pub fn path(&self) -> &str {
        match self {
            Self::Prefix(p) | Self::Exact(p) => p,
        }
    }
}

/// Route path not starting with `/` or `=/`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("route path must be \"/prefix\" or \"=/exact\"")]
pub struct RoutePathError;

impl FromStr for RoutePath {
    type Err = RoutePathError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.strip_prefix('=') {
            Some(exact) if exact.starts_with('/') => Ok(Self::Exact(exact.to_owned())),
            None if s.starts_with('/') => Ok(Self::Prefix(s.to_owned())),
            _ => Err(RoutePathError),
        }
    }
}

/// Route mode (ADR 0004). `nested` is reserved (ADR 0010) and refused as unknown.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    Public,
    Browser,
    UpstreamAuth,
}

/// Caching header treatment (routing.md §6.3 step 4).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CacheControlMode {
    #[default]
    Abalone,
    Upstream,
}

/// §2.11.1.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(default)]
    pub allow_any_authenticated: bool,
    #[serde(default)]
    pub allow_subjects: Vec<SubjectRef>,
    #[serde(default)]
    pub allow_groups: Vec<String>,
    #[serde(default)]
    pub allow_email_domains: Vec<String>,
    #[serde(default)]
    pub allow_hosted_domains: Vec<String>,
    #[serde(default)]
    pub deny_subjects: Vec<SubjectRef>,
    #[serde(default)]
    pub max_auth_age: Option<ConfigDuration>,
}

impl Policy {
    /// Whether no allow rule is set (an empty policy is a validation error).
    #[must_use]
    pub fn has_no_allow_rule(&self) -> bool {
        !self.allow_any_authenticated
            && self.allow_subjects.is_empty()
            && self.allow_groups.is_empty()
            && self.allow_email_domains.is_empty()
            && self.allow_hosted_domains.is_empty()
    }
}

/// A provider issuer and subject pair.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubjectRef {
    pub iss: String,
    pub sub: String,
}

/// §2.18 (ADR 0016). Either a rate (`requests`, `per`, `burst`) or `concurrent`:
/// [`RequestLimit::kind`] tells which, and validation rule 30 refuses anything else.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestLimit {
    pub id: Id,
    pub key: LimitKey,
    #[serde(default)]
    pub requests: Option<u32>,
    #[serde(default)]
    pub per: Option<ConfigDuration>,
    /// Defaults to `requests`.
    #[serde(default)]
    pub burst: Option<u32>,
    #[serde(default)]
    pub concurrent: Option<u32>,
    /// Defaults to every method.
    #[serde(default)]
    pub methods: Option<Vec<String>>,
    #[serde(default)]
    pub action: LimitAction,
}

impl RequestLimit {
    /// `None` when the keys describe neither kind, or both.
    #[must_use]
    pub fn kind(&self) -> Option<LimitKind> {
        match (self.requests, self.per, self.burst, self.concurrent) {
            (Some(requests), Some(per), burst, None) => Some(LimitKind::Rate {
                requests,
                per,
                burst: burst.unwrap_or(requests),
            }),
            (None, None, None, Some(n)) => Some(LimitKind::Concurrent(n)),
            _ => None,
        }
    }
}

/// What a [`RequestLimit`] limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LimitKind {
    Rate {
        requests: u32,
        per: ConfigDuration,
        burst: u32,
    },
    Concurrent(u32),
}

/// Whom a limit counts for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LimitKey {
    ClientIp,
    User,
    Total,
}

/// What happens when a limit is reached.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LimitAction {
    #[default]
    Enforce,
    /// Count what would have been refused, refuse nothing.
    Observe,
}

impl LimitAction {
    /// The configuration spelling, also the metric label.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Enforce => "enforce",
            Self::Observe => "observe",
        }
    }
}

/// §2.12.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    #[serde(default = "d_max_header_bytes")]
    pub max_header_bytes: ByteSize,
    #[serde(default = "d_max_headers")]
    pub max_headers: u32,
    #[serde(default = "d_max_uri")]
    pub max_uri_bytes: ByteSize,
    #[serde(default = "d_header_read_timeout")]
    pub header_read_timeout: ConfigDuration,
    #[serde(default = "d_idle_timeout")]
    pub idle_timeout: ConfigDuration,
    #[serde(default = "d_max_connections")]
    pub max_connections: u32,
    #[serde(default = "d_login_starts")]
    pub login_starts_per_ip: u32,
    #[serde(default = "d_pending_logins")]
    pub max_pending_logins: u32,
    #[serde(default = "d_h2_streams")]
    pub max_h2_streams: u32,
    #[serde(default = "d_shutdown_grace")]
    pub shutdown_grace: ConfigDuration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_header_bytes: d_max_header_bytes(),
            max_headers: d_max_headers(),
            max_uri_bytes: d_max_uri(),
            header_read_timeout: d_header_read_timeout(),
            idle_timeout: d_idle_timeout(),
            max_connections: d_max_connections(),
            login_starts_per_ip: d_login_starts(),
            max_pending_logins: d_pending_logins(),
            max_h2_streams: d_h2_streams(),
            shutdown_grace: d_shutdown_grace(),
        }
    }
}

/// §2.13.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Telemetry {
    #[serde(default)]
    pub log_format: LogFormat,
    #[serde(default)]
    pub log_level: LogLevel,
    #[serde(default)]
    pub log_email: bool,
    #[serde(default)]
    pub deployment: String,
    /// Off unless present.
    #[serde(default)]
    pub error_reporting: Option<ErrorReporting>,
}

/// `[telemetry.error_reporting]`: internal errors to Sentry or GlitchTip.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorReporting {
    pub dsn_file: SecretFile,
}

/// Operational log format.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    #[default]
    Json,
    Pretty,
}

/// Operational log level of Abalone's own crates.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Trace,
    Debug,
    #[default]
    Info,
    Warn,
    Error,
}

/// §2.14.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(try_from = "PageOptions")]
pub struct Pages {
    pub default_language: Language,
    pub redirects: BTreeMap<PageCode, String>,
    pub stylesheet_file: Option<PathBuf>,
    pub stylesheet_url: Option<http::Uri>,
    pub product_name: Option<String>,
    pub logo_file: Option<PathBuf>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct PageOptions {
    default_language: Language,
    redirects: BTreeMap<PageCode, String>,
    stylesheet_file: Option<PathBuf>,
    stylesheet_url: Option<String>,
    product_name: Option<String>,
    logo_file: Option<PathBuf>,
}

impl TryFrom<PageOptions> for Pages {
    type Error = &'static str;

    fn try_from(opts: PageOptions) -> Result<Self, Self::Error> {
        if opts.stylesheet_file.is_some() && opts.stylesheet_url.is_some() {
            return Err("choose either pages.stylesheet_file or pages.stylesheet_url");
        }
        if let Some(name) = &opts.product_name
            && (name.trim().is_empty() || name.len() > 128 || name.chars().any(char::is_control))
        {
            return Err("pages.product_name must be nonblank printable text up to 128 bytes");
        }
        let stylesheet_url = opts
            .stylesheet_url
            .map(|value| {
                let err =
                    "pages.stylesheet_url must be an HTTPS URL without credentials or fragment";
                let uri = value.parse::<http::Uri>().map_err(|_| err)?;
                let authority = uri.authority().ok_or(err)?;
                // Only a literal host and optional numeric port may enter the CSP.
                if uri.scheme() != Some(&http::uri::Scheme::HTTPS)
                    || value.contains(['#', '\\'])
                    || authority.as_str().contains('@')
                    || authority.host().is_empty()
                    || !authority
                        .host()
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
                    || (authority.as_str().contains(':')
                        && authority.port_u16().is_none_or(|p| p == 0))
                {
                    return Err(err);
                }
                Ok(uri)
            })
            .transpose()?;
        Ok(Self {
            default_language: opts.default_language,
            redirects: opts.redirects,
            stylesheet_file: opts.stylesheet_file,
            stylesheet_url,
            product_name: opts.product_name,
            logo_file: opts.logo_file,
        })
    }
}

#[cfg(test)]
mod page_tests {
    use super::Pages;

    #[test]
    fn branding_settings() {
        let url = "stylesheet_url = 'https://cdn.test:9443/brand.css?x=1&y=2'";
        assert!(toml::from_str::<Pages>(url).is_ok());
        assert!(toml::from_str::<Pages>(&format!("{url}\nstylesheet_file = 'local.css'")).is_err());
        for bad in [
            "http://cdn.test",
            "//cdn.test",
            "https://user@cdn.test",
            "https://*.test",
            "https://cdn.test:65536",
            "https://cdn.test/a#fragment",
            "https://cdn.test;script-src/a",
        ] {
            assert!(
                toml::from_str::<Pages>(&format!("stylesheet_url = '{bad}'")).is_err(),
                "{bad}"
            );
        }
        assert!(toml::from_str::<Pages>("product_name = ' '").is_err());
    }
}

/// Page language.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    #[default]
    En,
    Fr,
}

/// Page and error codes (endpoints.md §4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PageCode {
    BadRequest,
    NotFound,
    LoginFailed,
    LoginExpired,
    AccessDenied,
    /// Too many sign-in attempts.
    TooManyRequests,
    /// A limit of `[[request_limits]]`.
    RequestLimited,
    ProviderUnavailable,
    Unavailable,
    Error,
    SignedOut,
    LogoutConfirm,
}

impl PageCode {
    /// HTTP status of the page.
    #[must_use]
    pub const fn status(self) -> u16 {
        match self {
            Self::BadRequest | Self::LoginFailed | Self::LoginExpired => 400,
            Self::NotFound => 404,
            Self::AccessDenied => 403,
            Self::TooManyRequests | Self::RequestLimited => 429,
            Self::ProviderUnavailable => 502,
            Self::Unavailable => 503,
            Self::Error => 500,
            Self::SignedOut | Self::LogoutConfirm => 200,
        }
    }
}

/// §2.15.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Development {
    #[serde(default)]
    pub allow_insecure: bool,
}
