//! Audit events (audit-events.md), operational logging, OTLP export and metrics (track 5).
//!
//! Events are typed records with exactly the contract's fields; there is no free-form
//! message or map field (§4). [`render`] writes the JSON line, [`sink::Telemetry`] is the
//! process hub (stdout, metrics, optional OTLP export through [`otlp`], internal errors to
//! Sentry or GlitchTip through [`errors`]).

use abalone_core::policy::{DenyReason, UnixTime};
use abalone_core::units::Id;
use std::net::IpAddr;

pub mod errors;
pub mod metrics;
pub mod otlp;
pub mod render;
pub mod sink;
pub mod time;

pub use errors::{InternalError, Reporter, install_panic_hook};
pub use render::SinkContext;
pub use sink::{
    Capture, Exporter, Level, LineWriter, LogValue, SpanRecord, Stdout, Telemetry, span_id_for,
};

/// `schema` value.
pub const SCHEMA: &str = "abalone.audit/1";

/// `outcome`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Success,
    Failure,
    Denied,
}

impl Outcome {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Failure => "failure",
            Self::Denied => "denied",
        }
    }
}

/// `principal`. `email` is filled only when `telemetry.log_email = true`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditPrincipal {
    pub sub: String,
    pub idp_iss: String,
    pub idp_sub: String,
    pub email: Option<String>,
}

/// Keyed session hash `sh1.…` (audit-events.md §2); never an unkeyed digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionHash(pub String);

/// Request-scoped envelope fields. `deployment`, `issuer` and `replica` are added by the
/// sink from configuration; `time` by the sink at emission.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Envelope {
    /// 32 lowercase hex characters; `None` for events not tied to a request.
    pub request_id: Option<String>,
    pub client_ip: Option<IpAddr>,
    pub host: Option<String>,
    pub route: Option<Id>,
    pub principal: Option<AuditPrincipal>,
    pub session: Option<SessionHash>,
}

/// `kind` of `session.*` events.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionKind {
    Central,
    Origin,
}

/// `filter` of `admin.*` events.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdminFilter {
    All,
    User,
    Session,
    /// `sessions revoke --provider-session` (back-channel logout by hand).
    ProviderSession,
}

/// A key in `keys.loaded`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyInfo {
    pub kid: String,
    pub alg: &'static str,
    pub state: &'static str,
}

/// Every event type of audit-events.md §3, with its extra fields. Reason codes are
/// `&'static str` from fixed sets (the producing crates' error types).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    LoginStarted {
        provider: Id,
        reauth: bool,
    },
    LoginSucceeded {
        provider: Id,
        amr: Option<Vec<String>>,
        auth_time: UnixTime,
        /// For a provider with `backchannel_logout = true`, whether the ID token carried
        /// `sid`: `false` means a logout token naming a `sid` cannot find this session
        /// (security review H2). `None` for other providers.
        backchannel_sid: Option<bool>,
    },
    LoginFailed {
        provider: Id,
        reason: &'static str,
    },
    SigninHopCompleted {
        target_origin: String,
    },
    SigninHopFailed {
        /// `None` when the hop was unknown (no record to read it from).
        target_origin: Option<String>,
        reason: &'static str,
    },
    SessionCreated {
        kind: SessionKind,
        idle_timeout_s: u64,
        absolute_expires_at: UnixTime,
    },
    SessionExpired {
        kind: SessionKind,
        reason: &'static str,
    },
    SessionRevoked {
        count: u32,
        reason: &'static str,
    },
    AccessDenied {
        application: Id,
        policy_rule: Option<String>,
        reason: DenyReason,
    },
    AssertionClaimOmitted {
        application: Id,
        claim: String,
        reason: &'static str,
    },
    AssertionFailed {
        application: Id,
        reason: &'static str,
    },
    /// `client_cert`: the `client_cert_subjects` entry of the application that the
    /// request's verified client certificate matched, if any (lookup-api.md §2).
    LookupServed {
        application: Id,
        picture: bool,
        client_cert: Option<String>,
    },
    LookupDenied {
        application: Option<Id>,
        client_cert: Option<String>,
        reason: &'static str,
    },
    ConnectionClosed {
        application: Id,
        duration_s: u64,
        reason: &'static str,
    },
    StoreUnavailable {
        operation: &'static str,
        reason: &'static str,
        suppressed: u64,
    },
    ConfigLoaded {
        config_sha256: String,
        routes: u32,
        applications: u32,
        binary_version: &'static str,
    },
    KeysLoaded {
        keys: Vec<KeyInfo>,
    },
    AdminSessionsListed {
        filter: AdminFilter,
    },
    AdminSessionsRevoked {
        count: u32,
        filter: AdminFilter,
        /// `false` when the command did not revoke every matching session (a revocation,
        /// or the walk over the store, failed): outcome `failure`, reason `incomplete`
        /// (red-team RF-02).
        complete: bool,
    },
    AdminConfigValidated {
        config_sha256: String,
        errors: u32,
    },
    /// `keys status` (red-team RF-03): the keys it read, `None` when they could not be
    /// loaded (outcome `failure`, reason `keys_unreadable`).
    AdminKeysStatus {
        keys: Option<Vec<KeyInfo>>,
    },
    /// `explain` (red-team RF-03), against the configuration with this hash; `errors` as
    /// in `admin.config_validated` (above 0: refused, nothing explained).
    AdminRequestExplained {
        config_sha256: String,
        errors: u32,
    },
}

impl Event {
    /// The `event` string.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::LoginStarted { .. } => "auth.login.started",
            Self::LoginSucceeded { .. } => "auth.login.succeeded",
            Self::LoginFailed { .. } => "auth.login.failed",
            Self::SigninHopCompleted { .. } => "auth.signin_hop.completed",
            Self::SigninHopFailed { .. } => "auth.signin_hop.failed",
            Self::SessionCreated { .. } => "session.created",
            Self::SessionExpired { .. } => "session.expired",
            Self::SessionRevoked { .. } => "session.revoked",
            Self::AccessDenied { .. } => "access.denied",
            Self::AssertionClaimOmitted { .. } => "assertion.claim_omitted",
            Self::AssertionFailed { .. } => "assertion.failed",
            Self::LookupServed { .. } => "lookup.served",
            Self::LookupDenied { .. } => "lookup.denied",
            Self::ConnectionClosed { .. } => "connection.closed",
            Self::StoreUnavailable { .. } => "store.unavailable",
            Self::ConfigLoaded { .. } => "config.loaded",
            Self::KeysLoaded { .. } => "keys.loaded",
            Self::AdminSessionsListed { .. } => "admin.sessions_listed",
            Self::AdminSessionsRevoked { .. } => "admin.sessions_revoked",
            Self::AdminConfigValidated { .. } => "admin.config_validated",
            Self::AdminKeysStatus { .. } => "admin.keys_status",
            Self::AdminRequestExplained { .. } => "admin.request_explained",
        }
    }

    /// The `outcome` (fixed per type, except the `admin.*` events, which fail when the
    /// command did).
    #[must_use]
    pub const fn outcome(&self) -> Outcome {
        match self {
            Self::LoginFailed { .. }
            | Self::SigninHopFailed { .. }
            | Self::AssertionClaimOmitted { .. }
            | Self::AssertionFailed { .. }
            | Self::StoreUnavailable { .. } => Outcome::Failure,
            Self::AccessDenied { .. } | Self::LookupDenied { .. } => Outcome::Denied,
            Self::AdminConfigValidated { errors, .. }
            | Self::AdminRequestExplained { errors, .. }
                if *errors > 0 =>
            {
                Outcome::Failure
            }
            Self::AdminSessionsRevoked {
                complete: false, ..
            }
            | Self::AdminKeysStatus { keys: None } => Outcome::Failure,
            _ => Outcome::Success,
        }
    }

    /// The `reason` field: `None` on success, except where the contract lists reasons for
    /// success events (`session.expired`, `session.revoked`, `connection.closed`).
    #[must_use]
    pub const fn reason(&self) -> Option<&'static str> {
        match self {
            Self::LoginFailed { reason, .. }
            | Self::SigninHopFailed { reason, .. }
            | Self::SessionExpired { reason, .. }
            | Self::SessionRevoked { reason, .. }
            | Self::AssertionClaimOmitted { reason, .. }
            | Self::AssertionFailed { reason, .. }
            | Self::LookupDenied { reason, .. }
            | Self::ConnectionClosed { reason, .. }
            | Self::StoreUnavailable { reason, .. } => Some(reason),
            Self::AccessDenied { reason, .. } => Some(reason.code()),
            Self::AdminSessionsRevoked {
                complete: false, ..
            } => Some("incomplete"),
            Self::AdminKeysStatus { keys: None } => Some("keys_unreadable"),
            _ => None,
        }
    }
}

/// One audit record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEvent {
    pub envelope: Envelope,
    pub event: Event,
}

/// Where audit events go: stdout always, OTLP when configured (§1). Emission never fails
/// the request; a sink that cannot write counts the loss in a metric.
pub trait AuditSink: Send + Sync + 'static {
    fn emit(&self, event: AuditEvent);
}

/// A sink that drops everything (tests, and the CLI before configuration is loaded).
#[derive(Clone, Copy, Debug, Default)]
pub struct NullSink;

impl AuditSink for NullSink {
    fn emit(&self, event: AuditEvent) {
        drop(event);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_outcomes_reasons() {
        let e = Event::AccessDenied {
            application: "wiki".parse().unwrap(),
            policy_rule: None,
            reason: DenyReason::NoAllowRule,
        };
        assert_eq!(
            (e.name(), e.outcome(), e.reason()),
            ("access.denied", Outcome::Denied, Some("no_allow_rule"))
        );
        let e = Event::AdminConfigValidated {
            config_sha256: String::new(),
            errors: 2,
        };
        assert_eq!(e.outcome(), Outcome::Failure);
        let e = Event::LoginStarted {
            provider: "logto".parse().unwrap(),
            reauth: false,
        };
        assert_eq!((e.outcome(), e.reason()), (Outcome::Success, None));
    }

    /// RF-02, RF-03: the `admin.*` events of `sessions revoke`, `keys status` and
    /// `explain` fail when the command did, and a partial revocation is never a success.
    #[test]
    fn admin_outcomes() {
        let revoked = |complete| Event::AdminSessionsRevoked {
            count: 7,
            filter: AdminFilter::All,
            complete,
        };
        assert_eq!(
            (revoked(true).outcome(), revoked(true).reason()),
            (Outcome::Success, None)
        );
        assert_eq!(
            (revoked(false).outcome(), revoked(false).reason()),
            (Outcome::Failure, Some("incomplete"))
        );
        let keys = Event::AdminKeysStatus {
            keys: Some(Vec::new()),
        };
        assert_eq!(
            (keys.name(), keys.outcome(), keys.reason()),
            ("admin.keys_status", Outcome::Success, None)
        );
        let keys = Event::AdminKeysStatus { keys: None };
        assert_eq!(
            (keys.outcome(), keys.reason()),
            (Outcome::Failure, Some("keys_unreadable"))
        );
        let explained = |errors| Event::AdminRequestExplained {
            config_sha256: String::new(),
            errors,
        };
        assert_eq!(explained(0).name(), "admin.request_explained");
        assert_eq!(explained(0).outcome(), Outcome::Success);
        assert_eq!(explained(1).outcome(), Outcome::Failure);
    }
}
