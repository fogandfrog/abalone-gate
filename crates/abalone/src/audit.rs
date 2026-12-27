//! Building audit events from what the request path knows (audit-events.md §2–§3).

use abalone_core::policy::{RequestMeta, SessionView};
use abalone_core::units::Id;
use abalone_oidc::endpoints::Event as OidcEvent;
use abalone_proxy::observe::RequestId;
use abalone_telemetry::{AuditPrincipal, Envelope, Event, LogValue, SessionKind};

/// The request envelope: Abalone's request ID (from the request extensions), the client
/// address of routing.md §7, the canonical host and the route.
#[must_use]
pub fn envelope(meta: &RequestMeta, head: &http::request::Parts, route: Option<Id>) -> Envelope {
    Envelope {
        request_id: head.extensions.get::<RequestId>().map(RequestId::hex),
        client_ip: Some(meta.client_ip),
        host: (!meta.host.is_empty()).then(|| meta.host.clone()),
        route,
        principal: None,
        session: None,
    }
}

/// `principal`: Abalone's subject and the provider pair; the e-mail only if configured and
/// verified (`rp::verified_email`).
#[must_use]
pub fn principal(view: &SessionView, log_email: bool) -> AuditPrincipal {
    AuditPrincipal {
        sub: view.principal.sub.0.clone(),
        idp_iss: view.principal.idp.iss.clone(),
        idp_sub: view.principal.idp.sub.clone(),
        email: log_email
            .then(|| abalone_oidc::rp::verified_email(&view.claims.id_token).map(str::to_owned))
            .flatten(),
    }
}

/// The audit event of an endpoint event; `None` for those that are operational only
/// (a refused back-channel logout token is not about an identified principal).
#[must_use]
pub fn from_oidc(e: &OidcEvent, idle_timeout_s: u64) -> Option<Event> {
    Some(match e {
        OidcEvent::LoginStarted { provider, reauth } => Event::LoginStarted {
            provider: provider.clone(),
            reauth: *reauth,
        },
        OidcEvent::LoginSucceeded {
            provider,
            amr,
            auth_time,
            backchannel_sid,
        } => Event::LoginSucceeded {
            provider: provider.clone(),
            amr: amr.clone(),
            auth_time: *auth_time,
            backchannel_sid: *backchannel_sid,
        },
        OidcEvent::LoginFailed { provider, reason } => Event::LoginFailed {
            provider: provider.clone(),
            reason,
        },
        OidcEvent::HopCompleted { target_origin } => Event::SigninHopCompleted {
            target_origin: target_origin.clone(),
        },
        OidcEvent::HopFailed {
            target_origin,
            reason,
        } => Event::SigninHopFailed {
            target_origin: target_origin.clone(),
            reason,
        },
        OidcEvent::SessionCreated {
            kind,
            absolute_expires_at,
        } => Event::SessionCreated {
            kind: if *kind == "origin" {
                SessionKind::Origin
            } else {
                SessionKind::Central
            },
            idle_timeout_s,
            absolute_expires_at: *absolute_expires_at,
        },
        OidcEvent::SessionRevoked { count, reason } => Event::SessionRevoked {
            count: *count,
            reason,
        },
        OidcEvent::StoreUnavailable { reason } => Event::StoreUnavailable {
            operation: "login",
            reason,
            suppressed: 0,
        },
        OidcEvent::BackchannelRejected { .. } | OidcEvent::LogoutRejected { .. } => return None,
    })
}

/// Fields of the operational line for events that are not audited.
#[must_use]
pub fn oidc_log_fields(e: &OidcEvent) -> Vec<(&'static str, LogValue)> {
    match e {
        OidcEvent::LogoutRejected { reason } => vec![("reason", LogValue::Str(reason))],
        OidcEvent::BackchannelRejected { provider, reason } => vec![
            ("provider", LogValue::Config(provider.as_str().to_owned())),
            ("reason", LogValue::Str(reason)),
        ],
        _ => Vec::new(),
    }
}
