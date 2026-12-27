//! The audit JSON line (audit-events.md §2–§3): the envelope in contract order, then the
//! event's own fields. Every value comes from a typed field; strings go through
//! `serde_json`, so nothing can break out of its member.

use serde_json::Value;

use crate::{AdminFilter, AuditEvent, Event, KeyInfo, SCHEMA, SessionKind};

/// Fields the sink adds from configuration.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SinkContext {
    /// `telemetry.deployment`.
    pub deployment: String,
    /// The JWT `iss` (auth origin).
    pub issuer: String,
    /// Pod name (`HOSTNAME`), or empty.
    pub replica: String,
    /// `telemetry.log_email`: `principal.email` is written only when set.
    pub log_email: bool,
    /// `operator` on `admin.*` events (from `ABALONE_OPERATOR`, CLI only).
    pub operator: Option<String>,
}

/// One extra member of an event, after the envelope (also the OTLP attributes, §6).
#[derive(Clone, Debug, PartialEq)]
pub struct Field {
    pub name: &'static str,
    pub value: Value,
}

/// A string, or null.
fn opt_string(v: Option<&str>) -> Value {
    v.map_or(Value::Null, |s| Value::String(s.to_owned()))
}

fn field(name: &'static str, value: impl Into<Value>) -> Field {
    Field {
        name,
        value: value.into(),
    }
}

const fn kind_str(k: SessionKind) -> &'static str {
    match k {
        SessionKind::Central => "central",
        SessionKind::Origin => "origin",
    }
}

const fn filter_str(f: AdminFilter) -> &'static str {
    match f {
        AdminFilter::All => "all",
        AdminFilter::User => "user",
        AdminFilter::Session => "session",
        AdminFilter::ProviderSession => "provider_session",
    }
}

/// `keys` of `keys.loaded` and `admin.keys_status`: `kid`, algorithm and state only.
fn key_list(keys: &[KeyInfo]) -> Value {
    Value::Array(
        keys.iter()
            .map(|k| serde_json::json!({"kid": k.kid, "alg": k.alg, "state": k.state}))
            .collect(),
    )
}

/// The event-specific fields of audit-events.md §3, in table order.
#[must_use]
pub fn event_fields(event: &Event, ctx: &SinkContext) -> Vec<Field> {
    let mut f = match event {
        Event::LoginStarted { provider, reauth } => vec![
            field("provider", provider.as_str()),
            field("reauth", *reauth),
        ],
        Event::LoginSucceeded {
            provider,
            amr,
            auth_time,
            backchannel_sid,
        } => vec![
            field("provider", provider.as_str()),
            field(
                "amr",
                amr.as_ref().map_or(Value::Null, |a| {
                    Value::Array(a.iter().cloned().map(Value::String).collect())
                }),
            ),
            field("auth_time", auth_time.0),
            field(
                "backchannel_sid",
                backchannel_sid.map_or(Value::Null, Value::Bool),
            ),
        ],
        Event::LoginFailed { provider, .. } => vec![field("provider", provider.as_str())],
        Event::SigninHopCompleted { target_origin } => {
            vec![field("target_origin", target_origin.as_str())]
        }
        Event::SigninHopFailed { target_origin, .. } => vec![field(
            "target_origin",
            target_origin.clone().map_or(Value::Null, Value::String),
        )],
        Event::SessionCreated {
            kind,
            idle_timeout_s,
            absolute_expires_at,
        } => vec![
            field("kind", kind_str(*kind)),
            field("idle_timeout_s", *idle_timeout_s),
            field("absolute_expires_at", absolute_expires_at.0),
        ],
        Event::SessionExpired { kind, .. } => vec![field("kind", kind_str(*kind))],
        Event::SessionRevoked { count, .. } => vec![field("count", *count)],
        Event::AccessDenied {
            application,
            policy_rule,
            ..
        } => vec![
            field("application", application.as_str()),
            field(
                "policy_rule",
                policy_rule.clone().map_or(Value::Null, Value::String),
            ),
        ],
        Event::AssertionClaimOmitted {
            application, claim, ..
        } => vec![
            field("application", application.as_str()),
            field("claim", claim.as_str()),
        ],
        Event::AssertionFailed { application, .. } => {
            vec![field("application", application.as_str())]
        }
        Event::LookupServed {
            application,
            picture,
            client_cert,
        } => vec![
            field("application", application.as_str()),
            field("picture", *picture),
            field("client_cert", opt_string(client_cert.as_deref())),
        ],
        Event::LookupDenied {
            application,
            client_cert,
            ..
        } => vec![
            field(
                "application",
                opt_string(application.as_ref().map(|a| a.as_str())),
            ),
            field("client_cert", opt_string(client_cert.as_deref())),
        ],
        Event::ConnectionClosed {
            application,
            duration_s,
            ..
        } => vec![
            field("application", application.as_str()),
            field("duration_s", *duration_s),
        ],
        Event::StoreUnavailable {
            operation,
            suppressed,
            ..
        } => vec![
            field("operation", *operation),
            field("suppressed", *suppressed),
        ],
        Event::ConfigLoaded {
            config_sha256,
            routes,
            applications,
            binary_version,
        } => vec![
            field("config_sha256", config_sha256.as_str()),
            field("routes", *routes),
            field("applications", *applications),
            field("binary_version", *binary_version),
        ],
        Event::KeysLoaded { keys } => vec![field("keys", key_list(keys))],
        Event::AdminSessionsListed { filter } => vec![field("filter", filter_str(*filter))],
        Event::AdminSessionsRevoked { count, filter, .. } => {
            vec![field("count", *count), field("filter", filter_str(*filter))]
        }
        Event::AdminConfigValidated {
            config_sha256,
            errors,
        }
        | Event::AdminRequestExplained {
            config_sha256,
            errors,
        } => vec![
            field("config_sha256", config_sha256.as_str()),
            field("errors", *errors),
        ],
        Event::AdminKeysStatus { keys } => {
            vec![field("keys", keys.as_deref().map_or(Value::Null, key_list))]
        }
    };
    if event.name().starts_with("admin.") {
        f.push(field(
            "operator",
            ctx.operator.clone().map_or(Value::Null, Value::String),
        ));
    }
    f
}

fn opt_str(v: Option<&str>) -> Value {
    v.map_or(Value::Null, |s| Value::String(s.to_owned()))
}

/// The envelope members of audit-events.md §2, in order, `time` given.
#[must_use]
pub fn envelope_fields(event: &AuditEvent, ctx: &SinkContext, time: &str) -> Vec<Field> {
    let e = &event.envelope;
    let principal = e.principal.as_ref().map_or(Value::Null, |p| {
        let mut m = serde_json::Map::new();
        m.insert("sub".into(), Value::String(p.sub.clone()));
        m.insert("idp_iss".into(), Value::String(p.idp_iss.clone()));
        m.insert("idp_sub".into(), Value::String(p.idp_sub.clone()));
        if ctx.log_email
            && let Some(email) = &p.email
        {
            m.insert("email".into(), Value::String(email.clone()));
        }
        Value::Object(m)
    });
    vec![
        field("schema", SCHEMA),
        field("event", event.event.name()),
        field("time", time),
        field("outcome", event.event.outcome().as_str()),
        field("deployment", ctx.deployment.as_str()),
        field("issuer", ctx.issuer.as_str()),
        field("replica", ctx.replica.as_str()),
        field("request_id", opt_str(e.request_id.as_deref())),
        field(
            "client_ip",
            e.client_ip
                .map_or(Value::Null, |ip| Value::String(ip.to_string())),
        ),
        field("host", opt_str(e.host.as_deref())),
        field("route", opt_str(e.route.as_ref().map(|r| r.as_str()))),
        field("principal", principal),
        field("session", opt_str(e.session.as_ref().map(|s| s.0.as_str()))),
        field("reason", opt_str(event.event.reason())),
    ]
}

/// The JSON line (without the newline).
#[must_use]
pub fn json_line(event: &AuditEvent, ctx: &SinkContext, time: &str) -> String {
    let mut out = String::from("{");
    let all = envelope_fields(event, ctx, time)
        .into_iter()
        .chain(event_fields(&event.event, ctx));
    for (i, f) in all.enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&Value::String(f.name.to_owned()).to_string());
        out.push(':');
        match (&f.value, f.name) {
            // serde_json sorts object members; the contract orders them (§2).
            (Value::Object(m), "principal") => {
                out.push('{');
                let members = ["sub", "idp_iss", "idp_sub", "email"]
                    .into_iter()
                    .filter_map(|k| m.get(k).map(|v| (k, v)));
                for (j, (k, v)) in members.enumerate() {
                    if j > 0 {
                        out.push(',');
                    }
                    out.push_str(&format!("\"{k}\":{v}"));
                }
                out.push('}');
            }
            (v, _) => out.push_str(&v.to_string()),
        }
    }
    out.push('}');
    out
}

#[cfg(test)]
mod tests {
    use abalone_core::policy::DenyReason;

    use super::*;
    use crate::{AuditPrincipal, Envelope, SessionHash};

    /// The example of audit-events.md §5, byte for byte.
    #[test]
    fn contract_example() {
        let ev = AuditEvent {
            envelope: Envelope {
                request_id: Some("4f1c2a9e8b7d6c5e4f3a2b1c0d9e8f7a".into()),
                client_ip: Some("203.0.113.24".parse().unwrap()),
                host: Some("mcp.example.com".into()),
                route: Some("mcpportal-admin".parse().unwrap()),
                principal: Some(AuditPrincipal {
                    sub: "u1.Yc8Wq3nZp1Lk7Tx0Hb4Rm2Vf9Sd6Ga5Je3Ou8Ki1Pw".into(),
                    idp_iss: "https://logto.example.com/oidc".into(),
                    idp_sub: "x7k2m9p4q1".into(),
                    email: Some("never@example.com".into()),
                }),
                session: Some(SessionHash("sh1.q9Lm2Xc7Vb4Nz1Rt8Kp5Wd".into())),
            },
            event: Event::AccessDenied {
                application: "mcpportal".parse().unwrap(),
                policy_rule: None,
                reason: DenyReason::NoAllowRule,
            },
        };
        let ctx = SinkContext {
            deployment: "prod".into(),
            issuer: "https://auth.example.com".into(),
            replica: "abalone-7c9d5b6f4-x2k8q".into(),
            log_email: false,
            operator: None,
        };
        let doc = include_str!("../../../docs/contracts/audit-events.md");
        let example = doc
            .split("## 5. Example")
            .nth(1)
            .and_then(|s| s.split("```json\n").nth(1))
            .and_then(|s| s.split('\n').next())
            .unwrap();
        assert_eq!(json_line(&ev, &ctx, "2026-12-11T09:14:03.127Z"), example);
        let with_email = SinkContext {
            log_email: true,
            ..ctx
        };
        assert!(json_line(&ev, &with_email, "t").contains("\"email\":\"never@example.com\""));
    }

    #[test]
    fn admin_events_carry_operator() {
        let ev = AuditEvent {
            envelope: Envelope::default(),
            event: Event::AdminSessionsRevoked {
                count: 3,
                filter: AdminFilter::User,
                complete: true,
            },
        };
        let ctx = SinkContext {
            operator: Some("ada \"ops\"".into()),
            ..SinkContext::default()
        };
        let line = json_line(&ev, &ctx, "t");
        let v: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["operator"], "ada \"ops\"");
        assert_eq!(v["count"], 3);
        assert_eq!(v["filter"], "user");
        assert_eq!(v["request_id"], Value::Null);
        assert_eq!(v["outcome"], "success");
    }

    #[test]
    fn lookup_events_carry_request_context() {
        let envelope = Envelope {
            request_id: Some("4f1c2a9e8b7d6c5e4f3a2b1c0d9e8f7a".into()),
            client_ip: Some("10.1.2.3".parse().unwrap()),
            ..Envelope::default()
        };
        let ctx = SinkContext::default();
        let served = AuditEvent {
            envelope: envelope.clone(),
            event: Event::LookupServed {
                application: "agent".parse().unwrap(),
                picture: false,
                client_cert: Some("spiffe://example.test/ns/agent/sa/agent".into()),
            },
        };
        let v: Value = serde_json::from_str(&json_line(&served, &ctx, "t")).unwrap();
        assert_eq!(v["event"], "lookup.served");
        assert_eq!(v["request_id"], "4f1c2a9e8b7d6c5e4f3a2b1c0d9e8f7a");
        assert_eq!(v["client_ip"], "10.1.2.3");
        assert_eq!(v["application"], "agent");
        assert_eq!(v["picture"], false);
        assert_eq!(v["client_cert"], "spiffe://example.test/ns/agent/sa/agent");
        let denied = AuditEvent {
            envelope,
            event: Event::LookupDenied {
                application: None,
                client_cert: None,
                reason: "invalid_token",
            },
        };
        let v: Value = serde_json::from_str(&json_line(&denied, &ctx, "t")).unwrap();
        assert_eq!(v["outcome"], "denied");
        assert_eq!(v["reason"], "invalid_token");
        assert_eq!(v["client_ip"], "10.1.2.3");
        assert_eq!(v["application"], Value::Null);
        assert_eq!(v["client_cert"], Value::Null);
    }
}
