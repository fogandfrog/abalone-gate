//! The typed check of one mapped claim (identity-jwt.md §7, §9), shared by the policy
//! core's required-claim decision, assertion issuance and the lookup API, so that the
//! three never disagree on what a claim's value is (wave C review JT-03, JT-07).

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::config::{ClaimMapping, ClaimSource, ClaimType, ClaimValue, ProviderClaim};
use crate::policy::SessionView;

/// Contract maxima, used when a mapping omits its limit (validation requires them, so
/// this only matters for a configuration that skipped validation).
pub const MAX_STRING_LENGTH: u32 = 1024;
pub const MAX_ITEMS: u32 = 256;
pub const MAX_ITEM_LENGTH: u32 = 256;

/// Whether `c` is refused in a provider string (identity-jwt.md §9): U+0000–U+001F,
/// U+007F, U+2028 and U+2029.
#[must_use]
pub const fn is_refused_char(c: char) -> bool {
    matches!(c, '\u{0}'..='\u{1f}' | '\u{7f}' | '\u{2028}' | '\u{2029}')
}

/// Whether a string holds no refused character.
#[must_use]
pub fn is_clean_str(s: &str) -> bool {
    !s.chars().any(is_refused_char)
}

/// Whether every string in a JSON value, at any depth and member names included, holds
/// no refused character.
#[must_use]
pub fn is_clean_value(v: &Value) -> bool {
    match v {
        Value::String(s) => is_clean_str(s),
        Value::Array(items) => items.iter().all(is_clean_value),
        Value::Object(map) => map
            .iter()
            .all(|(k, v)| is_clean_str(k) && is_clean_value(v)),
        Value::Null | Value::Bool(_) | Value::Number(_) => true,
    }
}

/// The outcome of [`check_claim`].
#[derive(Clone, Debug, PartialEq)]
pub enum ClaimCheck {
    /// No value, or a value of another JSON type than declared (no coercion), or an
    /// `integer` outside the signed 64-bit range.
    Absent,
    /// A value of the declared type over its declared limits (`max_length`, `max_items`,
    /// `max_item_length`).
    Oversize,
    /// A provider value holding a character the provider-string rule refuses
    /// (identity-jwt.md §9). It is never emitted.
    RefusedString,
    /// The value to emit.
    Value(Value),
}

fn source_value(
    mapping: &ClaimMapping,
    roles: &BTreeMap<String, String>,
    view: &SessionView,
) -> Option<Value> {
    match &mapping.from {
        ClaimSource::Provider(ProviderClaim::IdToken(name)) => {
            view.claims.id_token.get(name).cloned()
        }
        ClaimSource::Provider(ProviderClaim::Userinfo(name)) => view
            .claims
            .userinfo
            .as_ref()
            .and_then(|u| u.get(name))
            .cloned(),
        ClaimSource::Const => mapping.value.as_ref().map(|v| match v {
            ClaimValue::Bool(b) => Value::Bool(*b),
            ClaimValue::Integer(i) => Value::from(*i),
            ClaimValue::String(s) => Value::String(s.clone()),
            ClaimValue::StringArray(a) => {
                Value::Array(a.iter().cloned().map(Value::String).collect())
            }
        }),
        ClaimSource::Roles => {
            // Every group that maps to a role contributes it; deduplicated and sorted.
            let mapped: BTreeSet<&String> =
                view.groups.iter().filter_map(|g| roles.get(g)).collect();
            // No role: the claim is absent (so `required` can refuse it).
            (!mapped.is_empty())
                .then(|| Value::Array(mapped.into_iter().cloned().map(Value::String).collect()))
        }
    }
}

fn len_within(s: &str, max: Option<u32>, default: u32) -> bool {
    u32::try_from(s.len()).is_ok_and(|n| n <= max.unwrap_or(default))
}

/// Checks one mapped claim of a session: its source value, the provider-string rule
/// (provider sources only; constants and role values come from configuration), the
/// declared type and the declared limits, in that order.
#[must_use]
pub fn check_claim(
    mapping: &ClaimMapping,
    roles: &BTreeMap<String, String>,
    view: &SessionView,
) -> ClaimCheck {
    let Some(value) = source_value(mapping, roles, view) else {
        return ClaimCheck::Absent;
    };
    // The same rule as the login-time check, on the raw value: a claim mapped after the
    // session's login was never checked (JT-03).
    if matches!(mapping.from, ClaimSource::Provider(_)) && !is_clean_value(&value) {
        return ClaimCheck::RefusedString;
    }
    match (mapping.claim_type, &value) {
        (ClaimType::String, Value::String(s)) => {
            if len_within(s, mapping.max_length, MAX_STRING_LENGTH) {
                ClaimCheck::Value(value)
            } else {
                ClaimCheck::Oversize
            }
        }
        (ClaimType::Bool, Value::Bool(_)) => ClaimCheck::Value(value),
        // Signed 64-bit only: the size budget counts 20 digits (`i64::MIN`).
        (ClaimType::Integer, Value::Number(n)) if n.is_i64() => ClaimCheck::Value(value),
        (ClaimType::StringArray, Value::Array(items)) => {
            if !items.iter().all(Value::is_string) {
                return ClaimCheck::Absent;
            }
            let count_ok = u32::try_from(items.len())
                .is_ok_and(|n| n <= mapping.max_items.unwrap_or(MAX_ITEMS));
            let items_ok = items.iter().all(|i| {
                i.as_str()
                    .is_some_and(|s| len_within(s, mapping.max_item_length, MAX_ITEM_LENGTH))
            });
            if count_ok && items_ok {
                ClaimCheck::Value(value)
            } else {
                ClaimCheck::Oversize
            }
        }
        _ => ClaimCheck::Absent,
    }
}
