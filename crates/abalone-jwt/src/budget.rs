//! Worst-case size of the assertion header line (identity-jwt.md §9, configuration.md §4
//! rule 12). Computed by `config validate`; the issuer checks the real size at runtime.

use abalone_core::config::{Application, ClaimSource, ClaimType, ClaimValue};

use crate::JwtError;
use crate::claims::{MAX_ITEM_LENGTH, MAX_ITEMS, MAX_STRING_LENGTH};
use crate::issue::HEADER_LINE_PREFIX;
use crate::keys::signature_chars;

/// JSON escaping worst case for a provider string that passed
/// [`check_provider_strings`](crate::check_provider_strings): control characters are
/// refused at login, so only `"` and `\` are escaped, two bytes each (identity-jwt.md §9).
const ESCAPE_FACTOR: u64 = 2;
/// Bound on one `chain` element (an outer deployment's HTTPS origin).
const MAX_CHAIN_ISSUER: u64 = 255;
/// Digits of the largest NumericDate (`u64::MAX`).
const DATE_DIGITS: u64 = 20;
/// Digits of the longest JSON integer a mapped claim can hold (`i64::MIN`).
const INTEGER_DIGITS: u64 = 20;
/// `"u1." + 43` and `"s1." + 43`, quoted.
const SUB_SID_JSON: u64 = 48;
/// 22 base64url characters, quoted.
const JTI_JSON: u64 = 24;
/// Longest `kind` value, quoted, including the reserved ones (`"delegated"`).
const KIND_JSON: u64 = 11;
/// RFC 7638 thumbprint length.
const KID_CHARS: usize = 43;

fn len(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// Worst-case JSON length of a string of at most `bytes` bytes.
fn json_string(bytes: u64) -> u64 {
    bytes.saturating_mul(ESCAPE_FACTOR).saturating_add(2)
}

/// Exact JSON length of a configured string.
fn json_exact(s: &str) -> u64 {
    serde_json::to_string(s).map_or(u64::MAX, |j| len(j.len()))
}

/// Unpadded base64url length of `n` bytes.
#[must_use]
pub fn b64_len(n: u64) -> u64 {
    // ceil(4n / 3), without the padding.
    n.saturating_mul(4).saturating_add(2) / 3
}

/// Accumulates object members: `{`, `"name":value` separated by `,`, `}`.
struct Obj {
    total: u64,
    members: u64,
}

impl Obj {
    fn new() -> Self {
        Self {
            total: 2,
            members: 0,
        }
    }

    fn member(&mut self, name: &str, value: u64) {
        let comma = u64::from(self.members > 0);
        // `"name":` with the name escaped exactly.
        self.total = self
            .total
            .saturating_add(comma)
            .saturating_add(json_exact(name))
            .saturating_add(1)
            .saturating_add(value);
        self.members = self.members.saturating_add(1);
    }
}

fn array(items: u64, item: u64) -> u64 {
    // `[` + items + commas + `]`.
    items
        .saturating_mul(item)
        .saturating_add(items.saturating_sub(1))
        .saturating_add(2)
}

fn const_len(value: &ClaimValue) -> u64 {
    let v = match value {
        ClaimValue::Bool(b) => serde_json::Value::Bool(*b),
        ClaimValue::Integer(i) => serde_json::Value::from(*i),
        ClaimValue::String(s) => serde_json::Value::from(s.as_str()),
        ClaimValue::StringArray(a) => serde_json::Value::from(a.clone()),
    };
    serde_json::to_string(&v).map_or(u64::MAX, |j| len(j.len()))
}

/// What the budget of one application depends on besides the application itself.
#[derive(Clone, Copy, Debug)]
pub struct BudgetInputs<'a> {
    /// The deployment's `iss` (`auth.origin`), counted exactly.
    pub issuer: &'a str,
    /// The configured issuers of the providers whose users can reach the application.
    /// The ID token's `iss` must equal one of them exactly, so `idp.iss` is counted at the
    /// longest one's exact JSON length.
    pub idp_issuers: &'a [&'a str],
    /// The largest `max_subject_length` of those providers (default 255).
    pub max_subject: u32,
    /// The maximum `chain` length (`auth.max_nesting_depth` for applications that accept
    /// nested issuers, else 0).
    pub nesting_depth: u32,
}

fn roles_len(app: &Application, max_items: u32, max_item_length: u32) -> u64 {
    // Role values come from configuration: count the longest ones exactly. Values over
    // `max_item_length` can never appear (the claim would be omitted).
    let mut values: Vec<u64> = app
        .roles
        .values()
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .filter(|v| u32::try_from(v.len()).is_ok_and(|n| n <= max_item_length))
        .map(|v| json_exact(v))
        .collect();
    values.sort_unstable_by(|a, b| b.cmp(a));
    values.truncate(usize::try_from(max_items).unwrap_or(usize::MAX));
    let n = len(values.len());
    if n == 0 {
        return 2;
    }
    values
        .iter()
        .fold(0u64, |acc, v| acc.saturating_add(*v))
        .saturating_add(n.saturating_sub(1))
        .saturating_add(2)
}

/// Worst-case size of the `Abalone-Assertion: <token>` header line for an application
/// (identity-jwt.md §9).
///
/// Configured strings (`iss`, `aud`, `idp.iss`, constants, role names) count exactly;
/// provider strings (`idp.sub`, mapped `id_token:` and `userinfo:` values) count two bytes
/// per byte of their declared maximum; NumericDates count 20 digits.
pub fn worst_case_header_bytes(
    app: &Application,
    inputs: &BudgetInputs<'_>,
) -> Result<u64, JwtError> {
    let kid = "A".repeat(KID_CHARS);
    let envelope = if app.assertion_format() == abalone_core::config::AssertionFormat::Jws {
        len(crate::issue::general_jws(app.algorithm, "", None, &kid)?.len())
    } else {
        b64_len(len(crate::issue::header_json(
            app.algorithm.jose_name(),
            &kid,
        )?
        .len()))
        .saturating_add(2)
    };

    let mut p = Obj::new();
    p.member("ver", 1);
    p.member("iss", json_exact(inputs.issuer));
    p.member("aud", json_exact(&app.audience));
    p.member("sub", SUB_SID_JSON);
    let mut idp = Obj::new();
    let idp_iss = inputs
        .idp_issuers
        .iter()
        .map(|i| json_exact(i))
        .max()
        // No provider listed: assume the configuration's longest allowed issuer.
        .unwrap_or_else(|| json_string(MAX_CHAIN_ISSUER));
    idp.member("iss", idp_iss);
    idp.member("sub", json_string(u64::from(inputs.max_subject)));
    p.member("idp", idp.total);
    p.member("kind", KIND_JSON);
    p.member("sid", SUB_SID_JSON);
    for name in ["iat", "nbf", "exp"] {
        p.member(name, DATE_DIGITS);
    }
    p.member("jti", JTI_JSON);
    p.member("auth_time", DATE_DIGITS);
    if inputs.nesting_depth > 0 {
        p.member(
            "chain",
            array(
                u64::from(inputs.nesting_depth),
                json_string(MAX_CHAIN_ISSUER),
            ),
        );
    }
    for m in &app.claims {
        let max_items = m.max_items.unwrap_or(MAX_ITEMS);
        let max_item_length = m.max_item_length.unwrap_or(MAX_ITEM_LENGTH);
        let value = match (&m.from, &m.value) {
            (ClaimSource::Const, Some(v)) => const_len(v),
            (ClaimSource::Roles, _) => roles_len(app, max_items, max_item_length),
            _ => match m.claim_type {
                ClaimType::Bool => 5,
                ClaimType::Integer => INTEGER_DIGITS,
                ClaimType::String => {
                    json_string(u64::from(m.max_length.unwrap_or(MAX_STRING_LENGTH)))
                }
                ClaimType::StringArray => array(
                    u64::from(max_items),
                    json_string(u64::from(max_item_length)),
                ),
            },
        };
        p.member(&m.name, value);
    }

    Ok(len(HEADER_LINE_PREFIX.len())
        .saturating_add(envelope)
        .saturating_add(b64_len(p.total))
        .saturating_add(signature_chars(app.algorithm)))
}

/// `config validate` rule 12: refuses an application whose worst case exceeds its
/// `max_assertion_bytes`, with the computed figure.
pub fn check_budget(app: &Application, inputs: &BudgetInputs<'_>) -> Result<u64, JwtError> {
    let worst = worst_case_header_bytes(app, inputs)?;
    let limit = app.max_assertion_bytes.get();
    if worst > limit {
        return Err(JwtError::OverBudget { worst, limit });
    }
    Ok(worst)
}
