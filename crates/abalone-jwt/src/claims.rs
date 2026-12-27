//! Configurable claims (identity-jwt.md §7), shared by the assertion and the lookup API.
//!
//! Each claim is checked by `abalone_core::claims::check_claim`, the check the policy core
//! uses for its `required_claim_missing` and `provider_string_invalid` decisions, so a
//! request the core forwards never fails here for a reason the core should have answered
//! with 403 (wave C review JT-07).

use std::collections::BTreeMap;

use abalone_core::claims::{ClaimCheck, check_claim};
use abalone_core::config::{ClaimMapping, OnOversize};
use abalone_core::policy::SessionView;
use serde_json::Value;

use crate::JwtError;

pub(crate) use abalone_core::claims::{MAX_ITEM_LENGTH, MAX_ITEMS, MAX_STRING_LENGTH};

/// How `required`, `on_oversize = "reject"` and refused provider strings apply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Enforcement {
    /// The assertion: a missing required claim, a rejected oversize value or a refused
    /// provider string fails the request.
    Assertion,
    /// The lookup API: absent, oversize and refused values are left out (lookup-api.md §3).
    Lookup,
}

/// Mapped claims of one application, in configuration order.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct MappedClaims {
    pub values: Vec<(String, Value)>,
    /// Claims left out because over their limits (`assertion.claim_omitted`).
    pub omitted: Vec<String>,
}

/// Computes the mapped claims of a session for one application.
pub fn map_claims(
    mappings: &[ClaimMapping],
    roles: &BTreeMap<String, String>,
    session: &SessionView,
    enforcement: Enforcement,
) -> Result<MappedClaims, JwtError> {
    let mut out = MappedClaims::default();
    let enforce = enforcement == Enforcement::Assertion;
    for mapping in mappings {
        match check_claim(mapping, roles, session) {
            ClaimCheck::Value(v) => out.values.push((mapping.name.clone(), v)),
            ClaimCheck::Absent => {
                if enforce && mapping.required {
                    return Err(JwtError::RequiredClaimMissing(mapping.name.clone()));
                }
            }
            ClaimCheck::Oversize => {
                if enforce && mapping.on_oversize == OnOversize::Reject {
                    return Err(JwtError::ClaimRejected(mapping.name.clone()));
                }
                if enforce && mapping.required {
                    return Err(JwtError::RequiredClaimMissing(mapping.name.clone()));
                }
                out.omitted.push(mapping.name.clone());
            }
            // Never emitted. The policy core refuses such a request with 403 first; this
            // is the defence for any other caller.
            ClaimCheck::RefusedString => {
                if enforce {
                    return Err(JwtError::ProviderStringInvalid(mapping.name.clone()));
                }
            }
        }
    }
    Ok(out)
}
