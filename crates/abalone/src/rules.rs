//! The validation rules `abalone-core` cannot run itself (configuration.md §4): signing key
//! files (rules 9 and 10, against the files) and the assertion size budget (rule 12).

use abalone_core::config::{Application, Config};
use abalone_core::validate::{ExternalRules, Report, ValidationOptions};
use abalone_jwt::{BudgetInputs, KeySet, LoadedKey, check_budget};

/// Rules 9, 10 and 12 through `abalone-jwt`.
#[derive(Debug, Clone, Copy)]
pub struct JwtRules;

impl ExternalRules for JwtRules {
    fn check(&self, config: &Config, opts: ValidationOptions, report: &mut Report) {
        if opts.read_files {
            keys(config, report);
        }
        budget(config, report);
    }
}

/// Rule 9: every key file reads, parses and is of its declared `alg`; no two keys share a
/// `kid`. Rule 10 against the loaded set: an active key for every application's algorithm.
fn keys(c: &Config, r: &mut Report) {
    let mut loaded = Vec::new();
    for (i, k) in c.keys.iter().enumerate() {
        match LoadedKey::from_file(k.alg, k.state, &k.private_key_file.0) {
            Ok(key) => loaded.push(key),
            Err(e) => r.error(
                9,
                format!("keys[{i}].private_key_file"),
                format!("{}: {e}", k.private_key_file.0.display()),
            ),
        }
    }
    if loaded.len() != c.keys.len() {
        return;
    }
    // The configuration-level rules 9 and 10 already report two active keys and a missing
    // active key; report only what the files add (a duplicate `kid`).
    let config_level = r.errors().any(|i| i.rule == 9 || i.rule == 10);
    match KeySet::new(loaded) {
        Ok(set) => {
            if let Err(e) = set.require_active(c.applications.iter().map(|a| a.algorithm))
                && !config_level
            {
                r.error(10, "keys", e.to_string());
            }
        }
        Err(e) => {
            if !config_level {
                r.error(9, "keys", e.to_string());
            }
        }
    }
}

/// Rule 12: the worst-case assertion header line fits `max_assertion_bytes`.
fn budget(c: &Config, r: &mut Report) {
    // Any provider's user can reach any application through the central session, so the
    // bounds are taken over every provider. Nested mode (`[[outer_issuers]]`) is not part
    // of the configuration yet; when it is, its `allowed_idp_issuers` join this list.
    let idp_issuers: Vec<&str> = c.providers.iter().map(|p| p.issuer.as_str()).collect();
    let max_subject = c
        .providers
        .iter()
        .map(|p| p.max_subject_length)
        .max()
        .unwrap_or(255);
    for app in &c.applications {
        let inputs = BudgetInputs {
            issuer: &c.auth.origin,
            idp_issuers: &idp_issuers,
            max_subject,
            nesting_depth: nesting_depth(c, app),
        };
        if let Err(e) = check_budget(app, &inputs) {
            r.error(
                12,
                format!("applications[{}].max_assertion_bytes", app.id),
                e.to_string(),
            );
        }
    }
}

fn nesting_depth(c: &Config, app: &Application) -> u32 {
    if app.accept_nested {
        c.auth.max_nesting_depth
    } else {
        0
    }
}
