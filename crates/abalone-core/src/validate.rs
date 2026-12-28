//! Configuration validation (configuration.md §4).
//!
//! Every rule is checked and every failure reported, not only the first. The rules that
//! need crates `abalone-core` cannot depend on (signing key files, the size budget) come
//! from the caller through [`ExternalRules`]; without them a stand-in reports
//! [`IssueKind::NotImplemented`], so nothing passes unchecked. Validation makes no network
//! call: the provider checks of `config validate --online` are the binary's, run after
//! these rules pass (configuration.md §4).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::IpAddr;

use crate::bucket::Rate;
use crate::config::{
    Application, ClaimMapping, ClaimSource, ClaimType, ClaimValue, Config, ExternalScheme,
    KeyState, LimitAction, LimitKey, LimitKind, Mode, PathSemantics, Provider, ProviderKind,
    RequestLimit, Route, RoutePath, StoreBackend, Upstream,
};
use crate::units::{ByteSize, ConfigDuration, Id};

/// Options for one validation run.
#[derive(Clone, Copy, Debug)]
pub struct ValidationOptions {
    /// Whether this binary is a debug build (`[development] allow_insecure`).
    pub debug_build: bool,
    /// Read the secret files (rule 13). Off only where no file is mounted (tests,
    /// `explain` run outside the pod); the gateway always reads them, since it loads them.
    pub read_files: bool,
}

impl Default for ValidationOptions {
    fn default() -> Self {
        Self {
            debug_build: cfg!(debug_assertions),
            read_files: true,
        }
    }
}

/// Whether an issue refuses the configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    Error,
    /// Listed for review (rule 26).
    Warning,
}

/// What kind of issue this is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IssueKind {
    /// A rule was broken.
    Rule,
    /// The rule is not implemented yet; refused so that nothing passes unchecked.
    NotImplemented {
        /// Owning wave B track.
        owner: &'static str,
    },
}

/// One validation finding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Issue {
    /// Rule number in configuration.md §4 (1–30).
    pub rule: u8,
    /// Key path, e.g. `routes[wiki].policy`.
    pub at: String,
    /// Human-readable explanation. Never contains secret values (the schema has none).
    pub message: String,
    pub severity: Severity,
    pub kind: IssueKind,
}

impl fmt::Display for Issue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let level = match self.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
        };
        write!(
            f,
            "{level} (rule {}) {}: {}",
            self.rule, self.at, self.message
        )
    }
}

/// All findings of one run.
#[derive(Clone, Debug, Default, thiserror::Error)]
#[error("configuration refused: {} error(s)", self.errors().count())]
pub struct Report {
    pub issues: Vec<Issue>,
}

impl Report {
    /// Findings that refuse the configuration.
    pub fn errors(&self) -> impl Iterator<Item = &Issue> {
        self.issues.iter().filter(|i| i.severity == Severity::Error)
    }

    /// Findings listed for review only.
    pub fn warnings(&self) -> impl Iterator<Item = &Issue> {
        self.issues
            .iter()
            .filter(|i| i.severity == Severity::Warning)
    }

    /// Records a broken rule. For [`ExternalRules`] implementations.
    pub fn error(&mut self, rule: u8, at: impl Into<String>, message: impl Into<String>) {
        self.err(rule, at, message);
    }

    fn err(&mut self, rule: u8, at: impl Into<String>, message: impl Into<String>) {
        self.issues.push(Issue {
            rule,
            at: at.into(),
            message: message.into(),
            severity: Severity::Error,
            kind: IssueKind::Rule,
        });
    }

    fn warn(&mut self, rule: u8, at: impl Into<String>, message: impl Into<String>) {
        self.issues.push(Issue {
            rule,
            at: at.into(),
            message: message.into(),
            severity: Severity::Warning,
            kind: IssueKind::Rule,
        });
    }

    fn todo(&mut self, rule: u8, owner: &'static str, what: &str) {
        self.issues.push(Issue {
            rule,
            at: "*".to_owned(),
            message: format!("not implemented yet: {what}"),
            severity: Severity::Error,
            kind: IssueKind::NotImplemented { owner },
        });
    }
}

/// A configuration that passed every rule. Only [`validate`] constructs one.
#[derive(Clone, Debug)]
pub struct ValidatedConfig {
    config: Config,
    /// Warnings to print (rule 26).
    pub warnings: Vec<Issue>,
}

impl ValidatedConfig {
    /// The validated configuration.
    #[must_use]
    pub fn config(&self) -> &Config {
        &self.config
    }
}

/// Validates `config` without the external rules, so it refuses every configuration
/// (rules 9 and 12 report [`IssueKind::NotImplemented`]); see [`validate_with`].
pub fn validate(config: Config, opts: ValidationOptions) -> Result<ValidatedConfig, Report> {
    validate_with(config, opts, &Unimplemented)
}

/// The rules that need crates `abalone-core` cannot depend on: signing key files (rule 9)
/// and the assertion size budget (rule 12), both in `abalone-jwt`. The binary supplies
/// them; without them, [`check`] and [`validate`] refuse every configuration.
pub trait ExternalRules {
    /// Adds the findings of rules 9 (key files) and 12 (size budget) to `report`.
    fn check(&self, config: &Config, opts: ValidationOptions, report: &mut Report);
}

/// Stand-in for callers without the external rules: refuses, so nothing passes unchecked.
struct Unimplemented;

impl ExternalRules for Unimplemented {
    fn check(&self, _: &Config, _: ValidationOptions, r: &mut Report) {
        r.todo(
            9,
            "track 4",
            "signing key files readable, well-formed and of the declared alg",
        );
        r.todo(
            12,
            "track 4",
            "worst-case assertion size within max_assertion_bytes",
        );
    }
}

/// [`validate`] with the external rules. The validated configuration holds every
/// `allow_email_domains` and `allow_hosted_domains` value in its canonical ASCII form
/// (configuration.md §2.11.1).
pub fn validate_with(
    mut config: Config,
    opts: ValidationOptions,
    external: &dyn ExternalRules,
) -> Result<ValidatedConfig, Report> {
    let report = check_with(&config, opts, external);
    if report.errors().next().is_some() {
        Err(report)
    } else {
        normalise(&mut config);
        Ok(ValidatedConfig {
            config,
            warnings: report.issues,
        })
    }
}

/// Runs every check and returns all findings.
#[must_use]
pub fn check(config: &Config, opts: ValidationOptions) -> Report {
    check_with(config, opts, &Unimplemented)
}

/// [`check`] with the external rules.
#[must_use]
pub fn check_with(
    config: &Config,
    opts: ValidationOptions,
    external: &dyn ExternalRules,
) -> Report {
    let mut r = Report::default();
    rule_1_general(config, opts, &mut r);
    rule_2_unique(config, &mut r);
    rule_3_references(config, &mut r);
    rules_4_5_6_routes(config, &mut r);
    rule_8_upstreams(config, &mut r);
    rules_9_10_keys(config, &mut r);
    rule_11_claims(config, &mut r);
    rule_14_store(config, opts, &mut r);
    rule_15_providers(config, &mut r);
    rule_17_lookup(config, &mut r);
    rules_18_19_20_domains(config, &mut r);
    rule_22_upstream_hosts(config, &mut r);
    rule_23_cidrs(config, &mut r);
    rule_24_normal_form(config, &mut r);
    rule_25_provider_kinds(config, &mut r);
    rule_26_upgrades(config, &mut r);
    rule_28_durations(config, &mut r);
    rule_29_semicolons(config, &mut r);
    rule_30_request_limits(config, &mut r);
    secret_paths_absolute(config, &mut r);

    rule_7_canonical(config, &mut r);
    email_domains_canonical(config, &mut r);
    // Rules 9 (key files) and 12 (size budget), from `abalone-jwt`.
    external.check(config, opts, &mut r);
    if opts.read_files {
        rule_13_secret_files(config, &mut r);
    }
    rule_21_untrusted_content(config, &mut r);
    rule_27_request_head(config, &mut r);
    r
}

fn rule_7_canonical(c: &Config, r: &mut Report) {
    for route in &c.routes {
        let at = format!("routes[{}]", route.id);
        if !crate::canon::is_canonical_host_name(&route.host) {
            r.err(
                7,
                format!("{at}.host"),
                "not a canonical host name (lowercase, no port, no trailing dot, not an IP; routing.md §1.2)",
            );
        }
        let p = route.path.path();
        if !crate::canon::is_canonical_path(p) {
            r.err(
                7,
                format!("{at}.path"),
                "not a canonical path (routing.md §1.3): no dot segments, `;`, `?`, empty segments, or encodings that canonicalise differently",
            );
        } else if p != "/" && p.ends_with('/') {
            r.err(
                7,
                format!("{at}.path"),
                "trailing slash; write the path without it (routing.md §3)",
            );
        }
    }
}

/// configuration.md §2.11.1: every configured email or hosted domain must convert to its
/// canonical ASCII form ([`crate::domain::canonical_domain`]); [`validate`] then stores
/// that form, which is what the comparison sees.
fn email_domains_canonical(c: &Config, r: &mut Report) {
    for route in &c.routes {
        let Some(policy) = &route.policy else {
            continue;
        };
        let lists = [
            ("allow_email_domains", &policy.allow_email_domains),
            ("allow_hosted_domains", &policy.allow_hosted_domains),
        ];
        for (key, d) in lists
            .iter()
            .flat_map(|(k, l)| l.iter().map(move |d| (k, d)))
        {
            if crate::domain::canonical_domain(d).is_none() {
                r.err(
                    1,
                    format!("routes[{}].policy.{key}", route.id),
                    format!(
                        "{d:?}: not a valid domain name (UTS #46 ToASCII with the STD3 rules and DNS length limits: letters, digits and inner hyphens, labels of 1 to 63 bytes, no IP address or address literal)"
                    ),
                );
            }
        }
    }
}

/// Replaces every configured email and hosted domain by its canonical ASCII form
/// (configuration.md §2.11.1), after validation accepted them all.
fn normalise(config: &mut Config) {
    for policy in config.routes.iter_mut().filter_map(|x| x.policy.as_mut()) {
        let lists = [
            &mut policy.allow_email_domains,
            &mut policy.allow_hosted_domains,
        ];
        for d in lists.into_iter().flatten() {
            if let Some(canonical) = crate::domain::canonical_domain(d) {
                *d = canonical;
            }
        }
    }
}

fn rule_13_secret_files(c: &Config, r: &mut Report) {
    use crate::secret::{read_key32, read_secret_file};
    let s = &c.secrets;
    let keys32 = [
        (
            "secrets.session_encryption_key_file",
            Some(&s.session_encryption_key_file),
        ),
        (
            "secrets.session_encryption_key_previous_file",
            s.session_encryption_key_previous_file.as_ref(),
        ),
        ("secrets.sid_key_file", Some(&s.sid_key_file)),
        ("secrets.log_hash_key_file", Some(&s.log_hash_key_file)),
    ];
    let [current, previous, sid, log] = keys32.map(|(at, file)| {
        let file = file?;
        match read_key32(&file.0) {
            Ok(key) => Some(key),
            Err(e) => {
                r.err(13, at, format!("{}: {e}", file.0.display()));
                None
            }
        }
    });
    if let Err(e) = crate::secret::check_key_roles(
        current.as_ref(),
        previous.as_ref(),
        sid.as_ref(),
        log.as_ref(),
    ) {
        r.err(13, "secrets", e);
    }
    let mut others: Vec<(String, &std::path::Path)> = Vec::new();
    if let Some(f) = &c.session_store.redis_password_file {
        others.push(("session_store.redis_password_file".to_owned(), &f.0));
    }
    if let Some(f) = &c.listeners.internal_tls_key_file {
        others.push(("listeners.internal_tls_key_file".to_owned(), &f.0));
    }
    for p in &c.providers {
        others.push((
            format!("providers[{}].client_secret_file", p.id),
            &p.client_secret_file.0,
        ));
    }
    for (i, k) in c.keys.iter().enumerate() {
        others.push((format!("keys[{i}].private_key_file"), &k.private_key_file.0));
    }
    for u in &c.upstreams {
        if let Some(f) = &u.tls_client_key_file {
            others.push((format!("upstreams[{}].tls_client_key_file", u.id), &f.0));
        }
    }
    for (at, path) in others {
        if let Err(e) = read_secret_file(path) {
            r.err(13, at, format!("{}: {e}", path.display()));
        }
    }
    if let Some(e) = &c.telemetry.error_reporting {
        let path = &e.dsn_file.0;
        if let Err(e) = crate::dsn::Dsn::read(path, c.development.allow_insecure) {
            r.err(
                13,
                "telemetry.error_reporting.dsn_file",
                format!("{}: {e}", path.display()),
            );
        }
    }
    for (at, path) in trusted_files(c) {
        if let Err(e) = crate::secret::read_trusted_file(path) {
            r.err(13, at, format!("{}: {e}", path.display()));
        }
    }
}

/// Files that are not secret but decide whom Abalone trusts or how it looks: CA and
/// certificate PEM files and the page stylesheet. Read as trusted files
/// ([`crate::secret::read_trusted_file`]): absolute, regular, not group- or world-writable.
fn trusted_files(c: &Config) -> Vec<(String, &std::path::Path)> {
    let mut files: Vec<(String, &std::path::Path)> = Vec::new();
    if let Some(f) = &c.listeners.internal_tls_cert_file {
        files.push(("listeners.internal_tls_cert_file".to_owned(), f));
    }
    if let Some(f) = &c.session_store.redis_ca_file {
        files.push(("session_store.redis_ca_file".to_owned(), f));
    }
    for a in &c.applications {
        if let Some(f) = &a.lookup.client_ca_file {
            files.push((format!("applications[{}].lookup.client_ca_file", a.id), f));
        }
    }
    for u in &c.upstreams {
        if let Some(f) = &u.tls_ca_file {
            files.push((format!("upstreams[{}].tls_ca_file", u.id), f));
        }
        if let Some(f) = &u.tls_client_cert_file {
            files.push((format!("upstreams[{}].tls_client_cert_file", u.id), f));
        }
    }
    if let Some(f) = &c.pages.stylesheet_file {
        files.push(("pages.stylesheet_file".to_owned(), f));
    }
    if let Some(f) = &c.pages.logo_file {
        files.push(("pages.logo_file".to_owned(), f));
    }
    files
}

/// Rule 21 (owner decision 2026-12-11): an untrusted-content host shares its last two
/// labels ([`crate::domain::last_two_labels`]) with no `browser` route host and not with
/// the auth origin's host. A host shares them with itself, so this also refuses
/// untrusted content on a host that carries a `browser` route or on the auth origin's
/// host.
fn rule_21_untrusted_content(c: &Config, r: &mut Report) {
    let untrusted: Vec<&Route> = c.routes.iter().filter(|x| x.untrusted_content).collect();
    if untrusted.is_empty() {
        return;
    }
    let auth_host = origin_host(&c.auth.origin);
    let browser_hosts: BTreeSet<&str> = c
        .routes
        .iter()
        .filter(|x| x.mode == Mode::Browser)
        .map(|x| x.host.as_str())
        .collect();
    for route in untrusted {
        let labels = crate::domain::last_two_labels(&route.host);
        let mut shared: Vec<String> = Vec::new();
        if let Some(auth) = auth_host.as_deref()
            && crate::domain::last_two_labels(auth) == labels
        {
            shared.push(format!("the auth origin's host {auth}"));
        }
        shared.extend(
            browser_hosts
                .iter()
                .filter(|host| crate::domain::last_two_labels(host) == labels)
                .map(|host| format!("browser route host {host}")),
        );
        if !shared.is_empty() {
            r.err(
                21,
                format!("routes[{}].host", route.id),
                format!(
                    "untrusted content on {} shares its last two labels ({labels}) with {}; untrusted content needs a domain of its own",
                    route.host,
                    shared.join(", "),
                ),
            );
        }
    }
}

/// Abalone's own headers in the forwarded head (configuration.md §2.10).
const OWN_HEADERS_BUDGET: u64 = 1024;

fn rule_27_request_head(c: &Config, r: &mut Report) {
    for route in &c.routes {
        let Some(u) = c.upstreams.iter().find(|u| u.id == route.upstream) else {
            continue;
        };
        let assertion = route
            .application
            .as_ref()
            .and_then(|id| c.applications.iter().find(|a| &a.id == id))
            .map_or(0, |a| a.max_assertion_bytes.get());
        let worst = c
            .limits
            .max_header_bytes
            .get()
            .saturating_add(assertion)
            .saturating_add(OWN_HEADERS_BUDGET);
        if worst > u.max_request_header_bytes.get() {
            r.err(
                27,
                format!("routes[{}]", route.id),
                format!(
                    "worst-case forwarded head {worst}B (limits.max_header_bytes + max_assertion_bytes + {OWN_HEADERS_BUDGET}B) exceeds upstreams[{}].max_request_header_bytes {}B",
                    u.id,
                    u.max_request_header_bytes.get()
                ),
            );
        }
    }
}

fn in_range(r: &mut Report, rule: u8, at: &str, v: ConfigDuration, min: u64, max: u64) {
    let secs = v.get();
    if secs < std::time::Duration::from_secs(min) || secs > std::time::Duration::from_secs(max) {
        r.err(rule, at, format!("out of range {min}s..={max}s"));
    }
}

/// Largest `max_assertion_bytes` (configuration.md §2.9): a header line of at most 16 KiB
/// carries a token shorter than `abalone_verify::MAX_TOKEN_BYTES`, so every token Abalone
/// can issue is accepted by the verifier crate and by its own lookup API (wave C review
/// JT-04; `abalone-jwt` tests pin the relation).
pub const MAX_ASSERTION_BYTES: ByteSize = ByteSize::kib(16);

fn size_in_range(r: &mut Report, at: &str, v: ByteSize, min: ByteSize, max: ByteSize) {
    if v < min || v > max {
        r.err(
            1,
            at,
            format!("out of range {}B..={}B", min.get(), max.get()),
        );
    }
}

/// Host of an `https://host[:port]` origin with nothing else, lowercased.
#[must_use]
pub fn origin_host(origin: &str) -> Option<String> {
    let rest = origin.strip_prefix("https://")?;
    // Reject extra components before URL parsing can normalize them away.
    if rest.contains(['/', '?', '#', '@', '\\', '%'])
        || rest.ends_with(':')
        || rest.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return None;
    }
    let url = url::Url::parse(origin).ok()?;
    if url.port() == Some(0) {
        return None;
    }
    if let Some(url::Host::Domain(name)) = url.host()
        && !crate::canon::is_valid_dns_name(name.strip_suffix('.').unwrap_or(name))
    {
        return None;
    }
    url.host_str().map(str::to_owned)
}

/// Parse one unambiguous logout destination. Keep URL parsing identical at
/// configuration, token issuance and callback time.
#[must_use]
pub fn logout_url(raw: &str) -> Option<url::Url> {
    if raw.len() > 2048 || !raw.bytes().all(|b| b.is_ascii_graphic()) || raw.contains(['\\', '#']) {
        return None;
    }
    let authority = raw.strip_prefix("https://")?.split(['/', '?']).next()?;
    if authority.is_empty() || authority.contains(['@', '*', '%']) {
        return None;
    }
    let url = url::Url::parse(raw).ok()?;
    // A destination must survive serialization and fit the form-action host grammar.
    if url.as_str().len() > 2048
        || !url
            .host_str()?
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        return None;
    }
    let path = url.path();
    if path.starts_with("//")
        || crate::policy::is_reserved_path(&crate::canon::upstream_normal_form(path))
    {
        return None;
    }
    Some(url)
}

fn rule_1_general(c: &Config, opts: ValidationOptions, r: &mut Report) {
    if c.version != 1 {
        r.err(1, "version", "must be 1");
    }
    let l = &c.listeners;
    if l.public == l.internal
        || Some(l.public) == l.internal_tls
        || Some(l.internal) == l.internal_tls
    {
        r.err(1, "listeners", "listener addresses must differ");
    }
    if l.internal_tls.is_some()
        != (l.internal_tls_cert_file.is_some() && l.internal_tls_key_file.is_some())
    {
        r.err(
            1,
            "listeners.internal_tls",
            "internal_tls needs internal_tls_cert_file and internal_tls_key_file, and they need it",
        );
    }
    if c.development.allow_insecure && !opts.debug_build {
        r.err(
            1,
            "development.allow_insecure",
            "allowed only in debug builds",
        );
    }
    if l.external_scheme == ExternalScheme::Http && !c.development.allow_insecure {
        r.err(
            1,
            "listeners.external_scheme",
            "\"http\" requires [development] allow_insecure",
        );
    }
    if origin_host(&c.auth.origin).is_none() {
        r.err(
            1,
            "auth.origin",
            "must be https://host with no path, query or credentials",
        );
    }
    let a = &c.auth;
    in_range(
        r,
        1,
        "auth.session_idle_timeout",
        a.session_idle_timeout,
        300,
        86_400,
    );
    in_range(
        r,
        1,
        "auth.session_absolute_timeout",
        a.session_absolute_timeout,
        3_600,
        30 * 86_400,
    );
    if a.session_absolute_timeout < a.session_idle_timeout {
        r.err(
            1,
            "auth.session_absolute_timeout",
            "must be at least session_idle_timeout",
        );
    }
    in_range(r, 1, "auth.login_flow_ttl", a.login_flow_ttl, 60, 1_800);
    in_range(r, 1, "auth.signin_hop_ttl", a.signin_hop_ttl, 60, 900);
    in_range(r, 1, "auth.signin_code_ttl", a.signin_code_ttl, 10, 60);
    in_range(
        r,
        1,
        "auth.long_lived_recheck_interval",
        a.long_lived_recheck_interval,
        10,
        600,
    );
    if a.max_nesting_depth > 4 {
        r.err(1, "auth.max_nesting_depth", "out of range 0..=4");
    }
    // `WAIT` gets half of it, and Redis answers a blocked `WAIT` up to 100 ms after its
    // own timeout (its timer runs 10 times a second by default): below 400 ms a replica
    // shortfall would surface as a store timeout (configuration.md §2.5).
    if c.session_store.redis_timeout.get() < std::time::Duration::from_millis(400) {
        r.err(1, "session_store.redis_timeout", "must be at least 400ms");
    }
    size_in_range(
        r,
        "limits.max_header_bytes",
        c.limits.max_header_bytes,
        ByteSize::kib(8),
        ByteSize::kib(64),
    );
    if c.pages
        .redirects
        .get(&crate::config::PageCode::SignedOut)
        .is_some_and(|s| logout_url(s).is_none())
    {
        r.err(
            1,
            "pages.redirects.signed_out",
            "expected an absolute HTTPS logout destination",
        );
    }
    for app in &c.applications {
        let at = format!("applications[{}]", app.id);
        for uri in app
            .logout_redirect_uri
            .iter()
            .chain(&app.logout_redirect_uris)
        {
            if logout_url(uri).is_none() {
                r.err(
                    1,
                    format!("{at}.logout_redirect_uri"),
                    "expected an absolute HTTPS logout destination",
                );
            }
        }
        in_range(
            r,
            1,
            &format!("{at}.token_lifetime"),
            app.token_lifetime,
            30,
            300,
        );
        size_in_range(
            r,
            &format!("{at}.max_assertion_bytes"),
            app.max_assertion_bytes,
            ByteSize::kib(1),
            MAX_ASSERTION_BYTES,
        );
    }
    for u in &c.upstreams {
        size_in_range(
            r,
            &format!("upstreams[{}].max_request_header_bytes", u.id),
            u.max_request_header_bytes,
            ByteSize::kib(8),
            ByteSize::mib(1),
        );
    }
    for route in &c.routes {
        let at = format!("routes[{}]", route.id);
        if let Some(v) = route.recheck_interval {
            in_range(r, 1, &format!("{at}.recheck_interval"), v, 10, 600);
        }
        in_range(
            r,
            1,
            &format!("{at}.stream_max_duration"),
            route.stream_max_duration,
            60,
            7 * 86_400,
        );
    }
    for p in &c.providers {
        if p.id_token_algorithms.is_empty() {
            r.err(
                1,
                format!("providers[{}].id_token_algorithms", p.id),
                "must not be empty",
            );
        }
    }
}

fn duplicates<'a>(r: &mut Report, rule: u8, table: &str, ids: impl Iterator<Item = &'a str>) {
    let mut seen = BTreeSet::new();
    for id in ids {
        if !seen.insert(id) {
            r.err(rule, format!("{table}[{id}]"), "duplicate");
        }
    }
}

fn rule_2_unique(c: &Config, r: &mut Report) {
    duplicates(r, 2, "providers", c.providers.iter().map(|p| p.id.as_str()));
    duplicates(
        r,
        2,
        "applications",
        c.applications.iter().map(|a| a.id.as_str()),
    );
    duplicates(r, 2, "upstreams", c.upstreams.iter().map(|u| u.id.as_str()));
    duplicates(r, 2, "routes", c.routes.iter().map(|x| x.id.as_str()));
    duplicates(
        r,
        2,
        "applications.audience",
        c.applications.iter().map(|a| a.audience.as_str()),
    );
}

/// The provider a route uses: its `provider`, or the only provider.
pub fn route_provider<'a>(c: &'a Config, route: &Route) -> Option<&'a Provider> {
    match &route.provider {
        Some(id) => c.providers.iter().find(|p| &p.id == id),
        None if c.providers.len() == 1 => c.providers.first(),
        None => None,
    }
}

fn rule_3_references(c: &Config, r: &mut Report) {
    for route in &c.routes {
        let at = format!("routes[{}]", route.id);
        if !c.upstreams.iter().any(|u| u.id == route.upstream) {
            r.err(
                3,
                format!("{at}.upstream"),
                format!("unknown upstream {}", route.upstream),
            );
        }
        if let Some(app) = &route.application
            && !c.applications.iter().any(|a| &a.id == app)
        {
            r.err(
                3,
                format!("{at}.application"),
                format!("unknown application {app}"),
            );
        }
        if let Some(p) = &route.provider
            && !c.providers.iter().any(|x| &x.id == p)
        {
            r.err(3, format!("{at}.provider"), format!("unknown provider {p}"));
        }
        if route.mode == Mode::Browser && route.provider.is_none() && c.providers.len() != 1 {
            r.err(
                3,
                format!("{at}.provider"),
                "required when the number of providers is not exactly one",
            );
        }
    }
}

fn rules_4_5_6_routes(c: &Config, r: &mut Report) {
    let auth_host = origin_host(&c.auth.origin);
    let mut seen: BTreeSet<(&str, &RoutePath)> = BTreeSet::new();
    for route in &c.routes {
        let at = format!("routes[{}]", route.id);
        if !seen.insert((route.host.as_str(), &route.path)) {
            r.err(
                4,
                &at,
                "another route on this host has the same path and specificity",
            );
        }
        let p = route.path.path();
        // Case variants too: they are refused with 404 before route matching (§4).
        if crate::policy::is_reserved_path(&crate::canon::upstream_normal_form(p)) {
            r.err(4, format!("{at}.path"), "/.abalone is reserved");
        }
        if auth_host.as_deref() == Some(route.host.as_str()) {
            r.err(
                5,
                format!("{at}.host"),
                "the auth origin's host carries no routes",
            );
        }
        let browser = route.mode == Mode::Browser;
        if browser && route.application.is_none() {
            r.err(6, &at, "browser route without application");
        }
        if browser && route.policy.is_none() {
            r.err(6, &at, "browser route without policy");
        }
        if !browser && route.application.is_some() {
            r.err(6, &at, "application is only allowed on browser routes");
        }
        if !browser && route.policy.is_some() {
            r.err(6, &at, "policy is only allowed on browser routes");
        }
        if !browser && (!route.allowed_origins.is_empty() || route.allow_service_worker) {
            r.err(
                6,
                &at,
                "allowed_origins and allow_service_worker are browser-only",
            );
        }
        if route
            .policy
            .as_ref()
            .is_some_and(crate::config::Policy::has_no_allow_rule)
        {
            r.err(
                6,
                format!("{at}.policy"),
                "empty policy; write allow_any_authenticated = true explicitly",
            );
        }
        if browser && route.untrusted_content {
            r.err(6, &at, "untrusted_content forbids mode = \"browser\"");
        }
        for o in &route.allowed_origins {
            if origin_host(o).is_none() {
                r.err(
                    1,
                    format!("{at}.allowed_origins"),
                    "each entry must be https://host[:port]",
                );
            }
        }
    }
}

/// Host part of an upstream URL with nothing but scheme, host and port.
fn upstream_host(url: &str) -> Option<(bool, String)> {
    let (tls, rest) = if let Some(rest) = url.strip_prefix("https://") {
        (true, rest)
    } else {
        (false, url.strip_prefix("http://")?)
    };
    if rest.is_empty() || rest.contains(['/', '?', '#', '@']) {
        return None;
    }
    let host = if let Some(v6) = rest.strip_prefix('[') {
        let (h, after) = v6.split_once(']')?;
        if !(after.is_empty()
            || after
                .strip_prefix(':')
                .is_some_and(|p| p.parse::<u16>().is_ok()))
        {
            return None;
        }
        h
    } else {
        match rest.split_once(':') {
            Some((h, port)) => {
                port.parse::<u16>().ok()?;
                h
            }
            None => rest,
        }
    };
    (!host.is_empty()).then(|| (tls, host.to_ascii_lowercase()))
}

fn rule_8_upstreams(c: &Config, r: &mut Report) {
    for u in &c.upstreams {
        let at = format!("upstreams[{}]", u.id);
        match upstream_host(&u.url) {
            None => r.err(
                8,
                format!("{at}.url"),
                "http:// or https:// with host and optional port only",
            ),
            Some((true, _)) if u.tls_ca_file.is_none() => r.err(
                8,
                format!("{at}.tls_ca_file"),
                "required for https upstreams",
            ),
            Some((false, _)) if !u.allow_plaintext && !c.development.allow_insecure => r.err(
                8,
                format!("{at}.url"),
                "plaintext http:// is refused; use https:// with tls_ca_file, or set allow_plaintext = true on this upstream if it is on a private network of this machine",
            ),
            Some(_) => {}
        }
        if u.tls_client_cert_file.is_some() != u.tls_client_key_file.is_some() {
            r.err(
                8,
                &at,
                "tls_client_cert_file and tls_client_key_file go together",
            );
        }
        if u.allow_plaintext {
            rule_8_plaintext(c, u, r);
        }
    }
}

/// Rule 8 for an upstream with `allow_plaintext` (ADR 0002). The address of a host name is
/// checked by the transport at every connection; an IP literal is refused here already.
fn rule_8_plaintext(c: &Config, u: &Upstream, r: &mut Report) {
    let at = format!("upstreams[{}]", u.id);
    let host = upstream_host(&u.url);
    if matches!(host, Some((true, _))) {
        r.err(
            8,
            format!("{at}.allow_plaintext"),
            "only for an http:// url; remove it from an https:// upstream",
        );
    }
    for (key, set) in [
        ("tls_ca_file", u.tls_ca_file.is_some()),
        ("tls_server_name", u.tls_server_name.is_some()),
        ("tls_client_cert_file", u.tls_client_cert_file.is_some()),
        ("tls_client_key_file", u.tls_client_key_file.is_some()),
    ] {
        if set {
            r.err(
                8,
                format!("{at}.{key}"),
                "a TLS setting on an upstream with allow_plaintext = true, where it would have no effect",
            );
        }
    }
    if let Some((false, host)) = host
        && let Ok(ip) = host.parse::<IpAddr>()
        && !crate::addr::is_private_network(ip)
    {
        r.err(
            8,
            format!("{at}.url"),
            "allow_plaintext accepts private addresses only: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 or fc00::/7",
        );
    }
    for route in c
        .routes
        .iter()
        .filter(|x| x.mode == Mode::Browser && x.upstream == u.id)
    {
        r.err(
            8,
            format!("routes[{}].upstream", route.id),
            format!(
                "browser route on upstream {}, which has allow_plaintext = true: the signed \
                 assertion would cross the network unencrypted and could be captured and \
                 replayed (threat model T46); use https:// for this upstream",
                u.id
            ),
        );
    }
}

fn rules_9_10_keys(c: &Config, r: &mut Report) {
    let mut active: BTreeMap<crate::config::SigningAlg, usize> = BTreeMap::new();
    use crate::config::SigningAlg;
    if c.keys.iter().any(|k| k.alg == SigningAlg::Dual) {
        r.err(9, "keys", "configure ES384 and ML-DSA-65 as separate keys");
    }
    for k in c.keys.iter().filter(|k| k.state == KeyState::Active) {
        let n = active.entry(k.alg).or_default();
        *n = n.saturating_add(1);
    }
    for (alg, n) in &active {
        if *n > 1 {
            r.err(9, "keys", format!("{n} active keys for {alg}; at most one"));
        }
    }
    for app in &c.applications {
        if app.algorithm.components().len() > 1
            && app.assertion_format() == crate::config::AssertionFormat::Jwt
        {
            r.err(
                10,
                format!("applications[{}].format", app.id),
                "multiple signatures require format = \"jws\"",
            );
        }
        for alg in app.algorithm.components() {
            if !active.contains_key(alg) {
                r.err(
                    10,
                    format!("applications[{}].algorithm", app.id),
                    format!("no active key for {alg}"),
                );
            }
        }
    }
}

/// Claim names applications may not map (identity-jwt.md §3.3).
pub const RESERVED_CLAIMS: &[&str] = &[
    "ver",
    "iss",
    "aud",
    "sub",
    "idp",
    "kind",
    "sid",
    "iat",
    "nbf",
    "exp",
    "jti",
    "auth_time",
    "chain",
    "act",
    "typ",
    "cnf",
    "azp",
    "nonce",
    "at_hash",
    "c_hash",
    "scope",
    "client_id",
    "may_act",
];

fn claim_name_ok(name: &str) -> bool {
    let mut b = name.bytes();
    b.next().is_some_and(|f| f.is_ascii_lowercase())
        && b.all(|x| x.is_ascii_lowercase() || x.is_ascii_digit() || x == b'_')
        && name.len() <= 64
}

fn value_matches(v: &ClaimValue, t: ClaimType) -> bool {
    matches!(
        (v, t),
        (ClaimValue::String(_), ClaimType::String)
            | (ClaimValue::Bool(_), ClaimType::Bool)
            | (ClaimValue::Integer(_), ClaimType::Integer)
            | (ClaimValue::StringArray(_), ClaimType::StringArray)
    )
}

fn check_mappings(
    c: &Config,
    app: &Application,
    list: &[ClaimMapping],
    at: &str,
    in_token: bool,
    r: &mut Report,
) {
    let mut names = BTreeSet::new();
    for m in list {
        let mat = format!("{at}[{}]", m.name);
        if !claim_name_ok(&m.name) {
            r.err(11, &mat, "name must match ^[a-z][a-z0-9_]{0,63}$");
        }
        if in_token && (RESERVED_CLAIMS.contains(&m.name.as_str()) || m.name.starts_with("abl_")) {
            r.err(11, &mat, "reserved claim name");
        }
        if !names.insert(m.name.as_str()) {
            r.err(11, &mat, "duplicate claim name");
        }
        let bad = |v: Option<u32>, lo: u32, hi: u32| v.is_none_or(|x| x < lo || x > hi);
        match m.claim_type {
            ClaimType::String if bad(m.max_length, 1, 1024) => {
                r.err(11, &mat, "string claims need max_length 1..=1024")
            }
            ClaimType::StringArray
                if bad(m.max_items, 1, 256) || bad(m.max_item_length, 1, 256) =>
            {
                r.err(
                    11,
                    &mat,
                    "string_array claims need max_items 1..=256 and max_item_length 1..=256",
                );
            }
            _ => {}
        }
        match (&m.from, &m.value) {
            (ClaimSource::Const, None) => r.err(11, &mat, "const needs a value"),
            (ClaimSource::Const, Some(v)) if !value_matches(v, m.claim_type) => {
                r.err(11, &mat, "const value does not match type")
            }
            (ClaimSource::Const, Some(_)) => {}
            (_, Some(_)) => r.err(11, &mat, "value is only allowed with from = \"const\""),
            (ClaimSource::Roles, None) => {
                if m.claim_type != ClaimType::StringArray {
                    r.err(11, &mat, "roles source has type string_array");
                }
                if app.roles.is_empty() {
                    r.err(11, &mat, "roles source without a roles map");
                }
                let no_groups = c
                    .routes
                    .iter()
                    .filter(|x| x.application.as_ref() == Some(&app.id))
                    .any(|x| route_provider(c, x).is_some_and(|p| p.groups_claim.is_none()));
                if no_groups {
                    r.err(
                        11,
                        &mat,
                        "roles source on an application whose route's provider has no groups_claim",
                    );
                }
            }
            (ClaimSource::Provider(crate::config::ProviderClaim::Userinfo(_)), None) => {
                let no_userinfo = c
                    .routes
                    .iter()
                    .filter(|x| x.application.as_ref() == Some(&app.id))
                    .any(|x| route_provider(c, x).is_some_and(|p| !p.fetch_userinfo));
                if no_userinfo {
                    r.err(
                        11,
                        &mat,
                        "userinfo source needs fetch_userinfo on the route's provider",
                    );
                }
            }
            (ClaimSource::Provider(_), None) => {}
        }
    }
}

fn rule_11_claims(c: &Config, r: &mut Report) {
    for app in &c.applications {
        let at = format!("applications[{}]", app.id);
        check_mappings(c, app, &app.claims, &format!("{at}.claims"), true, r);
        check_mappings(
            c,
            app,
            &app.lookup.claims,
            &format!("{at}.lookup.claims"),
            false,
            r,
        );
    }
}

/// Redis URL policy shared by rule 14 and commands that open the store directly.
/// The gateway permits plaintext only in explicitly configured debug builds.
pub fn check_redis_url(raw: &str, allow_plaintext: bool) -> Result<(), &'static str> {
    let rest = raw
        .strip_prefix("rediss://")
        .or_else(|| raw.strip_prefix("redis://"))
        .ok_or("must be redis:// or rediss://")?;
    if rest.contains('@') {
        return Err(
            "credentials are not allowed in the URL; use redis_username and redis_password_file",
        );
    }
    if !valid_redis_address(raw, rest) {
        return Err("expected host, optional port and optional decimal database only");
    }
    if raw.starts_with("redis://") && !allow_plaintext {
        return Err("plaintext redis:// requires [development] allow_insecure; use rediss://");
    }
    Ok(())
}

/// Check the raw path before URL parsing can normalize dot segments or
/// discard whitespace. Never let URL options change the Redis client's TLS policy.
fn valid_redis_address(raw: &str, rest: &str) -> bool {
    use crate::addr::{HostForm, host_form};

    if raw.contains(['?', '#']) || raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    let authority = match rest.split_once('/') {
        Some((host, db)) => {
            if !db.is_empty()
                && (!db.bytes().all(|b| b.is_ascii_digit()) || db.parse::<i64>().is_err())
            {
                return false;
            }
            host
        }
        None => rest,
    };
    let Ok(url) = url::Url::parse(raw) else {
        return false;
    };
    if authority.ends_with(':') || url.port() == Some(0) {
        return false;
    }
    match url.host() {
        Some(url::Host::Ipv4(_) | url::Host::Ipv6(_)) => true,
        Some(url::Host::Domain(host)) => match host_form(host) {
            HostForm::Ipv4(_) => true,
            HostForm::NumericNotCanonical => false,
            HostForm::Name => crate::domain::canonical_domain(host).is_some(),
        },
        None => false,
    }
}

fn rule_14_store(c: &Config, opts: ValidationOptions, r: &mut Report) {
    let s = &c.session_store;
    if s.replicas_hint == 0 {
        r.err(14, "session_store.replicas_hint", "must be at least 1");
    }
    match s.backend {
        StoreBackend::Memory if s.replicas_hint > 1 => r.err(
            14,
            "session_store.backend",
            "memory store with replicas_hint > 1",
        ),
        StoreBackend::Memory => {}
        StoreBackend::Redis => match &s.redis_url {
            None => r.err(
                1,
                "session_store.redis_url",
                "required for the redis backend",
            ),
            Some(url) => {
                let allow_plaintext = opts.debug_build && c.development.allow_insecure;
                if let Err(message) = check_redis_url(url, allow_plaintext) {
                    r.err(14, "session_store.redis_url", message);
                }
            }
        },
    }
}

const FORBIDDEN_AUTHORIZE_PARAMS: &[&str] = &[
    "response_type",
    "client_id",
    "redirect_uri",
    "scope",
    "state",
    "nonce",
];

/// Use the same parser as discovery. Refuse inputs the URL parser would
/// silently repair, and keep the original issuer for exact ID token checks.
fn valid_issuer(issuer: &str) -> bool {
    let Some(rest) = issuer.strip_prefix("https://") else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or_default();
    if authority.is_empty() || authority.contains('@') || authority.ends_with(':') {
        return false;
    }
    let malformed = std::cell::Cell::new(false);
    let parsed = url::Url::options()
        .syntax_violation_callback(Some(&|_| malformed.set(true)))
        .parse(issuer);
    parsed.is_ok_and(|url| {
        !malformed.get()
            && url.has_host()
            && url.port() != Some(0)
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
    })
}

fn rule_15_providers(c: &Config, r: &mut Report) {
    for p in &c.providers {
        let at = format!("providers[{}]", p.id);
        if !valid_issuer(&p.issuer) {
            r.err(
                15,
                format!("{at}.issuer"),
                "must be an HTTPS URL without credentials, query or fragment",
            );
        }
        if !p.scopes.iter().any(|s| s == "openid") {
            r.err(15, format!("{at}.scopes"), "must include openid");
        }
        let families: BTreeSet<&str> = p
            .id_token_algorithms
            .iter()
            .map(|a| a.key_family())
            .collect();
        if families.len() > 1 {
            r.err(
                15,
                format!("{at}.id_token_algorithms"),
                "algorithms of one key type only (RSA: RS*, PS*; EC: ES*; OKP: EdDSA): each provider's tokens are verified with a single jsonwebtoken Validation, which refuses mixed key types",
            );
        }
        for k in p.extra_authorize_params.keys() {
            if FORBIDDEN_AUTHORIZE_PARAMS.contains(&k.as_str()) || k.starts_with("code_challenge") {
                r.err(
                    15,
                    format!("{at}.extra_authorize_params"),
                    format!("{k} cannot be set"),
                );
            }
        }
        if p.endpoint_hosts.is_empty() {
            r.err(1, format!("{at}.endpoint_hosts"), "must not be empty");
        }
        if p.endpoint_ports.contains(&0) {
            r.err(1, format!("{at}.endpoint_ports"), "0 is not a port");
        }
        if let Some(crate::config::ProviderClaim::Userinfo(_)) = &p.groups_claim
            && !p.fetch_userinfo
        {
            r.err(
                1,
                format!("{at}.groups_claim"),
                "userinfo: source requires fetch_userinfo",
            );
        }
    }
}

fn rule_17_lookup(c: &Config, r: &mut Report) {
    for app in &c.applications {
        let at = format!("applications[{}].lookup", app.id);
        let l = &app.lookup;
        if l.require_mtls && (l.client_ca_file.is_none() || c.listeners.internal_tls.is_none()) {
            r.err(
                17,
                &at,
                "require_mtls needs client_ca_file and listeners.internal_tls",
            );
        }
        // Client-certificate settings that nothing would enforce, or that refuse every call:
        // an operator who set them expects certificate checks that would silently not happen.
        if l.require_mtls && l.client_cert_subjects.is_empty() {
            r.err(
                17,
                &at,
                "require_mtls needs at least one client_cert_subjects entry (every lookup would be refused)",
            );
        }
        if !l.require_mtls && (l.client_ca_file.is_some() || !l.client_cert_subjects.is_empty()) {
            r.err(
                17,
                &at,
                "client_ca_file and client_cert_subjects are enforced only with require_mtls = true",
            );
        }
        // The plain internal listener serves the lookup API only in development
        // (lookup-api.md §2): without `internal_tls` it would answer 404 to every call.
        if l.enabled && c.listeners.internal_tls.is_none() && !c.development.allow_insecure {
            r.err(
                17,
                &at,
                "lookup needs listeners.internal_tls ([development] allow_insecure aside)",
            );
        }
        for s in &l.client_cert_subjects {
            if crate::san::San::subject(s).is_none() {
                r.err(
                    17,
                    format!("{at}.client_cert_subjects"),
                    format!(
                        "{s:?}: neither an absolute URI (matched against URI SANs only) nor a DNS name (letters, digits and inner hyphens, labels of 1 to 63 bytes, no wildcard, trailing dot or address; matched against DNS SANs only)"
                    ),
                );
            }
        }
        if l.picture {
            let empty = c
                .routes
                .iter()
                .filter(|x| x.application.as_ref() == Some(&app.id))
                .any(|x| route_provider(c, x).is_some_and(|p| p.picture_hosts.is_empty()));
            if empty {
                r.err(
                    17,
                    &at,
                    "picture = true but the route's provider has no picture_hosts",
                );
            }
        }
    }
}

fn rules_18_19_20_domains(c: &Config, r: &mut Report) {
    let domain = |id: &Id| {
        c.upstreams
            .iter()
            .find(|u| &u.id == id)
            .map(|u| u.trust_domain().clone())
    };
    let mut by_host: BTreeMap<&str, BTreeSet<Id>> = BTreeMap::new();
    let mut by_app: BTreeMap<&Id, BTreeSet<Id>> = BTreeMap::new();
    let mut providers: BTreeMap<&str, BTreeSet<Option<&Id>>> = BTreeMap::new();
    let mut logout_policies = BTreeMap::new();
    for route in &c.routes {
        if let Some(d) = domain(&route.upstream) {
            by_host.entry(&route.host).or_default().insert(d.clone());
            if let Some(app) = &route.application {
                by_app.entry(app).or_default().insert(d);
            }
        }
        if route.mode == Mode::Browser {
            let p = route_provider(c, route).map(|p| &p.id);
            if let Some(app) = c
                .applications
                .iter()
                .find(|app| Some(&app.id) == route.application.as_ref())
            {
                let policy = (&app.logout_redirect_uri, &app.logout_redirect_uris);
                if logout_policies
                    .insert(route.host.to_ascii_lowercase(), policy)
                    .is_some_and(|old| old != policy)
                {
                    r.err(
                        20,
                        format!("host {}", route.host),
                        "browser routes on one host must share a logout redirect policy",
                    );
                }
            }
            providers.entry(&route.host).or_default().insert(p);
        }
    }
    for (host, d) in by_host {
        if d.len() > 1 {
            r.err(
                18,
                format!("host {host}"),
                "routes on one host must share one trust_domain",
            );
        }
    }
    for (app, d) in by_app {
        if d.len() > 1 {
            r.err(
                19,
                format!("applications[{app}]"),
                "routes of one application must share one trust_domain",
            );
        }
    }
    for (host, p) in providers {
        if p.len() > 1 {
            r.err(
                20,
                format!("host {host}"),
                "browser routes on one host must name one provider",
            );
        }
    }
}

/// Rule 22. The host is read as the upstream connector reads it: an IP literal by Rust's
/// strict parser, anything else by the system resolver, which also reads the `inet_aton`
/// numeric forms (`127.1`, `2130706433`, `0x7f.1`) as addresses. Those are refused, and an
/// IPv6 literal is classified by the IPv4 address it carries, if any (wave C review
/// RF-01; [`crate::addr`], shared with the outbound client).
fn rule_22_upstream_hosts(c: &Config, r: &mut Report) {
    use crate::addr::{
        HostForm, host_form, is_loopback_link_local_or_unspecified, is_nat64_local_use,
    };

    let own: Vec<IpAddr> = [
        Some(c.listeners.public),
        Some(c.listeners.internal),
        c.listeners.internal_tls,
    ]
    .into_iter()
    .flatten()
    .map(|a| a.ip().to_canonical())
    .collect();
    for u in &c.upstreams {
        let Some((_, host)) = upstream_host(&u.url) else {
            continue;
        };
        let at = format!("upstreams[{}].url", u.id);
        let name = host.strip_suffix('.').unwrap_or(&host);
        let ip = if let Ok(v6) = host.parse::<std::net::Ipv6Addr>() {
            Some(IpAddr::V6(v6))
        } else if host.contains([':', '%']) {
            // A bracketed literal Rust does not parse (a zone identifier such as
            // `fe80::1%eth0`) goes to the resolver, which reads it as a scoped address.
            r.err(
                22,
                &at,
                "IPv6 literal that is not a plain address (zone identifiers are refused)",
            );
            None
        } else {
            match host_form(&host) {
                HostForm::Name => None,
                HostForm::Ipv4(v4) => Some(IpAddr::V4(v4)),
                HostForm::NumericNotCanonical => {
                    r.err(
                        22,
                        &at,
                        "numeric host that is not a canonical IPv4 address: write a dotted quad such as 10.0.0.5 (the resolver reads forms such as 127.1, 2130706433 or 0x7f.1 as addresses)",
                    );
                    None
                }
            }
        };
        if name == "localhost" || name.ends_with(".localhost") {
            r.err(22, &at, "localhost is not an upstream");
        }
        let Some(ip) = ip else {
            continue;
        };
        if is_loopback_link_local_or_unspecified(ip) {
            r.err(
                22,
                &at,
                "loopback, link-local or unspecified address (also as an IPv4-mapped, IPv4-compatible, IPv4-translated, NAT64 or 6to4 IPv6 address)",
            );
        }
        if let IpAddr::V6(v6) = ip
            && is_nat64_local_use(v6)
        {
            r.err(
                22,
                &at,
                "local-use NAT64 address (64:ff9b:1::/48): the IPv4 address it carries depends on the translator's prefix length, so it cannot be checked; write the IPv4 address or a name",
            );
        }
        if own.contains(&ip.to_canonical()) {
            r.err(22, &at, "one of Abalone's own listener addresses");
        }
    }
}

fn rule_23_cidrs(c: &Config, r: &mut Report) {
    let t = &c.trusted_proxies;
    for (key, list) in [
        ("peer_cidrs", t.peer_cidrs.as_deref().unwrap_or_default()),
        ("cidrs", t.cidrs.as_slice()),
        ("skip_cidrs", t.skip_cidrs.as_slice()),
    ] {
        for cidr in list {
            if cidr.prefix == 0 || cidr.has_host_bits() {
                r.err(
                    23,
                    format!("trusted_proxies.{key}"),
                    format!("{cidr}: /0 prefix or host bits set"),
                );
            }
        }
    }
}

fn rule_24_normal_form(c: &Config, r: &mut Report) {
    for route in &c.routes {
        let lax = c
            .upstreams
            .iter()
            .find(|u| u.id == route.upstream)
            .is_none_or(|u| u.path_semantics == PathSemantics::Lax);
        let p = route.path.path();
        // A trailing slash is rule 7's to report.
        let trailing = p != "/" && p.ends_with('/');
        if lax && !trailing && crate::canon::upstream_normal_form(p) != p {
            r.err(
                24,
                format!("routes[{}].path", route.id),
                "not in upstream-normal form on a lax upstream (uppercase letter, escaped `! $ & ' ( ) * + , = : @`, or an escaped letter that folds to ASCII; routing.md §3.1)",
            );
        } else if !lax && crate::canon::strict_normal_form(p) != p {
            r.err(
                24,
                format!("routes[{}].path", route.id),
                "not in strict normal form on a strict upstream (escaped `! $ & ' ( ) * + , = : @`; write the byte itself; routing.md §3.1)",
            );
        }
    }
}

fn rule_25_provider_kinds(c: &Config, r: &mut Report) {
    for p in &c.providers {
        if p.kind == ProviderKind::Google && p.groups_claim.is_some() {
            r.err(
                25,
                format!("providers[{}].groups_claim", p.id),
                "not available for google providers",
            );
        }
    }
    for route in &c.routes {
        let (Some(policy), Some(p)) = (&route.policy, route_provider(c, route)) else {
            continue;
        };
        let at = format!("routes[{}].policy", route.id);
        let google = p.kind == ProviderKind::Google;
        if google && !policy.allow_email_domains.is_empty() {
            r.err(
                25,
                &at,
                "allow_email_domains on a google provider; use allow_hosted_domains",
            );
        }
        if !google && !policy.allow_hosted_domains.is_empty() {
            r.err(25, &at, "allow_hosted_domains is for google providers only");
        }
        if google && policy.max_auth_age.is_some() {
            r.err(25, &at, "max_auth_age on a google provider");
        }
        if policy
            .allow_subjects
            .iter()
            .chain(&policy.deny_subjects)
            .any(|s| s.iss != p.issuer)
        {
            r.err(25, &at, "subject iss must be the route's provider issuer");
        }
        if !policy.allow_groups.is_empty() && p.groups_claim.is_none() {
            r.err(25, &at, "allow_groups on a provider without groups_claim");
        }
    }
}

fn rule_26_upgrades(c: &Config, r: &mut Report) {
    for route in c
        .routes
        .iter()
        .filter(|x| x.allow_upgrade && x.mode != Mode::Browser)
    {
        let shared = c
            .routes
            .iter()
            .any(|x| x.mode == Mode::Browser && x.upstream == route.upstream);
        if shared {
            r.warn(
                26,
                format!("routes[{}]", route.id),
                "allow_upgrade on a non-browser route whose upstream also serves browser routes",
            );
        }
    }
}

fn rule_28_durations(c: &Config, r: &mut Report) {
    for route in &c.routes {
        let recheck = route
            .recheck_interval
            .unwrap_or(c.auth.long_lived_recheck_interval);
        if route.stream_max_duration < recheck {
            r.err(
                28,
                format!("routes[{}].stream_max_duration", route.id),
                "shorter than recheck_interval",
            );
        }
    }
    if c.limits.shutdown_grace.get().is_zero() {
        r.err(28, "limits.shutdown_grace", "must not be zero");
    }
}

/// Rule 29: routes match on the path with `;` parameters removed (routing.md §1.3 step 6),
/// which a strict upstream by definition keeps: `/static;x/admin` would select `/static`
/// while the upstream routes the whole segment `static;x` elsewhere.
fn rule_29_semicolons(c: &Config, r: &mut Report) {
    for route in c.routes.iter().filter(|x| x.allow_semicolon) {
        let strict = c
            .upstreams
            .iter()
            .find(|u| u.id == route.upstream)
            .is_some_and(|u| u.path_semantics == PathSemantics::Strict);
        if strict {
            r.err(
                29,
                format!("routes[{}].allow_semicolon", route.id),
                "allow_semicolon on a route whose upstream has path_semantics = \"strict\": Abalone matches the path without `;` parameters, which a strict upstream keeps, so the two would select different handlers (routing.md §1.3)",
            );
        }
    }
}

/// Most `request_limits` one route may name.
pub const MAX_LIMITS_PER_ROUTE: usize = 4;
const MAX_LIMIT_REQUESTS: u32 = 1_000_000;
const MAX_LIMIT_CONCURRENT: u32 = 10_000;

/// Rule 30: `[[request_limits]]` and the routes that name them (§2.18, ADR 0016).
fn rule_30_request_limits(c: &Config, r: &mut Report) {
    duplicates(
        r,
        30,
        "request_limits",
        c.request_limits.iter().map(|l| l.id.as_str()),
    );
    for l in &c.request_limits {
        request_limit(c, l, r);
    }
    for route in &c.routes {
        route_limits(c, route, r);
    }
}

fn request_limit(c: &Config, l: &RequestLimit, r: &mut Report) {
    let at = format!("request_limits[{}]", l.id);
    let mut bounded = |key: &str, value: u32, max: u32| {
        if value == 0 || value > max {
            r.err(30, format!("{at}.{key}"), format!("out of range 1..={max}"));
        }
    };
    match l.kind() {
        Some(LimitKind::Rate {
            requests,
            per,
            burst,
        }) => {
            bounded("requests", requests, MAX_LIMIT_REQUESTS);
            bounded("burst", burst, MAX_LIMIT_REQUESTS);
            in_range(r, 30, &format!("{at}.per"), per, 1, 3600);
        }
        Some(LimitKind::Concurrent(n)) => {
            bounded("concurrent", n, MAX_LIMIT_CONCURRENT);
        }
        None => r.err(
            30,
            &at,
            "set either requests and per (with an optional burst), or concurrent",
        ),
    }
    if let Some(methods) = &l.methods {
        if methods.is_empty() {
            r.err(
                30,
                format!("{at}.methods"),
                "empty: the limit would never apply; leave it out for every method",
            );
        }
        for m in methods {
            if !crate::explain::ALLOWED_METHODS
                .iter()
                .any(|a| a.as_str() == m)
            {
                r.err(
                    30,
                    format!("{at}.methods"),
                    format!("{m:?}: not a method Abalone accepts (routing.md §1.1)"),
                );
            }
        }
    }
    if !c.routes.iter().any(|x| x.request_limits.contains(&l.id)) {
        r.warn(30, at, "no route uses this limit");
    }
}

fn route_limits(c: &Config, route: &Route, r: &mut Report) {
    let at = format!("routes[{}].request_limits", route.id);
    duplicates(r, 30, &at, route.request_limits.iter().map(Id::as_str));
    if route.request_limits.len() > MAX_LIMITS_PER_ROUTE {
        r.err(
            30,
            &at,
            format!("at most {MAX_LIMITS_PER_ROUTE} limits per route"),
        );
    }
    let mut limits = Vec::new();
    for id in &route.request_limits {
        match c.request_limits.iter().find(|l| &l.id == id) {
            Some(l) => limits.push(l),
            None => r.err(30, &at, format!("unknown request limit {id}")),
        }
    }
    if route.mode == Mode::Browser {
        return;
    }
    let replicas = c.session_store.replicas_hint;
    for l in &limits {
        match l.key {
            LimitKey::User => r.err(
                30,
                &at,
                format!(
                    "{}: key = \"user\" needs a browser route, where Abalone knows the user",
                    l.id
                ),
            ),
            LimitKey::Total if !limits.iter().any(|o| shields(o, l, replicas)) => r.warn(
                30,
                &at,
                format!(
                    "{}: one anonymous caller could exhaust the shared budget. Use a stricter enforced client_ip limit covering the same methods (lower concurrency or both lower rate and burst per replica)",
                    l.id
                ),
            ),
            LimitKey::Total | LimitKey::ClientIp => {}
        }
    }
}

/// Whether `client` keeps one address from using up `total`: an enforced `client_ip` limit
/// of the same kind that covers the same methods.
fn shields(client: &RequestLimit, total: &RequestLimit, replicas: u32) -> bool {
    let methods = match (&client.methods, &total.methods) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(c), Some(t)) => t.iter().all(|m| c.contains(m)),
    };
    if client.key != LimitKey::ClientIp || client.action != LimitAction::Enforce || !methods {
        return false;
    }
    match (client.kind(), total.kind()) {
        (Some(LimitKind::Concurrent(a)), Some(LimitKind::Concurrent(b))) => a < b,
        (
            Some(LimitKind::Rate {
                requests,
                per,
                burst,
            }),
            Some(LimitKind::Rate {
                requests: n,
                per: period,
                burst: capacity,
            }),
        ) => Rate::per_replica(requests, per.get(), burst, 1).stricter_than(Rate::per_replica(
            n,
            period.get(),
            capacity,
            replicas,
        )),
        _ => false,
    }
}

fn secret_paths_absolute(c: &Config, r: &mut Report) {
    let mut paths: Vec<(String, &std::path::Path)> = vec![
        (
            "secrets.session_encryption_key_file".to_owned(),
            &c.secrets.session_encryption_key_file.0,
        ),
        ("secrets.sid_key_file".to_owned(), &c.secrets.sid_key_file.0),
        (
            "secrets.log_hash_key_file".to_owned(),
            &c.secrets.log_hash_key_file.0,
        ),
    ];
    if let Some(f) = &c.secrets.session_encryption_key_previous_file {
        paths.push((
            "secrets.session_encryption_key_previous_file".to_owned(),
            &f.0,
        ));
    }
    if let Some(f) = &c.session_store.redis_password_file {
        paths.push(("session_store.redis_password_file".to_owned(), &f.0));
    }
    if let Some(f) = &c.listeners.internal_tls_key_file {
        paths.push(("listeners.internal_tls_key_file".to_owned(), &f.0));
    }
    for p in &c.providers {
        paths.push((
            format!("providers[{}].client_secret_file", p.id),
            &p.client_secret_file.0,
        ));
    }
    for (i, k) in c.keys.iter().enumerate() {
        paths.push((format!("keys[{i}].private_key_file"), &k.private_key_file.0));
    }
    for u in &c.upstreams {
        if let Some(f) = &u.tls_client_key_file {
            paths.push((format!("upstreams[{}].tls_client_key_file", u.id), &f.0));
        }
    }
    if let Some(e) = &c.telemetry.error_reporting {
        paths.push((
            "telemetry.error_reporting.dsn_file".to_owned(),
            &e.dsn_file.0,
        ));
    }
    for (at, p) in paths {
        if !p.is_absolute() {
            r.err(13, at, "secret file paths must be absolute");
        }
    }
    for (at, p) in trusted_files(c) {
        if !p.is_absolute() {
            r.err(
                13,
                at,
                "CA, certificate and stylesheet file paths must be absolute",
            );
        }
    }
}

#[cfg(any(test, feature = "fuzzing"))]
impl ValidatedConfig {
    /// Skips validation, for tests and fuzz targets (the `fuzzing` feature, never enabled
    /// by a crate that ships). Email and hosted domains are normalised as [`validate`] does.
    pub fn assume_valid(mut config: Config) -> Self {
        normalise(&mut config);
        Self {
            config,
            warnings: Vec::new(),
        }
    }
}
