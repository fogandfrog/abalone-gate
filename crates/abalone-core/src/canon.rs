//! Canonicalisation of host and path (routing.md §1). One step, shared by the decision
//! and the forwarding: nothing downstream looks at the raw target again.

use std::net::{Ipv4Addr, Ipv6Addr};

/// Why a request could not be canonicalised. Each maps to the status in routing.md §5.3.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CanonError {
    /// 400.
    #[error("bad request")]
    BadRequest,
    /// 414: target longer than `limits.max_uri_bytes` after normalisation.
    #[error("request target too long")]
    UriTooLong,
}

/// Result of host canonicalisation (§1.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CanonicalHost {
    /// Lowercase host name, port stripped (it equalled `external_port` or was absent).
    Name(String),
    /// Well-formed but matches no route: IP literal or another port (404, not 400).
    NoRoute,
}

/// Inputs to host canonicalisation, as the transport received them.
#[derive(Clone, Copy, Debug)]
pub struct HostInput<'a> {
    /// HTTP/1.1 `Host` values (all of them) or, for HTTP/2, the `Host` header values.
    pub host_headers: &'a [&'a [u8]],
    /// HTTP/2 `:authority`, if any.
    pub authority: Option<&'a [u8]>,
    /// HTTP/1.1 absolute-form authority, if the target was in absolute form.
    pub absolute_form_authority: Option<&'a [u8]>,
    pub is_http2: bool,
    pub external_port: u16,
}

/// Canonical request target (§1.3–§1.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanonicalTarget {
    /// Canonical path, forwarded upstream.
    pub path: String,
    /// Matching form: segment parameters removed (§1.3 step 6). Equal to `path` otherwise.
    pub matching_path: String,
    /// Whether the path contained `;` (the selected route must set `allow_semicolon`).
    pub has_semicolon: bool,
    /// Raw query after `?`, byte-checked, unchanged; `None` if no `?` was present.
    pub query: Option<String>,
}

impl CanonicalTarget {
    /// The forwarded target (§1.5).
    #[must_use]
    pub fn forwarded(&self) -> String {
        match &self.query {
            Some(q) => format!("{}?{q}", self.path),
            None => self.path.clone(),
        }
    }
}

/// A host value after steps 2–6, before the port is compared with `external_port`.
#[derive(Clone, Debug, PartialEq, Eq)]
enum ParsedHost {
    Name(String),
    Ip,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Parsed {
    host: ParsedHost,
    port: Option<u16>,
}

impl Parsed {
    /// Comparable form: an absent port means the external port.
    fn effective(&self, external_port: u16) -> (&ParsedHost, u16) {
        (&self.host, self.port.unwrap_or(external_port))
    }

    fn canonical(self, external_port: u16) -> CanonicalHost {
        match self.host {
            ParsedHost::Name(n) if self.port.is_none_or(|p| p == external_port) => {
                CanonicalHost::Name(n)
            }
            _ => CanonicalHost::NoRoute,
        }
    }
}

/// §1.2. Never returns [`CanonicalHost::Name`] for an IP literal or another port.
pub fn canonical_host(input: &HostInput<'_>) -> Result<CanonicalHost, CanonError> {
    let port = input.external_port;
    let primary = if input.is_http2 {
        // `:authority` is required; a Host header, if any, must agree with it.
        let authority = parse_host(input.authority.ok_or(CanonError::BadRequest)?)?;
        match input.host_headers {
            [] => {}
            [one] => {
                let host = parse_host(one)?;
                if host.effective(port) != authority.effective(port) {
                    return Err(CanonError::BadRequest);
                }
            }
            _ => return Err(CanonError::BadRequest),
        }
        authority
    } else {
        let [one] = input.host_headers else {
            return Err(CanonError::BadRequest);
        };
        let host = parse_host(one)?;
        if let Some(abs) = input.absolute_form_authority {
            let abs = parse_host(abs)?;
            if abs.effective(port) != host.effective(port) {
                return Err(CanonError::BadRequest);
            }
        }
        host
    };
    Ok(primary.canonical(port))
}

/// Steps 2–6 for one value.
fn parse_host(raw: &[u8]) -> Result<Parsed, CanonError> {
    const BAD: CanonError = CanonError::BadRequest;
    if raw.is_empty()
        || !raw
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b':' | b'[' | b']'))
    {
        return Err(BAD);
    }
    // Only allowed ASCII bytes remain, so this cannot fail.
    let s = std::str::from_utf8(raw).map_err(|_| BAD)?;
    let (host, port) = if let Some(rest) = s.strip_prefix('[') {
        let (inner, after) = rest.split_once(']').ok_or(BAD)?;
        if inner.contains(['[', ']']) || inner.parse::<Ipv6Addr>().is_err() {
            return Err(BAD);
        }
        let port = match after {
            "" => None,
            _ => Some(parse_port(after.strip_prefix(':').ok_or(BAD)?)?),
        };
        return Ok(Parsed {
            host: ParsedHost::Ip,
            port,
        });
    } else if s.contains(['[', ']']) {
        return Err(BAD);
    } else {
        match s.split_once(':') {
            Some((h, p)) => (h, Some(parse_port(p)?)),
            None => (s, None),
        }
    };
    let host = host.to_ascii_lowercase();
    if host.parse::<Ipv4Addr>().is_ok() {
        return Ok(Parsed {
            host: ParsedHost::Ip,
            port,
        });
    }
    if !is_valid_dns_name(&host) {
        return Err(BAD);
    }
    Ok(Parsed {
        host: ParsedHost::Name(host),
        port,
    })
}

/// 1–5 digits, no leading zero, 1..=65535. A second `:` is not a digit and fails here.
fn parse_port(p: &str) -> Result<u16, CanonError> {
    let ok = !p.is_empty()
        && p.len() <= 5
        && p.bytes().all(|b| b.is_ascii_digit())
        && !p.starts_with('0');
    if !ok {
        return Err(CanonError::BadRequest);
    }
    p.parse::<u16>().map_err(|_| CanonError::BadRequest)
}

/// Step 6 on a lowercased name made of `[a-z0-9.-]`: no empty label (so no trailing
/// dot), labels of at most 63, total at most 253, no label starting or ending with `-`.
pub(crate) fn is_valid_dns_name(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// Whether `host` is already in the canonical form of §1.2 (validation rule 7).
#[must_use]
pub fn is_canonical_host_name(host: &str) -> bool {
    is_valid_dns_name(host) && host.parse::<Ipv4Addr>().is_err()
}

fn path_byte_allowed(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'-' | b'.'
                | b'_'
                | b'~'
                | b'!'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b':'
                | b'@'
                | b'/'
                | b'%'
        )
}

fn hex_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => b.checked_sub(b'0'),
        // b'a' - 10 and b'A' - 10.
        b'a'..=b'f' => b.checked_sub(87),
        b'A'..=b'F' => b.checked_sub(55),
        _ => None,
    }
}

const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

fn push_encoded(out: &mut String, byte: u8) {
    out.push('%');
    for nibble in [byte >> 4, byte & 0x0F] {
        if let Some(&c) = HEX_UPPER.get(usize::from(nibble)) {
            out.push(char::from(c));
        }
    }
}

/// §1.3–§1.4. `origin_form` is the request target in origin form (absolute form already
/// reduced by the transport after its authority was checked by [`canonical_host`]).
pub fn canonical_target(
    origin_form: &[u8],
    max_uri_bytes: u64,
) -> Result<CanonicalTarget, CanonError> {
    const BAD: CanonError = CanonError::BadRequest;
    let (raw_path, raw_query) = match origin_form.iter().position(|&b| b == b'?') {
        Some(i) => {
            let (p, q) = origin_form.split_at(i);
            (p, Some(q.get(1..).unwrap_or_default()))
        }
        None => (origin_form, None),
    };
    // Step 1.
    if raw_path.first() != Some(&b'/') {
        return Err(BAD);
    }
    // Step 2.
    if !raw_path.iter().all(|&b| path_byte_allowed(b)) {
        return Err(BAD);
    }
    // Steps 3 and 4.
    let path = decode_path(raw_path)?;
    // Step 5, on the output of step 3.
    if has_double_encoding(&path) {
        return Err(BAD);
    }
    // Step 6.
    let has_semicolon = path.contains(';');
    let matching_path = if has_semicolon {
        path.split('/')
            .map(|seg| seg.split(';').next().unwrap_or_default())
            .collect::<Vec<_>>()
            .join("/")
    } else {
        path.clone()
    };
    // Step 7, on the matching form. The leading `/` gives an empty first element.
    let segments: Vec<&str> = matching_path.split('/').skip(1).collect();
    let last = segments.len().saturating_sub(1);
    for (i, seg) in segments.iter().enumerate() {
        if (seg.is_empty() && i != last) || *seg == "." || *seg == ".." {
            return Err(BAD);
        }
    }
    // §1.4.
    let query = match raw_query {
        None => None,
        Some(q) => {
            if !q
                .iter()
                .all(|&b| path_byte_allowed(b) || b == b'?' || b == b'/')
            {
                return Err(BAD);
            }
            Some(String::from_utf8(q.to_vec()).map_err(|_| BAD)?)
        }
    };
    let target = CanonicalTarget {
        path,
        matching_path,
        has_semicolon,
        query,
    };
    // Step 8: the whole forwarded target.
    let len = u64::try_from(target.forwarded().len()).unwrap_or(u64::MAX);
    if len > max_uri_bytes {
        return Err(CanonError::UriTooLong);
    }
    Ok(target)
}

/// §1.3 steps 3 and 4. `raw` holds only allowed bytes.
fn decode_path(raw: &[u8]) -> Result<String, CanonError> {
    const BAD: CanonError = CanonError::BadRequest;
    let mut out = String::with_capacity(raw.len());
    // Kept-encoded bytes >= 0x80 of the current run (step 4).
    let mut run: Vec<u8> = Vec::new();
    let mut i = 0usize;
    while let Some(&b) = raw.get(i) {
        if b != b'%' {
            check_run(&mut run)?;
            out.push(char::from(b));
            i = i.checked_add(1).ok_or(BAD)?;
            continue;
        }
        let hi = raw
            .get(i.checked_add(1).ok_or(BAD)?)
            .and_then(|&h| hex_value(h));
        let lo = raw
            .get(i.checked_add(2).ok_or(BAD)?)
            .and_then(|&l| hex_value(l));
        let (Some(hi), Some(lo)) = (hi, lo) else {
            return Err(BAD);
        };
        let byte = (hi << 4) | lo;
        i = i.checked_add(3).ok_or(BAD)?;
        match byte {
            b'.' | b'/' | b'\\' | b';' | 0x00..=0x1F | 0x7F => return Err(BAD),
            _ if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'~') => {
                check_run(&mut run)?;
                out.push(char::from(byte));
            }
            _ => {
                if byte >= 0x80 {
                    run.push(byte);
                } else {
                    check_run(&mut run)?;
                }
                push_encoded(&mut out, byte);
            }
        }
    }
    check_run(&mut run)?;
    Ok(out)
}

/// Ends a run of kept-encoded bytes >= 0x80: it must be valid shortest-form UTF-8.
fn check_run(run: &mut Vec<u8>) -> Result<(), CanonError> {
    if !run.is_empty() {
        std::str::from_utf8(run).map_err(|_| CanonError::BadRequest)?;
        run.clear();
    }
    Ok(())
}

/// `%25` followed by two hex digits anywhere in `path` (§1.3 step 5).
fn has_double_encoding(path: &str) -> bool {
    path.as_bytes().windows(5).any(|w| {
        w.starts_with(b"%25")
            && w.get(3).is_some_and(u8::is_ascii_hexdigit)
            && w.get(4).is_some_and(u8::is_ascii_hexdigit)
    })
}

/// Whether `path` is its own canonical form with no segment parameter (validation rule 7):
/// canonicalising it succeeds and changes nothing.
#[must_use]
pub fn is_canonical_path(path: &str) -> bool {
    !path.contains(['?', ';'])
        && canonical_target(path.as_bytes(), u64::MAX).is_ok_and(|t| t.path == path)
}

/// Bytes allowed raw in a path (§1.3 step 2) that canonicalisation keeps encoded and that
/// upstreams decode before matching: `! $ & ' ( ) * + , = : @` (§3.1).
fn is_raw_sub_delim(b: u8) -> bool {
    matches!(
        b,
        b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b'=' | b':' | b'@'
    )
}

/// The ASCII letter (lowercase) a non-ASCII code point becomes under the simple case
/// mappings that case-insensitive matchers apply (§3.1): `İ` (U+0130) lowercases to `i`,
/// `ı` (U+0131) and `ſ` (U+017F) uppercase to `I` and `S`, the Kelvin sign (U+212A)
/// lowercases to `k`. These are the only code points whose simple case mapping is ASCII.
fn ascii_case_fold(c: char) -> Option<u8> {
    match c {
        '\u{130}' | '\u{131}' => Some(b'i'),
        '\u{17F}' => Some(b's'),
        '\u{212A}' => Some(b'k'),
        _ => None,
    }
}

/// Ends a run of escaped bytes >= 0x80 in the normal form: each code point that folds to
/// ASCII is replaced by its letter, everything else stays encoded (uppercase hex).
fn flush_normal_run(out: &mut String, run: &mut Vec<u8>) {
    if run.is_empty() {
        return;
    }
    match std::str::from_utf8(run) {
        Ok(text) => {
            for c in text.chars() {
                match ascii_case_fold(c) {
                    Some(letter) => out.push(char::from(letter)),
                    None => {
                        let mut buf = [0u8; 4];
                        for &b in c.encode_utf8(&mut buf).as_bytes() {
                            push_encoded(out, b);
                        }
                    }
                }
            }
        }
        // Not reachable from a canonical path (§1.3 step 4); kept encoded.
        Err(_) => {
            for &b in run.iter() {
                push_encoded(out, b);
            }
        }
    }
    run.clear();
}

/// Upstream-normal form of a matching path (§3.1): what a lax upstream matches on.
///
/// - kept escapes of `! $ & ' ( ) * + , = : @` are decoded (upstreams decode them);
/// - escaped UTF-8 is decoded far enough to fold the code points whose simple case
///   mapping is an ASCII letter (`İ`, `ı`, `ſ`, Kelvin sign) to that letter; other
///   escapes stay encoded with uppercase hex digits (RFC 3986 §2.1);
/// - ASCII letters outside escapes are lowercased;
/// - a trailing `/` is removed unless the path is `/`.
///
/// Idempotent, and the identity on a path already in that form.
#[must_use]
pub fn upstream_normal_form(matching_path: &str) -> String {
    let raw = matching_path.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut run: Vec<u8> = Vec::new();
    let mut i = 0usize;
    while let Some(&b) = raw.get(i) {
        if b == b'%' {
            let hi = raw.get(i.saturating_add(1)).and_then(|&h| hex_value(h));
            let lo = raw.get(i.saturating_add(2)).and_then(|&l| hex_value(l));
            if let (Some(hi), Some(lo)) = (hi, lo) {
                let byte = (hi << 4) | lo;
                i = i.saturating_add(3);
                if byte >= 0x80 {
                    run.push(byte);
                    continue;
                }
                flush_normal_run(&mut out, &mut run);
                if is_raw_sub_delim(byte)
                    || byte.is_ascii_alphanumeric()
                    || matches!(byte, b'-' | b'_' | b'~')
                {
                    out.push(char::from(byte.to_ascii_lowercase()));
                } else {
                    push_encoded(&mut out, byte);
                }
                continue;
            }
        }
        flush_normal_run(&mut out, &mut run);
        // Copy one character: ASCII lowercased, anything else (never in a canonical
        // path) unchanged.
        let Some(c) = matching_path.get(i..).and_then(|s| s.chars().next()) else {
            break;
        };
        out.push(c.to_ascii_lowercase());
        i = i.saturating_add(c.len_utf8());
    }
    flush_normal_run(&mut out, &mut run);
    if out.len() > 1 && out.ends_with('/') {
        out.pop();
    }
    out
}

/// The upstream-normal form `normal` without the format suffix of its last segment
/// (§3.1): `None` unless the last segment does not start with `.` and ends with `.` and
/// one or more ASCII letters or digits, which Rails (`(.:format)`) and Spring MVC before
/// 5.3 (suffix pattern matching) strip before they match (`/admin.json` reaches the
/// `/admin` handler).
#[must_use]
pub fn without_format_suffix(normal: &str) -> Option<&str> {
    let start = normal.rfind('/').map_or(0, |i| i.saturating_add(1));
    let last = normal.get(start..)?;
    if last.starts_with('.') {
        return None;
    }
    let dot = last.rfind('.')?;
    let ext = last.get(dot.saturating_add(1)..)?;
    if ext.is_empty() || !ext.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    normal.get(..start.saturating_add(dot))
}

/// Strict normal form of a matching path (§3.1): step 1 of [`upstream_normal_form`] only.
/// Kept escapes of `! $ & ' ( ) * + , = : @` are decoded, as every upstream does before it
/// matches, strict ones included (nginx, Go's `ServeMux`); case, trailing slashes and
/// every other escape are left as they are.
///
/// Idempotent, and the identity on a path without such an escape.
#[must_use]
pub fn strict_normal_form(matching_path: &str) -> String {
    let raw = matching_path.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    while let Some(&b) = raw.get(i) {
        if b == b'%' {
            let hi = raw.get(i.saturating_add(1)).and_then(|&h| hex_value(h));
            let lo = raw.get(i.saturating_add(2)).and_then(|&l| hex_value(l));
            if let (Some(hi), Some(lo)) = (hi, lo) {
                let byte = (hi << 4) | lo;
                if is_raw_sub_delim(byte) {
                    out.push(char::from(byte));
                    i = i.saturating_add(3);
                    continue;
                }
            }
        }
        // Copy one character unchanged (an escape that stays is copied byte by byte).
        let Some(c) = matching_path.get(i..).and_then(|s| s.chars().next()) else {
            break;
        };
        out.push(c);
        i = i.saturating_add(c.len_utf8());
    }
    out
}

#[cfg(test)]
mod tests;
