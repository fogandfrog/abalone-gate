//! Reading and writing Abalone's own cookies (endpoints.md §5, routing.md §6.2 step 5).
//!
//! Reading: every `Cookie` header is parsed; a name that appears more than once makes the
//! request carry none of it (cookie tossing). Values are base64url without padding of a
//! fixed length, so anything else reads as absent.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// Origin session cookie.
pub const SESSION: &str = "__Host-abalone-session";
/// Hop state cookie (app origin).
pub const HOP: &str = "__Host-abalone-hop";
/// Flow state cookie (auth origin).
pub const FLOW: &str = "__Host-abalone-flow";
/// Prefix of the per-provider central session cookie (auth origin).
pub const CENTRAL_PREFIX: &str = "__Host-abalone-central-";

/// The central cookie name of a provider.
#[must_use]
pub fn central_name(provider: &str) -> String {
    format!("{CENTRAL_PREFIX}{provider}")
}

/// One cookie as read from the request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CookieRead {
    Absent,
    /// Exactly one occurrence.
    One(String),
    /// More than one occurrence: treated as absent, and cleared on the response.
    Duplicate,
}

impl CookieRead {
    /// The value, if exactly one.
    #[must_use]
    pub fn value(&self) -> Option<&str> {
        match self {
            Self::One(v) => Some(v),
            _ => None,
        }
    }
}

/// Splits one `Cookie` header value into (name, value) pairs. Names and values are
/// trimmed of spaces and tabs; a pair without `=` has an empty name (RFC 6265bis §5.4).
pub fn pairs(header: &[u8]) -> impl Iterator<Item = (&[u8], &[u8])> {
    header.split(|b| *b == b';').filter_map(|part| {
        let part = trim(part);
        if part.is_empty() {
            return None;
        }
        Some(match part.iter().position(|b| *b == b'=') {
            Some(i) => {
                let (n, v) = part.split_at(i);
                (trim(n), trim(v.get(1..).unwrap_or_default()))
            }
            None => (<&[u8]>::default(), part),
        })
    })
}

fn trim(b: &[u8]) -> &[u8] {
    let start = b
        .iter()
        .position(|c| *c != b' ' && *c != b'\t')
        .unwrap_or(b.len());
    let end = b
        .iter()
        .rposition(|c| *c != b' ' && *c != b'\t')
        .map_or(start, |e| e.saturating_add(1));
    b.get(start..end).unwrap_or_default()
}

/// Reads cookie `name` (exact, case-sensitive) from every `Cookie` header.
#[must_use]
pub fn read(headers: &http::HeaderMap, name: &str) -> CookieRead {
    let mut found: Option<&[u8]> = None;
    for h in headers.get_all(http::header::COOKIE) {
        for (n, v) in pairs(h.as_bytes()) {
            if n == name.as_bytes() {
                if found.is_some() {
                    return CookieRead::Duplicate;
                }
                found = Some(v);
            }
        }
    }
    match found {
        // Values are ASCII by construction; anything else is not ours.
        Some(v) => std::str::from_utf8(v)
            .ok()
            .filter(|s| {
                s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            })
            .map_or(CookieRead::Absent, |s| CookieRead::One(s.to_owned())),
        None => CookieRead::Absent,
    }
}

/// Decodes a 256-bit value cookie (43 base64url characters).
#[must_use]
pub fn decode32(value: &str) -> Option<Vec<u8>> {
    if value.len() != 43 {
        return None;
    }
    URL_SAFE_NO_PAD.decode(value).ok().filter(|b| b.len() == 32)
}

/// Decodes a 128-bit hop id (22 base64url characters).
#[must_use]
pub fn decode16(value: &str) -> Option<[u8; 16]> {
    if value.len() != 22 {
        return None;
    }
    URL_SAFE_NO_PAD.decode(value).ok()?.try_into().ok()
}

/// base64url without padding.
#[must_use]
pub fn encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// A `Set-Cookie` value: `Secure; HttpOnly; Path=/; SameSite=Lax`, no `Domain`.
#[must_use]
pub fn set(name: &str, value: &str, max_age: Option<u64>) -> String {
    match max_age {
        Some(a) => format!("{name}={value}; Max-Age={a}; Path=/; Secure; HttpOnly; SameSite=Lax"),
        None => format!("{name}={value}; Path=/; Secure; HttpOnly; SameSite=Lax"),
    }
}

/// A clearing `Set-Cookie` value.
#[must_use]
pub fn clear(name: &str) -> String {
    set(name, "", Some(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(values: &[&str]) -> http::HeaderMap {
        let mut m = http::HeaderMap::new();
        for v in values {
            m.append(http::header::COOKIE, v.parse().unwrap());
        }
        m
    }

    #[test]
    fn reads_single_and_refuses_duplicates() {
        let v = "a".repeat(43);
        assert_eq!(
            read(&h(&[&format!("x=1; {SESSION}={v}")]), SESSION),
            CookieRead::One(v.clone())
        );
        assert_eq!(
            read(
                &h(&[&format!("{SESSION}={v}"), &format!("{SESSION}={v}")]),
                SESSION
            ),
            CookieRead::Duplicate
        );
        assert_eq!(
            read(&h(&[&format!("{SESSION}={v}; {SESSION}=b")]), SESSION),
            CookieRead::Duplicate
        );
        assert_eq!(read(&h(&["x=1"]), SESSION), CookieRead::Absent);
        // Case and whitespace variants are not our cookie (they are stripped by the proxy).
        assert_eq!(
            read(&h(&[&format!("__host-abalone-session={v}")]), SESSION),
            CookieRead::Absent
        );
        assert_eq!(
            read(&h(&[&format!("  {SESSION}  =  {v} ")]), SESSION),
            CookieRead::One(v)
        );
        assert_eq!(
            read(&h(&[&format!("{SESSION}=a\"b")]), SESSION),
            CookieRead::Absent
        );
    }

    #[test]
    fn pairs_handle_nameless_and_empty() {
        let p: Vec<_> = pairs(b"; a ; b=c;;=d; e= ").collect();
        assert_eq!(
            p,
            vec![
                (&b""[..], &b"a"[..]),
                (&b"b"[..], &b"c"[..]),
                (&b""[..], &b"d"[..]),
                (&b"e"[..], &b""[..])
            ]
        );
    }

    #[test]
    fn fixed_length_decoding() {
        assert!(decode32(&"A".repeat(43)).is_some());
        assert!(decode32(&"A".repeat(44)).is_none());
        assert!(decode32(&"*".repeat(43)).is_none());
        assert!(decode16(&"A".repeat(22)).is_some());
        assert!(decode16(&"A".repeat(21)).is_none());
    }

    #[test]
    fn set_cookie_attributes() {
        let s = set(SESSION, "v", None);
        assert!(
            s.contains("Secure")
                && s.contains("HttpOnly")
                && s.contains("Path=/")
                && s.contains("SameSite=Lax")
        );
        assert!(!s.contains("Domain") && !s.contains("Max-Age"));
        assert!(clear(HOP).contains("Max-Age=0"));
    }
}
