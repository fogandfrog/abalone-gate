//! Client certificate names for the lookup API's mTLS check (lookup-api.md §2,
//! configuration.md §2.9.2 `client_cert_subjects`). A name keeps its type from the
//! certificate to the comparison: a URI SAN only ever matches a URI entry and a DNS SAN a
//! DNS name entry, so a URI SAN spelled like a DNS name (`admin.example.com`) never
//! satisfies a DNS name entry, whatever a CA's DNS name constraints allowed it to issue.

use std::net::Ipv6Addr;

/// A subject alternative name, by type.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum San {
    /// `uniformResourceIdentifier`: an absolute URI (RFC 3986 §4.3), such as a SPIFFE ID.
    Uri(String),
    /// `dNSName`: a DNS name.
    Dns(String),
}

impl San {
    /// A URI SAN, if `value` is an absolute URI ([`is_absolute_uri`]). Any other URI SAN
    /// is ignored: it can match no entry.
    #[must_use]
    pub fn uri(value: &str) -> Option<Self> {
        is_absolute_uri(value).then(|| Self::Uri(value.to_owned()))
    }

    /// A DNS SAN, if `value` is a DNS name ([`is_dns_name`]). Any other DNS SAN (a
    /// wildcard, a name with a trailing dot or an underscore) is ignored: it can match no
    /// entry.
    #[must_use]
    pub fn dns(value: &str) -> Option<Self> {
        is_dns_name(value).then(|| Self::Dns(value.to_owned()))
    }

    /// How a `client_cert_subjects` entry is read (configuration.md §2.9.2): an absolute
    /// URI, which has a scheme, matches URI SANs only; any other entry must be a DNS name
    /// and matches DNS SANs only. `None` for an entry that is neither (refused by
    /// configuration.md §4 rule 17). The two forms cannot overlap: a DNS name has no `:`.
    #[must_use]
    pub fn subject(entry: &str) -> Option<Self> {
        Self::uri(entry).or_else(|| Self::dns(entry))
    }
}

/// Whether `s` is a DNS name in the preferred name syntax that RFC 5280 §4.2.1.6 requires
/// of a `dNSName`: ASCII letters, digits and hyphens in labels of 1 to 63 bytes that
/// neither start nor end with a hyphen, at most 253 bytes, no trailing dot; and, as
/// webpki also requires, a last label that is not a number (`10.0.0.1` is an address,
/// not a DNS name). Case is kept: entries are compared exactly.
#[must_use]
pub fn is_dns_name(s: &str) -> bool {
    let labels_ok = !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    labels_ok && s.rsplit('.').next().is_some_and(|last| !is_number(last))
}

/// A decimal number, or a hexadecimal one written `0x…` (how an IPv4 address parser reads
/// the last label of a host).
fn is_number(label: &str) -> bool {
    let hex = label
        .strip_prefix("0x")
        .or_else(|| label.strip_prefix("0X"));
    match hex {
        Some(digits) => digits.bytes().all(|b| b.is_ascii_hexdigit()),
        None => label.bytes().all(|b| b.is_ascii_digit()),
    }
}

/// Whether `s` is an `absolute-URI` of RFC 3986 §4.3: `scheme ":" hier-part [ "?" query ]`,
/// ASCII only and without a fragment, each component made of the characters its grammar
/// allows and every `%` followed by two hexadecimal digits. An IP literal host must be an
/// IPv6 address (no `IPvFuture`, no zone).
#[must_use]
pub fn is_absolute_uri(s: &str) -> bool {
    let Some((scheme, rest)) = s.split_once(':') else {
        return false;
    };
    if !is_scheme(scheme) || !percent_encoding_ok(rest) {
        return false;
    }
    let (hier, query) = match rest.split_once('?') {
        Some((h, q)) => (h, Some(q)),
        None => (rest, None),
    };
    if query.is_some_and(|q| !q.bytes().all(|b| is_pchar(b) || b == b'/' || b == b'?')) {
        return false;
    }
    let path = match hier.strip_prefix("//") {
        Some(after) => {
            let (authority, path) = match after.find('/') {
                Some(i) => after.split_at_checked(i).unwrap_or((after, "")),
                None => (after, ""),
            };
            if !is_authority(authority) {
                return false;
            }
            path
        }
        // path-absolute (not starting with "//"), path-rootless or path-empty.
        None => hier,
    };
    path.bytes().all(|b| is_pchar(b) || b == b'/')
}

/// `scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`.
fn is_scheme(s: &str) -> bool {
    let mut bytes = s.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_alphabetic())
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

/// `authority = [ userinfo "@" ] host [ ":" port ]`.
fn is_authority(a: &str) -> bool {
    let host_port = match a.split_once('@') {
        Some((userinfo, host_port)) => {
            if !userinfo
                .bytes()
                .all(|b| is_unreserved_or_sub_delim(b) || b == b':')
            {
                return false;
            }
            host_port
        }
        None => a,
    };
    let (host_ok, port) = match host_port.strip_prefix('[') {
        Some(literal) => match literal.split_once(']') {
            Some((address, after)) => (
                address.parse::<Ipv6Addr>().is_ok(),
                match after.strip_prefix(':') {
                    Some(port) => port,
                    None if after.is_empty() => "",
                    None => return false,
                },
            ),
            None => return false,
        },
        None => {
            let (host, port) = host_port.split_once(':').unwrap_or((host_port, ""));
            (host.bytes().all(is_unreserved_or_sub_delim), port)
        }
    };
    host_ok && port.bytes().all(|b| b.is_ascii_digit())
}

/// `pchar = unreserved / pct-encoded / sub-delims / ":" / "@"` (`%` is checked by
/// [`percent_encoding_ok`]).
fn is_pchar(b: u8) -> bool {
    is_unreserved_or_sub_delim(b) || matches!(b, b':' | b'@')
}

/// `unreserved / sub-delims`, and `%` of a `pct-encoded` triplet.
fn is_unreserved_or_sub_delim(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'-' | b'.'
                | b'_'
                | b'~'
                | b'%'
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
        )
}

/// Every `%` is followed by two hexadecimal digits.
fn percent_encoding_ok(s: &str) -> bool {
    let mut bytes = s.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let pair = (bytes.next(), bytes.next());
            let (Some(h), Some(l)) = pair else {
                return false;
            };
            if !h.is_ascii_hexdigit() || !l.is_ascii_hexdigit() {
                return false;
            }
        }
    }
    true
}

#[cfg(test)]
mod tests;
