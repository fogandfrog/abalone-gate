//! Trusted proxies, client address and scheme (routing.md §7).
//!
//! The client address is used for audit, logs, login limits and route limits. It is
//! never an authorization input (P13).

use std::net::IpAddr;

use abalone_core::config::{Cidr, ClientIpHeader, ExternalScheme};
use http::HeaderMap;

use crate::hygiene::split_list;

/// The trusted-proxy policy, from `[trusted_proxies]` and `listeners.external_scheme`.
#[derive(Clone, Debug)]
pub struct TrustPolicy {
    /// Overrides direct peer trust without changing the forwarded address walk.
    pub peer_cidrs: Option<Vec<Cidr>>,
    pub cidrs: Vec<Cidr>,
    pub skip_cidrs: Vec<Cidr>,
    pub client_ip_header: ClientIpHeader,
    /// Lowercase header name.
    pub proto_header: String,
    pub external_scheme: ExternalScheme,
}

/// The request is refused with 400 (routing.md §7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("untrustworthy forwarding headers")]
pub struct ForwardingError;

/// IPv4-mapped IPv6 addresses compare as IPv4 (routing.md §7).
#[must_use]
pub fn normalise(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 @ IpAddr::V4(_) => v4,
    }
}

impl TrustPolicy {
    /// Whether the TCP peer's forwarding headers are believed.
    #[must_use]
    pub fn trusts(&self, peer: IpAddr) -> bool {
        let peer = normalise(peer);
        self.peer_cidrs
            .as_ref()
            .unwrap_or(&self.cidrs)
            .iter()
            .any(|c| c.contains(peer))
    }

    fn skipped(&self, ip: IpAddr) -> bool {
        self.cidrs.iter().any(|c| c.contains(ip)) || self.skip_cidrs.iter().any(|c| c.contains(ip))
    }

    /// The client address. An untrusted peer's headers are ignored (and removed later by
    /// hygiene); a trusted peer must send well-formed headers and the `https` scheme.
    pub fn client_address(
        &self,
        peer: IpAddr,
        headers: &HeaderMap,
    ) -> Result<IpAddr, ForwardingError> {
        let peer = normalise(peer);
        if !self.trusts(peer) {
            return Ok(peer);
        }
        self.check_proto(headers)?;
        let ip = match self.client_ip_header {
            ClientIpHeader::CfConnectingIp => {
                let mut values = headers.get_all("cf-connecting-ip").iter();
                let (Some(one), None) = (values.next(), values.next()) else {
                    return Err(ForwardingError);
                };
                parse_ip(one.as_bytes().trim_ascii())?
            }
            ClientIpHeader::XForwardedFor => {
                let mut elements = Vec::new();
                for value in headers.get_all("x-forwarded-for") {
                    for element in value.as_bytes().split(|&b| b == b',') {
                        elements.push(parse_ip(element.trim_ascii())?);
                    }
                }
                self.walk(&elements)?
            }
            ClientIpHeader::Forwarded => {
                let mut elements = Vec::new();
                for value in headers.get_all(http::header::FORWARDED) {
                    elements.extend(forwarded_for(value.as_bytes())?);
                }
                self.walk(&elements)?
            }
        };
        Ok(normalise(ip))
    }

    /// Right-to-left walk: the first address in neither `cidrs` nor `skip_cidrs`.
    fn walk(&self, elements: &[IpAddr]) -> Result<IpAddr, ForwardingError> {
        elements
            .iter()
            .rev()
            .map(|ip| normalise(*ip))
            .find(|ip| !self.skipped(*ip))
            .ok_or(ForwardingError)
    }

    /// `proto_header` from a trusted peer: exactly one value equal to the external scheme.
    fn check_proto(&self, headers: &HeaderMap) -> Result<(), ForwardingError> {
        let mut values = headers.get_all(self.proto_header.as_str()).iter();
        let (Some(one), None) = (values.next(), values.next()) else {
            return Err(ForwardingError);
        };
        let expected: &[u8] = match self.external_scheme {
            ExternalScheme::Https => b"https",
            ExternalScheme::Http => b"http",
        };
        if one.as_bytes().trim_ascii().eq_ignore_ascii_case(expected) {
            Ok(())
        } else {
            Err(ForwardingError)
        }
    }
}

/// A bare IPv4 or IPv6 address (no port, no brackets), as `X-Forwarded-For` and
/// `CF-Connecting-IP` carry it.
fn parse_ip(raw: &[u8]) -> Result<IpAddr, ForwardingError> {
    std::str::from_utf8(raw)
        .ok()
        .and_then(|s| s.parse::<IpAddr>().ok())
        .ok_or(ForwardingError)
}

/// The `for=` addresses of one `Forwarded` header value (RFC 7239), in order. Every
/// element must carry exactly one `for`; obfuscated identifiers and `unknown` are refused.
pub fn forwarded_for(value: &[u8]) -> Result<Vec<IpAddr>, ForwardingError> {
    let mut out = Vec::new();
    for element in split_list(value) {
        let mut found: Option<IpAddr> = None;
        for pair in split_pairs(element) {
            let pair = pair.trim_ascii();
            if pair.is_empty() {
                continue;
            }
            let eq = pair
                .iter()
                .position(|&b| b == b'=')
                .ok_or(ForwardingError)?;
            let (name, rest) = pair.split_at(eq);
            let raw = rest.get(1..).unwrap_or_default();
            if !name.trim_ascii().eq_ignore_ascii_case(b"for") {
                continue;
            }
            if found.is_some() {
                return Err(ForwardingError);
            }
            found = Some(parse_node(&unquote(raw)?)?);
        }
        out.push(found.ok_or(ForwardingError)?);
    }
    Ok(out)
}

/// Splits on `;` outside quoted strings.
fn split_pairs(element: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut quoted = false;
    let mut escaped = false;
    for (i, &b) in element.iter().enumerate() {
        if escaped {
            escaped = false;
        } else if quoted && b == b'\\' {
            escaped = true;
        } else if b == b'"' {
            quoted = !quoted;
        } else if b == b';' && !quoted {
            out.push(element.get(start..i).unwrap_or_default());
            start = i.saturating_add(1);
        }
    }
    out.push(element.get(start..).unwrap_or_default());
    out
}

/// A token or a quoted string (with `\` escapes).
fn unquote(raw: &[u8]) -> Result<Vec<u8>, ForwardingError> {
    let raw = raw.trim_ascii();
    let Some(inner) = raw.strip_prefix(b"\"") else {
        if raw.contains(&b'"') || raw.contains(&b'\\') {
            return Err(ForwardingError);
        }
        return Ok(raw.to_vec());
    };
    let inner = inner.strip_suffix(b"\"").ok_or(ForwardingError)?;
    let mut out = Vec::with_capacity(inner.len());
    let mut bytes = inner.iter();
    while let Some(&b) = bytes.next() {
        match b {
            b'\\' => out.push(*bytes.next().ok_or(ForwardingError)?),
            b'"' => return Err(ForwardingError),
            _ => out.push(b),
        }
    }
    Ok(out)
}

/// RFC 7239 §6 node: `IPv4[:port]` or `"[IPv6][:port]"`. `unknown` and obfuscated
/// identifiers (`_…`) are refused.
fn parse_node(node: &[u8]) -> Result<IpAddr, ForwardingError> {
    let s = std::str::from_utf8(node).map_err(|_| ForwardingError)?;
    let (host, port) = if let Some(rest) = s.strip_prefix('[') {
        let (h, after) = rest.split_once(']').ok_or(ForwardingError)?;
        let port = match after {
            "" => None,
            _ => Some(after.strip_prefix(':').ok_or(ForwardingError)?),
        };
        let ip = h
            .parse::<std::net::Ipv6Addr>()
            .map_err(|_| ForwardingError)?;
        (IpAddr::V6(ip), port)
    } else {
        let (h, port) = match s.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (s, None),
        };
        let ip = h
            .parse::<std::net::Ipv4Addr>()
            .map_err(|_| ForwardingError)?;
        (IpAddr::V4(ip), port)
    };
    if let Some(port) = port {
        let numeric =
            !port.is_empty() && port.len() <= 5 && port.bytes().all(|b| b.is_ascii_digit());
        if !numeric || port.parse::<u16>().is_err() {
            return Err(ForwardingError);
        }
    }
    Ok(host)
}

#[cfg(test)]
mod tests;
