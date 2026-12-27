//! Domain names outside routing: the canonical ASCII form of email domains
//! (configuration.md §2.11.1) and the last two labels of a host
//! (configuration.md §4 rule 21).
//!
//! Route hosts are canonicalised by [`crate::canon`] (routing.md §1.2), which accepts only
//! lowercase A-labels; nothing here changes how requests are routed.

use std::net::IpAddr;

use idna::uts46::{AsciiDenyList, DnsLength, Hyphens, Uts46};

/// The canonical ASCII form of a domain name, as `allow_email_domains` compares it
/// (configuration.md §2.11.1): UTS #46 ToASCII (nontransitional processing, IDNA2008
/// through UTS #46's mapping), with the STD3 ASCII rules (letters, digits and hyphen
/// only), no hyphen at the start or end of a label, and the DNS length limits; then one
/// trailing root dot removed. The result is lowercase A-labels, and is refused if it is
/// not a host name routing.md §1.2 would accept (an IPv4 address, for example).
///
/// UTS #46 maps case, width and compatibility variants to one form (`EXAMPLE.com`,
/// `ｅｘａｍｐｌｅ.com` and `example.com.` are all `example.com`), but it never maps
/// one letter to a different letter that looks like it: `exаmple.com` with a Cyrillic
/// `а` stays a different domain (an `xn--` A-label). Confusable domains are therefore
/// distinct domains, and only an exact configured value matches.
///
/// `None` if the input is not a domain name UTS #46 accepts: empty labels, a disallowed
/// code point, invalid Punycode in an `xn--` label, a label over 63 or a name over 253
/// bytes, an address literal (`[192.0.2.1]`).
#[must_use]
pub fn canonical_domain(input: &str) -> Option<String> {
    let ascii = Uts46::new()
        .to_ascii(
            input.as_bytes(),
            AsciiDenyList::STD3,
            Hyphens::CheckFirstLast,
            DnsLength::VerifyAllowRootDot,
        )
        .ok()?;
    let ascii = ascii.strip_suffix('.').unwrap_or(&ascii);
    crate::canon::is_canonical_host_name(ascii).then(|| ascii.to_owned())
}

/// The part of a host that rule 21 compares (configuration.md §4 rule 21, owner decision
/// 2026-12-11): its last two labels (`example.com` for `preview.example.com`,
/// `co.uk` for `shop.co.uk`), its one label for a single-label host (`localhost`), and
/// for an IP address (a dotted quad, or an IPv6 address with or without brackets) the
/// whole address, in its normal form. Two hosts that browsers treat as the same site
/// always share their last two labels; the converse does not hold (`a.co.uk` and
/// `b.co.uk`, or `alice.github.io` and `bob.github.io`, are different sites that rule
/// 21 still refuses together), which is accepted.
///
/// The host is compared in lowercase without trailing dots: route hosts are already in
/// that form (rule 7), the auth origin's host is only lowercased (rule 1), and a trailing
/// dot names the same host to the resolver. IDN hosts are compared as written; a
/// canonical host is in A-label form.
#[must_use]
pub fn last_two_labels(host: &str) -> String {
    let host = host.to_ascii_lowercase();
    let host = host.trim_end_matches('.');
    let unbracketed = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        return ip.to_string();
    }
    let mut labels = host.rsplit('.');
    match (labels.next(), labels.next()) {
        (Some(last), Some(before)) => format!("{before}.{last}"),
        (Some(last), None) => last.to_owned(),
        (None, _) => String::new(),
    }
}

#[cfg(test)]
mod tests;
