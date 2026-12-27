//! IP address classification shared by configuration validation (rule 22) and the
//! outbound client (`abalone::outbound`), so both read an address the same way whatever
//! its spelling (wave C review RF-01), and the address rule of plaintext upstreams (rule 8).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The IPv4 address an IPv6 address carries: IPv4-mapped `::ffff:a.b.c.d` and
/// IPv4-compatible `::a.b.c.d` (deprecated), which this host delivers to the IPv4 address
/// itself, and IPv4-translated `::ffff:0:a.b.c.d` (`::ffff:0:0:0/96`, RFC 2765 SIIT),
/// NAT64 `64:ff9b::/96` and 6to4 `2002::/16`, which a gateway translates to it. `::` and
/// `::1` are the IPv6 unspecified and loopback addresses, not compatible ones.
///
/// The local-use NAT64 prefix `64:ff9b:1::/48` (RFC 8215) is not decoded: the operator
/// picks a prefix of 48 to 96 bits inside it, and RFC 6052 §2.2 places the IPv4 address
/// differently for each length (for a /48, in bits 48–63 and 72–87, around the `u`
/// octet), so one address can carry different IPv4 addresses. See [`is_nat64_local_use`].
#[must_use]
pub fn embedded_ipv4(a: Ipv6Addr) -> Option<Ipv4Addr> {
    if a.is_unspecified() || a.is_loopback() {
        return None;
    }
    let tail = || {
        let o = a.octets();
        Some(Ipv4Addr::new(
            *o.get(12)?,
            *o.get(13)?,
            *o.get(14)?,
            *o.get(15)?,
        ))
    };
    match a.segments() {
        // ::ffff:a.b.c.d (mapped) and ::a.b.c.d (compatible, deprecated)
        [0, 0, 0, 0, 0, 0xffff, _, _] | [0, 0, 0, 0, 0, 0, _, _] => tail(),
        // ::ffff:0:a.b.c.d (translated, ::ffff:0:0:0/96)
        [0, 0, 0, 0, 0xffff, 0, _, _] => tail(),
        // 64:ff9b::/96, NAT64
        [0x64, 0xff9b, 0, 0, 0, 0, _, _] => tail(),
        // 2002::/16, 6to4: the IPv4 address follows the prefix.
        [0x2002, hi, lo, ..] => {
            let [a0, a1] = hi.to_be_bytes();
            let [a2, a3] = lo.to_be_bytes();
            Some(Ipv4Addr::new(a0, a1, a2, a3))
        }
        _ => None,
    }
}

/// Whether the address is in the local-use NAT64 prefix `64:ff9b:1::/48` (RFC 8215). A
/// translator turns it into an IPv4 address that cannot be read without knowing the
/// prefix length the operator chose ([`embedded_ipv4`]), so callers refuse the whole
/// prefix rather than guess: the outbound client classes it as not public, and
/// configuration rule 22 refuses it as an upstream host.
#[must_use]
pub fn is_nat64_local_use(a: Ipv6Addr) -> bool {
    matches!(a.segments(), [0x64, 0xff9b, 1, ..])
}

/// Configuration rule 22's address classes: loopback (`127.0.0.0/8`, `::1`), link-local
/// (`169.254.0.0/16`, the cloud metadata services among them, and `fe80::/10`) or
/// unspecified (`0.0.0.0/8`, "this network", and `::`), also when an IPv6 address carries
/// such an IPv4 address ([`embedded_ipv4`]).
#[must_use]
pub fn is_loopback_link_local_or_unspecified(ip: IpAddr) -> bool {
    let v4 = |a: Ipv4Addr| a.is_loopback() || a.is_link_local() || matches!(a.octets(), [0, ..]);
    match ip {
        IpAddr::V4(a) => v4(a),
        IpAddr::V6(a) => {
            a.is_loopback()
                || a.is_unspecified()
                || a.is_unicast_link_local()
                || embedded_ipv4(a).is_some_and(v4)
        }
    }
}

/// The only addresses a plaintext upstream may have (configuration rule 8, ADR 0002): the
/// private IPv4 ranges `10.0.0.0/8`, `172.16.0.0/12` and `192.168.0.0/16`, and IPv6 unique
/// local addresses (`fc00::/7`). An IPv4-mapped IPv6 address is read as its IPv4 address.
/// Other addresses that carry an IPv4 address (NAT64, 6to4, compatible, translated) are
/// refused whatever they carry: a gateway delivers them elsewhere. So are the unique local
/// addresses where clouds serve instance credentials: AWS `fd00:ec2::/32`, Google Cloud
/// `fd20:ce::254`.
#[must_use]
pub fn is_private_network(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(a) => a.is_private(),
        IpAddr::V6(a) => {
            let metadata = matches!(
                a.segments(),
                [0xfd00, 0x0ec2, ..] | [0xfd20, 0x00ce, 0, 0, 0, 0, 0, 0x0254]
            );
            a.is_unique_local() && !metadata
        }
    }
}

/// How a host outside brackets reads as an IPv4 address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostForm {
    /// A name: some label is not an `inet_aton` numeral.
    Name,
    /// A canonical dotted quad (`10.0.0.5`): what Rust's strict parser, hyper-util's
    /// connector and every resolver read alike.
    Ipv4(Ipv4Addr),
    /// Made only of `inet_aton` numerals (decimal, `0`-prefixed octal, `0x` hexadecimal,
    /// one to four labels, an optional trailing dot), but not a canonical dotted quad:
    /// `127.1`, `2130706433`, `0`, `0x7f.1`, `017700000001`, `10.0.0.5.`. Rust does not
    /// read these as addresses, so hyper-util's connector hands them to `getaddrinfo`,
    /// which reads most of them as one.
    NumericNotCanonical,
}

/// Whether `label` is a number as glibc's `inet_aton` reads one: decimal digits, or `0x`
/// followed by hexadecimal digits (none at all reads as 0). Octal labels start with `0`
/// and are decimal digits here, so `08` counts too: refusing it costs nothing.
fn is_inet_aton_numeral(label: &str) -> bool {
    let lower = label.to_ascii_lowercase();
    if let Some(hex) = lower.strip_prefix("0x") {
        return hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    !lower.is_empty() && lower.bytes().all(|b| b.is_ascii_digit())
}

/// Classifies a host as written in a URL, without brackets (configuration rule 22).
#[must_use]
pub fn host_form(host: &str) -> HostForm {
    let labels = host.strip_suffix('.').unwrap_or(host);
    if labels.is_empty() || !labels.split('.').all(is_inet_aton_numeral) {
        return HostForm::Name;
    }
    match host.parse::<Ipv4Addr>() {
        Ok(a) => HostForm::Ipv4(a),
        Err(_) => HostForm::NumericNotCanonical,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded() {
        let e = |s: &str| embedded_ipv4(s.parse().unwrap());
        assert_eq!(e("::ffff:127.0.0.1"), Some(Ipv4Addr::LOCALHOST));
        assert_eq!(e("::127.0.0.1"), Some(Ipv4Addr::LOCALHOST));
        assert_eq!(
            e("64:ff9b::a9fe:a9fe"),
            Some(Ipv4Addr::new(169, 254, 169, 254))
        );
        assert_eq!(e("2002:7f00:1::1"), Some(Ipv4Addr::LOCALHOST));
        assert_eq!(e("::ffff:0:7f00:1"), Some(Ipv4Addr::LOCALHOST));
        assert_eq!(
            e("::ffff:0:169.254.169.254"),
            Some(Ipv4Addr::new(169, 254, 169, 254))
        );
        // Local-use NAT64 is not decoded (is_nat64_local_use).
        assert_eq!(e("64:ff9b:1::a9fe:a9fe"), None);
        assert_eq!(e("64:ff9b:1:a9fe:a9:fe00::"), None);
        assert_eq!(e("::"), None);
        assert_eq!(e("::1"), None);
        assert_eq!(e("2606:4700:4700::1111"), None);
    }

    #[test]
    fn nat64_local_use() {
        let l = |s: &str| is_nat64_local_use(s.parse().unwrap());
        assert!(l("64:ff9b:1::a9fe:a9fe"));
        // RFC 6052 §2.2 /48 form of 169.254.169.254: bits 48-63 and 72-87.
        assert!(l("64:ff9b:1:a9fe:a9:fe00::"));
        assert!(l("64:ff9b:1:ffff:ffff:ffff:ffff:ffff"));
        assert!(!l("64:ff9b::a9fe:a9fe"));
        assert!(!l("64:ff9b:2::1"));
        assert!(!l("2606:4700:4700::1111"));
    }

    #[test]
    fn rule_22_classes() {
        for a in [
            "127.0.0.1",
            "127.8.9.10",
            "169.254.169.254",
            "0.0.0.0",
            "0.1.2.3",
            "::1",
            "::",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:0.0.0.0",
            "::127.0.0.1",
            "::ffff:0:7f00:1",
            "::ffff:0:169.254.169.254",
            "::ffff:0:0.0.0.0",
            "64:ff9b::7f00:1",
            "2002:a9fe:a9fe::1",
        ] {
            assert!(
                is_loopback_link_local_or_unspecified(a.parse().unwrap()),
                "{a}"
            );
        }
        for a in [
            "10.0.0.5",
            "192.168.1.1",
            "8.8.8.8",
            "fd00::1",
            "::ffff:10.0.0.5",
            "::ffff:0:10.0.0.5",
            "2001:db8::1",
        ] {
            assert!(
                !is_loopback_link_local_or_unspecified(a.parse().unwrap()),
                "{a}"
            );
        }
    }

    #[test]
    fn private_networks() {
        for a in [
            "10.0.0.0",
            "10.255.255.255",
            "172.16.0.0",
            "172.31.255.255",
            "192.168.0.0",
            "192.168.255.255",
            "fc00::",
            "fd00::5",
            "fd20:ce::253",
            "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "::ffff:10.0.0.5",
            "::ffff:172.18.0.2",
        ] {
            assert!(is_private_network(a.parse().unwrap()), "{a}");
        }
        for a in [
            // Next to the private ranges.
            "9.255.255.255",
            "11.0.0.0",
            "172.15.255.255",
            "172.32.0.0",
            "192.167.255.255",
            "192.169.0.0",
            "fbff::1",
            "fe00::1",
            // Loopback, unspecified, link-local, CGNAT, multicast, broadcast, reserved.
            "127.0.0.1",
            "127.9.9.9",
            "::1",
            "0.0.0.0",
            "0.1.2.3",
            "::",
            "169.254.169.254",
            "fe80::1",
            "fec0::1",
            "100.64.0.1",
            "100.127.255.255",
            "224.0.0.1",
            "ff02::1",
            "255.255.255.255",
            "240.0.0.1",
            "192.0.2.1",
            "198.18.0.1",
            // Public.
            "8.8.8.8",
            "2606:4700::1111",
            // Cloud metadata services on unique local addresses.
            "fd00:ec2::254",
            "fd00:ec2::23",
            "fd20:ce::254",
            // Mapped spellings of refused addresses.
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:100.64.0.1",
            "::ffff:8.8.8.8",
            // Private IPv4 addresses that a gateway would deliver.
            "::10.0.0.5",
            "::ffff:0:10.0.0.5",
            "64:ff9b::a00:5",
            "64:ff9b:1::a00:5",
            "2002:a00:5::1",
        ] {
            assert!(!is_private_network(a.parse().unwrap()), "{a}");
        }
    }

    #[test]
    fn host_forms() {
        assert_eq!(
            host_form("10.0.0.5"),
            HostForm::Ipv4(Ipv4Addr::new(10, 0, 0, 5))
        );
        assert_eq!(host_form("0.0.0.0"), HostForm::Ipv4(Ipv4Addr::UNSPECIFIED));
        for h in [
            "127.1",
            "2130706433",
            "0",
            "0x7f.1",
            "0X7F.0.0.1",
            "017700000001",
            "0177.0.0.1",
            "127.0.0.01",
            "0x",
            "0x.0x",
            "10.0.0.5.",
            "1.2.3.256",
            "1.2.3.4.5",
            "08",
        ] {
            assert_eq!(host_form(h), HostForm::NumericNotCanonical, "{h}");
        }
        for h in [
            "wiki.wiki.svc",
            "localhost",
            "1e100.net",
            "0xcafe.example.com",
            "deadbeef",
            "x0",
            "",
            ".",
            "1..2",
        ] {
            assert_eq!(host_form(h), HostForm::Name, "{h}");
        }
    }
}
