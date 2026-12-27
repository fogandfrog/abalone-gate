//! Network value types of the configuration: CIDR blocks.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, de};

/// A CIDR block such as `10.42.0.0/16`. Parsing is structural only; `/0` prefixes and
/// host bits are refused by validation (configuration.md §4 rule 23) so the message can
/// name the key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Cidr {
    /// Network address as written.
    pub addr: IpAddr,
    /// Prefix length.
    pub prefix: u8,
}

/// Malformed CIDR text.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("expected an address and a prefix length, e.g. \"10.42.0.0/16\"")]
pub struct CidrError;

impl Cidr {
    fn max_prefix(&self) -> u8 {
        match self.addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        }
    }

    /// Whether any bit after the prefix is set in the written address.
    #[must_use]
    pub fn has_host_bits(&self) -> bool {
        let host_bits = u32::from(self.max_prefix().saturating_sub(self.prefix));
        let value = match self.addr {
            IpAddr::V4(a) => u128::from(u32::from(a)),
            IpAddr::V6(a) => u128::from(a),
        };
        let mask = 1u128
            .checked_shl(host_bits)
            .map_or(u128::MAX, |m| m.wrapping_sub(1));
        value & mask != 0
    }

    /// Whether `ip` is inside the block. IPv4-mapped IPv6 addresses are compared as IPv4
    /// (routing.md §7).
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
            v4 @ IpAddr::V4(_) => v4,
        };
        let (net, candidate, width) = match (self.addr, ip) {
            (IpAddr::V4(n), IpAddr::V4(c)) => {
                (u128::from(u32::from(n)), u128::from(u32::from(c)), 32u32)
            }
            (IpAddr::V6(n), IpAddr::V6(c)) => (u128::from(n), u128::from(c), 128u32),
            _ => return false,
        };
        let host_bits = width.saturating_sub(u32::from(self.prefix));
        let shift = |v: u128| v.checked_shr(host_bits).unwrap_or(0);
        shift(net) == shift(candidate)
    }
}

impl FromStr for Cidr {
    type Err = CidrError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (addr, prefix) = s.split_once('/').ok_or(CidrError)?;
        let addr: IpAddr = addr.parse().map_err(|_| CidrError)?;
        if prefix.is_empty() || prefix.len() > 3 || !prefix.bytes().all(|b| b.is_ascii_digit()) {
            return Err(CidrError);
        }
        let prefix: u8 = prefix.parse().map_err(|_| CidrError)?;
        let cidr = Self { addr, prefix };
        if prefix > cidr.max_prefix() {
            return Err(CidrError);
        }
        Ok(cidr)
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

impl<'de> Deserialize<'de> for Cidr {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        s.parse().map_err(de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_contains() {
        let c: Cidr = "10.42.0.0/16".parse().unwrap();
        assert!(!c.has_host_bits());
        assert!(c.contains("10.42.0.9".parse().unwrap()));
        assert!(c.contains("::ffff:10.42.1.1".parse().unwrap()));
        assert!(!c.contains("10.43.0.1".parse().unwrap()));
        assert!("10.42.0.1/16".parse::<Cidr>().unwrap().has_host_bits());
        assert!(
            "34.120.0.1/32"
                .parse::<Cidr>()
                .unwrap()
                .contains("34.120.0.1".parse().unwrap())
        );
        assert!(
            "0.0.0.0/0"
                .parse::<Cidr>()
                .unwrap()
                .contains("1.2.3.4".parse().unwrap())
        );
        for bad in [
            "10.0.0.0",
            "10.0.0.0/33",
            "10.0.0.0/",
            "x/8",
            "::/129",
            "10.0.0.0/+8",
        ] {
            assert!(bad.parse::<Cidr>().is_err(), "{bad}");
        }
    }
}
