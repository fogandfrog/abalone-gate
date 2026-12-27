//! Value types of the configuration file: durations, sizes and identifiers
//! (configuration.md §1). Each deserialises from a string only; bare numbers are refused.

use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use serde::{Deserialize, Deserializer, de};

/// A duration written with a unit: `"500ms"`, `"30s"`, `"5m"`, `"2h"`, `"7d"`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConfigDuration(Duration);

impl ConfigDuration {
    /// From whole seconds (used for defaults).
    #[must_use]
    pub const fn from_secs(secs: u64) -> Self {
        Self(Duration::from_secs(secs))
    }

    /// From milliseconds (used for defaults).
    #[must_use]
    pub const fn from_millis(ms: u64) -> Self {
        Self(Duration::from_millis(ms))
    }

    /// The value as a standard duration.
    #[must_use]
    pub const fn get(self) -> Duration {
        self.0
    }
}

/// Error parsing a duration or size string.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UnitError {
    /// No digits before the unit.
    #[error("expected a number followed by a unit")]
    MissingNumber,
    /// Unit missing or not one of the allowed units.
    #[error("unknown or missing unit; allowed: {allowed}")]
    BadUnit {
        /// The allowed units, for the message.
        allowed: &'static str,
    },
    /// Value does not fit.
    #[error("value too large")]
    Overflow,
}

fn split_number(s: &str) -> Result<(u64, &str), UnitError> {
    let digits = s.bytes().take_while(u8::is_ascii_digit).count();
    let (number, unit) = s.split_at_checked(digits).ok_or(UnitError::MissingNumber)?;
    if number.is_empty() {
        return Err(UnitError::MissingNumber);
    }
    let value = number.parse::<u64>().map_err(|_| UnitError::Overflow)?;
    Ok((value, unit))
}

impl FromStr for ConfigDuration {
    type Err = UnitError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        const ALLOWED: &str = "ms, s, m, h, d";
        let (value, unit) = split_number(s)?;
        let duration = match unit {
            "ms" => Duration::from_millis(value),
            "s" => Duration::from_secs(value),
            "m" => Duration::from_secs(value.checked_mul(60).ok_or(UnitError::Overflow)?),
            "h" => Duration::from_secs(value.checked_mul(3_600).ok_or(UnitError::Overflow)?),
            "d" => Duration::from_secs(value.checked_mul(86_400).ok_or(UnitError::Overflow)?),
            _ => return Err(UnitError::BadUnit { allowed: ALLOWED }),
        };
        Ok(Self(duration))
    }
}

/// A size with an IEC unit: `"7680B"`, `"8KiB"`, `"1MiB"`, `"1GiB"`. SI units are refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ByteSize(u64);

impl ByteSize {
    /// From a byte count (used for defaults).
    #[must_use]
    pub const fn bytes(n: u64) -> Self {
        Self(n)
    }

    /// From KiB (used for defaults).
    #[must_use]
    pub const fn kib(n: u64) -> Self {
        Self(n.saturating_mul(1024))
    }

    /// From MiB (used for defaults).
    #[must_use]
    pub const fn mib(n: u64) -> Self {
        Self(n.saturating_mul(1024 * 1024))
    }

    /// The size in bytes.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl FromStr for ByteSize {
    type Err = UnitError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        const ALLOWED: &str = "B, KiB, MiB, GiB";
        let (value, unit) = split_number(s)?;
        let factor: u64 = match unit {
            "B" => 1,
            "KiB" => 1 << 10,
            "MiB" => 1 << 20,
            "GiB" => 1 << 30,
            _ => return Err(UnitError::BadUnit { allowed: ALLOWED }),
        };
        value
            .checked_mul(factor)
            .map(Self)
            .ok_or(UnitError::Overflow)
    }
}

/// An `id` field: `^[a-z][a-z0-9-]{0,62}$`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Id(String);

impl Id {
    /// The identifier text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Id {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Error for a malformed identifier.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("identifier must match ^[a-z][a-z0-9-]{{0,62}}$")]
pub struct IdError;

impl FromStr for Id {
    type Err = IdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut bytes = s.bytes();
        let first_ok = bytes.next().is_some_and(|b| b.is_ascii_lowercase());
        let rest_ok = bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if first_ok && rest_ok && s.len() <= 63 {
            Ok(Self(s.to_owned()))
        } else {
            Err(IdError)
        }
    }
}

macro_rules! deserialize_from_str {
    ($($ty:ty => $what:literal),* $(,)?) => {$(
        impl<'de> Deserialize<'de> for $ty {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                struct Visitor;
                impl de::Visitor<'_> for Visitor {
                    type Value = $ty;
                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        f.write_str($what)
                    }
                    fn visit_str<E: de::Error>(self, v: &str) -> Result<$ty, E> {
                        v.parse().map_err(E::custom)
                    }
                }
                deserializer.deserialize_str(Visitor)
            }
        }
    )*};
}

deserialize_from_str! {
    ConfigDuration => "a duration string with a unit, e.g. \"30s\"",
    ByteSize => "a size string with an IEC unit, e.g. \"8KiB\"",
    Id => "an identifier string",
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!("500ms".parse(), Ok(ConfigDuration::from_millis(500)));
        assert_eq!("30s".parse(), Ok(ConfigDuration::from_secs(30)));
        assert_eq!("5m".parse(), Ok(ConfigDuration::from_secs(300)));
        assert_eq!("2h".parse(), Ok(ConfigDuration::from_secs(7_200)));
        assert_eq!("7d".parse(), Ok(ConfigDuration::from_secs(604_800)));
        for bad in [
            "",
            "30",
            "s",
            "30 s",
            "30S",
            "1.5h",
            "-1s",
            "99999999999999999999d",
        ] {
            assert!(bad.parse::<ConfigDuration>().is_err(), "{bad}");
        }
    }

    #[test]
    fn sizes() {
        assert_eq!("7680B".parse(), Ok(ByteSize::bytes(7_680)));
        assert_eq!("8KiB".parse(), Ok(ByteSize::kib(8)));
        assert_eq!("10MiB".parse(), Ok(ByteSize::mib(10)));
        for bad in ["8KB", "8kib", "8", "MiB", "1MB", "8 KiB"] {
            assert!(bad.parse::<ByteSize>().is_err(), "{bad}");
        }
    }

    #[test]
    fn bare_numbers_are_refused() {
        #[derive(Debug, Deserialize)]
        #[allow(dead_code)]
        struct T {
            d: ConfigDuration,
        }
        assert!(toml::from_str::<T>("d = 30").is_err());
        assert!(toml::from_str::<T>("d = \"30s\"").is_ok());
    }

    #[test]
    fn identifiers() {
        for good in ["a", "wiki", "mcpportal-admin", "a1", &"a".repeat(63)] {
            assert!(good.parse::<Id>().is_ok(), "{good}");
        }
        for bad in ["", "A", "1a", "-a", "a_b", "a.b", &"a".repeat(64)] {
            assert!(bad.parse::<Id>().is_err(), "{bad}");
        }
    }
}
