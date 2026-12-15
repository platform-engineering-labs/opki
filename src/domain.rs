use crate::{Error, Result};
use std::{fmt, str::FromStr};

/// A DNS domain name, normalised: lowercase, IDNA A-labels, no trailing dot.
///
/// The unit of trust. In the signing layer the same type is the *publisher*.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Domain(String);

impl Domain {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for Domain {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        let bad = |why| Error::InvalidDomain(s.to_string(), why);
        let trimmed = s.strip_suffix('.').unwrap_or(s);
        if trimmed.is_empty() {
            return Err(bad("empty"));
        }
        let ascii = idna::domain_to_ascii(trimmed).map_err(|_| bad("not a valid IDNA name"))?;
        if ascii.len() > 253 {
            return Err(bad("longer than 253 characters"));
        }
        for label in ascii.split('.') {
            if label.is_empty() || label.len() > 63 {
                return Err(bad("labels must be 1 to 63 characters"));
            }
            if !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            {
                return Err(bad("labels may contain only letters, digits and hyphens"));
            }
            if label.starts_with('-') || label.ends_with('-') {
                return Err(bad("labels must not start or end with a hyphen"));
            }
        }
        Ok(Domain(ascii))
    }
}

impl fmt::Display for Domain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl serde::Serialize for Domain {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

impl<'de> serde::Deserialize<'de> for Domain {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = <std::borrow::Cow<'de, str>>::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalises() {
        for (input, want) in [
            ("formae.io", "formae.io"),
            ("Formae.IO.", "formae.io"),
            ("bücher.example", "xn--bcher-kva.example"),
            ("a-b.c0.example", "a-b.c0.example"),
        ] {
            assert_eq!(input.parse::<Domain>().unwrap().as_str(), want, "{input}");
        }
    }

    #[test]
    fn rejects() {
        let long_label = format!("{}.example", "a".repeat(64));
        for input in [
            "",
            ".",
            "a..b",
            "_opki.formae.io",
            "-a.example",
            "a-.example",
            "a b.example",
            "*.example",
            &long_label,
        ] {
            assert!(
                input.parse::<Domain>().is_err(),
                "{input:?} should be rejected"
            );
        }
    }

    #[test]
    fn serde_round_trip() {
        let d: Domain = serde_json::from_str("\"Formae.io\"").unwrap();
        assert_eq!(serde_json::to_string(&d).unwrap(), "\"formae.io\"");
        assert!(serde_json::from_str::<Domain>("\"a..b\"").is_err());
    }
}
