//! `opki.pkl`: the description of a PKI directory, and the small value parsers the CLI needs.

use super::{CliResult, fail};
use opki::{Algorithm, Domain, LeafProfile, Role};
use serde::Deserialize;
use std::path::Path;
use time::Duration;

/// What `opki.pkl` says. Only `domain` is required.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub domain: Domain,
    pub authority: Option<Domain>,
    pub algorithm: Option<Algorithm>,
    #[serde(rename = "rsaBits")]
    pub rsa_bits: Option<usize>,
    #[serde(default)]
    pub validity: Validity,
    #[serde(default)]
    pub dns: Dns,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Validity {
    pub root: Option<String>,
    pub issuer: Option<String>,
    pub signer: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dns {
    pub ttl: Option<u32>,
    pub backend: Option<String>,
    #[serde(rename = "zoneId")]
    pub zone_id: Option<String>,
}

pub const DEFAULT_TTL: u32 = 300;

impl Config {
    pub fn load(path: &Path) -> CliResult<Config> {
        if !path.exists() {
            return fail(format!(
                "{} not found: a PKI directory is described by an opki.pkl with at least `domain = \"...\"`",
                path.display()
            ));
        }
        let json = pklr::eval_to_json(path).map_err(|e| format!("{}: {e}", path.display()))?;
        serde_json::from_value(json).map_err(|e| format!("{}: {e}", path.display()).into())
    }

    /// Where this PKI's records are published: the authority if set, otherwise the domain.
    pub fn authority(&self) -> &Domain {
        self.authority.as_ref().unwrap_or(&self.domain)
    }

    pub fn ttl(&self) -> u32 {
        self.dns.ttl.unwrap_or(DEFAULT_TTL)
    }

    /// The validity configured for a role, if any.
    pub fn validity_for(&self, role: Role) -> CliResult<Option<Duration>> {
        let text = match role {
            Role::Root => &self.validity.root,
            Role::Issuer => &self.validity.issuer,
            Role::Leaf(LeafProfile::Signer) => &self.validity.signer,
            _ => &None,
        };
        text.as_deref().map(parse_duration).transpose()
    }
}

/// A duration like `10y`, `90d` or `12h`. A year is 365 days.
pub fn parse_duration(text: &str) -> CliResult<Duration> {
    let bad = || {
        format!("invalid duration {text:?}: use a number followed by y, d or h, like 10y or 90d")
    };
    let (number, unit) = text.split_at(text.len().saturating_sub(1));
    let n: i64 = number.parse().map_err(|_| bad())?;
    if n <= 0 {
        return fail(bad());
    }
    Ok(match unit {
        "y" => Duration::days(365 * n),
        "d" => Duration::days(n),
        "h" => Duration::hours(n),
        _ => return fail(bad()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(parse_duration("10y").unwrap(), Duration::days(3650));
        assert_eq!(parse_duration("90d").unwrap(), Duration::days(90));
        assert_eq!(parse_duration("12h").unwrap(), Duration::hours(12));
        for bad in ["", "y", "10", "10w", "-1d", "0d", "1.5y", "ten y"] {
            assert!(parse_duration(bad).is_err(), "{bad:?}");
        }
    }
}
