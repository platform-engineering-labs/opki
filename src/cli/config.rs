//! `opki.pkl`: the description of a PKI directory, and the small value parsers the CLI needs.

use super::{CliResult, fail};
use opki::{Algorithm, Domain, LeafProfile, Role};
use serde::Deserialize;
use std::{collections::BTreeMap, path::Path};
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
    /// Where repositories used to be said. They are published with `opki
    /// repo` now, and one that is still here is an error that says so.
    #[serde(default)]
    repos: BTreeMap<String, String>,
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

/// The TTL of the records of the PKI where none is said: the roots and
/// certificates, and the record that delegates a domain. They change seldom,
/// and are looked up for every verification.
pub const DEFAULT_TTL: u32 = 3600;

/// The TTL of repository and signature records where none is said. They
/// change with every release, so what was published is seen soon.
pub const RECORD_TTL: u32 = 300;

impl Config {
    pub fn load(path: &Path) -> CliResult<Config> {
        if !path.exists() {
            return fail(format!(
                "{} not found: a PKI directory is described by an opki.pkl with at least `domain = \"...\"`",
                path.display()
            ));
        }
        let config: Config = pelz::cli::load_pkl(path)?;
        if !config.repos.is_empty() {
            return fail(format!(
                "{} has `repos`: repositories are no longer said in opki.pkl. Publish each with `opki repo add <name> <uri>`, and take `repos` out",
                path.display()
            ));
        }
        Ok(config)
    }

    /// Where this PKI's records are published: the authority if set, otherwise the domain.
    pub fn authority(&self) -> &Domain {
        self.authority.as_ref().unwrap_or(&self.domain)
    }

    /// The TTL of the PKI's records: what the file says, or an hour.
    pub fn ttl(&self) -> u32 {
        self.dns.ttl.unwrap_or(DEFAULT_TTL)
    }

    /// The TTL of repository and signature records: what the file says, or
    /// five minutes.
    pub fn record_ttl(&self) -> u32 {
        self.dns.ttl.unwrap_or(RECORD_TTL)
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
    let duration = pelz::duration::parse(text)?;
    // pelz accepts nothing longer than 292 years, which a `time::Duration` holds
    Ok(Duration::try_from(duration)?)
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
