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
    #[serde(default)]
    pub ttl: Ttl,
    pub backend: Option<String>,
    #[serde(rename = "zoneId")]
    pub zone_id: Option<String>,
}

/// The TTLs records are published with, by what the records are.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum Ttl {
    Each(Ttls),
    /// One number for every record, as it used to be said: an error that
    /// says how it is said now.
    One(u32),
    /// Anything else: an error that says what it takes.
    Other(serde::de::IgnoredAny),
}

impl Default for Ttl {
    fn default() -> Ttl {
        Ttl::Each(Ttls::default())
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ttls {
    /// Of the roots and certificates, and the record that delegates a domain.
    pub pki: Option<u32>,
    /// Of repository and signature records.
    pub records: Option<u32>,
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
        if let Ttl::One(ttl) = config.dns.ttl {
            return fail(format!(
                "{} has `dns.ttl = {ttl}`: a TTL is now said for each kind of record. Write `ttl {{ pki = {ttl}; records = {ttl} }}`, or leave either out for its default (pki {DEFAULT_TTL}, records {RECORD_TTL})",
                path.display()
            ));
        }
        if let Ttl::Other(_) = config.dns.ttl {
            return fail(format!(
                "{}: `dns.ttl` takes `pki` and `records`, each a number of seconds: `ttl {{ pki = {DEFAULT_TTL}; records = {RECORD_TTL} }}`",
                path.display()
            ));
        }
        Ok(config)
    }

    fn ttls(&self) -> (Option<u32>, Option<u32>) {
        match &self.dns.ttl {
            Ttl::Each(each) => (each.pki, each.records),
            Ttl::One(ttl) => (Some(*ttl), Some(*ttl)),
            Ttl::Other(_) => (None, None),
        }
    }

    /// Where this PKI's records are published: the authority if set, otherwise the domain.
    pub fn authority(&self) -> &Domain {
        self.authority.as_ref().unwrap_or(&self.domain)
    }

    /// The TTL of the PKI's records: what the file says, or an hour.
    pub fn ttl(&self) -> u32 {
        self.ttls().0.unwrap_or(DEFAULT_TTL)
    }

    /// The TTL of repository and signature records: what the file says, or
    /// five minutes.
    pub fn record_ttl(&self) -> u32 {
        self.ttls().1.unwrap_or(RECORD_TTL)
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
