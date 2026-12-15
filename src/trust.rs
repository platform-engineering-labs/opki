use crate::{Certificate, Domain, Error, KeyId, Result, Role};
use std::collections::BTreeSet;
use time::OffsetDateTime;

/// A snapshot of what was looked up for one domain: where its certificates are
/// published, which roots it lists, and whichever certificates were fetched.
///
/// This is what verification runs against and what a consumer caches. A
/// certificate that is not in the snapshot does not exist as far as verification
/// is concerned.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DomainTrust {
    /// The domain this trust is for.
    pub domain: Domain,
    /// Where the records were found. Equal to `domain` unless it delegates.
    pub authority: Domain,
    /// The root list published at the authority.
    pub roots: BTreeSet<KeyId>,
    /// Whatever certificates were fetched.
    pub certs: Vec<Certificate>,
    #[serde(with = "time::serde::rfc3339")]
    pub fetched_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
}

impl DomainTrust {
    /// The certificate for a key, if the snapshot holds it.
    pub fn cert(&self, key_id: &KeyId) -> Option<&Certificate> {
        self.certs.iter().find(|c| c.key_id() == *key_id)
    }

    /// Fold a snapshot of the same domain into this one, growing a cache.
    ///
    /// The newer snapshot's root list wins, and a certificate in `other` replaces
    /// one here for the same key (a renewal). The result is as old as the older of
    /// the two and expires as early as the earlier, so merging never makes
    /// anything look fresher than it is.
    pub fn merge(&mut self, other: DomainTrust) -> Result<()> {
        if other.domain != self.domain {
            return Err(Error::TrustMerge("the snapshots are for different domains"));
        }
        if other.authority != self.authority {
            return Err(Error::TrustMerge(
                "the snapshots were found under different authorities",
            ));
        }
        if other.fetched_at >= self.fetched_at {
            self.roots = other.roots;
        }
        for cert in other.certs {
            match self.certs.iter_mut().find(|c| c.key_id() == cert.key_id()) {
                Some(existing) => *existing = cert,
                None => self.certs.push(cert),
            }
        }
        self.fetched_at = self.fetched_at.min(other.fetched_at);
        self.expires_at = self.expires_at.min(other.expires_at);
        Ok(())
    }

    /// The listed roots held in the snapshot, as PEM, for other X.509 software.
    pub fn roots_pem(&self) -> String {
        self.certs
            .iter()
            .filter(|c| c.role() == Role::Root && self.roots.contains(&c.key_id()))
            .map(|c| c.to_pem())
            .collect()
    }

    pub fn to_json(&self) -> String {
        let mut json = serde_json::to_string_pretty(self).expect("a snapshot always serialises");
        json.push('\n');
        json
    }

    pub fn from_json(json: &str) -> Result<DomainTrust> {
        serde_json::from_str(json).map_err(|e| Error::Trust(e.to_string()))
    }
}
