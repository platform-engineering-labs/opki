//! Looking a domain's trust up in DNS. This is the logic, generic over anything
//! that can answer a validated TXT query; the DNSSEC resolver that does so for
//! real is behind the `dns` feature.

use super::records::{
    Published, Repo, Signed, TxtRrset, cert_name, opki_name, parse_cert, parse_published,
    parse_repos, parse_signed, repo_name, sig_name,
};
use crate::{Certificate, Domain, DomainTrust, Error, KeyId, Result, Role};
use std::{collections::BTreeSet, future::Future, pin::Pin};
use time::{Duration, OffsetDateTime};

/// The answer to a TXT query, after DNSSEC validation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TxtAnswer {
    /// The record set exists and validated.
    Records { values: Vec<String>, ttl: u32 },
    /// There is no such record set, and that was proven (NSEC/NSEC3).
    Absent { ttl: u32 },
}

/// Something that answers TXT queries with DNSSEC-validated results.
///
/// An implementation must return `Ok` only for answers it validated itself:
/// [`TxtAnswer::Absent`] means proven absence, never a missing answer. Anything
/// it could not validate is an error ([`Error::Lookup`], [`Error::Bogus`] or
/// [`Error::Unsigned`]).
pub trait Lookup: Send + Sync {
    /// `name` is fully qualified, without a trailing dot.
    fn txt<'a>(
        &'a self,
        name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<TxtAnswer>> + Send + 'a>>;
}

/// Tracks the smallest TTL among the answers a snapshot was built from.
struct Ttl(u32);

impl Ttl {
    fn see(&mut self, ttl: u32) {
        self.0 = self.0.min(ttl);
    }
}

/// Where a domain's certificates are published and which roots it lists.
async fn resolve_authority(
    lookup: &dyn Lookup,
    domain: &Domain,
    ttl: &mut Ttl,
) -> Result<(Domain, BTreeSet<KeyId>)> {
    let read = |name: String, answer: TxtAnswer, ttl: &mut Ttl| match answer {
        TxtAnswer::Records { values, ttl: t } => {
            ttl.see(t);
            Some(TxtRrset {
                name,
                ttl: t,
                values,
            })
        }
        TxtAnswer::Absent { ttl: t } => {
            ttl.see(t);
            None
        }
    };
    let name = opki_name(domain);
    let Some(rrset) = read(name.clone(), lookup.txt(&name).await?, ttl) else {
        return Err(Error::NoOpkiRecords(domain.clone()));
    };
    match parse_published(domain, &rrset)? {
        Published::Roots(roots) => Ok((domain.clone(), roots)),
        Published::Delegate(authority) => {
            let name = opki_name(&authority);
            let Some(rrset) = read(name.clone(), lookup.txt(&name).await?, ttl) else {
                return Err(Error::Delegation(format!(
                    "{domain} delegates to {authority}, which publishes no roots"
                )));
            };
            match parse_published(&authority, &rrset) {
                Ok(Published::Roots(roots)) => Ok((authority, roots)),
                Ok(Published::Delegate(_)) => Err(Error::Delegation(format!(
                    "{domain} delegates to {authority}, which itself delegates"
                ))),
                Err(Error::NoOpkiRecords(_)) => Err(Error::Delegation(format!(
                    "{domain} delegates to {authority}, which publishes no roots"
                ))),
                Err(e) => Err(e),
            }
        }
    }
}

/// The certificate published for a key, or `None` if it is proven absent.
async fn fetch_cert(
    lookup: &dyn Lookup,
    authority: &Domain,
    key_id: &KeyId,
    ttl: &mut Ttl,
) -> Result<Option<Certificate>> {
    let name = cert_name(authority, key_id);
    match lookup.txt(&name).await? {
        TxtAnswer::Absent { ttl: t } => {
            ttl.see(t);
            Ok(None)
        }
        TxtAnswer::Records { values, ttl: t } => {
            ttl.see(t);
            parse_cert(
                key_id,
                &TxtRrset {
                    name,
                    ttl: t,
                    values,
                },
            )
            .map(Some)
        }
    }
}

fn snapshot(
    domain: &Domain,
    authority: Domain,
    roots: BTreeSet<KeyId>,
    certs: Vec<Certificate>,
    now: OffsetDateTime,
    ttl: Ttl,
) -> DomainTrust {
    DomainTrust {
        domain: domain.clone(),
        authority,
        roots,
        certs,
        fetched_at: now,
        expires_at: now + Duration::seconds(i64::from(ttl.0)),
    }
}

/// Look up where `domain` publishes, its root list, and the listed root certificates.
///
/// Follows one delegation hop. A domain with no validated root list has no opki
/// trust: that is an error, not an empty snapshot.
pub async fn resolve_roots(
    lookup: &dyn Lookup,
    domain: &Domain,
    now: OffsetDateTime,
) -> Result<DomainTrust> {
    let mut ttl = Ttl(u32::MAX);
    let (authority, roots) = resolve_authority(lookup, domain, &mut ttl).await?;
    let mut certs = vec![];
    for id in &roots {
        // a root that is listed but not published simply cannot anchor anything
        if let Some(cert) = fetch_cert(lookup, &authority, id, &mut ttl).await? {
            certs.push(cert);
        }
    }
    Ok(snapshot(domain, authority, roots, certs, now, ttl))
}

/// Look up the chain for one signer: the signer's certificate by KeyId, the
/// issuer it names and the root that issuer names. Up to five lookups.
pub async fn resolve_chain(
    lookup: &dyn Lookup,
    domain: &Domain,
    signer: &KeyId,
    now: OffsetDateTime,
) -> Result<DomainTrust> {
    let mut ttl = Ttl(u32::MAX);
    let (authority, roots) = resolve_authority(lookup, domain, &mut ttl).await?;
    let mut certs: Vec<Certificate> = vec![];
    let mut next = *signer;
    for role in ["signer", "issuer", "root"] {
        let cert = fetch_cert(lookup, &authority, &next, &mut ttl)
            .await?
            .ok_or(Error::CertificateNotFound { role, key_id: next })?;
        let done = cert.role() == Role::Root;
        next = cert.issuer_key_id();
        certs.push(cert);
        if done {
            break;
        }
    }
    Ok(snapshot(domain, authority, roots, certs, now, ttl))
}

/// Look everything in a snapshot up again.
///
/// Re-reads the delegate record and the root list, then every certificate the
/// snapshot holds. What is proven absent is dropped, along with any certificate
/// left without a chain to a listed root; what was renewed is replaced. A lookup
/// that fails fails the refresh, so a revocation is never inferred from an error.
pub async fn refresh(
    lookup: &dyn Lookup,
    trust: &DomainTrust,
    now: OffsetDateTime,
) -> Result<DomainTrust> {
    let mut ttl = Ttl(u32::MAX);
    let (authority, roots) = resolve_authority(lookup, &trust.domain, &mut ttl).await?;
    let mut ids: BTreeSet<KeyId> = trust.certs.iter().map(|c| c.key_id()).collect();
    ids.extend(roots.iter().copied());
    let mut certs = vec![];
    for id in &ids {
        if let Some(cert) = fetch_cert(lookup, &authority, id, &mut ttl).await? {
            certs.push(cert);
        }
    }
    // keep only what still chains to a listed root
    let anchored = |cert: &Certificate| {
        let mut at = cert;
        for _ in 0..3 {
            if at.role() == Role::Root {
                return roots.contains(&at.key_id());
            }
            match certs.iter().find(|c| c.key_id() == at.issuer_key_id()) {
                Some(parent) => at = parent,
                None => return false,
            }
        }
        false
    };
    let kept = certs.iter().filter(|c| anchored(c)).cloned().collect();
    Ok(snapshot(&trust.domain, authority, roots, kept, now, ttl))
}

/// What a domain publishes at one name, and how long that answer is good for.
///
/// This is not part of a [`DomainTrust`]: nothing about verifying a signature
/// depends on it. Whoever asked keeps it, until `expires_at` at the latest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found<T> {
    /// The domain that was asked about.
    pub domain: Domain,
    /// Where its records were found: the domain itself unless it delegates.
    pub authority: Domain,
    /// What is published. Empty when the name is proven not to exist.
    pub records: Vec<T>,
    pub fetched_at: OffsetDateTime,
    /// `fetched_at` plus the smallest TTL among the answers used.
    pub expires_at: OffsetDateTime,
}

/// Read one record set under a domain's authority, following its delegation.
async fn resolve_under<T>(
    lookup: &dyn Lookup,
    domain: &Domain,
    now: OffsetDateTime,
    name: impl FnOnce(&Domain) -> Result<String>,
    parse: impl FnOnce(&TxtRrset) -> Result<Vec<T>>,
) -> Result<Found<T>> {
    let mut ttl = Ttl(u32::MAX);
    let (authority, _roots) = resolve_authority(lookup, domain, &mut ttl).await?;
    let name = name(&authority)?;
    let records = match lookup.txt(&name).await? {
        TxtAnswer::Absent { ttl: t } => {
            ttl.see(t);
            vec![]
        }
        TxtAnswer::Records { values, ttl: t } => {
            ttl.see(t);
            parse(&TxtRrset {
                name,
                ttl: t,
                values,
            })?
        }
    };
    Ok(Found {
        domain: domain.clone(),
        authority,
        records,
        fetched_at: now,
        expires_at: now + Duration::seconds(i64::from(ttl.0)),
    })
}

/// Look up the repositories `domain` publishes, by name.
///
/// Follows one delegation hop, like every lookup for a domain. A domain that
/// publishes no repositories gives an empty list; a domain with no opki
/// records at all is an error.
pub async fn resolve_repos(
    lookup: &dyn Lookup,
    domain: &Domain,
    now: OffsetDateTime,
) -> Result<Found<Repo>> {
    resolve_under(lookup, domain, now, |a| Ok(repo_name(a)), parse_repos).await
}

/// Look up the signatures `domain` publishes over the builds of the file
/// called `name`.
///
/// Nothing is verified here beyond DNSSEC: each entry holds an envelope, to
/// be checked against the file like any other.
pub async fn resolve_signed(
    lookup: &dyn Lookup,
    domain: &Domain,
    name: &str,
    now: OffsetDateTime,
) -> Result<Found<Signed>> {
    resolve_under(lookup, domain, now, |a| sig_name(a, name), parse_signed).await
}
