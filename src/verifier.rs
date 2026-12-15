use crate::{
    Digest, Domain, DomainTrust, Envelope, Error, Result, Verified, VerifyPolicy,
    dns::{self, Lookup},
    verify_digest,
};
use std::{
    collections::HashMap,
    io::Read,
    sync::{Arc, Mutex},
};
use time::{Duration, OffsetDateTime};

/// Verifies signatures against what a publisher has in DNS.
///
/// Holds a resolver, a policy and an in-memory cache of trust snapshots, one per
/// publisher. Cheap to clone; clones share the cache, so share one.
#[derive(Clone)]
pub struct Verifier {
    inner: Arc<Inner>,
}

struct Inner {
    lookup: Option<Arc<dyn Lookup>>,
    cache: Mutex<HashMap<Domain, DomainTrust>>,
    max_clock_skew: Duration,
    max_trust_age: Option<Duration>,
}

/// Configures a [`Verifier`].
pub struct VerifierBuilder {
    lookup: Option<Arc<dyn Lookup>>,
    offline: bool,
    seeds: Vec<DomainTrust>,
    max_clock_skew: Duration,
    max_trust_age: Option<Duration>,
}

impl VerifierBuilder {
    /// Look trust up through this resolver.
    pub fn resolver(mut self, lookup: impl Lookup + 'static) -> Self {
        self.lookup = Some(Arc::new(lookup));
        self
    }

    /// Start with this snapshot in the cache. May be given more than once.
    pub fn trust(mut self, snapshot: DomainTrust) -> Self {
        self.seeds.push(snapshot);
        self
    }

    /// Never touch the network: verify only against seeded snapshots.
    pub fn offline(mut self) -> Self {
        self.offline = true;
        self
    }

    /// How far in the future a signature may be dated. Default: five minutes.
    pub fn max_clock_skew(mut self, skew: Duration) -> Self {
        self.max_clock_skew = skew;
        self
    }

    /// Accept a snapshot up to this old instead of honouring its own expiry.
    pub fn max_trust_age(mut self, age: Duration) -> Self {
        self.max_trust_age = Some(age);
        self
    }

    /// Build the verifier. Without a resolver and without `offline()`, the
    /// system resolver is used, which needs the `dns` feature.
    pub fn build(self) -> Result<Verifier> {
        let lookup = match (self.offline, self.lookup) {
            (true, _) => None,
            (false, Some(lookup)) => Some(lookup),
            #[cfg(feature = "dns")]
            (false, None) => Some(Arc::new(dns::Resolver::new()?) as Arc<dyn Lookup>),
            #[cfg(not(feature = "dns"))]
            (false, None) => {
                return Err(Error::Lookup(
                    "no resolver was given and opki was built without the dns feature".into(),
                ));
            }
        };
        let mut cache: HashMap<Domain, DomainTrust> = HashMap::new();
        for seed in self.seeds {
            match cache.get_mut(&seed.domain) {
                Some(existing) => existing.merge(seed)?,
                None => {
                    cache.insert(seed.domain.clone(), seed);
                }
            }
        }
        Ok(Verifier {
            inner: Arc::new(Inner {
                lookup,
                cache: Mutex::new(cache),
                max_clock_skew: self.max_clock_skew,
                max_trust_age: self.max_trust_age,
            }),
        })
    }
}

impl Verifier {
    /// A verifier using the system's resolvers (with the public fallback) and the default policy.
    #[cfg(feature = "dns")]
    pub fn new() -> Result<Verifier> {
        Verifier::builder().build()
    }

    pub fn builder() -> VerifierBuilder {
        VerifierBuilder {
            lookup: None,
            offline: false,
            seeds: vec![],
            max_clock_skew: Duration::minutes(5),
            max_trust_age: None,
        }
    }

    fn policy(&self, now: OffsetDateTime) -> VerifyPolicy {
        VerifyPolicy {
            now,
            max_clock_skew: self.inner.max_clock_skew,
            max_trust_age: self.inner.max_trust_age,
        }
    }

    fn cached(&self, publisher: &Domain) -> Option<DomainTrust> {
        self.inner.cache.lock().unwrap().get(publisher).cloned()
    }

    fn is_fresh(&self, trust: &DomainTrust, now: OffsetDateTime) -> bool {
        match self.inner.max_trust_age {
            Some(age) => now - trust.fetched_at <= age,
            None => now <= trust.expires_at,
        }
    }

    /// Whether the snapshot holds the whole chain for a signer.
    fn has_chain(trust: &DomainTrust, envelope: &Envelope) -> bool {
        let Some(signer) = trust.cert(&envelope.key_id) else {
            return false;
        };
        let Some(issuer) = trust.cert(&signer.issuer_key_id()) else {
            return false;
        };
        trust.cert(&issuer.issuer_key_id()).is_some()
    }

    /// The snapshot to verify this envelope against: the cached one if it is
    /// fresh and holds the chain, otherwise a freshly resolved one.
    async fn trust_for(
        &self,
        envelope: &Envelope,
        publisher: &Domain,
        now: OffsetDateTime,
    ) -> Result<DomainTrust> {
        let cached = self.cached(publisher);
        if let Some(trust) = &cached
            && self.is_fresh(trust, now)
            && Self::has_chain(trust, envelope)
        {
            return Ok(trust.clone());
        }
        let Some(lookup) = &self.inner.lookup else {
            // offline: verify against whatever is held and let that give the precise reason
            return cached.ok_or_else(|| Error::Offline(publisher.clone()));
        };
        let resolved =
            dns::resolve_chain(lookup.as_ref(), publisher, &envelope.key_id, now).await?;
        let mut cache = self.inner.cache.lock().unwrap();
        let merged = match cache.get(publisher) {
            // grow a cache that is still good; replace one that is stale or lives elsewhere
            Some(existing)
                if self.is_fresh(existing, now) && existing.authority == resolved.authority =>
            {
                let mut grown = existing.clone();
                grown.merge(resolved)?;
                grown
            }
            _ => resolved,
        };
        cache.insert(publisher.clone(), merged.clone());
        Ok(merged)
    }

    /// Verify a signature over an artifact held in memory.
    pub async fn verify(
        &self,
        artifact: &[u8],
        envelope: &Envelope,
        publisher: &Domain,
    ) -> Result<Verified> {
        self.verify_digest(Digest::of(artifact), envelope, publisher)
            .await
    }

    /// Verify a signature over an artifact read from a stream.
    pub async fn verify_reader(
        &self,
        artifact: impl Read,
        envelope: &Envelope,
        publisher: &Domain,
    ) -> Result<Verified> {
        self.verify_digest(Digest::from_reader(artifact)?, envelope, publisher)
            .await
    }

    /// Verify a signature over an artifact that has already been hashed.
    pub async fn verify_digest(
        &self,
        digest: Digest,
        envelope: &Envelope,
        publisher: &Domain,
    ) -> Result<Verified> {
        if envelope.digest != digest {
            // no need to ask DNS about a signature for something else
            return Err(Error::DigestMismatch);
        }
        let now = OffsetDateTime::now_utc();
        let trust = self.trust_for(envelope, publisher, now).await?;
        verify_digest(digest, envelope, publisher, &trust, &self.policy(now))
    }

    /// Verify several signatures over one artifact, returning every one that
    /// verifies, in input order. Succeeds if at least one does; otherwise the
    /// error carries each envelope's failure.
    pub async fn verify_any(
        &self,
        artifact: &[u8],
        envelopes: &[Envelope],
        publisher: &Domain,
    ) -> Result<Vec<Verified>> {
        self.verify_any_digest(Digest::of(artifact), envelopes, publisher)
            .await
    }

    /// [`Verifier::verify_any`] for an artifact that has already been hashed.
    pub async fn verify_any_digest(
        &self,
        digest: Digest,
        envelopes: &[Envelope],
        publisher: &Domain,
    ) -> Result<Vec<Verified>> {
        let mut valid = vec![];
        let mut failures = vec![];
        for envelope in envelopes {
            match self.verify_digest(digest, envelope, publisher).await {
                Ok(v) => valid.push(v),
                Err(e) => failures.push(e),
            }
        }
        if valid.is_empty() {
            Err(Error::NoValidSignature(failures))
        } else {
            Ok(valid)
        }
    }

    /// What is cached for a publisher, to persist and seed a later verifier with.
    pub fn trust(&self, publisher: &Domain) -> Option<DomainTrust> {
        self.cached(publisher)
    }

    /// Look everything cached for a publisher up again now, dropping what is no
    /// longer published. This is how a revocation reaches a kept snapshot before
    /// it expires. With nothing cached, it fetches the publisher's roots.
    pub async fn refresh(&self, publisher: &Domain) -> Result<DomainTrust> {
        let Some(lookup) = &self.inner.lookup else {
            return Err(Error::Offline(publisher.clone()));
        };
        let now = OffsetDateTime::now_utc();
        let fresh = match self.cached(publisher) {
            Some(trust) => dns::refresh(lookup.as_ref(), &trust, now).await?,
            None => dns::resolve_roots(lookup.as_ref(), publisher, now).await?,
        };
        self.inner
            .cache
            .lock()
            .unwrap()
            .insert(publisher.clone(), fresh.clone());
        Ok(fresh)
    }
}

impl std::fmt::Debug for Verifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Verifier")
            .field("offline", &self.inner.lookup.is_none())
            .field("cached", &self.inner.cache.lock().unwrap().len())
            .finish_non_exhaustive()
    }
}
