//! The high-level Verifier and DNS resolution, against a fake zone.

use opki::{
    Algorithm, Certificate, Domain, Envelope, Error, KeyId, PrivateKey, Result, Signer, SigningKey,
    Verifier, ca,
    dns::{self, Lookup, TxtAnswer, TxtRrset},
};
use std::{
    collections::BTreeMap,
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
};

const ARTIFACT: &[u8] = b"an artifact\n";

fn domain(s: &str) -> Domain {
    s.parse().unwrap()
}

/// A validated zone held in memory. Names not in it are proven absent, except
/// those listed as failing.
#[derive(Clone, Default)]
struct Zone {
    inner: Arc<Mutex<ZoneInner>>,
}

#[derive(Default)]
struct ZoneInner {
    sets: BTreeMap<String, TxtRrset>,
    failing: Vec<String>,
    unsigned: Vec<String>,
    queries: Vec<String>,
}

impl Zone {
    fn publish(&self, sets: Vec<TxtRrset>) {
        let mut z = self.inner.lock().unwrap();
        for set in sets {
            z.sets.insert(set.name.clone(), set);
        }
    }
    fn remove(&self, name: &str) {
        self.inner.lock().unwrap().sets.remove(name);
    }
    fn fail(&self, name: &str) {
        self.inner.lock().unwrap().failing.push(name.into());
    }
    fn unsigned(&self, suffix: &str) {
        self.inner.lock().unwrap().unsigned.push(suffix.into());
    }
    fn queries(&self) -> usize {
        self.inner.lock().unwrap().queries.len()
    }
}

impl Lookup for Zone {
    fn txt<'a>(
        &'a self,
        name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<TxtAnswer>> + Send + 'a>> {
        Box::pin(async move {
            let mut z = self.inner.lock().unwrap();
            z.queries.push(name.to_string());
            if z.failing.iter().any(|f| f == name) {
                return Err(Error::Lookup(format!("{name}: timed out")));
            }
            if z.unsigned.iter().any(|s| name.ends_with(s.as_str())) {
                return Err(Error::Unsigned(name.to_string()));
            }
            Ok(match z.sets.get(name) {
                Some(set) => TxtAnswer::Records {
                    values: set.values.clone(),
                    ttl: set.ttl,
                },
                None => TxtAnswer::Absent { ttl: 60 },
            })
        })
    }
}

struct Pki {
    domain: Domain,
    root_key: PrivateKey,
    issuer_key: PrivateKey,
    signer_key: PrivateKey,
    root: Certificate,
    issuer: Certificate,
    signer: Certificate,
}

impl Pki {
    fn new(name: &str) -> Pki {
        let domain = domain(name);
        let k = || PrivateKey::generate(Algorithm::Ed25519).unwrap();
        let (root_key, issuer_key, signer_key) = (k(), k(), k());
        let root = ca::root(&domain, &root_key, ca::Params::named("root")).unwrap();
        let issuer = ca::issuer(
            &root,
            &root_key,
            &issuer_key.public_key_der(),
            ca::Params::named("issuer"),
        )
        .unwrap();
        let signer = ca::signer(
            &issuer,
            &issuer_key,
            &signer_key.public_key_der(),
            ca::Params::named("release"),
        )
        .unwrap();
        Pki {
            domain,
            root_key,
            issuer_key,
            signer_key,
            root,
            issuer,
            signer,
        }
    }

    fn certs(&self) -> Vec<Certificate> {
        vec![self.root.clone(), self.issuer.clone(), self.signer.clone()]
    }

    fn records(&self, authority: &Domain) -> Vec<TxtRrset> {
        dns::desired_records(authority, &self.certs(), 300, 3953).unwrap()
    }

    fn sign(&self) -> Envelope {
        Signer::from_key_pem(&self.signer_key.to_pkcs8_pem())
            .unwrap()
            .sign(ARTIFACT)
            .unwrap()
    }

    fn cert_name(&self, authority: &Domain, key_id: &KeyId) -> String {
        dns::cert_name(authority, key_id)
    }
}

fn verifier(zone: &Zone) -> Verifier {
    Verifier::builder().resolver(zone.clone()).build().unwrap()
}

#[tokio::test]
async fn resolves_once_then_verifies_from_cache() {
    let p = Pki::new("formae.io");
    let zone = Zone::default();
    zone.publish(p.records(&p.domain));
    let v = verifier(&zone);

    let envelope = p.sign();
    let verified = v.verify(ARTIFACT, &envelope, &p.domain).await.unwrap();
    assert_eq!(verified.publisher, p.domain);
    assert_eq!(verified.signer, p.signer);
    assert_eq!(verified.issuer, p.issuer);
    assert_eq!(verified.root, p.root);
    // the root list, then signer, issuer and root by key id
    assert_eq!(zone.queries(), 4);

    // a second signature by the same signer needs no DNS at all
    v.verify(ARTIFACT, &p.sign(), &p.domain).await.unwrap();
    v.verify_reader(ARTIFACT, &envelope, &p.domain)
        .await
        .unwrap();
    assert_eq!(zone.queries(), 4);

    // a clone shares the cache
    v.clone()
        .verify(ARTIFACT, &envelope, &p.domain)
        .await
        .unwrap();
    assert_eq!(zone.queries(), 4);

    // what is cached can be taken out to persist
    let snapshot = v.trust(&p.domain).unwrap();
    assert_eq!(snapshot.authority, p.domain);
    assert_eq!(snapshot.certs.len(), 3);
    assert!(v.trust(&domain("example.com")).is_none());
}

#[tokio::test]
async fn a_wrong_artifact_is_rejected_without_asking_dns() {
    let p = Pki::new("formae.io");
    let zone = Zone::default();
    zone.publish(p.records(&p.domain));
    let err = verifier(&zone)
        .verify(b"something else", &p.sign(), &p.domain)
        .await
        .unwrap_err();
    assert_eq!(err.code(), "digest-mismatch");
    assert_eq!(zone.queries(), 0);
}

#[tokio::test]
async fn a_second_signer_grows_the_cache() {
    let p = Pki::new("formae.io");
    let second_key = PrivateKey::generate(Algorithm::Ed25519).unwrap();
    let second = ca::signer(
        &p.issuer,
        &p.issuer_key,
        &second_key.public_key_der(),
        ca::Params::named("ci"),
    )
    .unwrap();
    let zone = Zone::default();
    let mut certs = p.certs();
    certs.push(second.clone());
    zone.publish(dns::desired_records(&p.domain, &certs, 300, 3953).unwrap());
    let v = verifier(&zone);

    v.verify(ARTIFACT, &p.sign(), &p.domain).await.unwrap();
    let other = Signer::new(second_key).sign(ARTIFACT).unwrap();
    v.verify(ARTIFACT, &other, &p.domain).await.unwrap();
    assert_eq!(v.trust(&p.domain).unwrap().certs.len(), 4);
    // both now verify from the cache
    let before = zone.queries();
    v.verify(ARTIFACT, &p.sign(), &p.domain).await.unwrap();
    v.verify(ARTIFACT, &other, &p.domain).await.unwrap();
    assert_eq!(zone.queries(), before);
}

#[tokio::test]
async fn unpublished_certificates_do_not_verify() {
    let p = Pki::new("formae.io");
    for (role, cert) in [
        ("signer", &p.signer),
        ("issuer", &p.issuer),
        ("root", &p.root),
    ] {
        let zone = Zone::default();
        zone.publish(p.records(&p.domain));
        zone.remove(&p.cert_name(&p.domain, &cert.key_id()));
        let err = verifier(&zone)
            .verify(ARTIFACT, &p.sign(), &p.domain)
            .await
            .unwrap_err();
        assert!(
            matches!(err, Error::CertificateNotFound { role: r, .. } if r == role),
            "{role}: {err}"
        );
    }

    // a root that is published but taken off the root list
    let zone = Zone::default();
    let other = Pki::new("formae.io");
    zone.publish(p.records(&p.domain));
    zone.publish(vec![
        dns::desired_records(&p.domain, std::slice::from_ref(&other.root), 300, 3953)
            .unwrap()
            .remove(0),
    ]);
    let err = verifier(&zone)
        .verify(ARTIFACT, &p.sign(), &p.domain)
        .await
        .unwrap_err();
    assert_eq!(err.code(), "root-not-listed");

    // a domain that publishes nothing
    let zone = Zone::default();
    let err = verifier(&zone)
        .verify(ARTIFACT, &p.sign(), &p.domain)
        .await
        .unwrap_err();
    assert_eq!(err.code(), "no-opki-records");
}

#[tokio::test]
async fn lookup_failures_are_not_revocations() {
    let p = Pki::new("formae.io");
    let zone = Zone::default();
    zone.publish(p.records(&p.domain));
    zone.fail(&p.cert_name(&p.domain, &p.signer.key_id()));
    let err = verifier(&zone)
        .verify(ARTIFACT, &p.sign(), &p.domain)
        .await
        .unwrap_err();
    assert_eq!(err.code(), "lookup");

    let zone = Zone::default();
    zone.publish(p.records(&p.domain));
    zone.unsigned("formae.io");
    let err = verifier(&zone)
        .verify(ARTIFACT, &p.sign(), &p.domain)
        .await
        .unwrap_err();
    assert_eq!(err.code(), "unsigned");
}

#[tokio::test]
async fn delegation() {
    let p = Pki::new("formae.io");
    let authority = domain("formae-io.hosted.platform.engineering");
    let zone = Zone::default();
    zone.publish(p.records(&authority));
    zone.publish(vec![dns::delegate_record(&p.domain, &authority, 300)]);
    let v = verifier(&zone);

    // certificates are found under the authority and still name the publisher
    let verified = v.verify(ARTIFACT, &p.sign(), &p.domain).await.unwrap();
    assert_eq!(verified.signer.domain(), &p.domain);
    assert_eq!(v.trust(&p.domain).unwrap().authority, authority);
    assert_eq!(zone.queries(), 5);

    // the same records do not verify for the authority's own name
    let err = verifier(&zone)
        .verify(ARTIFACT, &p.sign(), &authority)
        .await
        .unwrap_err();
    assert_eq!(err.code(), "publisher-mismatch");

    // a host cannot lend one publisher's signers to another: acme.com delegating to the same
    // authority finds certificates that name formae.io
    zone.publish(vec![dns::delegate_record(
        &domain("acme.com"),
        &authority,
        300,
    )]);
    let err = verifier(&zone)
        .verify(ARTIFACT, &p.sign(), &domain("acme.com"))
        .await
        .unwrap_err();
    assert_eq!(err.code(), "publisher-mismatch");

    // withdrawing the delegate record ends it
    zone.remove("_opki.formae.io");
    let err = verifier(&zone)
        .verify(ARTIFACT, &p.sign(), &p.domain)
        .await
        .unwrap_err();
    assert_eq!(err.code(), "no-opki-records");
}

#[tokio::test]
async fn delegation_is_one_hop_and_fails_closed() {
    let p = Pki::new("formae.io");
    let (a, b) = (domain("a.example"), domain("b.example"));

    // the authority delegates again
    let zone = Zone::default();
    zone.publish(vec![
        dns::delegate_record(&p.domain, &a, 300),
        dns::delegate_record(&a, &b, 300),
    ]);
    zone.publish(p.records(&b));
    let err = verifier(&zone)
        .verify(ARTIFACT, &p.sign(), &p.domain)
        .await
        .unwrap_err();
    assert_eq!(err.code(), "delegation");

    // the authority publishes nothing
    let zone = Zone::default();
    zone.publish(vec![dns::delegate_record(&p.domain, &a, 300)]);
    let err = verifier(&zone)
        .verify(ARTIFACT, &p.sign(), &p.domain)
        .await
        .unwrap_err();
    assert_eq!(err.code(), "delegation");

    // a delegate record next to the domain's own roots
    let zone = Zone::default();
    let mut own = p.records(&p.domain);
    own[0]
        .values
        .push(dns::delegate_record(&p.domain, &a, 300).values.remove(0));
    zone.publish(own);
    let err = verifier(&zone)
        .verify(ARTIFACT, &p.sign(), &p.domain)
        .await
        .unwrap_err();
    assert_eq!(err.code(), "delegation");
}

#[tokio::test]
async fn verify_any_returns_the_signatures_that_verify() {
    let p = Pki::new("formae.io");
    let stranger = Pki::new("formae.io");
    let zone = Zone::default();
    zone.publish(p.records(&p.domain));
    let v = verifier(&zone);

    let good = p.sign();
    let unknown = stranger.sign();
    let mut broken = p.sign();
    broken.sig[0] ^= 1;

    let valid = v
        .verify_any(
            ARTIFACT,
            &[unknown.clone(), good.clone(), broken.clone()],
            &p.domain,
        )
        .await
        .unwrap();
    assert_eq!(valid.len(), 1);
    assert_eq!(valid[0].signer, p.signer);

    match v.verify_any(ARTIFACT, &[unknown, broken], &p.domain).await {
        Err(Error::NoValidSignature(failures)) => {
            let codes: Vec<_> = failures.iter().map(|e| e.code()).collect();
            assert_eq!(codes, ["certificate-not-found", "bad-signature"]);
        }
        other => panic!("expected no valid signature, got {other:?}"),
    }
    assert_eq!(
        v.verify_any(ARTIFACT, &[], &p.domain)
            .await
            .unwrap_err()
            .code(),
        "no-valid-signature"
    );
}

#[tokio::test]
async fn refresh_brings_revocations_and_renewals_into_the_cache() {
    let p = Pki::new("formae.io");
    let zone = Zone::default();
    zone.publish(p.records(&p.domain));
    let v = verifier(&zone);
    let envelope = p.sign();
    v.verify(ARTIFACT, &envelope, &p.domain).await.unwrap();

    // renewed: the cache picks up the new certificate
    let renewed = ca::renew(
        &p.signer,
        &p.issuer,
        &p.issuer_key,
        p.signer.not_after() + time::Duration::days(1),
    )
    .unwrap();
    zone.publish(
        dns::desired_records(&p.domain, std::slice::from_ref(&renewed), 300, 3953).unwrap(),
    );
    let fresh = v.refresh(&p.domain).await.unwrap();
    assert_eq!(fresh.cert(&p.signer.key_id()), Some(&renewed));
    v.verify(ARTIFACT, &envelope, &p.domain).await.unwrap();

    // revoked while still cached: the cache keeps verifying until it is refreshed
    zone.remove(&p.cert_name(&p.domain, &p.signer.key_id()));
    v.verify(ARTIFACT, &envelope, &p.domain).await.unwrap();
    let fresh = v.refresh(&p.domain).await.unwrap();
    assert!(fresh.cert(&p.signer.key_id()).is_none());
    assert_eq!(fresh.certs.len(), 2);
    let err = v.verify(ARTIFACT, &envelope, &p.domain).await.unwrap_err();
    assert_eq!(err.code(), "certificate-not-found");

    // revoking the issuer takes everything beneath it out of the snapshot too
    let zone = Zone::default();
    zone.publish(p.records(&p.domain));
    let v = verifier(&zone);
    v.verify(ARTIFACT, &envelope, &p.domain).await.unwrap();
    zone.remove(&p.cert_name(&p.domain, &p.issuer.key_id()));
    let fresh = v.refresh(&p.domain).await.unwrap();
    assert_eq!(fresh.certs, vec![p.root.clone()]);

    // a failed lookup fails the refresh and leaves the cache as it was
    let zone = Zone::default();
    zone.publish(p.records(&p.domain));
    let v = verifier(&zone);
    v.verify(ARTIFACT, &envelope, &p.domain).await.unwrap();
    zone.fail(&p.cert_name(&p.domain, &p.signer.key_id()));
    assert_eq!(v.refresh(&p.domain).await.unwrap_err().code(), "lookup");
    assert_eq!(v.trust(&p.domain).unwrap().certs.len(), 3);

    // with nothing cached, refresh fetches the roots
    let zone = Zone::default();
    zone.publish(p.records(&p.domain));
    let fresh = verifier(&zone).refresh(&p.domain).await.unwrap();
    assert_eq!(fresh.certs, vec![p.root.clone()]);
    assert_eq!(fresh.roots.len(), 1);
}

#[tokio::test]
async fn an_expired_cache_entry_is_resolved_again() {
    let p = Pki::new("formae.io");
    let zone = Zone::default();
    // a TTL of zero: the snapshot is stale as soon as the clock moves
    zone.publish(dns::desired_records(&p.domain, &p.certs(), 0, 3953).unwrap());
    let v = verifier(&zone);
    v.verify(ARTIFACT, &p.sign(), &p.domain).await.unwrap();
    let first = zone.queries();
    std::thread::sleep(std::time::Duration::from_millis(20));
    v.verify(ARTIFACT, &p.sign(), &p.domain).await.unwrap();
    assert_eq!(zone.queries(), first * 2);
}

#[tokio::test]
async fn offline_verification_uses_only_seeded_snapshots() {
    let p = Pki::new("formae.io");
    let zone = Zone::default();
    zone.publish(p.records(&p.domain));
    let online = verifier(&zone);
    let envelope = p.sign();
    online.verify(ARTIFACT, &envelope, &p.domain).await.unwrap();
    let snapshot = online.trust(&p.domain).unwrap();

    // the snapshot survives a round trip through JSON, as a consumer would store it
    let stored = opki::DomainTrust::from_json(&snapshot.to_json()).unwrap();
    let offline = Verifier::builder().trust(stored).offline().build().unwrap();
    offline
        .verify(ARTIFACT, &envelope, &p.domain)
        .await
        .unwrap();

    // a signer that is not in the snapshot cannot be looked up
    let stranger = Pki::new("formae.io");
    assert_eq!(
        offline
            .verify(ARTIFACT, &stranger.sign(), &p.domain)
            .await
            .unwrap_err()
            .code(),
        "certificate-not-found"
    );
    // nor can a publisher there is no snapshot for
    assert_eq!(
        offline
            .verify(ARTIFACT, &envelope, &domain("example.com"))
            .await
            .unwrap_err()
            .code(),
        "offline"
    );
    assert_eq!(
        offline.refresh(&p.domain).await.unwrap_err().code(),
        "offline"
    );

    // an expired snapshot is an error offline, unless a maximum age is set instead
    let mut old = snapshot.clone();
    old.fetched_at -= time::Duration::days(2);
    old.expires_at = old.fetched_at + time::Duration::minutes(5);
    let strict = Verifier::builder()
        .trust(old.clone())
        .offline()
        .build()
        .unwrap();
    assert_eq!(
        strict
            .verify(ARTIFACT, &envelope, &p.domain)
            .await
            .unwrap_err()
            .code(),
        "trust-expired"
    );
    let lenient = Verifier::builder()
        .trust(old.clone())
        .offline()
        .max_trust_age(time::Duration::days(7))
        .build()
        .unwrap();
    lenient
        .verify(ARTIFACT, &envelope, &p.domain)
        .await
        .unwrap();
    let too_old = Verifier::builder()
        .trust(old)
        .offline()
        .max_trust_age(time::Duration::days(1))
        .build()
        .unwrap();
    assert_eq!(
        too_old
            .verify(ARTIFACT, &envelope, &p.domain)
            .await
            .unwrap_err()
            .code(),
        "trust-too-old"
    );
}

#[tokio::test]
async fn resolve_roots_finds_trust_anchors_without_an_envelope() {
    let p = Pki::new("formae.io");
    let zone = Zone::default();
    zone.publish(p.records(&p.domain));
    let trust = dns::resolve_roots(&zone, &p.domain, time::OffsetDateTime::now_utc())
        .await
        .unwrap();
    assert_eq!(trust.certs, vec![p.root.clone()]);
    assert_eq!(Certificate::from_pem(&trust.roots_pem()).unwrap(), p.root);
    // the snapshot lives as long as the shortest TTL it was built from
    assert_eq!(
        trust.expires_at - trust.fetched_at,
        time::Duration::seconds(300)
    );
    let _ = &p.root_key;
}
