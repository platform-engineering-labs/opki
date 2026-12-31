//! A signer's chain checked for a signature that is kept in another format
//! than opki's envelope: `verify_chain`, and `Certificate::verify_signature`
//! for the signature itself.

use opki::{
    Algorithm, Certificate, Domain, DomainTrust, PrivateKey, SigningKey, VerifyPolicy, ca,
    verify_chain,
};
use time::{Duration, OffsetDateTime, macros::datetime};

/// Certificates start here; signatures are made a day later; the verifier's clock is a day after that.
const ISSUED: OffsetDateTime = datetime!(2026-06-01 00:00:00 UTC);
const SIGNED: OffsetDateTime = datetime!(2026-06-02 00:00:00 UTC);
const NOW: OffsetDateTime = datetime!(2026-06-03 00:00:00 UTC);

struct Pki {
    domain: Domain,
    signer_key: PrivateKey,
    certs: Vec<Certificate>,
}

impl Pki {
    /// A root, an issuer and a signer for `name`, the signer's key of `algorithm`.
    fn new(name: &str, algorithm: Algorithm) -> Pki {
        let domain: Domain = name.parse().unwrap();
        let key = |algorithm| PrivateKey::generate(algorithm).unwrap();
        let (root_key, issuer_key) = (key(Algorithm::Ed25519), key(Algorithm::Ed25519));
        let signer_key = key(algorithm);
        let p = |name: &str| ca::Params::named(name).not_before(ISSUED);
        let root = ca::root(&domain, &root_key, p("root")).unwrap();
        let issuer =
            ca::issuer(&root, &root_key, &issuer_key.public_key_der(), p("issuer")).unwrap();
        let signer = ca::signer(
            &issuer,
            &issuer_key,
            &signer_key.public_key_der(),
            p("images"),
        )
        .unwrap();
        Pki {
            domain,
            signer_key,
            certs: vec![root, issuer, signer],
        }
    }

    fn trust(&self) -> DomainTrust {
        DomainTrust {
            domain: self.domain.clone(),
            authority: self.domain.clone(),
            roots: [self.certs[0].key_id()].into(),
            certs: self.certs.clone(),
            fetched_at: NOW,
            expires_at: NOW + Duration::minutes(5),
        }
    }
}

fn code<T>(result: opki::Result<T>) -> &'static str {
    match result {
        Ok(_) => "ok",
        Err(error) => error.code(),
    }
}

#[test]
fn a_chain_is_verified_for_a_key_and_a_time() {
    let pki = Pki::new("acme.com", Algorithm::EcdsaP256);
    let key_id = pki.signer_key.key_id();
    let policy = VerifyPolicy::at(NOW);
    let verified = verify_chain(&key_id, SIGNED, &pki.domain, &pki.trust(), &policy).unwrap();
    assert_eq!(verified.publisher, pki.domain);
    assert_eq!(verified.signer, pki.certs[2]);
    assert_eq!(verified.issuer, pki.certs[1]);
    assert_eq!(verified.root, pki.certs[0]);
    assert_eq!(verified.signed_at, SIGNED);

    // each step that is not the envelope's own refuses as it does for an envelope
    let chain = |change: &dyn Fn(&mut DomainTrust), at, publisher: &str| {
        let mut trust = pki.trust();
        change(&mut trust);
        code(verify_chain(
            &key_id,
            at,
            &publisher.parse().unwrap(),
            &trust,
            &policy,
        ))
    };
    assert_eq!(chain(&|_| {}, SIGNED, "acme.com"), "ok");
    assert_eq!(
        chain(&|_| {}, SIGNED, "other.example"),
        "trust-domain-mismatch"
    );
    assert_eq!(
        chain(&|t| t.certs.truncate(2), SIGNED, "acme.com"),
        "certificate-not-found"
    );
    assert_eq!(
        chain(&|t| t.roots.clear(), SIGNED, "acme.com"),
        "root-not-listed"
    );
    assert_eq!(
        chain(&|_| {}, ISSUED - Duration::days(1), "acme.com"),
        "not-valid-at-signing"
    );
    assert_eq!(
        chain(&|_| {}, NOW + Duration::hours(1), "acme.com"),
        "signed-in-future"
    );
    assert_eq!(
        chain(
            &|t| t.expires_at = NOW - Duration::seconds(1),
            SIGNED,
            "acme.com"
        ),
        "trust-expired"
    );
    // a key that is an issuer's is not a signer's
    let issuer = pki.certs[1].key_id();
    let as_signer = verify_chain(&issuer, SIGNED, &pki.domain, &pki.trust(), &policy);
    assert_eq!(code(as_signer), "wrong-role");
    // and a chain of another domain, in a snapshot that says it is this one's
    let other = Pki::new("other.example", Algorithm::EcdsaP256);
    let mut mixed = other.trust();
    mixed.domain = pki.domain.clone();
    let key_id = other.signer_key.key_id();
    let theirs = verify_chain(&key_id, SIGNED, &pki.domain, &mixed, &policy);
    assert_eq!(code(theirs), "publisher-mismatch");
}

#[test]
fn a_signature_over_bytes_is_verified_under_a_certificate() {
    for algorithm in [Algorithm::Ed25519, Algorithm::EcdsaP256] {
        let pki = Pki::new("acme.com", algorithm);
        let signer = &pki.certs[2];
        let signature = pki.signer_key.sign(b"some bytes").unwrap();
        signer.verify_signature(b"some bytes", &signature).unwrap();
        assert_eq!(
            code(signer.verify_signature(b"other bytes", &signature)),
            "bad-signature"
        );
        let mut changed = signature.clone();
        changed[10] ^= 1;
        assert_eq!(
            code(signer.verify_signature(b"some bytes", &changed)),
            "bad-signature"
        );
        assert_eq!(
            code(signer.verify_signature(b"some bytes", &signature[..63])),
            "bad-signature"
        );
        // under another certificate's key it is no signature
        assert_eq!(
            code(pki.certs[1].verify_signature(b"some bytes", &signature)),
            "bad-signature"
        );
    }
}
