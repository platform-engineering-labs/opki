//! Tests against real DNS. Ignored by default because they need the network:
//!
//!     cargo test --test live -- --ignored
//!
//! They use `test.opki.platform.engineering`, a DNSSEC-signed zone kept for this.

#![cfg(feature = "dns")]

use opki::{
    Domain,
    dns::{Lookup, Resolver, TxtAnswer, Upstream},
};

const ZONE: &str = "test.opki.platform.engineering";

fn domain(s: &str) -> Domain {
    s.parse().unwrap()
}

#[tokio::test]
#[ignore = "needs the network"]
async fn validates_presence_absence_and_unsigned_zones() {
    let resolver = Resolver::new().unwrap();
    println!("upstream in use: {:?}", resolver.upstream().await);

    // a name that exists in a signed zone
    match resolver.txt("cloudflare.com").await.unwrap() {
        TxtAnswer::Records { values, ttl } => assert!(!values.is_empty() && ttl > 0),
        other => panic!("expected records, got {other:?}"),
    }
    // a large answer may have made the resolver give up on the system's resolvers
    println!(
        "upstream after a large answer: {:?}",
        resolver.upstream().await
    );

    // a name proven not to exist in a signed zone
    let missing = format!("does-not-exist._opki.{ZONE}");
    assert!(matches!(resolver.txt(&missing).await.unwrap(), TxtAnswer::Absent { ttl } if ttl > 0));
    // a zone that is not signed is an error, whether or not the name exists
    assert_eq!(
        resolver.txt("google.com").await.unwrap_err().code(),
        "unsigned"
    );
    assert_eq!(
        resolver.txt("_opki.google.com").await.unwrap_err().code(),
        "unsigned"
    );
}

#[tokio::test]
#[ignore = "needs the network"]
async fn a_domain_without_records_has_no_trust() {
    let resolver = Resolver::new().unwrap();
    let nothing = domain(&format!("nothing-here.{ZONE}"));
    assert_eq!(
        resolver.resolve_roots(&nothing).await.unwrap_err().code(),
        "no-opki-records"
    );
    assert_eq!(
        resolver
            .resolve_roots(&domain("google.com"))
            .await
            .unwrap_err()
            .code(),
        "unsigned"
    );
}

#[tokio::test]
#[ignore = "needs the network"]
async fn explicit_upstreams_and_no_fallback() {
    let explicit = Resolver::builder()
        .upstreams(["8.8.8.8".parse().unwrap()])
        .build()
        .unwrap();
    assert_eq!(explicit.upstream().await, Upstream::Explicit);
    assert!(matches!(
        explicit.txt("cloudflare.com").await.unwrap(),
        TxtAnswer::Records { .. }
    ));

    // an upstream that answers nothing is a lookup failure, not an absence
    let dead = Resolver::builder()
        .upstreams(["192.0.2.1".parse().unwrap()])
        .build()
        .unwrap();
    assert_eq!(
        dead.txt("cloudflare.com").await.unwrap_err().code(),
        "lookup"
    );

    // With the fallback off, the outcome depends on the local resolver. One that passed the
    // probe can still fail individual lookups (GitHub's runners do: their stub resolver has
    // timed out on a large answer and returned a denial without its proof). With the fallback
    // on those are retried elsewhere; here there is nowhere else to go, so a failure is
    // reported, not asserted on. What must never happen is a wrong answer.
    let strict = Resolver::builder().no_fallback().build().unwrap();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    // a name no resolver has been asked about, so no cache is involved
    let missing = format!("nx-{nanos:x}._opki.{ZONE}");
    match strict.upstream().await {
        Upstream::System => {
            match strict.txt(&missing).await {
                Ok(answer) => assert!(matches!(answer, TxtAnswer::Absent { .. }), "{answer:?}"),
                Err(e) => {
                    println!("absent name through the system resolver: {e}");
                    assert!(matches!(e.code(), "lookup" | "bogus"), "{e}");
                }
            }
            match strict.txt("cloudflare.com").await {
                Ok(answer) => assert!(matches!(answer, TxtAnswer::Records { .. }), "{answer:?}"),
                Err(e) => {
                    println!("large answer through the system resolver: {e}");
                    assert!(matches!(e.code(), "lookup" | "bogus"), "{e}");
                }
            }
        }
        _ => assert_eq!(
            strict.txt(&missing).await.unwrap_err().code(),
            "resolver-no-dnssec"
        ),
    }
}

/// Publish a real hierarchy to Route 53, verify through real DNSSEC, revoke, and
/// see the revocation. Needs AWS credentials that can write the test zone:
///
///     AWS_PROFILE=dev cargo test --test live -- --ignored route53
#[cfg(feature = "route53")]
mod route53 {
    use super::*;
    use opki::{
        Algorithm, PrivateKey, Signer, SigningKey, Verifier, ca,
        dns::{self, Route53, TxtBackend},
    };

    /// A name nobody has asked a resolver about before, so nothing is cached anywhere.
    fn fresh(label: &str) -> Domain {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        domain(&format!("{label}-{:x}.{ZONE}", nanos & 0xffff_ffff_ffff))
    }

    fn verifier() -> Verifier {
        // a new resolver each time: this test is about what DNS says now
        Verifier::builder()
            .resolver(Resolver::new().unwrap())
            .build()
            .unwrap()
    }

    #[tokio::test]
    #[ignore = "needs the network and AWS credentials for the test zone"]
    async fn publish_verify_revoke() {
        let backend = Route53::from_env(None).await;
        let publisher = fresh("pub");
        let authority = fresh("host");
        let artifact = b"released bytes\n";

        // an RSA root, a P-256 issuer and an Ed25519 signer: the largest records and every algorithm
        let root_key = PrivateKey::generate(Algorithm::RsaSha256).unwrap();
        let issuer_key = PrivateKey::generate(Algorithm::EcdsaP256).unwrap();
        let signer_key = PrivateKey::generate(Algorithm::Ed25519).unwrap();
        let root = ca::root(&publisher, &root_key, ca::Params::named("root")).unwrap();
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
        let envelope = Signer::new(signer_key).sign(artifact).unwrap();

        // hosted: certificates under the authority, one delegate record at the publisher
        let certs = [root.clone(), issuer.clone(), signer.clone()];
        let desired = dns::desired_records(&authority, &certs, 5, backend.max_value_len()).unwrap();
        let changes = dns::plan(&backend, &authority, &desired).await.unwrap();
        assert_eq!(changes.len(), 4);
        backend.apply(&changes).await.unwrap();
        backend
            .apply(&[dns::Change::Upsert(dns::delegate_record(
                &publisher, &authority, 5,
            ))])
            .await
            .unwrap();

        // what is in the zone is exactly what was asked for
        assert!(
            dns::plan(&backend, &authority, &desired)
                .await
                .unwrap()
                .is_empty()
        );

        // verified through real DNS, validated locally, following the delegation
        let verified = verifier()
            .verify(artifact, &envelope, &publisher)
            .await
            .unwrap();
        assert_eq!(verified.signer, signer);
        assert_eq!(verified.root, root);
        // and not for the authority's own name
        assert_eq!(
            verifier()
                .verify(artifact, &envelope, &authority)
                .await
                .unwrap_err()
                .code(),
            "publisher-mismatch"
        );

        // revoke the signer: plan deletes exactly its record
        let desired =
            dns::desired_records(&authority, &certs[..2], 5, backend.max_value_len()).unwrap();
        let changes = dns::plan(&backend, &authority, &desired).await.unwrap();
        assert_eq!(
            changes,
            [dns::Change::Delete {
                name: dns::cert_name(&authority, &signer.key_id())
            }]
        );
        backend.apply(&changes).await.unwrap();

        // once the old answer's five-second TTL has run out, the signature no longer verifies
        let mut outcome = String::new();
        for _ in 0..12 {
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            outcome = match verifier().verify(artifact, &envelope, &publisher).await {
                Ok(_) => "ok".into(),
                Err(e) => e.code().into(),
            };
            if outcome != "ok" {
                break;
            }
        }
        assert_eq!(outcome, "certificate-not-found");

        // clean up: nothing of this test stays in the zone
        let left = dns::plan(&backend, &authority, &[]).await.unwrap();
        backend.apply(&left).await.unwrap();
        backend
            .apply(&[dns::Change::Delete {
                name: dns::opki_name(&publisher),
            }])
            .await
            .unwrap();
        assert!(
            backend
                .list(&dns::opki_name(&authority))
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            backend
                .list(&dns::opki_name(&publisher))
                .await
                .unwrap()
                .is_empty()
        );
    }
}
