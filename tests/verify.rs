//! Verification: one accepting case per algorithm and at least one rejecting
//! case per step of the algorithm in Design.md.
//!
//! The same cases are the cross-implementation test vectors. `cases()` builds
//! them from fresh keys and the tests check them directly; `vectors_on_disk`
//! checks the committed copy in `testdata/vectors/verify.json`, which is what a
//! port has to pass. Regenerate that file with:
//!
//!     cargo test --test verify -- --ignored regenerate_vectors

use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use opki::{
    Algorithm, Certificate, Digest, Domain, DomainTrust, Envelope, PrivateKey, SigningKey,
    VerifyPolicy, ca, sign_digest, verify_digest,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use time::{Duration, OffsetDateTime, macros::datetime};

const VECTORS: &str = "testdata/vectors/verify.json";

/// Certificates start here; signatures are made a day later; the verifier's clock is a day after that.
const ISSUED: OffsetDateTime = datetime!(2026-06-01 00:00:00 UTC);
const SIGNED: OffsetDateTime = datetime!(2026-06-02 00:00:00 UTC);
const NOW: OffsetDateTime = datetime!(2026-06-03 00:00:00 UTC);

const ARTIFACT: &[u8] = b"an artifact worth signing\n";

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Case {
    name: String,
    /// Which step of the verification algorithm the case exercises (0: parsing the envelope).
    step: u8,
    publisher: String,
    artifact_b64: String,
    /// The envelope as it would be read from a `.opki.json` file.
    envelope: serde_json::Value,
    trust: DomainTrust,
    #[serde(with = "time::serde::rfc3339")]
    now: OffsetDateTime,
    max_clock_skew_seconds: i64,
    max_trust_age_seconds: Option<i64>,
    /// `"ok"`, or the code of the error verification must fail with.
    expect: String,
}

impl Case {
    fn run(&self) -> String {
        let outcome = (|| {
            let publisher: Domain = self.publisher.parse()?;
            let envelope = Envelope::from_json(&self.envelope.to_string())?;
            let artifact = BASE64.decode(&self.artifact_b64).unwrap();
            let policy = VerifyPolicy {
                now: self.now,
                max_clock_skew: Duration::seconds(self.max_clock_skew_seconds),
                max_trust_age: self.max_trust_age_seconds.map(Duration::seconds),
            };
            let verified = verify_digest(
                Digest::of(&artifact),
                &envelope,
                &publisher,
                &self.trust,
                &policy,
            )?;
            assert_eq!(verified.publisher, publisher);
            assert_eq!(verified.signer.key_id(), envelope.key_id);
            assert_eq!(verified.signed_at, envelope.signed_at);
            Ok::<_, opki::Error>(())
        })();
        match outcome {
            Ok(()) => "ok".to_string(),
            Err(e) => e.code().to_string(),
        }
    }
}

fn key(alg: Algorithm) -> PrivateKey {
    match alg {
        Algorithm::RsaSha256 => PrivateKey::generate_rsa(2048).unwrap(),
        a => PrivateKey::generate(a).unwrap(),
    }
}

/// A full hierarchy for one domain with a signature over `ARTIFACT`.
struct World {
    domain: Domain,
    root_key: PrivateKey,
    issuer_key: PrivateKey,
    signer_key: PrivateKey,
    root: Certificate,
    issuer: Certificate,
    signer: Certificate,
}

impl World {
    fn new(domain: &str, algs: [Algorithm; 3]) -> World {
        let domain: Domain = domain.parse().unwrap();
        let (root_key, issuer_key, signer_key) = (key(algs[0]), key(algs[1]), key(algs[2]));
        let at = |name: &str| ca::Params::named(name).not_before(ISSUED);
        let root = ca::root(&domain, &root_key, at("root")).unwrap();
        let issuer =
            ca::issuer(&root, &root_key, &issuer_key.public_key_der(), at("issuer")).unwrap();
        let signer = ca::signer(
            &issuer,
            &issuer_key,
            &signer_key.public_key_der(),
            at("release"),
        )
        .unwrap();
        World {
            domain,
            root_key,
            issuer_key,
            signer_key,
            root,
            issuer,
            signer,
        }
    }

    fn trust(&self) -> DomainTrust {
        DomainTrust {
            domain: self.domain.clone(),
            authority: self.domain.clone(),
            roots: BTreeSet::from([self.root.key_id()]),
            certs: vec![self.root.clone(), self.issuer.clone(), self.signer.clone()],
            fetched_at: NOW - Duration::hours(1),
            expires_at: NOW + Duration::hours(1),
        }
    }

    fn sign_at(&self, at: OffsetDateTime) -> Envelope {
        sign_digest(Digest::of(ARTIFACT), &self.signer_key, at).unwrap()
    }

    /// The accepting case; the others are this with one thing changed.
    fn case(&self, name: &str, step: u8, expect: &str) -> Case {
        Case {
            name: name.to_string(),
            step,
            publisher: self.domain.to_string(),
            artifact_b64: BASE64.encode(ARTIFACT),
            envelope: serde_json::to_value(self.sign_at(SIGNED)).unwrap(),
            trust: self.trust(),
            now: NOW,
            max_clock_skew_seconds: 300,
            max_trust_age_seconds: None,
            expect: expect.to_string(),
        }
    }
}

fn without(trust: &mut DomainTrust, cert: &Certificate) {
    trust.certs.retain(|c| c.key_id() != cert.key_id());
}

fn replace(trust: &mut DomainTrust, cert: Certificate) {
    without(trust, &cert);
    trust.certs.push(cert);
}

fn envelope(e: Envelope) -> serde_json::Value {
    serde_json::to_value(e).unwrap()
}

fn cases() -> Vec<Case> {
    use Algorithm::*;
    let mut out = vec![];
    let w = World::new("formae.io", [Ed25519; 3]);
    let other = World::new("formae.io", [Ed25519; 3]);

    // accepted
    out.push(w.case("accept ed25519", 8, "ok"));
    out.push(World::new("formae.io", [EcdsaP256; 3]).case("accept ecdsa-p256", 8, "ok"));
    out.push(World::new("formae.io", [RsaSha256; 3]).case("accept rsa-sha256", 8, "ok"));
    out.push(
        World::new("formae.io", [RsaSha256, EcdsaP256, Ed25519]).case(
            "accept a chain of mixed algorithms",
            8,
            "ok",
        ),
    );
    {
        // delegation changes where certificates are found, not what they must say
        let mut c = w.case("accept certificates found under another authority", 3, "ok");
        c.trust.authority = "formae-io.hosted.platform.engineering".parse().unwrap();
        out.push(c);
    }
    {
        let mut c = w.case("accept unknown envelope fields", 0, "ok");
        c.envelope["publisher"] = "evil.example".into();
        out.push(c);
    }
    {
        // the signer certificate has since expired, but the signature was made while it was valid
        let mut c = w.case("accept a signature made before the signer expired", 6, "ok");
        c.now = w.signer.not_after() + Duration::days(30);
        c.trust.fetched_at = c.now - Duration::hours(1);
        c.trust.expires_at = c.now + Duration::hours(1);
        out.push(c);
    }
    {
        // a renewed certificate keeps notBefore, so earlier signatures still fall inside it
        let renewed = ca::renew(
            &w.signer,
            &w.issuer,
            &w.issuer_key,
            w.signer.not_after() + Duration::days(365),
        )
        .unwrap();
        let mut c = w.case(
            "accept an earlier signature after the signer was renewed",
            6,
            "ok",
        );
        replace(&mut c.trust, renewed.clone());
        out.push(c);
        let mut c = w.case("accept a signature made in the renewed period", 6, "ok");
        let at = w.signer.not_after() + Duration::days(10);
        c.envelope = envelope(w.sign_at(at));
        c.now = at + Duration::days(1);
        c.trust.fetched_at = c.now;
        c.trust.expires_at = c.now + Duration::hours(1);
        replace(&mut c.trust, renewed);
        out.push(c);
    }
    {
        let mut c = w.case(
            "accept a signature dated within the allowed clock skew",
            6,
            "ok",
        );
        c.envelope = envelope(w.sign_at(NOW + Duration::seconds(299)));
        out.push(c);
    }
    {
        let mut c = w.case(
            "accept an expired snapshot when a maximum age is set instead",
            7,
            "ok",
        );
        c.trust.expires_at = NOW - Duration::minutes(30);
        c.max_trust_age_seconds = Some(86_400);
        out.push(c);
    }

    // step 0: the envelope itself
    for (name, field, value) in [
        (
            "reject an unknown envelope version",
            "v",
            serde_json::json!(2),
        ),
        (
            "reject an unknown algorithm name",
            "alg",
            serde_json::json!("ml-dsa-65"),
        ),
        (
            "reject a timestamp with an offset",
            "signed_at",
            serde_json::json!("2026-06-02T00:00:00+00:00"),
        ),
        (
            "reject an uppercase key id",
            "key_id",
            serde_json::json!(w.signer.key_id().to_string().to_uppercase()),
        ),
        (
            "reject a digest that is not sha512",
            "digest",
            serde_json::json!("sha256:00"),
        ),
        (
            "reject a signature that is not base64",
            "sig",
            serde_json::json!("***"),
        ),
    ] {
        let expect = match field {
            "v" => "unsupported-version",
            "alg" => "unknown-algorithm",
            "key_id" => "invalid-key-id",
            "digest" => "invalid-digest",
            _ => "envelope",
        };
        let mut c = w.case(name, 0, expect);
        c.envelope[field] = value;
        out.push(c);
    }

    // step 1
    {
        let mut c = w.case(
            "reject a signature over a different artifact",
            1,
            "digest-mismatch",
        );
        c.artifact_b64 = BASE64.encode(b"another artifact\n");
        out.push(c);
    }
    {
        let mut c = w.case(
            "reject a snapshot for a different domain than the publisher",
            1,
            "trust-domain-mismatch",
        );
        c.publisher = "evil.example".into();
        out.push(c);
    }

    // step 2
    {
        let mut c = w.case(
            "reject when the signer certificate is not published",
            2,
            "certificate-not-found",
        );
        without(&mut c.trust, &w.signer);
        out.push(c);
    }
    {
        let mut c = w.case(
            "reject when the issuer certificate is not published",
            2,
            "certificate-not-found",
        );
        without(&mut c.trust, &w.issuer);
        out.push(c);
    }
    {
        let mut c = w.case(
            "reject when the root certificate is not published",
            2,
            "certificate-not-found",
        );
        without(&mut c.trust, &w.root);
        out.push(c);
    }
    {
        let mut c = w.case(
            "reject a root that is published but not in the root list",
            2,
            "root-not-listed",
        );
        c.trust.roots = BTreeSet::from([other.root.key_id()]);
        out.push(c);
    }
    {
        let mut c = w.case(
            "reject an envelope signed by an issuer key",
            2,
            "wrong-role",
        );
        c.envelope = envelope(sign_digest(Digest::of(ARTIFACT), &w.issuer_key, SIGNED).unwrap());
        out.push(c);
    }
    {
        let root_signed = sign_digest(Digest::of(ARTIFACT), &w.root_key, SIGNED).unwrap();
        let mut c = w.case("reject an envelope signed by a root key", 2, "wrong-role");
        c.envelope = envelope(root_signed);
        out.push(c);
    }

    // step 3
    {
        // a complete, valid hierarchy for formae.io offered as trust for evil.example
        let mut c = w.case(
            "reject certificates that name a different domain than the publisher",
            3,
            "publisher-mismatch",
        );
        c.publisher = "evil.example".into();
        c.trust.domain = "evil.example".parse().unwrap();
        c.trust.authority = c.trust.domain.clone();
        out.push(c);
    }

    // step 4
    {
        // same issuer key certified by an unrelated root: the key ids no longer link to the listed root
        let stray = ca::issuer(
            &other.root,
            &other.root_key,
            &w.issuer_key.public_key_der(),
            ca::Params::named("issuer").not_before(ISSUED),
        )
        .unwrap();
        let mut c = w.case(
            "reject an issuer certified by a root that is not published",
            2,
            "certificate-not-found",
        );
        replace(&mut c.trust, stray);
        out.push(c);
    }
    {
        let mut der = w.signer.to_der().to_vec();
        *der.last_mut().unwrap() ^= 0x01;
        let mut c = w.case(
            "reject a signer certificate whose signature was altered",
            4,
            "chain",
        );
        replace(&mut c.trust, Certificate::from_der(&der).unwrap());
        out.push(c);
    }
    {
        let mut der = w.issuer.to_der().to_vec();
        *der.last_mut().unwrap() ^= 0x01;
        let mut c = w.case(
            "reject an issuer certificate whose signature was altered",
            4,
            "chain",
        );
        replace(&mut c.trust, Certificate::from_der(&der).unwrap());
        out.push(c);
    }
    {
        let mut der = w.root.to_der().to_vec();
        *der.last_mut().unwrap() ^= 0x01;
        let mut c = w.case(
            "reject a root certificate whose self-signature was altered",
            4,
            "chain",
        );
        replace(&mut c.trust, Certificate::from_der(&der).unwrap());
        out.push(c);
    }

    // step 5
    {
        let mut c = w.case(
            "reject an envelope naming a different algorithm than the signer's key",
            5,
            "algorithm-mismatch",
        );
        c.envelope["alg"] = "ecdsa-p256".into();
        out.push(c);
    }

    // step 6
    {
        let mut c = w.case(
            "reject a signature dated beyond the allowed clock skew",
            6,
            "signed-in-future",
        );
        c.envelope = envelope(w.sign_at(NOW + Duration::seconds(301)));
        out.push(c);
    }
    {
        let mut c = w.case(
            "reject a signature dated before the signer was valid",
            6,
            "not-valid-at-signing",
        );
        c.envelope = envelope(w.sign_at(ISSUED - Duration::seconds(1)));
        out.push(c);
    }
    {
        let mut c = w.case(
            "reject a signature dated after the signer expired",
            6,
            "not-valid-at-signing",
        );
        let at = w.signer.not_after() + Duration::seconds(1);
        c.envelope = envelope(w.sign_at(at));
        c.now = at + Duration::days(1);
        c.trust.fetched_at = c.now;
        c.trust.expires_at = c.now + Duration::hours(1);
        out.push(c);
    }
    {
        // a signer that outlives its issuer: valid itself, but the issuer was not at the time of signing
        let short = ca::Params::named("issuer")
            .not_before(ISSUED)
            .validity(Duration::days(10));
        let issuer =
            ca::issuer(&w.root, &w.root_key, &w.issuer_key.public_key_der(), short).unwrap();
        let mut c = w.case(
            "reject a signature dated after the issuer expired",
            6,
            "not-valid-at-signing",
        );
        let at = ISSUED + Duration::days(11);
        c.envelope = envelope(w.sign_at(at));
        c.now = at + Duration::days(1);
        c.trust.fetched_at = c.now;
        c.trust.expires_at = c.now + Duration::hours(1);
        replace(&mut c.trust, issuer);
        out.push(c);
    }

    // step 7
    {
        let mut c = w.case("reject an expired snapshot", 7, "trust-expired");
        c.trust.expires_at = NOW - Duration::seconds(1);
        out.push(c);
    }
    {
        let mut c = w.case(
            "reject a snapshot older than the maximum age",
            7,
            "trust-too-old",
        );
        c.trust.fetched_at = NOW - Duration::days(2);
        c.trust.expires_at = NOW + Duration::days(30);
        c.max_trust_age_seconds = Some(86_400);
        out.push(c);
    }

    // step 8
    {
        let mut c = w.case("reject an altered signature", 8, "bad-signature");
        let mut e = w.sign_at(SIGNED);
        e.sig[10] ^= 0x01;
        c.envelope = envelope(e);
        out.push(c);
    }
    {
        // the time is covered by the signature, so it cannot be moved
        let mut c = w.case(
            "reject an envelope whose time was changed after signing",
            8,
            "bad-signature",
        );
        c.envelope["signed_at"] = "2026-06-02T00:00:01Z".into();
        out.push(c);
    }
    {
        // a valid signature by another publisher's signer, relabelled with this signer's key id
        let mut c = w.case(
            "reject a signature made by a different key",
            8,
            "bad-signature",
        );
        let mut e = other.sign_at(SIGNED);
        e.key_id = w.signer.key_id();
        c.envelope = envelope(e);
        out.push(c);
    }
    {
        let ecdsa = World::new("formae.io", [EcdsaP256; 3]);
        let mut c = ecdsa.case(
            "reject an ECDSA signature in DER instead of fixed-width form",
            8,
            "bad-signature",
        );
        let e = ecdsa.sign_at(SIGNED);
        // minimal DER re-encoding of r || s
        let int = |b: &[u8]| {
            let b: Vec<u8> = b.iter().copied().skip_while(|&x| x == 0).collect();
            let mut v = vec![0x02, b.len() as u8 + (b[0] >> 7)];
            if b[0] & 0x80 != 0 {
                v.push(0);
            }
            v.extend(b);
            v
        };
        let (r, s) = (int(&e.sig[..32]), int(&e.sig[32..]));
        let mut der = vec![0x30, (r.len() + s.len()) as u8];
        der.extend(r);
        der.extend(s);
        c.envelope["sig"] = BASE64.encode(der).into();
        out.push(c);
    }

    out
}

#[test]
fn every_case_has_the_expected_outcome() {
    let cases = cases();
    for case in &cases {
        assert_eq!(case.run(), case.expect, "{}", case.name);
    }
    // every step of the algorithm is exercised by at least one rejection
    for step in 0..=8 {
        assert!(
            cases.iter().any(|c| c.step == step && c.expect != "ok"),
            "no rejecting case for step {step}"
        );
    }
    let names: BTreeSet<_> = cases.iter().map(|c| &c.name).collect();
    assert_eq!(names.len(), cases.len(), "case names must be unique");
}

#[test]
fn vectors_on_disk() {
    let text = std::fs::read_to_string(VECTORS)
        .expect("run the regenerate_vectors test to create the vectors");
    let on_disk: Vec<Case> = serde_json::from_str(&text).unwrap();
    for case in &on_disk {
        assert_eq!(case.run(), case.expect, "{}", case.name);
    }
    // the committed file covers the same cases the code builds
    let built: BTreeSet<_> = cases().into_iter().map(|c| (c.name, c.expect)).collect();
    let stored: BTreeSet<_> = on_disk.into_iter().map(|c| (c.name, c.expect)).collect();
    assert_eq!(
        stored, built,
        "testdata/vectors/verify.json is out of date; regenerate it"
    );
}

#[test]
#[ignore = "rewrites testdata/vectors/verify.json"]
fn regenerate_vectors() {
    let cases = cases();
    for case in &cases {
        assert_eq!(case.run(), case.expect, "{}", case.name);
    }
    std::fs::create_dir_all("testdata/vectors").unwrap();
    let mut json = serde_json::to_string_pretty(&cases).unwrap();
    json.push('\n');
    std::fs::write(VECTORS, json).unwrap();
}

#[test]
fn snapshot_json_round_trip_and_merge() {
    let w = World::new("formae.io", [Algorithm::Ed25519; 3]);
    let trust = w.trust();
    let again = DomainTrust::from_json(&trust.to_json()).unwrap();
    assert_eq!(again, trust);

    // roots_pem holds exactly the listed roots
    let pem = trust.roots_pem();
    assert_eq!(pem.matches("BEGIN CERTIFICATE").count(), 1);
    assert_eq!(Certificate::from_pem(&pem).unwrap(), w.root);

    // a cache that knows only the roots grows as chains are resolved
    let mut cache = trust.clone();
    cache.certs.clear();
    cache.fetched_at = NOW - Duration::hours(3);
    cache.expires_at = NOW + Duration::hours(3);
    cache.merge(trust.clone()).unwrap();
    assert_eq!(cache.certs.len(), 3);
    // never fresher than its oldest part
    assert_eq!(cache.fetched_at, NOW - Duration::hours(3));
    assert_eq!(cache.expires_at, NOW + Duration::hours(1));

    // a renewal replaces the certificate for the same key
    let renewed = ca::renew(
        &w.signer,
        &w.issuer,
        &w.issuer_key,
        w.signer.not_after() + Duration::days(1),
    )
    .unwrap();
    let mut newer = trust.clone();
    newer.certs = vec![renewed.clone()];
    cache.merge(newer).unwrap();
    assert_eq!(cache.certs.len(), 3);
    assert_eq!(cache.cert(&w.signer.key_id()), Some(&renewed));

    // other domains and other authorities do not mix
    let mut foreign = trust.clone();
    foreign.domain = "example.com".parse().unwrap();
    assert!(cache.merge(foreign).is_err());
    let mut elsewhere = trust.clone();
    elsewhere.authority = "hosted.example.com".parse().unwrap();
    assert!(cache.merge(elsewhere).is_err());
}

#[test]
fn signer_signs_what_verify_accepts() {
    for alg in [
        Algorithm::Ed25519,
        Algorithm::EcdsaP256,
        Algorithm::RsaSha256,
    ] {
        let w = World::new("formae.io", [alg; 3]);
        let signer = opki::Signer::from_key_pem(&w.signer_key.to_pkcs8_pem()).unwrap();
        assert_eq!(signer.key_id(), w.signer.key_id());

        // certificates in this world start in mid-2026 and the signer signs "now", so judge at now
        let now = OffsetDateTime::now_utc();
        let mut trust = w.trust();
        trust.fetched_at = now;
        trust.expires_at = now + Duration::hours(1);

        let from_bytes = signer.sign(ARTIFACT).unwrap();
        let from_reader = signer.sign_reader(ARTIFACT).unwrap();
        let from_digest = signer.sign_digest(Digest::of(ARTIFACT)).unwrap();
        for e in [from_bytes, from_reader, from_digest] {
            assert_eq!(e.alg, alg);
            let outcome = verify_digest(
                Digest::of(ARTIFACT),
                &e,
                &w.domain,
                &trust,
                &VerifyPolicy::at(now),
            );
            if w.signer.is_valid_at(now) {
                outcome.unwrap();
            } else {
                assert_eq!(outcome.unwrap_err().code(), "not-valid-at-signing");
            }
        }
    }
}
