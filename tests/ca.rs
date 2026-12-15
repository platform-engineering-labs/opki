//! Certificate authoring and the certificate profile.

use opki::{
    Algorithm, Certificate, Domain, Error, KeyId, LeafProfile, PrivateKey, Role, SigningKey, ca,
};
use time::{Duration, OffsetDateTime};

const ALL: [Algorithm; 3] = [
    Algorithm::Ed25519,
    Algorithm::EcdsaP256,
    Algorithm::RsaSha256,
];

fn key(alg: Algorithm) -> PrivateKey {
    match alg {
        Algorithm::RsaSha256 => PrivateKey::generate_rsa(2048).unwrap(),
        a => PrivateKey::generate(a).unwrap(),
    }
}

fn domain() -> Domain {
    "formae.io".parse().unwrap()
}

struct Pki {
    root_key: PrivateKey,
    issuer_key: PrivateKey,
    signer_key: PrivateKey,
    root: Certificate,
    issuer: Certificate,
    signer: Certificate,
}

fn pki(alg: Algorithm) -> Pki {
    let (root_key, issuer_key, signer_key) = (key(alg), key(alg), key(alg));
    let root = ca::root(&domain(), &root_key, ca::Params::named("root")).unwrap();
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
        root_key,
        issuer_key,
        signer_key,
        root,
        issuer,
        signer,
    }
}

#[test]
fn hierarchy_matches_the_profile() {
    for alg in ALL {
        let p = pki(alg);

        assert_eq!(p.root.role(), Role::Root);
        assert_eq!(p.issuer.role(), Role::Issuer);
        assert_eq!(p.signer.role(), Role::Leaf(LeafProfile::Signer));

        for (cert, k, name) in [
            (&p.root, &p.root_key, "root"),
            (&p.issuer, &p.issuer_key, "issuer"),
            (&p.signer, &p.signer_key, "release"),
        ] {
            assert_eq!(cert.domain(), &domain());
            assert_eq!(cert.name(), name);
            assert_eq!(cert.algorithm(), alg);
            assert_eq!(cert.key_id(), k.key_id());
            assert_eq!(
                cert.key_id(),
                KeyId::of_public_key_der(cert.public_key_der())
            );
            assert!(cert.matches_key(k));
            assert_eq!(cert.serial().len(), 16);
        }
        assert!(!p.root.matches_key(&p.issuer_key));

        // the key identifiers are what link the chain
        assert_eq!(p.root.issuer_key_id(), p.root.key_id());
        assert_eq!(p.issuer.issuer_key_id(), p.root.key_id());
        assert_eq!(p.signer.issuer_key_id(), p.issuer.key_id());

        // default validity per role, starting now
        assert_eq!(
            p.root.not_after() - p.root.not_before(),
            Duration::days(3650)
        );
        assert_eq!(
            p.issuer.not_after() - p.issuer.not_before(),
            Duration::days(730)
        );
        assert_eq!(
            p.signer.not_after() - p.signer.not_before(),
            Duration::days(365)
        );
        assert!((OffsetDateTime::now_utc() - p.signer.not_before()).abs() < Duration::seconds(5));

        p.root.verify_issued_by(&p.root).unwrap();
        p.issuer.verify_issued_by(&p.root).unwrap();
        p.signer.verify_issued_by(&p.issuer).unwrap();
    }
}

#[test]
fn chain_links_are_checked() {
    let a = pki(Algorithm::Ed25519);
    let b = pki(Algorithm::Ed25519);
    assert!(
        matches!(a.signer.verify_issued_by(&a.root), Err(Error::Chain(_))),
        "signer directly under root"
    );
    assert!(
        matches!(a.signer.verify_issued_by(&b.issuer), Err(Error::Chain(_))),
        "someone else's issuer"
    );
    assert!(
        matches!(a.issuer.verify_issued_by(&b.root), Err(Error::Chain(_))),
        "someone else's root"
    );
    assert!(
        matches!(a.root.verify_issued_by(&b.root), Err(Error::Chain(_))),
        "root under another root"
    );
    assert!(
        matches!(a.issuer.verify_issued_by(&a.issuer), Err(Error::Chain(_))),
        "issuer under itself"
    );
}

#[test]
fn chains_may_mix_algorithms() {
    let (rk, ik, sk) = (
        key(Algorithm::RsaSha256),
        key(Algorithm::EcdsaP256),
        key(Algorithm::Ed25519),
    );
    let root = ca::root(&domain(), &rk, ca::Params::named("root")).unwrap();
    let issuer = ca::issuer(
        &root,
        &rk,
        &ik.public_key_der(),
        ca::Params::named("issuer"),
    )
    .unwrap();
    let signer = ca::signer(&issuer, &ik, &sk.public_key_der(), ca::Params::named("s")).unwrap();
    assert_eq!(
        (root.algorithm(), issuer.algorithm(), signer.algorithm()),
        (
            Algorithm::RsaSha256,
            Algorithm::EcdsaP256,
            Algorithm::Ed25519
        )
    );
}

#[test]
fn pem_and_der_round_trip() {
    let p = pki(Algorithm::Ed25519);
    let pem = p.signer.to_pem();
    assert!(pem.starts_with("-----BEGIN CERTIFICATE-----\n"));
    assert_eq!(Certificate::from_pem(&pem).unwrap(), p.signer);
    assert_eq!(Certificate::from_der(p.signer.to_der()).unwrap(), p.signer);
    let json = serde_json::to_string(&p.signer).unwrap();
    assert_eq!(
        serde_json::from_str::<Certificate>(&json).unwrap(),
        p.signer
    );

    assert!(Certificate::from_pem(&p.signer_key.to_pkcs8_pem()).is_err());
    let mut der = p.signer.to_der().to_vec();
    der.push(0);
    assert!(Certificate::from_der(&der).is_err(), "trailing data");
}

#[test]
fn authoring_refuses_wrong_inputs() {
    let p = pki(Algorithm::Ed25519);
    let other = key(Algorithm::Ed25519);
    let spki = other.public_key_der();

    // a key that is not the parent's
    assert!(matches!(
        ca::issuer(&p.root, &p.issuer_key, &spki, ca::Params::named("x")),
        Err(Error::KeyMismatch(_))
    ));
    assert!(matches!(
        ca::signer(&p.issuer, &p.root_key, &spki, ca::Params::named("x")),
        Err(Error::KeyMismatch(_))
    ));
    // the wrong tier as parent
    assert!(matches!(
        ca::issuer(&p.issuer, &p.issuer_key, &spki, ca::Params::named("x")),
        Err(Error::WrongRole { .. })
    ));
    assert!(matches!(
        ca::signer(&p.root, &p.root_key, &spki, ca::Params::named("x")),
        Err(Error::WrongRole { .. })
    ));
    assert!(matches!(
        ca::signer(&p.signer, &p.signer_key, &spki, ca::Params::named("x")),
        Err(Error::WrongRole { .. })
    ));
    // the parent's own key as the subject
    assert!(
        ca::issuer(
            &p.root,
            &p.root_key,
            &p.root_key.public_key_der(),
            ca::Params::named("x")
        )
        .is_err()
    );
    // names
    assert!(matches!(
        ca::root(&domain(), &other, ca::Params::default()),
        Err(Error::InvalidName(_))
    ));
    assert!(matches!(
        ca::root(&domain(), &other, ca::Params::named("")),
        Err(Error::InvalidName(_))
    ));
    assert!(matches!(
        ca::root(&domain(), &other, ca::Params::named("a".repeat(65))),
        Err(Error::InvalidName(_))
    ));
    assert!(matches!(
        ca::root(&domain(), &other, ca::Params::named("a\nb")),
        Err(Error::InvalidName(_))
    ));
    // a public key that is not one
    assert!(ca::issuer(&p.root, &p.root_key, b"junk", ca::Params::named("x")).is_err());
    // zero or negative validity
    assert!(
        ca::root(
            &domain(),
            &other,
            ca::Params::named("r").validity(Duration::ZERO)
        )
        .is_err()
    );
}

#[test]
fn chosen_validity_window() {
    let k = key(Algorithm::Ed25519);
    let start = time::macros::datetime!(2027-01-01 00:00:00 UTC);
    let root = ca::root(
        &domain(),
        &k,
        ca::Params::named("r")
            .not_before(start)
            .validity(Duration::days(30)),
    )
    .unwrap();
    assert_eq!(root.not_before(), start);
    assert_eq!(root.not_after(), start + Duration::days(30));
    assert!(root.is_valid_at(start) && root.is_valid_at(start + Duration::days(30)));
    assert!(!root.is_valid_at(start - Duration::seconds(1)));
    assert!(!root.is_valid_at(start + Duration::days(30) + Duration::seconds(1)));
}

#[test]
fn requests() {
    for alg in ALL {
        let p = pki(alg);
        let holder = key(alg);

        let req = ca::Request::new(&holder, "ci@platform.engineering").unwrap();
        assert_eq!(req.name(), "ci@platform.engineering");
        assert_eq!(req.public_key_der(), holder.public_key_der());
        let pem = req.to_pem();
        assert!(pem.starts_with("-----BEGIN CERTIFICATE REQUEST-----\n"));
        let req = ca::Request::from_pem(&pem).unwrap();

        // the issuing side needs only the request; the name defaults to the one asked for
        let signer =
            ca::signer_from_request(&p.issuer, &p.issuer_key, &req, ca::Params::default()).unwrap();
        assert_eq!(signer.name(), "ci@platform.engineering");
        assert!(signer.matches_key(&holder));
        signer.verify_issued_by(&p.issuer).unwrap();

        // and may override it
        let renamed =
            ca::signer_from_request(&p.issuer, &p.issuer_key, &req, ca::Params::named("ci"))
                .unwrap();
        assert_eq!(renamed.name(), "ci");

        // an issuer under a root works the same way
        let issuer =
            ca::issuer_from_request(&p.root, &p.root_key, &req, ca::Params::default()).unwrap();
        assert_eq!(issuer.role(), Role::Issuer);
        issuer.verify_issued_by(&p.root).unwrap();
    }
}

#[test]
fn tampered_request_is_rejected() {
    let holder = key(Algorithm::Ed25519);
    let req = ca::Request::new(&holder, "release").unwrap();
    let mut der = req.to_der().to_vec();
    // flip a bit in the name: the self-signature no longer covers it
    let at = der.windows(7).position(|w| w == b"release").unwrap();
    der[at] ^= 0x01;
    assert!(matches!(
        ca::Request::from_der(&der),
        Err(Error::Request(_))
    ));
    assert!(
        ca::Request::from_pem("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
            .is_err()
    );
}

#[test]
fn renewal_keeps_key_name_and_start() {
    for alg in ALL {
        let p = pki(alg);
        let later = p.signer.not_after() + Duration::days(365);

        let renewed = ca::renew(&p.signer, &p.issuer, &p.issuer_key, later).unwrap();
        assert_eq!(renewed.key_id(), p.signer.key_id());
        assert_eq!(renewed.name(), p.signer.name());
        assert_eq!(renewed.not_before(), p.signer.not_before());
        assert_eq!(renewed.not_after(), later);
        assert_ne!(renewed.serial(), p.signer.serial());
        renewed.verify_issued_by(&p.issuer).unwrap();

        let issuer = ca::renew(
            &p.issuer,
            &p.root,
            &p.root_key,
            p.issuer.not_after() + Duration::days(1),
        )
        .unwrap();
        assert_eq!(issuer.key_id(), p.issuer.key_id());
        // children of a renewed certificate carry on verifying
        p.signer.verify_issued_by(&issuer).unwrap();

        let root = ca::renew(
            &p.root,
            &p.root,
            &p.root_key,
            p.root.not_after() + Duration::days(1),
        )
        .unwrap();
        assert_eq!(root.key_id(), p.root.key_id());
        assert_eq!(root.role(), Role::Root);
        p.issuer.verify_issued_by(&root).unwrap();

        // not later, wrong parent, wrong key
        assert!(ca::renew(&p.signer, &p.issuer, &p.issuer_key, p.signer.not_after()).is_err());
        assert!(ca::renew(&p.signer, &p.root, &p.root_key, later).is_err());
        assert!(matches!(
            ca::renew(&p.signer, &p.issuer, &p.signer_key, later),
            Err(Error::KeyMismatch(_))
        ));
    }
}

/// Certificates that are valid X.509 but off-profile must not parse.
mod off_profile {
    use opki::{Certificate, Error, KeyId, Role};
    use rcgen::{
        BasicConstraints, CertificateParams, CustomExtension, DistinguishedName, DnType,
        ExtendedKeyUsagePurpose, GeneralSubtree, IsCa, KeyIdMethod, KeyPair, KeyUsagePurpose,
        NameConstraints, PKCS_ED25519, PublicKeyData, SanType, date_time_ymd,
    };

    fn build(edit: impl FnOnce(&mut CertificateParams)) -> opki::Result<Certificate> {
        let kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let kid = KeyId::of_public_key_der(&kp.subject_public_key_info())
            .as_bytes()
            .to_vec();
        // start from a correct root, then break one thing
        let mut p = CertificateParams::new(vec!["formae.io".to_string()]).unwrap();
        p.distinguished_name = DistinguishedName::new();
        p.distinguished_name.push(DnType::CommonName, "root");
        p.is_ca = IsCa::Ca(BasicConstraints::Constrained(1));
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        p.name_constraints = Some(NameConstraints {
            permitted_subtrees: vec![GeneralSubtree::DnsName("formae.io".into())],
            excluded_subtrees: vec![],
        });
        p.key_identifier_method = KeyIdMethod::PreSpecified(kid);
        p.use_authority_key_identifier_extension = true;
        edit(&mut p);
        Certificate::from_der(p.self_signed(&kp).unwrap().der())
    }

    fn rejected(what: &str, edit: impl FnOnce(&mut CertificateParams)) {
        match build(edit) {
            Err(Error::Profile(_)) => {}
            other => panic!("{what}: expected a profile error, got {other:?}"),
        }
    }

    #[test]
    fn baseline_is_accepted() {
        let cert = build(|_| {}).unwrap();
        assert_eq!(cert.role(), Role::Root);
    }

    #[test]
    fn deviations_are_rejected() {
        rejected("unconstrained path length", |p| {
            p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained)
        });
        rejected("path length 2", |p| {
            p.is_ca = IsCa::Ca(BasicConstraints::Constrained(2))
        });
        rejected("no basicConstraints", |p| p.is_ca = IsCa::NoCa);
        rejected("extra key usage", |p| {
            p.key_usages.push(KeyUsagePurpose::DigitalSignature)
        });
        rejected("missing key usage", |p| {
            p.key_usages = vec![KeyUsagePurpose::KeyCertSign]
        });
        rejected("no key usage", |p| p.key_usages.clear());
        rejected("EKU on a CA", |p| {
            p.extended_key_usages = vec![ExtendedKeyUsagePurpose::CodeSigning]
        });
        rejected("no name constraints on a root", |p| {
            p.name_constraints = None
        });
        rejected("name constraint for another domain", |p| {
            p.name_constraints.as_mut().unwrap().permitted_subtrees =
                vec![GeneralSubtree::DnsName("example.com".into())]
        });
        rejected("two permitted names", |p| {
            p.name_constraints
                .as_mut()
                .unwrap()
                .permitted_subtrees
                .push(GeneralSubtree::DnsName("example.com".into()))
        });
        rejected("excluded subtree", |p| {
            p.name_constraints.as_mut().unwrap().excluded_subtrees =
                vec![GeneralSubtree::DnsName("x.formae.io".into())]
        });
        rejected("two SANs", |p| {
            p.subject_alt_names
                .push(SanType::DnsName("example.com".try_into().unwrap()))
        });
        rejected("no SAN", |p| p.subject_alt_names.clear());
        rejected("non-DNS SAN", |p| {
            p.subject_alt_names = vec![SanType::IpAddress("10.0.0.1".parse().unwrap())]
        });
        rejected("SAN not normalised", |p| {
            p.subject_alt_names = vec![SanType::DnsName("Formae.IO".try_into().unwrap())]
        });
        rejected("wildcard SAN", |p| {
            p.subject_alt_names = vec![SanType::DnsName("*.formae.io".try_into().unwrap())]
        });
        rejected("extra subject field", |p| {
            p.distinguished_name.push(DnType::OrganizationName, "PEL")
        });
        rejected("no CN", |p| {
            p.distinguished_name = DistinguishedName::new();
            p.distinguished_name.push(DnType::OrganizationName, "PEL");
        });
        rejected("SKI not the SHA-256 of the key", |p| {
            p.key_identifier_method = KeyIdMethod::Sha256
        });
        rejected("no AKI", |p| {
            p.use_authority_key_identifier_extension = false
        });
        rejected("unknown critical extension", |p| {
            let mut ext =
                CustomExtension::from_oid_content(&[1, 3, 6, 1, 4, 1, 99999, 1], vec![0x05, 0x00]);
            ext.set_criticality(true);
            p.custom_extensions.push(ext);
        });
        rejected("expires before it starts", |p| {
            p.not_before = date_time_ymd(2027, 1, 2);
            p.not_after = date_time_ymd(2027, 1, 1);
        });
    }

    #[test]
    fn unknown_non_critical_extension_is_tolerated() {
        build(|p| {
            p.custom_extensions.push(CustomExtension::from_oid_content(
                &[1, 3, 6, 1, 4, 1, 99999, 1],
                vec![0x05, 0x00],
            ))
        })
        .unwrap();
    }

    #[test]
    fn a_signer_shaped_certificate_needs_exactly_code_signing() {
        let leaf = |edit: fn(&mut CertificateParams)| {
            build(|p| {
                p.is_ca = IsCa::ExplicitNoCa;
                p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
                p.extended_key_usages = vec![ExtendedKeyUsagePurpose::CodeSigning];
                p.name_constraints = None;
                edit(p);
            })
        };
        // self-issued leaves are refused for a different reason; these fail earlier, on usage
        for (what, edit) in [
            (
                "no EKU",
                (|p| p.extended_key_usages.clear()) as fn(&mut CertificateParams),
            ),
            ("extra EKU", |p| {
                p.extended_key_usages
                    .push(ExtendedKeyUsagePurpose::ServerAuth)
            }),
            ("wrong EKU", |p| {
                p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth]
            }),
            ("CA key usage", |p| {
                p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign]
            }),
        ] {
            assert!(matches!(leaf(edit), Err(Error::Profile(_))), "{what}");
        }
        assert!(matches!(leaf(|_| {}), Err(Error::Profile(m)) if m.contains("self-issued")));
    }
}
