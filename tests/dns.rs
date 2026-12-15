//! DNS records: encoding, reassembly, delegation rules and publish planning.
//!
//! The parsing cases are also cross-implementation vectors in
//! `testdata/vectors/records.json`. Regenerate with:
//!
//!     cargo test --test dns -- --ignored regenerate_vectors

use opki::{
    Algorithm, Certificate, Domain, KeyId, PrivateKey, SigningKey, ca,
    dns::{self, Change, MemoryBackend, Published, TxtBackend, TxtRrset},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

const VECTORS: &str = "testdata/vectors/records.json";

fn domain(s: &str) -> Domain {
    s.parse().unwrap()
}

struct Pki {
    root: Certificate,
    issuer: Certificate,
    signer: Certificate,
}

fn pki(alg: Algorithm) -> Pki {
    let new_key = || match alg {
        Algorithm::RsaSha256 => PrivateKey::generate_rsa(2048).unwrap(),
        a => PrivateKey::generate(a).unwrap(),
    };
    let (rk, ik, sk) = (new_key(), new_key(), new_key());
    let root = ca::root(&domain("formae.io"), &rk, ca::Params::named("root")).unwrap();
    let issuer = ca::issuer(
        &root,
        &rk,
        &ik.public_key_der(),
        ca::Params::named("issuer"),
    )
    .unwrap();
    let signer = ca::signer(
        &issuer,
        &ik,
        &sk.public_key_der(),
        ca::Params::named("release"),
    )
    .unwrap();
    Pki {
        root,
        issuer,
        signer,
    }
}

fn set(name: &str, values: &[&str]) -> TxtRrset {
    TxtRrset {
        name: name.into(),
        ttl: 300,
        values: values.iter().map(|v| v.to_string()).collect(),
    }
}

#[test]
fn names() {
    let id = KeyId::from_bytes([0xab; 32]);
    assert_eq!(dns::opki_name(&domain("formae.io")), "_opki.formae.io");
    assert_eq!(
        dns::cert_name(&domain("formae.io"), &id),
        format!("{}._opki.formae.io", "ab".repeat(16))
    );
}

#[test]
fn desired_records_round_trip() {
    for alg in [
        Algorithm::Ed25519,
        Algorithm::EcdsaP256,
        Algorithm::RsaSha256,
    ] {
        let p = pki(alg);
        let authority = domain("formae.io");
        let certs = [p.root.clone(), p.issuer.clone(), p.signer.clone()];
        let sets = dns::desired_records(&authority, &certs, 300, 3953).unwrap();

        // the root list, then one record set per certificate
        assert_eq!(sets.len(), 4);
        assert_eq!(sets[0].name, "_opki.formae.io");
        assert_eq!(
            sets[0].values,
            vec![format!("v=opki1; k=root; id={}", p.root.key_id())]
        );
        assert_eq!(
            dns::parse_published(&authority, &sets[0]).unwrap(),
            Published::Roots(BTreeSet::from([p.root.key_id()]))
        );
        for cert in &certs {
            let found = sets
                .iter()
                .find(|s| s.name == dns::cert_name(&authority, &cert.key_id()))
                .unwrap();
            assert_eq!(found.ttl, 300);
            assert_eq!(
                found.values.len(),
                1,
                "every v1 certificate fits in one part"
            );
            assert!(found.values[0].starts_with("v=opki1; k=cert; p=1/1; c="));
            assert_eq!(&dns::parse_cert(&cert.key_id(), found).unwrap(), cert);
        }
    }
}

#[test]
fn certificates_are_cut_to_fit_and_reassembled_in_any_order() {
    let p = pki(Algorithm::RsaSha256);
    let authority = domain("formae.io");
    for max in [200, 255, 400, 1000] {
        let sets =
            dns::desired_records(&authority, std::slice::from_ref(&p.signer), 60, max).unwrap();
        let mut record = sets.into_iter().next().unwrap();
        assert!(record.values.len() > 1, "max {max}");
        assert!(record.values.iter().all(|v| v.len() <= max), "max {max}");
        let n = record.values.len();
        for (i, v) in record.values.iter().enumerate() {
            assert!(v.starts_with(&format!("v=opki1; k=cert; p={}/{n}; c=", i + 1)));
        }
        assert_eq!(
            dns::parse_cert(&p.signer.key_id(), &record).unwrap(),
            p.signer
        );
        record.values.reverse();
        assert_eq!(
            dns::parse_cert(&p.signer.key_id(), &record).unwrap(),
            p.signer
        );
    }
    // too small to hold anything
    assert_eq!(
        dns::desired_records(&authority, std::slice::from_ref(&p.signer), 60, 20)
            .unwrap_err()
            .code(),
        "record-too-large"
    );
}

#[test]
fn hosted_records_live_under_the_authority_but_name_the_publisher() {
    let p = pki(Algorithm::Ed25519);
    let authority = domain("formae-io.hosted.platform.engineering");
    let sets =
        dns::desired_records(&authority, &[p.root.clone(), p.signer.clone()], 300, 3953).unwrap();
    assert!(sets.iter().all(|s| {
        s.name
            .ends_with("_opki.formae-io.hosted.platform.engineering")
    }));
    let found = sets
        .iter()
        .find(|s| s.name == dns::cert_name(&authority, &p.signer.key_id()))
        .unwrap();
    assert_eq!(
        dns::parse_cert(&p.signer.key_id(), found).unwrap().domain(),
        &domain("formae.io")
    );

    let delegate = dns::delegate_record(&domain("formae.io"), &authority, 300);
    assert_eq!(delegate.name, "_opki.formae.io");
    assert_eq!(
        delegate.values,
        ["v=opki1; k=delegate; d=formae-io.hosted.platform.engineering"]
    );
    assert_eq!(
        dns::parse_published(&domain("formae.io"), &delegate).unwrap(),
        Published::Delegate(authority)
    );
}

#[test]
fn a_key_has_one_certificate_at_a_time() {
    let p = pki(Algorithm::Ed25519);
    let err = dns::desired_records(
        &domain("formae.io"),
        &[p.signer.clone(), p.signer.clone()],
        300,
        3953,
    )
    .unwrap_err();
    assert_eq!(err.code(), "record");
}

// ---- parsing cases, shared with other implementations ----

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Case {
    name: String,
    /// `"published"`: the record set at `_opki.<domain>`. `"cert"`: the one at a certificate name.
    kind: String,
    /// For `published`, the domain asked about. For `cert`, the KeyId asked for.
    subject: String,
    values: Vec<String>,
    /// `"ok"` or an error code.
    expect: String,
    /// For accepted cases: `{"roots": [...]}`, `{"delegate": "..."}` or `{"cert": "<base64 DER>"}`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    result: Option<serde_json::Value>,
}

impl Case {
    fn run(&self) -> (String, Option<serde_json::Value>) {
        let rrset = TxtRrset {
            name: "ignored".into(),
            ttl: 300,
            values: self.values.clone(),
        };
        let outcome = match self.kind.as_str() {
            "published" => dns::parse_published(&domain(&self.subject), &rrset).map(|p| match p {
                Published::Roots(r) => serde_json::json!({ "roots": r }),
                Published::Delegate(d) => serde_json::json!({ "delegate": d }),
            }),
            "cert" => dns::parse_cert(&self.subject.parse().unwrap(), &rrset)
                .map(|c| serde_json::json!({ "cert": c })),
            other => panic!("unknown kind {other}"),
        };
        match outcome {
            Ok(v) => ("ok".into(), Some(v)),
            Err(e) => (e.code().into(), None),
        }
    }

    fn check(&self) {
        let (got, result) = self.run();
        assert_eq!(got, self.expect, "{}", self.name);
        if self.expect == "ok" {
            assert_eq!(result, self.result, "{}", self.name);
        }
    }
}

fn cases() -> Vec<Case> {
    let p = pki(Algorithm::Ed25519);
    let other = pki(Algorithm::Ed25519);
    let (a, b) = (p.root.key_id().to_string(), other.root.key_id().to_string());
    let mut out = vec![];

    let mut published =
        |name: &str, values: Vec<String>, expect: &str, result: Option<serde_json::Value>| {
            out.push(Case {
                name: name.into(),
                kind: "published".into(),
                subject: "formae.io".into(),
                values,
                expect: expect.into(),
                result,
            });
        };
    let roots =
        |ids: &[&String]| Some(serde_json::json!({ "roots": ids.iter().collect::<BTreeSet<_>>() }));
    let delegate = |d: &str| Some(serde_json::json!({ "delegate": d }));
    let s = |v: &str| v.to_string();

    published(
        "one root",
        vec![format!("v=opki1; k=root; id={a}")],
        "ok",
        roots(&[&a]),
    );
    published(
        "two roots",
        vec![
            format!("v=opki1; k=root; id={a}"),
            format!("v=opki1; k=root; id={b}"),
        ],
        "ok",
        roots(&[&a, &b]),
    );
    published(
        "the same root twice counts once",
        vec![format!("v=opki1; k=root; id={a}"); 2],
        "ok",
        roots(&[&a]),
    );
    published(
        "whitespace around separators is optional",
        vec![
            format!("v=opki1;k=root;id={a}"),
            format!("  v = opki1 ;  k = root ;  id = {b} ; "),
        ],
        "ok",
        roots(&[&a, &b]),
    );
    published(
        "unknown tags are ignored",
        vec![format!("v=opki1; k=root; id={a}; note=primary")],
        "ok",
        roots(&[&a]),
    );
    published(
        "other TXT records at the name are ignored",
        vec![
            s("v=spf1 -all"),
            s("some verification token"),
            format!("v=opki1; k=root; id={a}"),
        ],
        "ok",
        roots(&[&a]),
    );
    published(
        "records of an unknown version are ignored",
        vec![
            s("v=opki2; k=root; id=whatever"),
            format!("v=opki1; k=root; id={a}"),
        ],
        "ok",
        roots(&[&a]),
    );
    published(
        "records of an unknown kind are ignored",
        vec![
            s("v=opki1; k=policy; x=1"),
            format!("v=opki1; k=root; id={a}"),
        ],
        "ok",
        roots(&[&a]),
    );
    published(
        "a delegate record",
        vec![s(
            "v=opki1; k=delegate; d=formae-io.hosted.platform.engineering",
        )],
        "ok",
        delegate("formae-io.hosted.platform.engineering"),
    );
    published(
        "nothing of ours at the name",
        vec![s("v=spf1 -all")],
        "no-opki-records",
        None,
    );
    published(
        "only records of an unknown version",
        vec![s("v=opki2; k=root; id=x")],
        "no-opki-records",
        None,
    );
    published("an empty record set", vec![], "no-opki-records", None);
    published(
        "two delegate records",
        vec![
            s("v=opki1; k=delegate; d=a.example"),
            s("v=opki1; k=delegate; d=b.example"),
        ],
        "delegation",
        None,
    );
    published(
        "a delegate record next to root records",
        vec![
            s("v=opki1; k=delegate; d=a.example"),
            format!("v=opki1; k=root; id={a}"),
        ],
        "delegation",
        None,
    );
    published(
        "a delegate that is not a domain",
        vec![s("v=opki1; k=delegate; d=not a domain")],
        "delegation",
        None,
    );
    published(
        "a delegate that is not normalised",
        vec![s("v=opki1; k=delegate; d=Hosted.Example.")],
        "delegation",
        None,
    );
    published(
        "a domain delegating to itself",
        vec![s("v=opki1; k=delegate; d=formae.io")],
        "delegation",
        None,
    );
    published(
        "a delegate record without a target",
        vec![s("v=opki1; k=delegate")],
        "record",
        None,
    );
    published(
        "a root record without an id",
        vec![s("v=opki1; k=root")],
        "record",
        None,
    );
    published(
        "a root record with a short id",
        vec![format!("v=opki1; k=root; id={}", &a[..32])],
        "record",
        None,
    );
    published(
        "a root record with an uppercase id",
        vec![format!("v=opki1; k=root; id={}", a.to_uppercase())],
        "record",
        None,
    );
    published(
        "an opki record without a kind",
        vec![s("v=opki1; id=abc")],
        "record",
        None,
    );
    published(
        "a tag given twice",
        vec![format!("v=opki1; k=root; id={a}; id={b}")],
        "record",
        None,
    );
    published(
        "a tag without a value",
        vec![format!("v=opki1; k=root; id={a}; junk")],
        "record",
        None,
    );

    let sets = dns::desired_records(
        &domain("formae.io"),
        std::slice::from_ref(&p.signer),
        300,
        200,
    )
    .unwrap();
    let parts = sets[0].values.clone();
    assert!(parts.len() >= 3);
    let n = parts.len();
    let key = p.signer.key_id().to_string();
    let cert_json = Some(serde_json::json!({ "cert": p.signer }));
    let single = dns::desired_records(
        &domain("formae.io"),
        std::slice::from_ref(&p.signer),
        300,
        3953,
    )
    .unwrap()[0]
        .values
        .clone();

    let mut cert = |name: &str, subject: &str, values: Vec<String>, expect: &str| {
        let result = if expect == "ok" {
            cert_json.clone()
        } else {
            None
        };
        out.push(Case {
            name: name.into(),
            kind: "cert".into(),
            subject: subject.into(),
            values,
            expect: expect.into(),
            result,
        });
    };
    let body = |v: &str| v.split_once("c=").unwrap().1.to_string();

    cert("a certificate in one part", &key, single.clone(), "ok");
    cert("a certificate in several parts", &key, parts.clone(), "ok");
    cert(
        "parts in reverse order",
        &key,
        parts.iter().rev().cloned().collect(),
        "ok",
    );
    cert(
        "other records at the name are ignored",
        &key,
        [
            single.clone(),
            vec![
                s("v=spf1 -all"),
                s("v=opki2; k=cert; p=1/1; c=AAAA"),
                s("v=opki1; k=note; x=y"),
            ],
        ]
        .concat(),
        "ok",
    );
    cert(
        "a different key than the one asked for",
        &other.signer.key_id().to_string(),
        single.clone(),
        "key-id-mismatch",
    );
    cert(
        "no certificate record at the name",
        &key,
        vec![s("v=spf1 -all")],
        "record",
    );
    cert(
        "an empty record set at a certificate name",
        &key,
        vec![],
        "record",
    );
    cert("a missing part", &key, parts[1..].to_vec(), "record");
    cert(
        "a part given twice",
        &key,
        [parts.clone(), vec![parts[0].clone()]].concat(),
        "record",
    );
    cert(
        "parts that disagree about the total",
        &key,
        {
            let mut v = parts.clone();
            v[0] = format!("v=opki1; k=cert; p=1/{}; c={}", n + 1, body(&parts[0]));
            v
        },
        "record",
    );
    cert(
        "a part numbered past the total",
        &key,
        {
            let mut v = parts.clone();
            v[0] = format!("v=opki1; k=cert; p={}/{n}; c={}", n + 1, body(&parts[0]));
            v
        },
        "record",
    );
    cert(
        "a part numbered zero",
        &key,
        vec![format!("v=opki1; k=cert; p=0/1; c={}", body(&single[0]))],
        "record",
    );
    cert(
        "a part number with a leading zero",
        &key,
        vec![format!("v=opki1; k=cert; p=01/1; c={}", body(&single[0]))],
        "record",
    );
    cert(
        "a part number that is not a number",
        &key,
        vec![format!("v=opki1; k=cert; p=one/1; c={}", body(&single[0]))],
        "record",
    );
    cert(
        "more parts than any reader accepts",
        &key,
        vec![format!("v=opki1; k=cert; p=1/65; c={}", body(&single[0]))],
        "record",
    );
    cert(
        "a part without a number",
        &key,
        vec![format!("v=opki1; k=cert; c={}", body(&single[0]))],
        "record",
    );
    cert(
        "a part without content",
        &key,
        vec![s("v=opki1; k=cert; p=1/1")],
        "record",
    );
    cert(
        "content that is not base64",
        &key,
        vec![s("v=opki1; k=cert; p=1/1; c=***")],
        "record",
    );
    cert(
        "content that is not a certificate",
        &key,
        vec![s("v=opki1; k=cert; p=1/1; c=AAAA")],
        "certificate",
    );
    cert(
        "two certificates at one name",
        &key,
        [
            single.clone(),
            dns::desired_records(
                &domain("formae.io"),
                std::slice::from_ref(&other.signer),
                300,
                3953,
            )
            .unwrap()[0]
                .values
                .clone(),
        ]
        .concat(),
        "record",
    );

    out
}

#[test]
fn every_parsing_case_has_the_expected_outcome() {
    let cases = cases();
    for case in &cases {
        case.check();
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
        case.check();
    }
    let built: BTreeSet<_> = cases()
        .into_iter()
        .map(|c| (c.kind, c.name, c.expect))
        .collect();
    let stored: BTreeSet<_> = on_disk
        .into_iter()
        .map(|c| (c.kind, c.name, c.expect))
        .collect();
    assert_eq!(
        stored, built,
        "testdata/vectors/records.json is out of date; regenerate it"
    );
}

#[test]
#[ignore = "rewrites testdata/vectors/records.json"]
fn regenerate_vectors() {
    let cases = cases();
    for case in &cases {
        case.check();
    }
    std::fs::create_dir_all("testdata/vectors").unwrap();
    let mut json = serde_json::to_string_pretty(&cases).unwrap();
    json.push('\n');
    std::fs::write(VECTORS, json).unwrap();
}

// ---- planning ----

fn run<T>(f: impl std::future::Future<Output = T>) -> T {
    pollster::block_on(f)
}

#[test]
fn publish_then_nothing_to_do_then_revoke() {
    let p = pki(Algorithm::Ed25519);
    let authority = domain("formae.io");
    let zone = MemoryBackend::new();
    let all = [p.root.clone(), p.issuer.clone(), p.signer.clone()];

    // first publish: everything is new
    let desired = dns::desired_records(&authority, &all, 300, zone.max_value_len()).unwrap();
    let changes = run(dns::plan(&zone, &authority, &desired)).unwrap();
    assert_eq!(changes.len(), 4);
    assert!(changes.iter().all(|c| matches!(c, Change::Upsert(_))));
    run(zone.apply(&changes)).unwrap();

    // publishing again changes nothing
    assert!(
        run(dns::plan(&zone, &authority, &desired))
            .unwrap()
            .is_empty()
    );

    // revoking the signer is deleting its record, and only that
    let desired = dns::desired_records(&authority, &all[..2], 300, zone.max_value_len()).unwrap();
    let changes = run(dns::plan(&zone, &authority, &desired)).unwrap();
    assert_eq!(
        changes,
        [Change::Delete {
            name: dns::cert_name(&authority, &p.signer.key_id())
        }]
    );
    run(zone.apply(&changes)).unwrap();
    assert!(
        zone.get(&dns::cert_name(&authority, &p.signer.key_id()))
            .is_none()
    );
    assert_eq!(zone.all().len(), 3);
}

#[test]
fn renewal_replaces_the_record_in_place() {
    let rk = PrivateKey::generate(Algorithm::Ed25519).unwrap();
    let root = ca::root(&domain("formae.io"), &rk, ca::Params::named("root")).unwrap();
    let authority = domain("formae.io");
    let zone = MemoryBackend::new();
    let desired = dns::desired_records(&authority, std::slice::from_ref(&root), 300, 3953).unwrap();
    run(zone.apply(&run(dns::plan(&zone, &authority, &desired)).unwrap())).unwrap();

    let renewed = ca::renew(
        &root,
        &root,
        &rk,
        root.not_after() + time::Duration::days(1),
    )
    .unwrap();
    let desired =
        dns::desired_records(&authority, std::slice::from_ref(&renewed), 300, 3953).unwrap();
    let changes = run(dns::plan(&zone, &authority, &desired)).unwrap();
    // same name, new contents; the root list is untouched because the key is the same
    assert_eq!(changes.len(), 1);
    assert_eq!(
        changes[0].name(),
        dns::cert_name(&authority, &root.key_id())
    );
    run(zone.apply(&changes)).unwrap();
    let published = zone
        .get(&dns::cert_name(&authority, &root.key_id()))
        .unwrap();
    assert_eq!(
        dns::parse_cert(&root.key_id(), &published).unwrap(),
        renewed
    );
}

#[test]
fn plan_touches_only_its_own_records() {
    let p = pki(Algorithm::Ed25519);
    let authority = domain("formae.io");
    let zone = MemoryBackend::new();
    // other things in the zone, including under _opki and for a neighbouring authority
    zone.insert(set("formae.io", &["v=spf1 -all"]));
    zone.insert(set("_dmarc.formae.io", &["v=DMARC1; p=reject"]));
    zone.insert(set("challenge._opki.formae.io", &["someone else's token"]));
    zone.insert(set("_opki.sub.formae.io", &["v=opki1; k=root; id=00"]));
    zone.insert(set("x_opki.formae.io", &["v=opki1; k=root; id=00"]));
    // a stale opki record that should go
    zone.insert(set(
        &format!("{}._opki.formae.io", "0".repeat(32)),
        &["v=opki1; k=cert; p=1/1; c=AAAA"],
    ));

    let desired =
        dns::desired_records(&authority, std::slice::from_ref(&p.root), 300, 3953).unwrap();
    let changes = run(dns::plan(&zone, &authority, &desired)).unwrap();
    let deletes: Vec<_> = changes
        .iter()
        .filter(|c| matches!(c, Change::Delete { .. }))
        .map(|c| c.name())
        .collect();
    assert_eq!(deletes, [format!("{}._opki.formae.io", "0".repeat(32))]);
    run(zone.apply(&changes)).unwrap();
    for name in [
        "formae.io",
        "_dmarc.formae.io",
        "challenge._opki.formae.io",
        "_opki.sub.formae.io",
        "x_opki.formae.io",
    ] {
        assert!(zone.get(name).is_some(), "{name} must be left alone");
    }
}

#[test]
fn ttl_and_value_changes_are_updates() {
    let p = pki(Algorithm::Ed25519);
    let authority = domain("formae.io");
    let zone = MemoryBackend::new();
    let at =
        |ttl| dns::desired_records(&authority, std::slice::from_ref(&p.root), ttl, 3953).unwrap();
    run(zone.apply(&run(dns::plan(&zone, &authority, &at(300))).unwrap())).unwrap();
    let changes = run(dns::plan(&zone, &authority, &at(60))).unwrap();
    assert_eq!(changes.len(), 2);
    assert!(
        changes
            .iter()
            .all(|c| matches!(c, Change::Upsert(s) if s.ttl == 60))
    );
}

#[test]
fn plan_checks_the_provider_limits_before_changing_anything() {
    let p = pki(Algorithm::RsaSha256);
    let authority = domain("formae.io");
    // cut for a generous provider, planned against a stingy one
    let desired =
        dns::desired_records(&authority, std::slice::from_ref(&p.signer), 300, 3953).unwrap();
    let small_values = MemoryBackend::with_limits(255, 100_000);
    assert_eq!(
        run(dns::plan(&small_values, &authority, &desired))
            .unwrap_err()
            .code(),
        "record-too-large"
    );
    let small_sets = MemoryBackend::with_limits(3953, 500);
    assert_eq!(
        run(dns::plan(&small_sets, &authority, &desired))
            .unwrap_err()
            .code(),
        "record-too-large"
    );

    // and it refuses records that are not under the authority's _opki name
    let zone = MemoryBackend::new();
    let stray = [set("www.formae.io", &["v=opki1; k=root; id=00"])];
    assert_eq!(
        run(dns::plan(&zone, &authority, &stray))
            .unwrap_err()
            .code(),
        "record"
    );
    let elsewhere = dns::desired_records(
        &domain("example.com"),
        std::slice::from_ref(&p.signer),
        300,
        3953,
    )
    .unwrap();
    assert_eq!(
        run(dns::plan(&zone, &authority, &elsewhere))
            .unwrap_err()
            .code(),
        "record"
    );
}
