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
use pelz::vectors::{self, Layout};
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
    assert_eq!(
        dns::repo_name(&domain("formae.io")),
        "_repo._opki.formae.io"
    );
    assert_eq!(
        dns::sig_name(&domain("formae.io"), "ops").unwrap(),
        "ops._sig._opki.formae.io"
    );
    for bad in [
        "",
        "Ops",
        "ops.bin",
        "ops_bin",
        "-ops",
        "ops-",
        &"a".repeat(64),
    ] {
        let err = dns::sig_name(&domain("formae.io"), bad).unwrap_err();
        assert_eq!(err.code(), "invalid-name", "{bad:?}");
    }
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
    /// `"published"`: the record set at `_opki.<domain>`. `"cert"`: the one at a certificate
    /// name. `"repos"`: the one at `_repo._opki.<authority>`. `"signed"`: the one at a
    /// signature name.
    kind: String,
    /// For `published`, the domain asked about. For `cert`, the KeyId asked for. For `repos`
    /// and `signed`, the authority; reading does not depend on it.
    subject: String,
    values: Vec<String>,
    /// `"ok"` or an error code.
    expect: String,
    /// For accepted cases: `{"roots": [...]}`, `{"delegate": "..."}`, `{"cert": "<base64 DER>"}`,
    /// `{"repos": [{"name", "uri"}, ...]}` by name, or `{"signed": [{"uri", "envelope", "tags"},
    /// ...]}` in the order of the records' values as opki writes them.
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
            "repos" => dns::parse_repos(&rrset).map(|r| serde_json::json!({ "repos": r })),
            "signed" => dns::parse_signed(&rrset).map(|s| serde_json::json!({ "signed": s })),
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

    out.extend(repo_cases());
    out.extend(signed_cases());
    out
}

fn repo_cases() -> Vec<Case> {
    let mut out = vec![];
    let mut case = |name: &str, values: &[&str], expect: &str, repos: &[(&str, &str)]| {
        out.push(Case {
            name: format!("repository: {name}"),
            kind: "repos".into(),
            subject: "formae.io".into(),
            values: values.iter().map(|v| v.to_string()).collect(),
            expect: expect.into(),
            result: (expect == "ok").then(|| {
                let repos: Vec<_> = repos
                    .iter()
                    .map(|(name, uri)| serde_json::json!({ "name": name, "uri": uri }))
                    .collect();
                serde_json::json!({ "repos": repos })
            }),
        });
    };
    let pel = "v=opki1; k=repo; n=pel; u=https://hub.example/repos/formae.io/pel";
    let pel_uri = "https://hub.example/repos/formae.io/pel";

    case("one repository", &[pel], "ok", &[("pel", pel_uri)]);
    case(
        "repositories by name",
        &[
            "v=opki1; k=repo; n=tools; u=s3://bucket/formae.io/tools",
            pel,
            "v=opki1; k=repo; n=community; u=ops://hub.example/formae.io/community",
        ],
        "ok",
        &[
            ("community", "ops://hub.example/formae.io/community"),
            ("pel", pel_uri),
            ("tools", "s3://bucket/formae.io/tools"),
        ],
    );
    case(
        "tags in any order with spare whitespace",
        &["v=opki1 ;u = https://hub.example/repos/formae.io/pel;  n=pel ; k=repo ;"],
        "ok",
        &[("pel", pel_uri)],
    );
    case(
        "an unknown tag is ignored",
        &["v=opki1; k=repo; n=pel; u=https://hub.example/repos/formae.io/pel; t=https; prio=1"],
        "ok",
        &[("pel", pel_uri)],
    );
    case(
        "the uri is opaque",
        &["v=opki1; k=repo; n=x; u=urn:example:a=b?c#d"],
        "ok",
        &[("x", "urn:example:a=b?c#d")],
    );
    case(
        "the longest name",
        &[&format!("v=opki1; k=repo; n={}; u=x:y", "a".repeat(63))],
        "ok",
        &[(&"a".repeat(63), "x:y")],
    );
    case(
        "other records at the name are ignored",
        &[
            "google-site-verification=abc",
            "v=opki2; k=repo; n=later; u=x:y",
            "v=opki1; k=mirror; n=pel; u=x:y",
            pel,
        ],
        "ok",
        &[("pel", pel_uri)],
    );
    case(
        "no repository records",
        &["v=spf1 -all", "v=opki1; k=other"],
        "ok",
        &[],
    );
    case("no name", &["v=opki1; k=repo; u=x:y"], "record", &[]);
    case("no uri", &["v=opki1; k=repo; n=pel"], "record", &[]);
    case("no kind", &["v=opki1; n=pel; u=x:y"], "record", &[]);
    case(
        "an empty name",
        &["v=opki1; k=repo; n=; u=x:y"],
        "record",
        &[],
    );
    case(
        "a name in upper case",
        &["v=opki1; k=repo; n=Pel; u=x:y"],
        "record",
        &[],
    );
    case(
        "a name with a dot",
        &["v=opki1; k=repo; n=a.b; u=x:y"],
        "record",
        &[],
    );
    case(
        "a name with an underscore",
        &["v=opki1; k=repo; n=a_b; u=x:y"],
        "record",
        &[],
    );
    case(
        "a name starting with a hyphen",
        &["v=opki1; k=repo; n=-a; u=x:y"],
        "record",
        &[],
    );
    case(
        "a name ending with a hyphen",
        &["v=opki1; k=repo; n=a-; u=x:y"],
        "record",
        &[],
    );
    case(
        "a name that is too long",
        &[&format!("v=opki1; k=repo; n={}; u=x:y", "a".repeat(64))],
        "record",
        &[],
    );
    case(
        "an empty uri",
        &["v=opki1; k=repo; n=pel; u="],
        "record",
        &[],
    );
    case(
        "a uri without a scheme",
        &["v=opki1; k=repo; n=pel; u=hub.example/pel"],
        "record",
        &[],
    );
    case(
        "a uri that is only a scheme",
        &["v=opki1; k=repo; n=pel; u=https:"],
        "record",
        &[],
    );
    case(
        "a scheme starting with a digit",
        &["v=opki1; k=repo; n=pel; u=3d://x"],
        "record",
        &[],
    );
    case(
        "a uri with a space",
        &["v=opki1; k=repo; n=pel; u=https://a b"],
        "record",
        &[],
    );
    case(
        "a uri with a semicolon",
        &["v=opki1; k=repo; n=pel; u=https://a;b"],
        "record",
        &[],
    );
    case(
        "a uri that is not ascii",
        &["v=opki1; k=repo; n=pel; u=https://caf\u{e9}"],
        "record",
        &[],
    );
    case(
        "a uri that is too long",
        &[&format!("v=opki1; k=repo; n=pel; u=x:{}", "a".repeat(2047))],
        "record",
        &[],
    );
    case(
        "two repositories with one name",
        &[
            pel,
            "v=opki1; k=repo; n=pel; u=s3://elsewhere/formae.io/pel",
        ],
        "record",
        &[],
    );
    case(
        "a tag given twice",
        &["v=opki1; k=repo; n=pel; n=pel; u=x:y"],
        "record",
        &[],
    );
    out
}

/// The digest of no bytes, as opki writes it.
const DIGEST: &str = "sha512:cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e";

/// A signature record that is well formed and signs nothing. Reading a record
/// checks only its form.
fn signed_value(uri: &str, key: char, rest: &str) -> String {
    format!(
        "v=opki1; k=sig; u={uri}; alg=ed25519; id={}; at=2026-12-20T00:00:00Z; d={DIGEST}; s=AAAA{rest}",
        key.to_string().repeat(64)
    )
}

fn signed_json(uri: &str, key: char, tags: &[(&str, &str)]) -> serde_json::Value {
    let tags: serde_json::Map<String, serde_json::Value> = tags
        .iter()
        .map(|(tag, value)| (tag.to_string(), serde_json::json!(value)))
        .collect();
    serde_json::json!({
        "uri": uri,
        "envelope": {
            "v": 1,
            "alg": "ed25519",
            "key_id": key.to_string().repeat(64),
            "signed_at": "2026-12-20T00:00:00Z",
            "digest": DIGEST,
            "sig": "AAAA",
        },
        "tags": tags,
    })
}

fn signed_cases() -> Vec<Case> {
    let mut out = vec![];
    let mut case =
        |name: &str, values: Vec<String>, expect: &str, signed: Vec<serde_json::Value>| {
            out.push(Case {
                name: format!("signature: {name}"),
                kind: "signed".into(),
                subject: "formae.io".into(),
                values,
                expect: expect.into(),
                result: (expect == "ok").then(|| serde_json::json!({ "signed": signed })),
            });
        };
    let linux = "https://hub.example/bin/ops-1.4.0-linux-arm64";
    let darwin = "https://hub.example/bin/ops-1.4.0-darwin-arm64";
    let build = "; ver=1.4.0; os=linux; arch=arm64";
    let tags: &[(&str, &str)] = &[("arch", "arm64"), ("os", "linux"), ("ver", "1.4.0")];

    case(
        "one build",
        vec![signed_value(linux, 'a', build)],
        "ok",
        vec![signed_json(linux, 'a', tags)],
    );
    case(
        "no other tags",
        vec![signed_value(linux, 'a', "")],
        "ok",
        vec![signed_json(linux, 'a', &[])],
    );
    case(
        "several builds in the order of their values",
        vec![
            signed_value(linux, 'a', "; ver=1.4.0; os=linux; arch=arm64"),
            signed_value(darwin, 'a', "; ver=1.4.0; os=darwin; arch=arm64"),
            signed_value(linux, 'b', "; ver=1.3.2; os=linux; arch=arm64"),
        ],
        "ok",
        vec![
            signed_json(
                darwin,
                'a',
                &[("arch", "arm64"), ("os", "darwin"), ("ver", "1.4.0")],
            ),
            signed_json(linux, 'a', tags),
            signed_json(
                linux,
                'b',
                &[("arch", "arm64"), ("os", "linux"), ("ver", "1.3.2")],
            ),
        ],
    );
    case(
        "tags in any order with spare whitespace",
        vec![format!(
            "v=opki1 ; os=linux; s=AAAA ;d = {DIGEST}; at=2026-12-20T00:00:00Z; id={}; alg=ed25519; u={linux}; k=sig ;",
            "a".repeat(64)
        )],
        "ok",
        vec![signed_json(linux, 'a', &[("os", "linux")])],
    );
    case(
        "the same record twice is one build",
        vec![
            signed_value(linux, 'a', build),
            signed_value(linux, 'a', build),
        ],
        "ok",
        vec![signed_json(linux, 'a', tags)],
    );
    case(
        "builds that differ only in a tag are two builds",
        vec![
            signed_value(linux, 'a', "; ver=1.4.0"),
            signed_value(linux, 'a', "; ver=1.4.1"),
        ],
        "ok",
        vec![
            signed_json(linux, 'a', &[("ver", "1.4.0")]),
            signed_json(linux, 'a', &[("ver", "1.4.1")]),
        ],
    );
    case(
        "other tags are handed back as written",
        vec![signed_value(linux, 'a', "; Channel = Stable/2 ; x.y=a=b")],
        "ok",
        vec![signed_json(
            linux,
            'a',
            &[("Channel", "Stable/2"), ("x.y", "a=b")],
        )],
    );
    case(
        "other records at the name are ignored",
        vec![
            "v=spf1 -all".to_string(),
            "v=opki2; k=sig; u=x:y".to_string(),
            "v=opki1; k=cert; p=1/1; c=AAAA".to_string(),
            signed_value(linux, 'a', build),
        ],
        "ok",
        vec![signed_json(linux, 'a', tags)],
    );
    case(
        "no signature records",
        vec!["v=spf1 -all".to_string()],
        "ok",
        vec![],
    );

    let without = |tag: &str| {
        let value = signed_value(linux, 'a', build);
        let start = value.find(&format!(" {tag}=")).unwrap();
        let end = start + value[start..].find(';').unwrap() + 1;
        format!("{}{}", &value[..start], &value[end..])
    };
    for tag in ["u", "alg", "id", "at", "d"] {
        case(&format!("no {tag}"), vec![without(tag)], "record", vec![]);
    }
    case(
        "no s",
        vec![signed_value(linux, 'a', build).replace("; s=AAAA", "")],
        "record",
        vec![],
    );
    case(
        "no kind",
        vec![signed_value(linux, 'a', build).replace(" k=sig;", "")],
        "record",
        vec![],
    );
    let with = |from: &str, to: &str| vec![signed_value(linux, 'a', build).replace(from, to)];
    case(
        "an unknown algorithm",
        with("ed25519", "dsa"),
        "record",
        vec![],
    );
    case(
        "a short key id",
        with(&"a".repeat(64), "aaaa"),
        "record",
        vec![],
    );
    case(
        "a key id in upper case",
        with(&"a".repeat(64), &"A".repeat(64)),
        "record",
        vec![],
    );
    case(
        "a time with an offset",
        with("2026-12-20T00:00:00Z", "2026-12-20T00:00:00+01:00"),
        "record",
        vec![],
    );
    case(
        "a time without seconds",
        with("2026-12-20T00:00:00Z", "2026-12-20T00:00Z"),
        "record",
        vec![],
    );
    case(
        "a digest of another kind",
        with(
            DIGEST,
            "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
        "record",
        vec![],
    );
    case(
        "a digest in base64",
        with(
            DIGEST,
            "z4PhNX7vuL3xVChQ1m2AB9Yg5AULVxXcg/SpIdNs6c5H0NE8XYXysP+DGNKHfuwvY7kxvUdBeoGlODJ6+SfaPg==",
        ),
        "record",
        vec![],
    );
    case(
        "a signature that is not base64",
        with("s=AAAA", "s=!!!!"),
        "record",
        vec![],
    );
    case(
        "a uri without a scheme",
        with(linux, "hub.example/bin/ops"),
        "record",
        vec![],
    );
    case(
        "a uri with a space",
        with(linux, "https://hub.example/bin/o ps"),
        "record",
        vec![],
    );
    case(
        "a tag given twice",
        with("; os=linux", "; os=linux; os=darwin"),
        "record",
        vec![],
    );
    case(
        "a tag without a value sign",
        with("; os=linux", "; linux"),
        "record",
        vec![],
    );
    out
}

#[test]
fn every_parsing_case_has_the_expected_outcome() {
    let cases = cases();
    for case in &cases {
        case.check();
    }
    vectors::assert_unique(cases.iter().map(|c| &c.name));
}

#[test]
fn vectors_on_disk() {
    let on_disk: Vec<Case> = vectors::load(VECTORS);
    for case in &on_disk {
        case.check();
    }
    // (the keys are fresh on every run, so the cases are compared by name and outcome)
    vectors::assert_current_by(VECTORS, &on_disk, &cases(), |c| {
        (c.kind.clone(), c.name.clone(), c.expect.clone())
    });
}

#[test]
#[ignore = "rewrites testdata/vectors/records.json"]
fn regenerate_vectors() {
    let cases = cases();
    for case in &cases {
        case.check();
    }
    vectors::write(VECTORS, &cases, Layout::Pretty);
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

// ---- repositories and file signatures ----

use opki::{
    Digest, Error, Signer,
    dns::{Lookup, Repo, Signed, TxtAnswer},
};
use std::{collections::BTreeMap, future::Future, pin::Pin};
use time::{Duration, OffsetDateTime, macros::datetime};

const NOW: OffsetDateTime = datetime!(2026-12-21 00:00:00 UTC);

/// A validated zone held in memory. Names not in it are proven absent, except
/// the one that fails.
#[derive(Default)]
struct Zone {
    sets: BTreeMap<String, TxtRrset>,
    failing: Option<String>,
}

impl Zone {
    fn publish(&mut self, sets: impl IntoIterator<Item = TxtRrset>) {
        for set in sets {
            self.sets.insert(set.name.clone(), set);
        }
    }
}

impl Lookup for Zone {
    fn txt<'a>(
        &'a self,
        name: &'a str,
    ) -> Pin<Box<dyn Future<Output = opki::Result<TxtAnswer>> + Send + 'a>> {
        Box::pin(async move {
            if self.failing.as_deref() == Some(name) {
                return Err(Error::Lookup(format!("{name}: timed out")));
            }
            Ok(match self.sets.get(name) {
                Some(set) => TxtAnswer::Records {
                    values: set.values.clone(),
                    ttl: set.ttl,
                },
                None => TxtAnswer::Absent { ttl: 60 },
            })
        })
    }
}

fn build(signer: &Signer, uri: &str, file: &[u8], tags: &[(&str, &str)]) -> Signed {
    Signed {
        uri: uri.to_string(),
        envelope: signer.sign(file).unwrap(),
        tags: tags
            .iter()
            .map(|(tag, value)| (tag.to_string(), value.to_string()))
            .collect(),
    }
}

#[test]
fn repositories_are_written_and_read_back_by_name() {
    let authority = domain("formae.io");
    let repos = [
        Repo::new("tools", "s3://bucket/formae.io/tools").unwrap(),
        Repo::new("pel", "https://hub.example/repos/formae.io/pel").unwrap(),
    ];
    let set = dns::repo_records(&authority, &repos, 300).unwrap();
    assert_eq!(set.name, "_repo._opki.formae.io");
    assert_eq!(
        set.values,
        [
            "v=opki1; k=repo; n=tools; u=s3://bucket/formae.io/tools",
            "v=opki1; k=repo; n=pel; u=https://hub.example/repos/formae.io/pel",
        ]
    );
    let read = dns::parse_repos(&set).unwrap();
    assert_eq!(read, [repos[1].clone(), repos[0].clone()], "by name");

    // what cannot be read back cannot be written
    assert_eq!(
        dns::repo_records(&authority, &[], 300).unwrap_err().code(),
        "record"
    );
    let twice = [
        repos[0].clone(),
        Repo {
            uri: "x:y".into(),
            ..repos[0].clone()
        },
    ];
    assert_eq!(
        dns::repo_records(&authority, &twice, 300)
            .unwrap_err()
            .code(),
        "record"
    );
    assert_eq!(
        Repo::new("Tools", "x:y").unwrap_err().code(),
        "invalid-name"
    );
    assert_eq!(
        Repo::new("tools", "no scheme").unwrap_err().code(),
        "record"
    );
    let unchecked = [Repo {
        name: "tools".into(),
        uri: "https://a;b".into(),
    }];
    assert_eq!(
        dns::repo_records(&authority, &unchecked, 300)
            .unwrap_err()
            .code(),
        "record"
    );
}

#[test]
fn signatures_are_written_and_read_back_and_still_verify() {
    let authority = domain("formae.io");
    let key = PrivateKey::generate(Algorithm::Ed25519).unwrap();
    let signer = Signer::new(key);
    let (linux, darwin) = (
        b"the linux build".as_slice(),
        b"the darwin build".as_slice(),
    );
    let builds = [
        build(
            &signer,
            "https://hub.example/bin/ops-1.4.0-linux-arm64",
            linux,
            &[("ver", "1.4.0"), ("os", "linux"), ("arch", "arm64")],
        ),
        build(
            &signer,
            "https://hub.example/bin/ops-1.4.0-darwin-arm64",
            darwin,
            &[("ver", "1.4.0"), ("os", "darwin"), ("arch", "arm64")],
        ),
    ];
    let set = dns::signed_records(&authority, "ops", &builds, 300).unwrap();
    assert_eq!(set.name, "ops._sig._opki.formae.io");
    assert_eq!(set.values.len(), 2);
    for value in &set.values {
        assert!(
            value.starts_with("v=opki1; k=sig; u=https://hub.example/bin/ops-1.4.0-"),
            "{value}"
        );
        assert!(
            value.ends_with("; os=linux; ver=1.4.0") || value.ends_with("; os=darwin; ver=1.4.0"),
            "{value}"
        );
        // one build is well inside what a provider allows for one value
        assert!(value.len() < 500, "{}", value.len());
    }

    let read = dns::parse_signed(&set).unwrap();
    assert_eq!(read.len(), 2);
    for one in &builds {
        assert!(read.contains(one), "{}", one.uri);
    }
    // a build is picked by its tags, and its envelope is over that build's bytes
    let pick = |os: &str| read.iter().find(|s| s.tags["os"] == os).unwrap();
    assert_eq!(pick("linux").envelope.digest, Digest::of(linux));
    assert_eq!(pick("darwin").envelope.digest, Digest::of(darwin));
    assert_eq!(
        pick("linux").envelope,
        builds[0].envelope,
        "the envelope is unchanged"
    );

    // the same build twice is published once
    let twice = [builds[0].clone(), builds[0].clone()];
    assert_eq!(
        dns::signed_records(&authority, "ops", &twice, 300)
            .unwrap()
            .values
            .len(),
        1
    );

    assert_eq!(
        dns::signed_records(&authority, "ops", &[], 300)
            .unwrap_err()
            .code(),
        "record"
    );
    assert_eq!(
        dns::signed_records(&authority, "Ops", &builds, 300)
            .unwrap_err()
            .code(),
        "invalid-name"
    );
    for (tag, value) in [
        ("alg", "x"),
        ("u", "x"),
        ("Ver", "1"),
        ("1st", "x"),
        ("", "x"),
        ("ver", ""),
        ("ver", "1 4"),
        ("ver", "1;4"),
        ("ver", "caf\u{e9}"),
    ] {
        let mut bad = builds[0].clone();
        bad.tags.insert(tag.to_string(), value.to_string());
        let err = dns::signed_records(&authority, "ops", &[bad], 300).unwrap_err();
        assert_eq!(err.code(), "record", "{tag:?}={value:?}");
    }
    let mut bad = builds[0].clone();
    bad.uri = "no scheme".into();
    assert_eq!(
        dns::signed_records(&authority, "ops", &[bad], 300)
            .unwrap_err()
            .code(),
        "record"
    );
}

#[test]
fn lookups_follow_delegation_and_prove_absence() {
    let p = pki(Algorithm::Ed25519);
    let formae = domain("formae.io");
    let signer = Signer::new(PrivateKey::generate(Algorithm::Ed25519).unwrap());
    let repos = [Repo::new("pel", "https://hub.example/repos/formae.io/pel").unwrap()];
    let builds = [build(
        &signer,
        "https://hub.example/bin/ops",
        b"ops",
        &[("ver", "1.4.0")],
    )];

    let mut zone = Zone::default();
    zone.publish(dns::desired_records(&formae, std::slice::from_ref(&p.root), 300, 3953).unwrap());
    let mut repo_set = dns::repo_records(&formae, &repos, 120).unwrap();
    repo_set.values.push("v=spf1 -all".into());
    zone.publish([
        repo_set,
        dns::signed_records(&formae, "ops", &builds, 90).unwrap(),
    ]);

    let found = run(dns::resolve_repos(&zone, &formae, NOW)).unwrap();
    assert_eq!(
        (found.domain.clone(), found.authority.clone()),
        (formae.clone(), formae.clone())
    );
    assert_eq!(found.records, repos);
    // the answer is good for the smallest TTL on the way to it
    assert_eq!(
        (found.fetched_at, found.expires_at),
        (NOW, NOW + Duration::seconds(120))
    );

    let found = run(dns::resolve_signed(&zone, &formae, "ops", NOW)).unwrap();
    assert_eq!(found.records, builds);
    assert_eq!(found.expires_at, NOW + Duration::seconds(90));

    // nothing published at the name: proven absent, so an empty answer and not an error
    let found = run(dns::resolve_signed(&zone, &formae, "formae", NOW)).unwrap();
    assert!(found.records.is_empty());
    assert_eq!(found.expires_at, NOW + Duration::seconds(60));
    assert_eq!(
        run(dns::resolve_signed(&zone, &formae, "Ops", NOW))
            .unwrap_err()
            .code(),
        "invalid-name"
    );

    // a hosted publisher: its records are under the authority it delegates to
    let (acme, hosted) = (domain("acme.com"), domain("acme-com.hosted.example"));
    let acme_repos = [Repo::new("tools", "https://hub.example/repos/acme.com/tools").unwrap()];
    zone.publish([dns::delegate_record(&acme, &hosted, 300)]);
    zone.publish(dns::desired_records(&hosted, std::slice::from_ref(&p.root), 300, 3953).unwrap());
    zone.publish([dns::repo_records(&hosted, &acme_repos, 300).unwrap()]);
    // what sits under the delegating domain's own name is not consulted
    zone.publish([dns::repo_records(&acme, &repos, 300).unwrap()]);
    let found = run(dns::resolve_repos(&zone, &acme, NOW)).unwrap();
    assert_eq!(
        (found.domain, found.authority),
        (acme.clone(), hosted.clone())
    );
    assert_eq!(found.records, acme_repos);

    // a domain with no opki records at all has no repositories to find
    let err = run(dns::resolve_repos(&zone, &domain("nobody.example"), NOW)).unwrap_err();
    assert_eq!(err.code(), "no-opki-records");
    // a lookup that fails is a failure, not an absence
    zone.failing = Some("_repo._opki.formae.io".into());
    assert_eq!(
        run(dns::resolve_repos(&zone, &formae, NOW))
            .unwrap_err()
            .code(),
        "lookup"
    );
    // and a malformed record fails the lookup
    zone.failing = None;
    zone.publish([set("_repo._opki.formae.io", &["v=opki1; k=repo; n=pel"])]);
    assert_eq!(
        run(dns::resolve_repos(&zone, &formae, NOW))
            .unwrap_err()
            .code(),
        "record"
    );
}

#[test]
fn repositories_and_signatures_are_published_and_pruned_with_the_rest() {
    let p = pki(Algorithm::Ed25519);
    let authority = domain("formae.io");
    let signer = Signer::new(PrivateKey::generate(Algorithm::Ed25519).unwrap());
    let repos = [Repo::new("pel", "https://hub.example/repos/formae.io/pel").unwrap()];
    let old = build(
        &signer,
        "https://hub.example/bin/ops-1.3.2",
        b"1.3.2",
        &[("ver", "1.3.2")],
    );
    let new = build(
        &signer,
        "https://hub.example/bin/ops-1.4.0",
        b"1.4.0",
        &[("ver", "1.4.0")],
    );

    let certs = dns::desired_records(&authority, std::slice::from_ref(&p.root), 300, 3953).unwrap();
    let with = |builds: &[Signed]| {
        let mut desired = certs.clone();
        desired.push(dns::repo_records(&authority, &repos, 300).unwrap());
        desired.push(dns::signed_records(&authority, "ops", builds, 300).unwrap());
        desired
    };

    let backend = MemoryBackend::new();
    let changes = run(dns::plan(
        &backend,
        &authority,
        &with(std::slice::from_ref(&old)),
    ))
    .unwrap();
    assert_eq!(
        changes.len(),
        4,
        "the root list, the root, the repositories and the signatures"
    );
    run(backend.apply(&changes)).unwrap();
    assert!(
        run(dns::plan(
            &backend,
            &authority,
            &with(std::slice::from_ref(&old))
        ))
        .unwrap()
        .is_empty()
    );

    // a release adds a build to the set
    let changes = run(dns::plan(
        &backend,
        &authority,
        &with(&[old.clone(), new.clone()]),
    ))
    .unwrap();
    assert!(
        matches!(changes.as_slice(), [Change::Upsert(set)] if set.name == "ops._sig._opki.formae.io" && set.values.len() == 2)
    );
    run(backend.apply(&changes)).unwrap();

    // pruning the old build rewrites the set without it
    let changes = run(dns::plan(
        &backend,
        &authority,
        &with(std::slice::from_ref(&new)),
    ))
    .unwrap();
    assert!(matches!(changes.as_slice(), [Change::Upsert(set)] if set.values.len() == 1));
    run(backend.apply(&changes)).unwrap();
    let published = dns::parse_signed(&backend.get("ops._sig._opki.formae.io").unwrap()).unwrap();
    assert_eq!(published, [new]);

    // and what is no longer wanted at all is deleted, like a revoked certificate
    let changes = run(dns::plan(&backend, &authority, &certs)).unwrap();
    let mut deleted: Vec<&str> = changes.iter().map(Change::name).collect();
    deleted.sort();
    assert!(changes.iter().all(|c| matches!(c, Change::Delete { .. })));
    assert_eq!(
        deleted,
        ["_repo._opki.formae.io", "ops._sig._opki.formae.io"]
    );
}

#[test]
fn a_pipeline_publishes_the_builds_it_signed_and_touches_nothing_else() {
    let authority = domain("formae.io");
    let signer = Signer::new(PrivateKey::generate(Algorithm::Ed25519).unwrap());
    let linux = "https://hub.example/get/binaries/linux-arm64/ops";
    let darwin = "https://hub.example/get/binaries/darwin-arm64/ops";
    let name = "ops._sig._opki.formae.io";
    let uris = |zone: &MemoryBackend| -> Vec<(String, String)> {
        let mut found: Vec<(String, String)> = dns::parse_signed(&zone.get(name).unwrap())
            .unwrap()
            .into_iter()
            .map(|one| (one.uri, one.tags["ver"].clone()))
            .collect();
        found.sort();
        found
    };

    // what the zone has otherwise: a certificate's record, and at the name a
    // value that is not opki's
    let zone = MemoryBackend::new();
    let other = TxtRrset {
        name: "aaaa._opki.formae.io".into(),
        ttl: 300,
        values: vec!["v=opki1; k=cert; p=1/1; c=AAAA".into()],
    };
    zone.insert(other.clone());

    // the first build: the record set is made, with the one record
    let first = build(&signer, linux, b"ops 1.4.0 linux", &[("ver", "1.4.0")]);
    let changes = run(dns::plan_signed(&zone, &authority, "ops", &[first], 300)).unwrap();
    assert!(matches!(changes.as_slice(), [Change::Upsert(set)] if set.name == name));
    run(zone.apply(&changes)).unwrap();
    assert_eq!(uris(&zone), [(linux.to_string(), "1.4.0".to_string())]);

    // a build at another place is added beside it
    let second = build(&signer, darwin, b"ops 1.4.0 darwin", &[("ver", "1.4.0")]);
    let changes = run(dns::plan_signed(&zone, &authority, "ops", &[second], 300)).unwrap();
    run(zone.apply(&changes)).unwrap();
    assert_eq!(
        uris(&zone),
        [
            (darwin.to_string(), "1.4.0".to_string()),
            (linux.to_string(), "1.4.0".to_string())
        ]
    );

    // a newer build at the place of an older one takes its place: what is at
    // a place is one file
    let newer = build(&signer, linux, b"ops 1.5.0 linux", &[("ver", "1.5.0")]);
    let changes = run(dns::plan_signed(
        &zone,
        &authority,
        "ops",
        std::slice::from_ref(&newer),
        300,
    ))
    .unwrap();
    run(zone.apply(&changes)).unwrap();
    assert_eq!(
        uris(&zone),
        [
            (darwin.to_string(), "1.4.0".to_string()),
            (linux.to_string(), "1.5.0".to_string())
        ]
    );
    // and published again, there is nothing to do
    assert!(
        run(dns::plan_signed(&zone, &authority, "ops", &[newer], 300))
            .unwrap()
            .is_empty()
    );
    // nothing else in the zone was read to be changed, or changed
    assert_eq!(zone.get("aaaa._opki.formae.io"), Some(other));
    assert_eq!(zone.all().len(), 2);

    // none to publish, and a name no record can have, are errors
    assert!(run(dns::plan_signed(&zone, &authority, "ops", &[], 300)).is_err());
    let again = build(&signer, linux, b"x", &[("ver", "1.0.0")]);
    assert!(
        run(dns::plan_signed(
            &zone,
            &authority,
            "Not A Label",
            &[again],
            300
        ))
        .is_err()
    );
}

#[test]
fn signatures_and_repositories_are_no_part_of_what_a_pki_is_published_with() {
    let authority = domain("formae.io");
    let signer = Signer::new(PrivateKey::generate(Algorithm::Ed25519).unwrap());
    let linux = "https://hub.example/get/binaries/linux-arm64/ops";
    let darwin = "https://hub.example/get/binaries/darwin-arm64/ops";
    let name = "ops._sig._opki.formae.io";

    // a pipeline published two builds
    let zone = MemoryBackend::new();
    let builds = [
        build(&signer, linux, b"linux", &[("ver", "1.4.0")]),
        build(&signer, darwin, b"darwin", &[("ver", "1.4.0")]),
    ];
    let changes = run(dns::plan_signed(&zone, &authority, "ops", &builds, 300)).unwrap();
    run(zone.apply(&changes)).unwrap();

    // making the zone match a PKI that knows nothing of them would delete
    // them, and with signatures left out of that it does not
    let roots = TxtRrset {
        name: "_opki.formae.io".into(),
        ttl: 300,
        values: vec![format!("v=opki1; k=root; id={}", "a".repeat(64))],
    };
    // and somebody said where a repository is
    let pel = dns::Repo::new("pel", "https://hub.example/formae.io/pel").unwrap();
    let changes = run(dns::plan_repos(&zone, &authority, &[pel], &[], 300)).unwrap();
    run(zone.apply(&changes)).unwrap();

    let planned = run(dns::plan(&zone, &authority, std::slice::from_ref(&roots))).unwrap();
    assert!(planned.iter().any(|change| change.name() == name));
    assert!(
        planned
            .iter()
            .any(|change| change.name() == "_repo._opki.formae.io")
    );
    let left = dns::only_certificates(planned, &authority);
    let names: Vec<&str> = left.iter().map(Change::name).collect();
    assert_eq!(names, ["_opki.formae.io"]);
    run(zone.apply(&left)).unwrap();
    assert!(zone.get("_repo._opki.formae.io").is_some());
    assert_eq!(
        dns::parse_signed(&zone.get(name).unwrap()).unwrap().len(),
        2
    );

    // a build is withdrawn by where it is, and the other stays
    let changes = run(dns::plan_withdrawn(
        &zone,
        &authority,
        "ops",
        &[linux.to_string()],
    ))
    .unwrap();
    run(zone.apply(&changes)).unwrap();
    let kept = dns::parse_signed(&zone.get(name).unwrap()).unwrap();
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].uri, darwin);
    // one that is not there is nothing to do
    assert!(
        run(dns::plan_withdrawn(
            &zone,
            &authority,
            "ops",
            &[linux.to_string()]
        ))
        .unwrap()
        .is_empty()
    );
    // and with the last withdrawn, the record set goes
    let changes = run(dns::plan_withdrawn(
        &zone,
        &authority,
        "ops",
        &[darwin.to_string()],
    ))
    .unwrap();
    assert_eq!(changes, [Change::Delete { name: name.into() }]);
    run(zone.apply(&changes)).unwrap();
    assert!(zone.get(name).is_none());
    assert!(zone.get("_opki.formae.io").is_some());
}

#[test]
fn repositories_are_added_replaced_and_removed_on_their_own() {
    let authority = domain("formae.io");
    let name = "_repo._opki.formae.io";
    let zone = MemoryBackend::new();
    let listed = |zone: &MemoryBackend| -> Vec<(String, String)> {
        dns::parse_repos(&zone.get(name).unwrap())
            .unwrap()
            .into_iter()
            .map(|repo| (repo.name, repo.uri))
            .collect()
    };
    let repo = |name: &str, uri: &str| dns::Repo::new(name, uri).unwrap();
    let publish = |add: &[dns::Repo], remove: &[&str]| {
        let remove: Vec<String> = remove.iter().map(ToString::to_string).collect();
        let changes = run(dns::plan_repos(&zone, &authority, add, &remove, 300)).unwrap();
        run(zone.apply(&changes)).unwrap();
        changes
    };

    publish(&[repo("pel", "https://hub.example/formae.io/pel")], &[]);
    publish(&[repo("tools", "https://hub.example/formae.io/tools")], &[]);
    assert_eq!(listed(&zone).len(), 2);
    // one of a name that is there takes its place, and the other stays
    publish(&[repo("pel", "s3://bucket/formae.io/pel")], &[]);
    assert_eq!(
        listed(&zone),
        [
            ("pel".to_string(), "s3://bucket/formae.io/pel".to_string()),
            (
                "tools".to_string(),
                "https://hub.example/formae.io/tools".to_string()
            )
        ]
    );
    // said again, there is nothing to do
    assert!(publish(&[repo("pel", "s3://bucket/formae.io/pel")], &[]).is_empty());
    // one is taken out, and one that is not there is nothing to do
    publish(&[], &["tools"]);
    assert_eq!(listed(&zone).len(), 1);
    assert!(publish(&[], &["tools"]).is_empty());
    // with the last taken out, the record set goes
    let changes = publish(&[], &["pel"]);
    assert_eq!(changes, [Change::Delete { name: name.into() }]);
    assert!(zone.get(name).is_none());
}
