//! The `opki` binary, end to end, without a network.

#![cfg(feature = "cli")]

use opki::{Certificate, Domain, DomainTrust, Envelope, dns};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    process::Command,
};

/// A PKI directory in a sandbox, with the `opki` binary to run in it.
struct Sandbox(pelz::sandbox::Sandbox);

impl std::ops::Deref for Sandbox {
    type Target = pelz::sandbox::Sandbox;

    fn deref(&self) -> &pelz::sandbox::Sandbox {
        &self.0
    }
}

impl Sandbox {
    fn new(name: &str) -> Sandbox {
        let sandbox = pelz::sandbox::Sandbox::new(env!("CARGO_BIN_EXE_opki"), name)
            // the developer's own settings must not reach the tests
            .without_env("OPKI_");
        std::fs::create_dir_all(sandbox.path("pki")).unwrap();
        Sandbox(sandbox)
    }

    fn config(&self, text: &str) {
        self.write("pki/opki.pkl", text);
    }

    fn cert(&self, rel: &str) -> Certificate {
        Certificate::from_pem(&std::fs::read_to_string(self.path(rel)).unwrap()).unwrap()
    }

    /// The snapshot a resolver would produce for what the directory publishes.
    fn snapshot(&self, domain: &str) -> PathBuf {
        let sets: Vec<dns::TxtRrset> =
            serde_json::from_value(self.json(&["dns", "records"])).unwrap();
        let domain: Domain = domain.parse().unwrap();
        let authority = sets
            .iter()
            .find_map(|s| s.name.strip_prefix("_opki."))
            .unwrap()
            .parse::<Domain>()
            .unwrap();
        let roots = match dns::parse_published(
            &authority,
            sets.iter()
                .find(|s| s.name == dns::opki_name(&authority))
                .unwrap(),
        )
        .unwrap()
        {
            dns::Published::Roots(r) => r,
            other => panic!("{other:?}"),
        };
        let listed: Vec<serde_json::Value> =
            serde_json::from_value(self.json(&["ca", "list"])).unwrap();
        let certs = listed
            .iter()
            .map(|c| {
                let id = c["key_id"].as_str().unwrap().parse().unwrap();
                let set = sets
                    .iter()
                    .find(|s| s.name == dns::cert_name(&authority, &id))
                    .unwrap();
                dns::parse_cert(&id, set).unwrap()
            })
            .collect();
        let now = time::OffsetDateTime::now_utc();
        let trust = DomainTrust {
            domain,
            authority,
            roots,
            certs,
            fetched_at: now,
            expires_at: now + time::Duration::hours(1),
        };
        let path = self.path("snapshot.json");
        std::fs::write(&path, trust.to_json()).unwrap();
        path
    }
}

fn mode(path: &Path) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        0o600
    }
}

#[test]
fn help_and_version() {
    let s = Sandbox::new("help");
    assert!(s.ok(&["--version"]).starts_with("opki "));
    let help = s.ok(&[]);
    for word in ["ca", "cert", "csr", "sign", "verify", "dns"] {
        assert!(help.contains(word), "help should mention {word}");
    }
}

#[test]
fn author_sign_verify_renew_revoke() {
    let s = Sandbox::new("flow");
    s.config("domain = \"acme.com\"\n");

    // a hierarchy, one certificate at a time
    let out = s.ok(&["ca", "init"]);
    assert!(out.contains("created root \"root\" for acme.com"));
    s.ok(&["ca", "issuer", "issuer-2026"]);
    s.ok(&["ca", "signer", "release"]);
    assert_eq!(mode(&s.path("pki/roots/root.key.pem")), 0o600);
    assert_eq!(mode(&s.path("pki/signers/release.key.pem")), 0o600);

    let listed = s.json(&["ca", "list"]);
    let rows = listed.as_array().unwrap();
    assert_eq!(
        rows.iter()
            .map(|r| r["role"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["root", "issuer", "signer"]
    );
    assert!(
        rows.iter()
            .all(|r| r["domain"] == "acme.com" && r["algorithm"] == "ed25519")
    );
    let table = s.ok(&["ca", "list"]);
    assert!(table.contains("issuer-2026") && table.contains("KEY ID"));

    let shown = s.json(&["cert", "show", "pki/signers/release.cert.pem"]);
    assert_eq!(shown["role"], "signer");
    assert_eq!(shown["issuer_key_id"], rows[1]["key_id"]);

    // names are not reused, and nothing is overwritten
    assert!(s.err(&["ca", "init"]).contains("already exists"));
    assert!(
        s.err(&["ca", "signer", "release"])
            .contains("already exists")
    );

    // sign: the default signer, a named signer and a bare key all work
    std::fs::write(s.path("artifact.bin"), b"some released bytes").unwrap();
    assert!(
        s.ok(&["sign", "artifact.bin"])
            .contains("wrote artifact.bin.opki.json")
    );
    let envelope =
        Envelope::from_json(&std::fs::read_to_string(s.path("artifact.bin.opki.json")).unwrap())
            .unwrap();
    assert_eq!(
        envelope.key_id.to_string(),
        rows[2]["key_id"].as_str().unwrap()
    );
    s.ok(&[
        "sign",
        "artifact.bin",
        "--signer",
        "release",
        "-o",
        "named.json",
    ]);
    s.ok(&[
        "sign",
        "artifact.bin",
        "--key",
        "pki/signers/release.key.pem",
        "-o",
        "bare.json",
    ]);

    // verify offline against a snapshot of what the directory publishes
    let snapshot = s.snapshot("acme.com");
    let snap = snapshot.to_str().unwrap();
    let out = s.ok(&[
        "verify",
        "artifact.bin",
        "--publisher",
        "acme.com",
        "--trust",
        snap,
    ]);
    assert!(
        out.contains("OK  artifact.bin.opki.json")
            && out.contains("signed for acme.com by \"release\"")
    );
    let report = s.json(&[
        "verify",
        "artifact.bin",
        "--sig",
        "named.json",
        "--publisher",
        "acme.com",
        "--trust",
        snap,
    ]);
    assert_eq!(report["valid"], true);
    assert_eq!(
        report["signatures"][0]["verified"]["signer"]["name"],
        "release"
    );

    // the wrong publisher, a changed file, and an unknown publisher all fail with a reason
    let report = s.run(&[
        "--json",
        "verify",
        "artifact.bin",
        "--publisher",
        "evil.example",
        "--trust",
        snap,
    ]);
    assert!(!report.status.success());
    let body: serde_json::Value = serde_json::from_slice(&report.stdout).unwrap();
    assert_eq!(body["signatures"][0]["code"], "offline");
    std::fs::write(s.path("tampered.bin"), b"some released bytes!").unwrap();
    let out = s.run(&[
        "verify",
        "tampered.bin",
        "--sig",
        "artifact.bin.opki.json",
        "--publisher",
        "acme.com",
        "--trust",
        snap,
    ]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("different artifact"));

    // several signatures: one valid is enough, and each is reported
    std::fs::write(
        s.path("junk.json"),
        std::fs::read_to_string(s.path("bare.json"))
            .unwrap()
            .replace("\"sig\": \"", "\"sig\": \"AAAA"),
    )
    .unwrap();
    let report = s.json(&[
        "verify",
        "artifact.bin",
        "--sig",
        "junk.json",
        "--sig",
        "bare.json",
        "--publisher",
        "acme.com",
        "--trust",
        snap,
    ]);
    assert_eq!(report["valid"], true);
    assert_eq!(report["signatures"][0]["valid"], false);
    assert_eq!(report["signatures"][1]["valid"], true);

    // stdin in, stdout out
    let piped = Command::new(env!("CARGO_BIN_EXE_opki"))
        .args(["sign", "-", "--key", "pki/signers/release.key.pem"])
        .current_dir(s.root())
        .stdin(std::fs::File::open(s.path("artifact.bin")).unwrap())
        .output()
        .unwrap();
    assert!(piped.status.success());
    assert_eq!(
        Envelope::from_json(std::str::from_utf8(&piped.stdout).unwrap())
            .unwrap()
            .digest,
        envelope.digest
    );

    // renew: same key, later expiry, file replaced
    let before = s.cert("pki/signers/release.cert.pem");
    assert!(
        s.ok(&["ca", "renew", "release", "--validity", "2y"])
            .contains("renewed signer \"release\"")
    );
    let after = s.cert("pki/signers/release.cert.pem");
    assert_eq!(after.key_id(), before.key_id());
    assert_eq!(after.not_before(), before.not_before());
    assert!(after.not_after() > before.not_after());
    // by key id prefix, and for a root
    s.ok(&[
        "ca",
        "renew",
        &before.key_id().to_string()[..12],
        "--validity",
        "3y",
    ]);
    s.ok(&["ca", "renew", "root", "--validity", "11y"]);
    // the earlier signature still verifies against the renewed certificate
    let snapshot = s.snapshot("acme.com");
    s.ok(&[
        "verify",
        "artifact.bin",
        "--publisher",
        "acme.com",
        "--trust",
        snapshot.to_str().unwrap(),
    ]);

    // revoke the signer: it leaves what is published and lands in revoked/
    assert!(
        s.ok(&["ca", "revoke", "release"])
            .contains("revoked signer \"release\"")
    );
    assert_eq!(s.json(&["ca", "list"]).as_array().unwrap().len(), 2);
    assert!(!s.path("pki/signers/release.cert.pem").exists());
    assert_eq!(std::fs::read_dir(s.path("pki/revoked")).unwrap().count(), 2);
    let snapshot = s.snapshot("acme.com");
    let out = s.run(&[
        "verify",
        "artifact.bin",
        "--publisher",
        "acme.com",
        "--trust",
        snapshot.to_str().unwrap(),
    ]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("no published signer certificate"));

    // revoking a root with certificates beneath it asks first, and without a terminal refuses
    s.ok(&["ca", "signer", "ci"]);
    assert!(
        s.err(&["ca", "revoke", "root"])
            .contains("also revokes the 2 certificate(s) beneath it")
    );
    assert_eq!(s.json(&["ca", "list"]).as_array().unwrap().len(), 3);
    s.ok(&["ca", "revoke", "root", "--yes"]);
    assert!(s.json(&["ca", "list"]).as_array().unwrap().is_empty());
}

#[test]
fn requests_keep_the_key_with_its_holder() {
    let s = Sandbox::new("csr");
    s.config("domain = \"acme.com\"\nalgorithm = \"ecdsa-p256\"\n");
    s.ok(&["ca", "init"]);
    s.ok(&["ca", "issuer", "issuer"]);

    // the key holder's side needs no PKI directory
    std::fs::create_dir_all(s.path("holder")).unwrap();
    let report = s.json(&[
        "--dir",
        "/nonexistent",
        "csr",
        "ci",
        "--key",
        "holder/ci.key.pem",
        "-o",
        "holder/ci.csr.pem",
    ]);
    assert_eq!(report["key_generated"], true);
    assert_eq!(report["algorithm"], "ed25519");
    assert_eq!(mode(&s.path("holder/ci.key.pem")), 0o600);
    // asking again reuses the key
    let again = s.json(&[
        "csr",
        "ci",
        "--key",
        "holder/ci.key.pem",
        "-o",
        "holder/ci.csr.pem",
    ]);
    assert_eq!(again["key_generated"], false);
    assert_eq!(again["key_id"], report["key_id"]);

    // the issuing side writes only the certificate
    s.ok(&["ca", "signer", "ci", "--csr", "holder/ci.csr.pem"]);
    assert!(s.path("pki/signers/ci.cert.pem").exists());
    assert!(!s.path("pki/signers/ci.key.pem").exists());
    let cert = s.cert("pki/signers/ci.cert.pem");
    assert_eq!(
        cert.key_id().to_string(),
        report["key_id"].as_str().unwrap()
    );

    // so signing by name cannot work there, and says how to sign instead
    std::fs::write(s.path("a"), b"a").unwrap();
    assert!(
        s.err(&["sign", "a", "--signer", "ci"])
            .contains("sign with --key")
    );
    s.ok(&["sign", "a", "--key", "holder/ci.key.pem"]);
    let snapshot = s.snapshot("acme.com");
    s.ok(&[
        "verify",
        "a",
        "--publisher",
        "acme.com",
        "--trust",
        snapshot.to_str().unwrap(),
    ]);

    // an issuer under a root whose key is kept elsewhere
    std::fs::create_dir_all(s.path("offline")).unwrap();
    std::fs::rename(
        s.path("pki/roots/root.key.pem"),
        s.path("offline/root.key.pem"),
    )
    .unwrap();
    assert!(
        s.err(&["ca", "issuer", "second"])
            .contains("say where it is")
    );
    s.ok(&[
        "ca",
        "issuer",
        "second",
        "--root-key",
        "offline/root.key.pem",
    ]);
    assert!(
        s.err(&["ca", "issuer", "third", "--root-key", "holder/ci.key.pem"])
            .contains("is not the key of root")
    );
    // with two issuers, a signer has to say which
    assert!(
        s.err(&["ca", "signer", "x"])
            .contains("choose one with --issuer")
    );
    s.ok(&["ca", "signer", "x", "--issuer", "second"]);
    assert_eq!(
        s.cert("pki/signers/x.cert.pem").issuer_key_id(),
        s.cert("pki/issuers/second.cert.pem").key_id()
    );
}

#[test]
fn a_ttl_is_said_for_each_kind_of_record() {
    let s = Sandbox::new("ttls");
    // one of the two: the other is its default
    s.config("domain = \"acme.com\"\ndns {\n  ttl { pki = 900 }\n}\n");
    assert!(
        s.ok(&["repo", "record", "pel", "s3://bucket/acme.com/pel"])
            .contains(" 300 IN TXT ")
    );
    // one number for every record, as it was, says how it is written now
    s.config("domain = \"acme.com\"\ndns {\n  ttl = 300\n}\n");
    let said = s.err(&["repo", "record", "pel", "s3://bucket/acme.com/pel"]);
    assert!(said.contains("ttl { pki = 300; records = 300 }"), "{said}");
    // and what is neither says what it takes
    s.config("domain = \"acme.com\"\ndns {\n  ttl { bogus = 1 }\n}\n");
    let said = s.err(&["repo", "record", "pel", "s3://bucket/acme.com/pel"]);
    assert!(said.contains("takes `pki` and `records`"), "{said}");
}

#[test]
fn config_defaults_and_flags() {
    let s = Sandbox::new("config");
    s.config(
        r#"
domain = "acme.com"
authority = "acme-com.hosted.platform.engineering"
algorithm = "rsa-sha256"
rsaBits = 2048
validity {
  root = "5y"
  signer = "30d"
}
dns {
  ttl {
    pki = 120
    records = 45
  }
}
"#,
    );
    s.ok(&["ca", "init", "--name", "r1"]);
    s.ok(&["ca", "issuer", "i1", "--alg", "ecdsa-p256"]);
    s.ok(&[
        "ca",
        "signer",
        "s1",
        "--alg",
        "ed25519",
        "--validity",
        "12h",
    ]);
    let (root, issuer, signer) = (
        s.cert("pki/roots/r1.cert.pem"),
        s.cert("pki/issuers/i1.cert.pem"),
        s.cert("pki/signers/s1.cert.pem"),
    );
    assert_eq!(root.algorithm().as_str(), "rsa-sha256");
    assert_eq!(root.public_key_der().len(), 294, "a 2048-bit RSA key");
    assert_eq!(
        root.not_after() - root.not_before(),
        time::Duration::days(5 * 365)
    );
    assert_eq!(issuer.algorithm().as_str(), "ecdsa-p256");
    assert_eq!(
        issuer.not_after() - issuer.not_before(),
        time::Duration::days(730),
        "no validity configured: the default"
    );
    assert_eq!(signer.algorithm().as_str(), "ed25519");
    assert_eq!(
        signer.not_after() - signer.not_before(),
        time::Duration::hours(12)
    );

    // records are published under the authority, with the configured TTL, and name the domain
    let zone = s.ok(&["dns", "records"]);
    let lines: Vec<&str> = zone.lines().collect();
    assert_eq!(lines.len(), 4);
    assert!(
        lines
            .iter()
            .all(|l| l
                .contains("_opki.acme-com.hosted.platform.engineering. 120 IN TXT \"v=opki1; "))
    );
    assert!(lines[0].starts_with(
        "_opki.acme-com.hosted.platform.engineering. 120 IN TXT \"v=opki1; k=root; id="
    ));
    // long values are cut into 255-byte strings
    assert!(zone.contains("\" \""));
    // repository and signature records have a TTL of their own
    assert!(
        s.ok(&["repo", "record", "pel", "s3://bucket/acme.com/pel"])
            .contains(" 45 IN TXT ")
    );
    assert!(
        s.ok(&["dns", "records", "--ttl", "5"])
            .contains(" 5 IN TXT ")
    );

    // the delegate record, printed for a provider with no backend
    let record = s.ok(&[
        "dns",
        "delegate",
        "acme.com",
        "--to",
        "acme-com.hosted.platform.engineering",
    ]);
    assert_eq!(
        record,
        "_opki.acme.com. 3600 IN TXT \"v=opki1; k=delegate; d=acme-com.hosted.platform.engineering\"\n"
    );
    assert!(
        s.err(&["dns", "delegate", "acme.com", "--to", "acme.com"])
            .contains("cannot delegate to itself")
    );

    // a second root for rotation is listed next to the first
    s.ok(&["ca", "init", "--name", "r2", "--alg", "ed25519"]);
    let sets: Vec<dns::TxtRrset> = serde_json::from_value(s.json(&["dns", "records"])).unwrap();
    assert_eq!(sets[0].values.len(), 2);
    let names: BTreeSet<&str> = sets.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(names.len(), 5);
}

#[test]
fn mistakes_are_explained() {
    let s = Sandbox::new("errors");
    // no opki.pkl
    assert!(s.err(&["ca", "init"]).contains("opki.pkl"));
    // an opki.pkl that is wrong
    s.config("domain = \"not a domain\"\n");
    assert!(s.err(&["ca", "init"]).contains("invalid domain"));
    s.config("domain = \"acme.com\"\nalgorithim = \"ed25519\"\n");
    assert!(s.err(&["ca", "init"]).contains("unknown field"));
    s.config("domain = \"acme.com\"\n");
    assert!(
        s.err(&["ca", "init", "--validity", "soon"])
            .contains("invalid duration")
    );
    // nothing to issue under, sign with, or publish through
    assert!(s.err(&["ca", "issuer", "i"]).contains("there is no root"));
    std::fs::write(s.path("a"), b"a").unwrap();
    assert!(s.err(&["sign", "a"]).contains("there is no signer"));
    assert!(
        s.err(&["ca", "renew", "nobody"])
            .contains("no certificate named")
    );
    assert!(s.err(&["dns", "plan"]).contains("no DNS backend"));
    assert!(
        s.err(&["dns", "plan", "--backend", "bind"])
            .contains("unknown DNS backend")
    );
    // verify needs a signature and a publisher
    assert!(
        s.err(&[
            "verify",
            "a",
            "--publisher",
            "acme.com",
            "--trust",
            "none.json"
        ])
        .contains("a.opki.json")
    );
    assert!(s.err(&["verify", "a"]).contains("--publisher"));
    // a certificate for another domain in the directory is caught before publishing
    s.ok(&["ca", "init"]);
    s.config("domain = \"other.com\"\n");
    assert!(s.err(&["dns", "records"]).contains("belongs to acme.com"));
    // --json errors are JSON too
    let out = s.run(&["--json", "dns", "records"]);
    let body: serde_json::Value = serde_json::from_slice(&out.stderr).unwrap();
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("belongs to acme.com")
    );
}

#[test]
fn repositories_and_signatures_are_published_on_their_own() {
    use opki::{Digest, VerifyPolicy, verify_digest};

    let s = Sandbox::new("published");
    s.config("domain = \"acme.com\"\n");
    s.ok(&["ca", "init"]);
    s.ok(&["ca", "issuer", "issuer-2026"]);
    s.ok(&["ca", "signer", "release"]);
    s.write("ops-linux", "the linux build");

    // where a repository is, is a record of its own, and no part of what the
    // directory is published with
    let said = s.json(&["repo", "record", "pel", "s3://bucket/acme.com/pel"]);
    assert_eq!(said["record"]["name"], "_repo._opki.acme.com");
    let record: dns::TxtRrset = serde_json::from_value(said["record"].clone()).unwrap();
    let repos = dns::parse_repos(&record).unwrap();
    assert_eq!(
        (repos[0].name.as_str(), repos[0].uri.as_str()),
        ("pel", "s3://bucket/acme.com/pel")
    );
    assert!(s.ok(&["repo", "record", "pel", "s3://bucket/acme.com/pel"]).contains(
        "_repo._opki.acme.com. 300 IN TXT \"v=opki1; k=repo; n=pel; u=s3://bucket/acme.com/pel\""
    ));
    let sets: Vec<dns::TxtRrset> = serde_json::from_value(s.json(&["dns", "records"])).unwrap();
    assert!(sets.iter().all(|set| set.name != "_repo._opki.acme.com"));
    assert!(
        s.err(&["repo", "record", "Tools", "https://hub.example/x"])
            .contains("invalid name")
    );

    // a signature of a build is made with the signing key and no more, and
    // is a record of its own: nothing of it is kept in the directory
    let linux = "https://hub.example/get/binaries/linux-arm64/ops";
    let key = s.path("pki/signers/release.key.pem");
    let key = key.to_str().unwrap();
    let build = [
        "sig",
        "record",
        "ops-linux",
        "--name",
        "ops",
        "--uri",
        linux,
        "--key",
        key,
    ];
    let mut tagged = build.to_vec();
    tagged.extend([
        "--tag",
        "ver=1.4.0",
        "--tag",
        "os=linux",
        "--tag",
        "arch=arm64",
    ]);
    let signed = s.json(&tagged);
    assert_eq!(signed["record"]["name"], "ops._sig._opki.acme.com");
    assert_eq!(signed["signed"]["tags"]["os"], "linux");
    assert!(!s.path("pki/sigs").exists());
    assert!(!s.path("ops-linux.opki.json").exists());
    assert!(s.ok(&tagged).contains(
        "ops._sig._opki.acme.com. 300 IN TXT \"v=opki1; k=sig; u=https://hub.example/get/binaries/linux-arm64/ops"
    ));
    // and is no part of what the directory is published with
    let sets: Vec<dns::TxtRrset> = serde_json::from_value(s.json(&["dns", "records"])).unwrap();
    assert!(sets.iter().all(|set| !set.name.contains("._sig.")));

    // what it says verifies for the publisher
    let record: dns::TxtRrset = serde_json::from_value(signed["record"].clone()).unwrap();
    let builds = dns::parse_signed(&record).unwrap();
    assert_eq!(builds.len(), 1);
    assert_eq!(builds[0].uri, linux);
    let digest = Digest::of(b"the linux build");
    assert_eq!(builds[0].envelope.digest, digest);
    let snapshot = s.snapshot("acme.com");
    let trust = DomainTrust::from_json(&std::fs::read_to_string(snapshot).unwrap()).unwrap();
    let publisher: Domain = "acme.com".parse().unwrap();
    let policy = VerifyPolicy::at(time::OffsetDateTime::now_utc());
    let verified = verify_digest(digest, &builds[0].envelope, &publisher, &trust, &policy).unwrap();
    assert_eq!(verified.signer.name(), "release");

    // the domain is said where there is no directory to say it
    let elsewhere = [
        "--dir",
        "nowhere",
        "sig",
        "record",
        "ops-linux",
        "--name",
        "ops",
        "--uri",
        linux,
        "--key",
        key,
    ];
    assert!(s.err(&elsewhere).contains("--domain"));
    let mut said = elsewhere.to_vec();
    said.extend(["--domain", "other.example"]);
    assert!(s.ok(&said).contains("ops._sig._opki.other.example."));

    // mistakes are explained
    let with = |more: &[&'static str]| {
        let mut all = build.to_vec();
        all.extend(more.iter().copied());
        all
    };
    assert!(
        s.err(&["sig", "record", "ops-linux", "--name", "ops", "--key", key])
            .contains("--uri")
    );
    assert!(
        s.err(&["sig", "record", "ops-linux", "--uri", linux, "--key", key])
            .contains("--name")
    );
    assert!(
        s.err(&[
            "sig",
            "record",
            "ops-linux",
            "--name",
            "Ops",
            "--uri",
            linux,
            "--key",
            key
        ])
        .contains("invalid name")
    );
    assert!(
        s.err(&[
            "sig",
            "record",
            "ops-linux",
            "--name",
            "ops",
            "--uri",
            "hub.example/ops",
            "--key",
            key
        ])
        .contains("scheme")
    );
    assert!(s.err(&with(&["--tag", "ver"])).contains("TAG=VALUE"));
    assert!(
        s.err(&with(&["--tag", "ver=1", "--tag", "ver=2"]))
            .contains("twice")
    );
    assert!(s.err(&with(&["--tag", "alg=x"])).contains("opki's own"));
    // signing a file to keep beside it knows nothing of names
    assert!(
        s.err(&["sign", "ops-linux", "--name", "ops"])
            .contains("--name")
    );
    // repositories were said in opki.pkl once, and one that still is says where they went
    s.config("domain = \"acme.com\"\nrepos {\n  [\"tools\"] = \"https://hub.example/x\"\n}\n");
    assert!(s.err(&["dns", "records"]).contains("opki repo add"));
}
