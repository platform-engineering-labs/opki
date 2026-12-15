//! Other X.509 software accepts what opki produces. Skipped when `openssl` is not installed.

use opki::{Algorithm, Digest, PrivateKey, SigningKey, ca, sign_digest};
use std::{path::Path, process::Command};

fn openssl(dir: &Path, args: &[&str]) -> Option<(bool, String)> {
    let out = Command::new("openssl")
        .args(args)
        .current_dir(dir)
        .output()
        .ok()?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Some((out.status.success(), text))
}

#[test]
fn openssl_accepts_keys_chains_and_signatures() {
    let dir = std::env::temp_dir().join(format!("opki-interop-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    if openssl(&dir, &["version"]).is_none() {
        // CI sets this so that a missing openssl is a failure there, not a silent skip
        assert!(
            std::env::var_os("OPKI_REQUIRE_OPENSSL").is_none(),
            "openssl is required but was not found"
        );
        eprintln!("openssl not found; skipping");
        return;
    }
    let domain = "formae.io".parse().unwrap();
    for alg in [
        Algorithm::Ed25519,
        Algorithm::EcdsaP256,
        Algorithm::RsaSha256,
    ] {
        let new_key = || match alg {
            Algorithm::RsaSha256 => PrivateKey::generate_rsa(2048).unwrap(),
            a => PrivateKey::generate(a).unwrap(),
        };
        let (rk, ik, sk) = (new_key(), new_key(), new_key());
        let root = ca::root(&domain, &rk, ca::Params::named("root")).unwrap();
        let issuer = ca::issuer(
            &root,
            &rk,
            &ik.public_key_der(),
            ca::Params::named("issuer"),
        )
        .unwrap();
        let req = ca::Request::new(&sk, "release").unwrap();
        let signer = ca::signer_from_request(&issuer, &ik, &req, ca::Params::default()).unwrap();

        let write = |name: &str, text: String| std::fs::write(dir.join(name), text).unwrap();
        write("root.pem", root.to_pem());
        write("issuer.pem", issuer.to_pem());
        write("signer.pem", signer.to_pem());
        write("signer.key", sk.to_pkcs8_pem());
        write("request.pem", req.to_pem());

        // the private key loads, and its public half is the one in the certificate
        let (ok, text) = openssl(
            &dir,
            &[
                "pkey",
                "-in",
                "signer.key",
                "-pubout",
                "-outform",
                "DER",
                "-out",
                "pub.der",
            ],
        )
        .unwrap();
        assert!(ok, "{alg}: openssl pkey: {text}");
        assert_eq!(
            std::fs::read(dir.join("pub.der")).unwrap(),
            signer.public_key_der(),
            "{alg}"
        );

        // the request verifies
        let (ok, text) =
            openssl(&dir, &["req", "-in", "request.pem", "-verify", "-noout"]).unwrap();
        assert!(ok, "{alg}: openssl req: {text}");

        // the chain path-validates, strictly, for code signing and for this domain only
        let verify = |host: &str| {
            openssl(
                &dir,
                &[
                    "verify",
                    "-x509_strict",
                    "-purpose",
                    "codesign",
                    "-verify_hostname",
                    host,
                    "-CAfile",
                    "root.pem",
                    "-untrusted",
                    "issuer.pem",
                    "signer.pem",
                ],
            )
            .unwrap()
        };
        let (ok, text) = verify("formae.io");
        assert!(ok, "{alg}: openssl verify: {text}");
        let (ok, _) = verify("evil.example");
        assert!(!ok, "{alg}: the chain must not verify for another domain");

        // an envelope signature verifies with nothing but openssl and the certificate's key.
        // Ed25519 and RSA are checked; openssl wants ECDSA in DER, which is not the envelope form.
        let envelope = sign_digest(
            Digest::of(b"artifact"),
            &sk,
            time::OffsetDateTime::now_utc(),
        )
        .unwrap();
        std::fs::write(dir.join("msg"), envelope.signed_bytes()).unwrap();
        std::fs::write(dir.join("sig"), &envelope.sig).unwrap();
        let args: &[&str] = match alg {
            Algorithm::Ed25519 => &[
                "pkeyutl", "-verify", "-pubin", "-inkey", "pub.der", "-keyform", "DER", "-rawin",
                "-in", "msg", "-sigfile", "sig",
            ],
            Algorithm::RsaSha256 => &[
                "dgst",
                "-sha256",
                "-verify",
                "pub.der",
                "-keyform",
                "DER",
                "-signature",
                "sig",
                "msg",
            ],
            _ => continue,
        };
        let (ok, text) = openssl(&dir, args).unwrap();
        assert!(ok, "{alg}: openssl signature check: {text}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}
