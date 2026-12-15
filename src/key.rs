use crate::{Error, KeyId, Result};
use aws_lc_rs::{
    encoding::AsDer,
    rand::SystemRandom,
    rsa::KeySize,
    signature::{self, EcdsaKeyPair, Ed25519KeyPair, KeyPair as _, RsaKeyPair, UnparsedPublicKey},
};
use std::{fmt, str::FromStr};
use x509_parser::{prelude::FromDer, public_key::PublicKey, x509::SubjectPublicKeyInfo};

const OID_ED25519: &str = "1.3.101.112";
const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const OID_P256: &str = "1.2.840.10045.3.1.7";
const OID_RSA: &str = "1.2.840.113549.1.1.1";

/// Smallest and largest RSA modulus accepted anywhere, in bits.
pub(crate) const RSA_MIN_BITS: usize = 2048;
pub(crate) const RSA_MAX_BITS: usize = 4096;

/// A signature algorithm, which also fixes the key type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Algorithm {
    /// Pure Ed25519 (RFC 8032). 64-byte signatures.
    Ed25519,
    /// ECDSA on NIST P-256 with SHA-256. Envelope signatures are fixed-width `r || s`, 64 bytes.
    EcdsaP256,
    /// RSASSA-PKCS1-v1_5 with SHA-256, 2048 to 4096-bit keys.
    RsaSha256,
}

impl Algorithm {
    pub fn as_str(self) -> &'static str {
        match self {
            Algorithm::Ed25519 => "ed25519",
            Algorithm::EcdsaP256 => "ecdsa-p256",
            Algorithm::RsaSha256 => "rsa-sha256",
        }
    }
}

impl FromStr for Algorithm {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "ed25519" => Ok(Algorithm::Ed25519),
            "ecdsa-p256" => Ok(Algorithm::EcdsaP256),
            "rsa-sha256" => Ok(Algorithm::RsaSha256),
            other => Err(Error::UnknownAlgorithm(other.to_string())),
        }
    }
}

impl fmt::Display for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl serde::Serialize for Algorithm {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

impl<'de> serde::Deserialize<'de> for Algorithm {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = <std::borrow::Cow<'de, str>>::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// Something that can sign: a [`PrivateKey`] held in memory, or later a key in a KMS or HSM.
pub trait SigningKey {
    fn algorithm(&self) -> Algorithm;

    /// The public key as a DER `SubjectPublicKeyInfo`.
    fn public_key_der(&self) -> Vec<u8>;

    /// Sign `message`, returning the signature in the encoding the algorithm's envelope uses:
    /// 64 bytes for Ed25519, fixed-width `r || s` (64 bytes) for ECDSA P-256, and
    /// modulus-length bytes for RSA. An implementation whose backend returns ASN.1 DER
    /// ECDSA signatures must convert them.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>>;

    fn key_id(&self) -> KeyId {
        KeyId::of_public_key_der(&self.public_key_der())
    }
}

impl<K: SigningKey + ?Sized> SigningKey for &K {
    fn algorithm(&self) -> Algorithm {
        (**self).algorithm()
    }
    fn public_key_der(&self) -> Vec<u8> {
        (**self).public_key_der()
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        (**self).sign(message)
    }
}

impl<K: SigningKey + ?Sized> SigningKey for Box<K> {
    fn algorithm(&self) -> Algorithm {
        (**self).algorithm()
    }
    fn public_key_der(&self) -> Vec<u8> {
        (**self).public_key_der()
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        (**self).sign(message)
    }
}

enum Inner {
    Ed25519(Ed25519KeyPair),
    EcdsaP256(EcdsaKeyPair),
    Rsa(RsaKeyPair),
}

/// A private key held in memory. Stored on disk as unencrypted PKCS#8 PEM.
pub struct PrivateKey {
    inner: Inner,
    pkcs8_der: Vec<u8>,
    public_key_der: Vec<u8>,
}

impl PrivateKey {
    /// Generate a key. RSA keys are 3072 bits; use [`PrivateKey::generate_rsa`] for another size.
    pub fn generate(algorithm: Algorithm) -> Result<PrivateKey> {
        match algorithm {
            Algorithm::Ed25519 => {
                let kp = Ed25519KeyPair::generate().map_err(|_| Error::KeyGeneration)?;
                let der = kp.to_pkcs8v1().map_err(|_| Error::KeyGeneration)?;
                PrivateKey::from_pkcs8_der(der.as_ref())
            }
            Algorithm::EcdsaP256 => {
                let kp = EcdsaKeyPair::generate(&signature::ECDSA_P256_SHA256_FIXED_SIGNING)
                    .map_err(|_| Error::KeyGeneration)?;
                let der = kp.to_pkcs8v1().map_err(|_| Error::KeyGeneration)?;
                PrivateKey::from_pkcs8_der(der.as_ref())
            }
            Algorithm::RsaSha256 => PrivateKey::generate_rsa(3072),
        }
    }

    /// Generate an RSA key of 2048, 3072 or 4096 bits.
    pub fn generate_rsa(bits: usize) -> Result<PrivateKey> {
        let size = match bits {
            2048 => KeySize::Rsa2048,
            3072 => KeySize::Rsa3072,
            4096 => KeySize::Rsa4096,
            other => return Err(Error::RsaKeySize(other)),
        };
        let kp = RsaKeyPair::generate(size).map_err(|_| Error::KeyGeneration)?;
        let der = AsDer::<aws_lc_rs::encoding::Pkcs8V1Der>::as_der(&kp)
            .map_err(|_| Error::KeyGeneration)?;
        PrivateKey::from_pkcs8_der(der.as_ref())
    }

    /// Load a PKCS#8 private key. The algorithm is read from the key itself.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<PrivateKey> {
        let x509 = |r: std::result::Result<aws_lc_rs::encoding::PublicKeyX509Der<'static>, _>| {
            r.map(|d: aws_lc_rs::encoding::PublicKeyX509Der<'static>| d.as_ref().to_vec())
                .map_err(|_: aws_lc_rs::error::Unspecified| {
                    Error::InvalidKey("cannot encode public key".into())
                })
        };
        let (inner, public_key_der) = if let Ok(kp) = Ed25519KeyPair::from_pkcs8(der) {
            let spki = x509(kp.public_key().as_der())?;
            (Inner::Ed25519(kp), spki)
        } else if let Ok(kp) =
            EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, der)
        {
            let spki = x509(kp.public_key().as_der())?;
            (Inner::EcdsaP256(kp), spki)
        } else if let Ok(kp) = RsaKeyPair::from_pkcs8(der) {
            let bits = kp.public_modulus_len() * 8;
            if !(RSA_MIN_BITS..=RSA_MAX_BITS).contains(&bits) {
                return Err(Error::RsaKeySize(bits));
            }
            let spki = x509(kp.public_key().as_der())?;
            (Inner::Rsa(kp), spki)
        } else {
            return Err(Error::InvalidKey(
                "not a PKCS#8 Ed25519, ECDSA P-256 or RSA private key".into(),
            ));
        };
        Ok(PrivateKey {
            inner,
            pkcs8_der: der.to_vec(),
            public_key_der,
        })
    }

    /// Load a key from PKCS#8 PEM (`-----BEGIN PRIVATE KEY-----`).
    pub fn from_pkcs8_pem(pem_text: &str) -> Result<PrivateKey> {
        let block = pem::parse(pem_text).map_err(|e| Error::Pem(e.to_string()))?;
        if block.tag() != "PRIVATE KEY" {
            return Err(Error::Pem(format!(
                "expected a PRIVATE KEY block, found {}",
                block.tag()
            )));
        }
        PrivateKey::from_pkcs8_der(block.contents())
    }

    pub fn to_pkcs8_der(&self) -> &[u8] {
        &self.pkcs8_der
    }

    pub fn to_pkcs8_pem(&self) -> String {
        pem::encode_config(
            &pem::Pem::new("PRIVATE KEY", self.pkcs8_der.clone()),
            pem::EncodeConfig::new().set_line_ending(pem::LineEnding::LF),
        )
    }
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PrivateKey({}, {})", self.algorithm(), self.key_id())
    }
}

impl SigningKey for PrivateKey {
    fn algorithm(&self) -> Algorithm {
        match self.inner {
            Inner::Ed25519(_) => Algorithm::Ed25519,
            Inner::EcdsaP256(_) => Algorithm::EcdsaP256,
            Inner::Rsa(_) => Algorithm::RsaSha256,
        }
    }

    fn public_key_der(&self) -> Vec<u8> {
        self.public_key_der.clone()
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        match &self.inner {
            Inner::Ed25519(kp) => Ok(kp.sign(message).as_ref().to_vec()),
            Inner::EcdsaP256(kp) => kp
                .sign(&SystemRandom::new(), message)
                .map(|s| s.as_ref().to_vec())
                .map_err(|_| Error::Signing),
            Inner::Rsa(kp) => {
                let mut sig = vec![0u8; kp.public_modulus_len()];
                kp.sign(
                    &signature::RSA_PKCS1_SHA256,
                    &SystemRandom::new(),
                    message,
                    &mut sig,
                )
                .map_err(|_| Error::Signing)?;
                Ok(sig)
            }
        }
    }
}

/// What is needed from a `SubjectPublicKeyInfo` to verify with it.
pub(crate) struct PublicKeyInfo {
    pub algorithm: Algorithm,
    /// The contents of the `subjectPublicKey` bit string.
    pub raw: Vec<u8>,
}

/// Read the algorithm and raw key out of a DER `SubjectPublicKeyInfo`, rejecting
/// anything opki does not implement.
pub(crate) fn parse_public_key(spki_der: &[u8]) -> Result<PublicKeyInfo> {
    let (rest, spki) = SubjectPublicKeyInfo::from_der(spki_der)
        .map_err(|_| Error::InvalidPublicKey("not a SubjectPublicKeyInfo"))?;
    if !rest.is_empty() {
        return Err(Error::InvalidPublicKey("trailing data"));
    }
    let oid = spki.algorithm.algorithm.to_id_string();
    let raw = spki.subject_public_key.data.to_vec();
    let algorithm = match oid.as_str() {
        OID_ED25519 => {
            if spki.algorithm.parameters.is_some() || raw.len() != 32 {
                return Err(Error::InvalidPublicKey("malformed Ed25519 key"));
            }
            Algorithm::Ed25519
        }
        OID_EC_PUBLIC_KEY => {
            let curve = spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|p| p.as_oid().ok());
            if curve.map(|c| c.to_id_string()).as_deref() != Some(OID_P256) {
                return Err(Error::InvalidPublicKey("only the P-256 curve is supported"));
            }
            if raw.len() != 65 || raw[0] != 0x04 {
                return Err(Error::InvalidPublicKey(
                    "P-256 key must be an uncompressed point",
                ));
            }
            Algorithm::EcdsaP256
        }
        OID_RSA => {
            let bits = match spki.parsed() {
                Ok(PublicKey::RSA(rsa)) => rsa.key_size(),
                _ => return Err(Error::InvalidPublicKey("malformed RSA key")),
            };
            if !(RSA_MIN_BITS..=RSA_MAX_BITS).contains(&bits) {
                return Err(Error::RsaKeySize(bits));
            }
            Algorithm::RsaSha256
        }
        _ => return Err(Error::InvalidPublicKey("unsupported key type")),
    };
    Ok(PublicKeyInfo { algorithm, raw })
}

/// Verify `signature` (in the envelope encoding) over `message`. True only if it verifies.
pub(crate) fn verify_signature(key: &PublicKeyInfo, message: &[u8], sig: &[u8]) -> bool {
    let alg: &dyn signature::VerificationAlgorithm = match key.algorithm {
        Algorithm::Ed25519 => &signature::ED25519,
        Algorithm::EcdsaP256 => &signature::ECDSA_P256_SHA256_FIXED,
        Algorithm::RsaSha256 => &signature::RSA_PKCS1_2048_8192_SHA256,
    };
    UnparsedPublicKey::new(alg, &key.raw)
        .verify(message, sig)
        .is_ok()
}

/// Verify a signature as it appears in a certificate: ECDSA is ASN.1 DER there.
pub(crate) fn verify_x509_signature(key: &PublicKeyInfo, message: &[u8], sig: &[u8]) -> bool {
    match key.algorithm {
        Algorithm::EcdsaP256 => {
            UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1, &key.raw)
                .verify(message, sig)
                .is_ok()
        }
        _ => verify_signature(key, message, sig),
    }
}

/// Re-encode a fixed-width `r || s` ECDSA signature as the ASN.1 DER X.509 requires.
pub(crate) fn ecdsa_fixed_to_der(fixed: &[u8]) -> Result<Vec<u8>> {
    if fixed.len() != 64 {
        return Err(Error::SignatureEncoding);
    }
    fn int(bytes: &[u8]) -> Vec<u8> {
        let start = bytes
            .iter()
            .position(|&b| b != 0)
            .unwrap_or(bytes.len() - 1);
        let mut v = Vec::with_capacity(bytes.len() + 3);
        let body = &bytes[start..];
        let pad = body[0] & 0x80 != 0;
        v.push(0x02);
        v.push((body.len() + pad as usize) as u8);
        if pad {
            v.push(0);
        }
        v.extend_from_slice(body);
        v
    }
    let (r, s) = (int(&fixed[..32]), int(&fixed[32..]));
    let mut out = vec![0x30, (r.len() + s.len()) as u8];
    out.extend(r);
    out.extend(s);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [Algorithm; 3] = [
        Algorithm::Ed25519,
        Algorithm::EcdsaP256,
        Algorithm::RsaSha256,
    ];

    fn key(alg: Algorithm) -> PrivateKey {
        // 2048-bit RSA keeps the tests fast
        match alg {
            Algorithm::RsaSha256 => PrivateKey::generate_rsa(2048).unwrap(),
            a => PrivateKey::generate(a).unwrap(),
        }
    }

    #[test]
    fn names_round_trip() {
        for a in ALL {
            assert_eq!(a.as_str().parse::<Algorithm>().unwrap(), a);
        }
        assert!("ED25519".parse::<Algorithm>().is_err());
        assert!("ml-dsa-65".parse::<Algorithm>().is_err());
    }

    #[test]
    fn sign_and_verify() {
        for a in ALL {
            let k = key(a);
            assert_eq!(k.algorithm(), a);
            let public = parse_public_key(&k.public_key_der()).unwrap();
            assert_eq!(public.algorithm, a);
            let sig = k.sign(b"message").unwrap();
            assert!(verify_signature(&public, b"message", &sig), "{a}");
            assert!(!verify_signature(&public, b"another", &sig), "{a}");
            let mut bad = sig.clone();
            bad[0] ^= 1;
            assert!(!verify_signature(&public, b"message", &bad), "{a}");
        }
    }

    #[test]
    fn signature_sizes_match_the_design() {
        assert_eq!(key(Algorithm::Ed25519).sign(b"m").unwrap().len(), 64);
        assert_eq!(key(Algorithm::EcdsaP256).sign(b"m").unwrap().len(), 64);
        assert_eq!(key(Algorithm::RsaSha256).sign(b"m").unwrap().len(), 256);
    }

    #[test]
    fn pem_round_trip_keeps_the_key() {
        for a in ALL {
            let k = key(a);
            let pem_text = k.to_pkcs8_pem();
            assert!(pem_text.starts_with("-----BEGIN PRIVATE KEY-----\n"));
            let again = PrivateKey::from_pkcs8_pem(&pem_text).unwrap();
            assert_eq!(again.key_id(), k.key_id());
            assert_eq!(again.algorithm(), a);
            // a signature from the reloaded key verifies under the original public key
            let public = parse_public_key(&k.public_key_der()).unwrap();
            assert!(verify_signature(&public, b"m", &again.sign(b"m").unwrap()));
        }
    }

    #[test]
    fn rejects_bad_input() {
        assert!(PrivateKey::from_pkcs8_pem("not pem").is_err());
        assert!(PrivateKey::from_pkcs8_der(b"\x30\x00").is_err());
        assert!(matches!(
            PrivateKey::generate_rsa(1024),
            Err(Error::RsaKeySize(1024))
        ));
        let cert_block = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        assert!(matches!(
            PrivateKey::from_pkcs8_pem(cert_block),
            Err(Error::Pem(_))
        ));
        assert!(parse_public_key(b"junk").is_err());
    }

    #[test]
    fn ecdsa_der_conversion_verifies() {
        let k = key(Algorithm::EcdsaP256);
        let public = parse_public_key(&k.public_key_der()).unwrap();
        for i in 0..50u8 {
            let msg = [i; 8];
            let der = ecdsa_fixed_to_der(&k.sign(&msg).unwrap()).unwrap();
            assert!(verify_x509_signature(&public, &msg, &der));
        }
        // leading zeros and high bits
        let mut fixed = [0u8; 64];
        fixed[31] = 0x7f;
        fixed[32] = 0x80;
        assert_eq!(
            ecdsa_fixed_to_der(&fixed).unwrap()[..8],
            [0x30, 0x26, 0x02, 0x01, 0x7f, 0x02, 0x21, 0x00]
        );
        assert!(ecdsa_fixed_to_der(&[0u8; 63]).is_err());
    }
}
