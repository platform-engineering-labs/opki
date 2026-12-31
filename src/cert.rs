use crate::{
    Algorithm, Domain, Error, KeyId, Result, SigningKey,
    key::{PublicKeyInfo, parse_public_key, verify_signature, verify_x509_signature},
};
use std::fmt;
use time::OffsetDateTime;
use x509_parser::{
    certificate::X509Certificate,
    extensions::{GeneralName, ParsedExtension},
    prelude::FromDer,
    x509::{X509Name, X509Version},
};

const OID_SIG_ED25519: &str = "1.3.101.112";
const OID_SIG_ECDSA_SHA256: &str = "1.2.840.10045.4.3.2";
const OID_SIG_RSA_SHA256: &str = "1.2.840.113549.1.1.11";

// keyUsage bits as x509-parser numbers them (bit 0 is digitalSignature)
const KU_DIGITAL_SIGNATURE: u16 = 1 << 0;
const KU_KEY_CERT_SIGN: u16 = 1 << 5;
const KU_CRL_SIGN: u16 = 1 << 6;

/// What a certificate is for. Derived from its extensions, never from its subject.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Role {
    /// Self-signed CA, the trust anchor of a domain's hierarchy.
    Root,
    /// Intermediate CA issued by a root.
    Issuer,
    /// End-entity certificate issued by an issuer.
    Leaf(LeafProfile),
}

/// The kinds of leaf certificate. v1 has one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum LeafProfile {
    /// Signs artifacts.
    Signer,
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Role::Root => "root",
            Role::Issuer => "issuer",
            Role::Leaf(LeafProfile::Signer) => "signer",
        })
    }
}

/// An opki certificate: an X.509 certificate that matches the certificate profile.
///
/// Parsing checks the profile, so every `Certificate` value is well-formed for its
/// role. Whether it chains to anything is checked separately.
#[derive(Clone, PartialEq, Eq)]
pub struct Certificate {
    der: Vec<u8>,
    role: Role,
    key_id: KeyId,
    issuer_key_id: KeyId,
    domain: Domain,
    name: String,
    algorithm: Algorithm,
    public_key_der: Vec<u8>,
    serial: Vec<u8>,
    not_before: OffsetDateTime,
    not_after: OffsetDateTime,
}

fn profile(why: impl Into<String>) -> Error {
    Error::Profile(why.into())
}

/// The single CN of a name that must consist of nothing else.
fn sole_common_name(name: &X509Name<'_>) -> Result<String> {
    let mut rdns = name.iter_rdn();
    let (Some(rdn), None) = (rdns.next(), rdns.next()) else {
        return Err(profile("subject must be exactly one CN"));
    };
    let mut attrs = rdn.iter();
    let (Some(attr), None) = (attrs.next(), attrs.next()) else {
        return Err(profile("subject must be exactly one CN"));
    };
    if attr.attr_type().to_id_string() != "2.5.4.3" {
        return Err(profile("subject must be exactly one CN"));
    }
    let cn = attr
        .as_str()
        .map_err(|_| profile("subject CN is not a string"))?;
    validate_name(cn)?;
    Ok(cn.to_string())
}

/// A certificate name (the subject CN): a human label, 1 to 64 printable characters.
pub(crate) fn validate_name(name: &str) -> Result<()> {
    let count = name.chars().count();
    if count == 0 || count > 64 {
        return Err(Error::InvalidName("must be 1 to 64 characters"));
    }
    if name.chars().any(|c| c.is_control()) {
        return Err(Error::InvalidName("must not contain control characters"));
    }
    if name != name.trim() {
        return Err(Error::InvalidName("must not start or end with whitespace"));
    }
    Ok(())
}

impl Certificate {
    pub fn from_der(der: &[u8]) -> Result<Certificate> {
        let (rest, cert) = X509Certificate::from_der(der)
            .map_err(|e| Error::Certificate(format!("not an X.509 certificate: {e}")))?;
        if !rest.is_empty() {
            return Err(Error::Certificate("trailing data after certificate".into()));
        }
        let tbs = &cert.tbs_certificate;
        if tbs.version != X509Version::V3 {
            return Err(profile("must be X.509 v3"));
        }
        if tbs.issuer_uid.is_some() || tbs.subject_uid.is_some() {
            return Err(profile("unique identifiers are not allowed"));
        }
        if cert.signature_algorithm != tbs.signature {
            return Err(profile("inner and outer signature algorithms differ"));
        }

        let public_key_der = tbs.subject_pki.raw.to_vec();
        let algorithm = parse_public_key(&public_key_der)?.algorithm;
        let key_id = KeyId::of_public_key_der(&public_key_der);

        let serial = tbs.raw_serial().to_vec();
        if serial.is_empty() || serial.len() > 20 || serial[0] & 0x80 != 0 {
            return Err(profile(
                "serial number must be positive and at most 20 bytes",
            ));
        }

        let not_before = tbs.validity.not_before.to_datetime();
        let not_after = tbs.validity.not_after.to_datetime();
        if not_after <= not_before {
            return Err(profile("notAfter must be later than notBefore"));
        }

        let name = sole_common_name(&tbs.subject)?;

        let (mut bc, mut ku, mut eku, mut nc, mut san, mut ski, mut aki) =
            (None, None, None, None, None, None, None);
        let mut seen = std::collections::BTreeSet::new();
        for ext in tbs.extensions() {
            if !seen.insert(ext.oid.to_id_string()) {
                return Err(profile(format!("extension {} appears twice", ext.oid)));
            }
            match ext.parsed_extension() {
                ParsedExtension::BasicConstraints(v) => {
                    if !ext.critical {
                        return Err(profile("basicConstraints must be critical"));
                    }
                    bc = Some((v.ca, v.path_len_constraint));
                }
                ParsedExtension::KeyUsage(v) => {
                    if !ext.critical {
                        return Err(profile("keyUsage must be critical"));
                    }
                    ku = Some(v.flags);
                }
                ParsedExtension::ExtendedKeyUsage(v) => {
                    let only_code_signing = v.code_signing
                        && !(v.any
                            || v.server_auth
                            || v.client_auth
                            || v.email_protection
                            || v.time_stamping
                            || v.ocsp_signing)
                        && v.other.is_empty();
                    eku = Some(only_code_signing);
                }
                ParsedExtension::NameConstraints(v) => {
                    if !ext.critical {
                        return Err(profile("nameConstraints must be critical"));
                    }
                    if v.excluded_subtrees.as_ref().is_some_and(|e| !e.is_empty()) {
                        return Err(profile("nameConstraints must not exclude anything"));
                    }
                    let permitted = v.permitted_subtrees.as_deref().unwrap_or(&[]);
                    match permitted {
                        [one] => match &one.base {
                            GeneralName::DNSName(d) => nc = Some(d.to_string()),
                            _ => return Err(profile("nameConstraints must permit one dNSName")),
                        },
                        _ => return Err(profile("nameConstraints must permit exactly one name")),
                    }
                }
                ParsedExtension::SubjectAlternativeName(v) => match v.general_names.as_slice() {
                    [GeneralName::DNSName(d)] => san = Some(d.to_string()),
                    _ => return Err(profile("subjectAltName must be exactly one dNSName")),
                },
                ParsedExtension::SubjectKeyIdentifier(v) => ski = Some(v.0.to_vec()),
                ParsedExtension::AuthorityKeyIdentifier(v) => {
                    if v.authority_cert_issuer.is_some() || v.authority_cert_serial.is_some() {
                        return Err(profile(
                            "authorityKeyIdentifier must carry only a key identifier",
                        ));
                    }
                    aki = v.key_identifier.as_ref().map(|k| k.0.to_vec());
                }
                _ => {
                    if ext.critical {
                        return Err(profile(format!("unknown critical extension {}", ext.oid)));
                    }
                }
            }
        }

        let san = san.ok_or_else(|| profile("subjectAltName is missing"))?;
        let domain: Domain = san
            .parse()
            .map_err(|_| profile("subjectAltName is not a valid domain"))?;
        if domain.as_str() != san {
            return Err(profile("subjectAltName is not in normalised form"));
        }

        if ski.as_deref() != Some(key_id.as_bytes().as_slice()) {
            return Err(profile(
                "subjectKeyIdentifier must be the SHA-256 of the public key",
            ));
        }
        let aki = aki.ok_or_else(|| profile("authorityKeyIdentifier is missing"))?;
        let issuer_key_id = KeyId::from_bytes(
            aki.as_slice()
                .try_into()
                .map_err(|_| profile("authorityKeyIdentifier must be 32 bytes"))?,
        );

        let ca_usage = KU_KEY_CERT_SIGN | KU_CRL_SIGN;
        let role = match bc.ok_or_else(|| profile("basicConstraints is missing"))? {
            (true, Some(1)) => Role::Root,
            (true, Some(0)) => Role::Issuer,
            (false, None) => Role::Leaf(LeafProfile::Signer),
            (true, _) => return Err(profile("a CA must have pathLen 1 (root) or 0 (issuer)")),
            (false, Some(_)) => return Err(profile("a leaf must not have a pathLen")),
        };
        let ku = ku.ok_or_else(|| profile("keyUsage is missing"))?;
        match role {
            Role::Root | Role::Issuer => {
                if ku != ca_usage {
                    return Err(profile(
                        "a CA's keyUsage must be exactly keyCertSign and cRLSign",
                    ));
                }
                if eku.is_some() {
                    return Err(profile("a CA must not have extendedKeyUsage"));
                }
            }
            Role::Leaf(LeafProfile::Signer) => {
                if ku != KU_DIGITAL_SIGNATURE {
                    return Err(profile(
                        "a signer's keyUsage must be exactly digitalSignature",
                    ));
                }
                if eku != Some(true) {
                    return Err(profile(
                        "a signer's extendedKeyUsage must be exactly codeSigning",
                    ));
                }
            }
        }
        match role {
            Role::Root => {
                if nc.as_deref() != Some(domain.as_str()) {
                    return Err(profile("a root must be name-constrained to its own domain"));
                }
                if issuer_key_id != key_id {
                    return Err(profile(
                        "a root's authorityKeyIdentifier must be its own key",
                    ));
                }
                if tbs.issuer.as_raw() != tbs.subject.as_raw() {
                    return Err(profile("a root's issuer must equal its subject"));
                }
            }
            _ => {
                if nc.is_some() {
                    return Err(profile("only a root may have nameConstraints"));
                }
                if issuer_key_id == key_id {
                    return Err(profile("only a root may be self-issued"));
                }
            }
        }

        Ok(Certificate {
            der: der.to_vec(),
            role,
            key_id,
            issuer_key_id,
            domain,
            name,
            algorithm,
            public_key_der,
            serial,
            not_before,
            not_after,
        })
    }

    /// Parse one `CERTIFICATE` PEM block.
    pub fn from_pem(pem_text: &str) -> Result<Certificate> {
        let block = pem::parse(pem_text).map_err(|e| Error::Pem(e.to_string()))?;
        if block.tag() != "CERTIFICATE" {
            return Err(Error::Pem(format!(
                "expected a CERTIFICATE block, found {}",
                block.tag()
            )));
        }
        Certificate::from_der(block.contents())
    }

    pub fn to_der(&self) -> &[u8] {
        &self.der
    }

    pub fn to_pem(&self) -> String {
        pem::encode_config(
            &pem::Pem::new("CERTIFICATE", self.der.clone()),
            pem::EncodeConfig::new().set_line_ending(pem::LineEnding::LF),
        )
    }

    pub fn role(&self) -> Role {
        self.role
    }

    /// The KeyId of the key this certificate is for.
    pub fn key_id(&self) -> KeyId {
        self.key_id
    }

    /// The KeyId of the key that issued it: the certificate to look up next. A root names itself.
    pub fn issuer_key_id(&self) -> KeyId {
        self.issuer_key_id
    }

    /// The domain the certificate belongs to (its single SAN).
    pub fn domain(&self) -> &Domain {
        &self.domain
    }

    /// The human label (subject CN). Nothing is decided from it.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The algorithm of the certified key.
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// The certified public key as a DER `SubjectPublicKeyInfo`.
    pub fn public_key_der(&self) -> &[u8] {
        &self.public_key_der
    }

    /// The serial number, big-endian.
    pub fn serial(&self) -> &[u8] {
        &self.serial
    }

    pub fn not_before(&self) -> OffsetDateTime {
        self.not_before
    }

    pub fn not_after(&self) -> OffsetDateTime {
        self.not_after
    }

    /// Whether `at` falls inside the certificate's validity period.
    pub fn is_valid_at(&self, at: OffsetDateTime) -> bool {
        self.not_before <= at && at <= self.not_after
    }

    /// Whether this certificate is for `key`.
    pub fn matches_key(&self, key: &dyn SigningKey) -> bool {
        self.public_key_der == key.public_key_der()
    }

    /// Check that `signature` is one over `message` by the certified key, in
    /// the encoding [`SigningKey::sign`] gives: 64 bytes for Ed25519,
    /// fixed-width `r || s` (64 bytes) for ECDSA P-256, and modulus-length
    /// bytes for RSA.
    ///
    /// This is for a signature that is kept in a format other than opki's
    /// envelope, by a signer whose chain was checked with
    /// [`verify_chain`](crate::verify_chain). It says nothing of the
    /// certificate itself.
    pub fn verify_signature(&self, message: &[u8], signature: &[u8]) -> Result<()> {
        match verify_signature(&self.public_key(), message, signature) {
            true => Ok(()),
            false => Err(Error::BadSignature),
        }
    }

    pub(crate) fn public_key(&self) -> PublicKeyInfo {
        parse_public_key(&self.public_key_der).expect("checked when the certificate was parsed")
    }

    /// Check that `parent` issued this certificate: roles fit, names and key
    /// identifiers link, and the signature verifies. A root is its own parent.
    pub fn verify_issued_by(&self, parent: &Certificate) -> Result<()> {
        let chain = |why: &str| Error::Chain(format!("{} {:?}: {why}", self.role, self.name));
        let expected_parent = match self.role {
            Role::Root | Role::Issuer => Role::Root,
            Role::Leaf(_) => Role::Issuer,
        };
        if parent.role != expected_parent {
            return Err(chain(&format!(
                "must be issued by a {expected_parent}, not a {}",
                parent.role
            )));
        }
        if self.role == Role::Root && self != parent {
            return Err(chain("a root is issued only by itself"));
        }
        if self.issuer_key_id != parent.key_id {
            return Err(chain(
                "authorityKeyIdentifier does not name the parent's key",
            ));
        }
        if self.domain != parent.domain {
            return Err(chain("belongs to a different domain than its parent"));
        }

        let (_, me) = X509Certificate::from_der(&self.der).expect("parsed before");
        let (_, them) = X509Certificate::from_der(&parent.der).expect("parsed before");
        if me.tbs_certificate.issuer.as_raw() != them.tbs_certificate.subject.as_raw() {
            return Err(chain("issuer name does not match the parent's subject"));
        }
        let expected_oid = match parent.algorithm {
            Algorithm::Ed25519 => OID_SIG_ED25519,
            Algorithm::EcdsaP256 => OID_SIG_ECDSA_SHA256,
            Algorithm::RsaSha256 => OID_SIG_RSA_SHA256,
        };
        if me.signature_algorithm.algorithm.to_id_string() != expected_oid {
            return Err(chain("signature algorithm does not match the parent's key"));
        }
        let signature = &me.signature_value.data;
        if !verify_x509_signature(&parent.public_key(), me.tbs_certificate.as_ref(), signature) {
            return Err(chain("signature does not verify under the parent's key"));
        }
        Ok(())
    }
}

impl fmt::Debug for Certificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Certificate")
            .field("role", &self.role)
            .field("name", &self.name)
            .field("domain", &self.domain)
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

impl serde::Serialize for Certificate {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use base64::Engine;
        s.serialize_str(&base64::engine::general_purpose::STANDARD.encode(&self.der))
    }
}

impl<'de> serde::Deserialize<'de> for Certificate {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use base64::Engine;
        let s = <std::borrow::Cow<'de, str>>::deserialize(d)?;
        let der = base64::engine::general_purpose::STANDARD
            .decode(s.as_bytes())
            .map_err(serde::de::Error::custom)?;
        Certificate::from_der(&der).map_err(serde::de::Error::custom)
    }
}
