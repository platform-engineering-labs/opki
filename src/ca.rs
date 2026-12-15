//! Certificate authoring: creating roots, issuers and signers, from a key held
//! locally or from a PKCS#10 request, and renewing them.
//!
//! Every function returns a certificate that has already been parsed back and
//! checked against the profile and against its parent.

use crate::{
    Algorithm, Certificate, Domain, Error, LeafProfile, Result, Role, SigningKey,
    cert::validate_name,
    key::{ecdsa_fixed_to_der, parse_public_key},
};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
    GeneralSubtree, IsCa, Issuer, KeyIdMethod, KeyUsagePurpose, NameConstraints, SerialNumber,
};
use time::{Duration, OffsetDateTime};
use x509_parser::{certification_request::X509CertificationRequest, prelude::FromDer};

/// What the caller chooses about a certificate. Everything else comes from the profile.
#[derive(Clone, Debug, Default)]
pub struct Params {
    /// The human label (subject CN). Required, except when issuing from a
    /// [`Request`], where it defaults to the name in the request.
    pub name: Option<String>,
    /// How long the certificate is valid. Defaults per role: 10 years for a
    /// root, 2 for an issuer, 1 for a signer (a year is 365 days).
    pub validity: Option<Duration>,
    /// Start of validity. Defaults to now.
    pub not_before: Option<OffsetDateTime>,
}

impl Params {
    pub fn named(name: impl Into<String>) -> Params {
        Params {
            name: Some(name.into()),
            ..Params::default()
        }
    }

    pub fn validity(mut self, validity: Duration) -> Params {
        self.validity = Some(validity);
        self
    }

    pub fn not_before(mut self, not_before: OffsetDateTime) -> Params {
        self.not_before = Some(not_before);
        self
    }
}

/// The default validity for a role.
pub fn default_validity(role: Role) -> Duration {
    Duration::days(match role {
        Role::Root => 3650,
        Role::Issuer => 730,
        Role::Leaf(LeafProfile::Signer) => 365,
    })
}

fn rcgen_algorithm(algorithm: Algorithm) -> &'static rcgen::SignatureAlgorithm {
    match algorithm {
        Algorithm::Ed25519 => &rcgen::PKCS_ED25519,
        Algorithm::EcdsaP256 => &rcgen::PKCS_ECDSA_P256_SHA256,
        Algorithm::RsaSha256 => &rcgen::PKCS_RSA_SHA256,
    }
}

/// A public key in the form rcgen wants it.
struct Public {
    raw: Vec<u8>,
    algorithm: Algorithm,
}

impl Public {
    fn from_der(spki_der: &[u8]) -> Result<Public> {
        let info = parse_public_key(spki_der)?;
        Ok(Public {
            raw: info.raw,
            algorithm: info.algorithm,
        })
    }
}

impl rcgen::PublicKeyData for Public {
    fn der_bytes(&self) -> &[u8] {
        &self.raw
    }
    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        rcgen_algorithm(self.algorithm)
    }
}

/// Lets rcgen sign through an opki [`SigningKey`], whatever is behind it.
struct Signing<'a> {
    public: Public,
    key: &'a dyn SigningKey,
}

impl<'a> Signing<'a> {
    fn new(key: &'a dyn SigningKey) -> Result<Signing<'a>> {
        let public = Public::from_der(&key.public_key_der())?;
        if public.algorithm != key.algorithm() {
            return Err(Error::InvalidKey(
                "key reports a different algorithm than its public key".into(),
            ));
        }
        Ok(Signing { public, key })
    }
}

impl rcgen::PublicKeyData for Signing<'_> {
    fn der_bytes(&self) -> &[u8] {
        &self.public.raw
    }
    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        rcgen_algorithm(self.public.algorithm)
    }
}

impl rcgen::SigningKey for Signing<'_> {
    fn sign(&self, msg: &[u8]) -> std::result::Result<Vec<u8>, rcgen::Error> {
        let sig = self
            .key
            .sign(msg)
            .map_err(|_| rcgen::Error::RemoteKeyError)?;
        match self.public.algorithm {
            // X.509 wants ECDSA signatures in ASN.1 DER; SigningKey returns r || s
            Algorithm::EcdsaP256 => {
                ecdsa_fixed_to_der(&sig).map_err(|_| rcgen::Error::RemoteKeyError)
            }
            _ => Ok(sig),
        }
    }
}

fn issue_error(e: rcgen::Error) -> Error {
    Error::Issue(e.to_string())
}

fn common_name(name: &str) -> DistinguishedName {
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, name);
    dn
}

/// 16 random bytes with the top bit clear and the next one set: always
/// positive, always exactly 16 bytes in DER.
fn serial() -> Result<SerialNumber> {
    let mut bytes = [0u8; 16];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| Error::Issue("no randomness for the serial number".into()))?;
    bytes[0] = (bytes[0] & 0x7f) | 0x40;
    Ok(SerialNumber::from_slice(&bytes))
}

struct Subject<'a> {
    role: Role,
    domain: &'a Domain,
    name: &'a str,
    public_key_der: &'a [u8],
    not_before: OffsetDateTime,
    not_after: OffsetDateTime,
}

fn subject_params(s: &Subject<'_>) -> Result<CertificateParams> {
    validate_name(s.name)?;
    if s.not_after <= s.not_before {
        return Err(Error::Issue(
            "the certificate would expire before it starts".into(),
        ));
    }
    let mut p = CertificateParams::new(vec![s.domain.to_string()]).map_err(issue_error)?;
    p.distinguished_name = common_name(s.name);
    p.not_before = s.not_before;
    p.not_after = s.not_after;
    p.serial_number = Some(serial()?);
    p.key_identifier_method = KeyIdMethod::PreSpecified(
        crate::KeyId::of_public_key_der(s.public_key_der)
            .as_bytes()
            .to_vec(),
    );
    p.use_authority_key_identifier_extension = true;
    match s.role {
        Role::Root => {
            p.is_ca = IsCa::Ca(BasicConstraints::Constrained(1));
            p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
            p.name_constraints = Some(NameConstraints {
                permitted_subtrees: vec![GeneralSubtree::DnsName(s.domain.to_string())],
                excluded_subtrees: vec![],
            });
        }
        Role::Issuer => {
            p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
            p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        }
        Role::Leaf(LeafProfile::Signer) => {
            p.is_ca = IsCa::ExplicitNoCa;
            p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            p.extended_key_usages = vec![ExtendedKeyUsagePurpose::CodeSigning];
        }
    }
    Ok(p)
}

/// Just enough of the parent's parameters for rcgen to name it as issuer.
fn parent_params(parent: &Certificate) -> CertificateParams {
    let mut p = CertificateParams::default();
    p.distinguished_name = common_name(parent.name());
    p.key_identifier_method = KeyIdMethod::PreSpecified(parent.key_id().as_bytes().to_vec());
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    p
}

fn whole_seconds(t: OffsetDateTime) -> OffsetDateTime {
    t.replace_nanosecond(0)
        .expect("zero is a valid nanosecond")
        .to_offset(time::UtcOffset::UTC)
}

fn window(role: Role, p: &Params) -> (OffsetDateTime, OffsetDateTime) {
    let not_before = whole_seconds(p.not_before.unwrap_or_else(OffsetDateTime::now_utc));
    let validity = p.validity.unwrap_or_else(|| default_validity(role));
    (not_before, whole_seconds(not_before + validity))
}

fn require_role(cert: &Certificate, expected: Role, label: &'static str) -> Result<()> {
    if cert.role() != expected {
        return Err(Error::WrongRole {
            expected: label,
            found: cert.role().to_string(),
        });
    }
    Ok(())
}

fn require_key(cert: &Certificate, key: &dyn SigningKey) -> Result<()> {
    if !cert.matches_key(key) {
        return Err(Error::KeyMismatch(format!(
            "{} {:?}",
            cert.role(),
            cert.name()
        )));
    }
    Ok(())
}

fn required_name(p: &Params) -> Result<&str> {
    p.name
        .as_deref()
        .ok_or(Error::InvalidName("a name is required"))
}

/// Issue a child certificate under `parent`, signed with `parent_key`.
fn issue_under(
    role: Role,
    parent: &Certificate,
    parent_key: &dyn SigningKey,
    subject_public_key_der: &[u8],
    name: &str,
    not_before: OffsetDateTime,
    not_after: OffsetDateTime,
) -> Result<Certificate> {
    require_key(parent, parent_key)?;
    if subject_public_key_der == parent.public_key_der() {
        return Err(Error::Issue(
            "the new certificate must have a different key than its parent".into(),
        ));
    }
    let public = Public::from_der(subject_public_key_der)?;
    let params = subject_params(&Subject {
        role,
        domain: parent.domain(),
        name,
        public_key_der: subject_public_key_der,
        not_before,
        not_after,
    })?;
    let issuer = Issuer::new(parent_params(parent), Signing::new(parent_key)?);
    let der = params.signed_by(&public, &issuer).map_err(issue_error)?;
    let cert = Certificate::from_der(der.der())?;
    cert.verify_issued_by(parent)?;
    Ok(cert)
}

fn self_issue(
    domain: &Domain,
    key: &dyn SigningKey,
    name: &str,
    not_before: OffsetDateTime,
    not_after: OffsetDateTime,
) -> Result<Certificate> {
    let public_key_der = key.public_key_der();
    let params = subject_params(&Subject {
        role: Role::Root,
        domain,
        name,
        public_key_der: &public_key_der,
        not_before,
        not_after,
    })?;
    let signing = Signing::new(key)?;
    let der = params.self_signed(&signing).map_err(issue_error)?;
    let cert = Certificate::from_der(der.der())?;
    cert.verify_issued_by(&cert)?;
    Ok(cert)
}

/// Create a self-signed root for `domain`.
pub fn root(domain: &Domain, key: &dyn SigningKey, p: Params) -> Result<Certificate> {
    let (not_before, not_after) = window(Role::Root, &p);
    self_issue(domain, key, required_name(&p)?, not_before, not_after)
}

/// Issue an issuer under a root, for a public key given as a DER `SubjectPublicKeyInfo`.
pub fn issuer(
    root: &Certificate,
    root_key: &dyn SigningKey,
    subject_public_key_der: &[u8],
    p: Params,
) -> Result<Certificate> {
    require_role(root, Role::Root, "root")?;
    let (not_before, not_after) = window(Role::Issuer, &p);
    issue_under(
        Role::Issuer,
        root,
        root_key,
        subject_public_key_der,
        required_name(&p)?,
        not_before,
        not_after,
    )
}

/// Issue a signer under an issuer, for a public key given as a DER `SubjectPublicKeyInfo`.
pub fn signer(
    issuer: &Certificate,
    issuer_key: &dyn SigningKey,
    subject_public_key_der: &[u8],
    p: Params,
) -> Result<Certificate> {
    require_role(issuer, Role::Issuer, "issuer")?;
    let role = Role::Leaf(LeafProfile::Signer);
    let (not_before, not_after) = window(role, &p);
    issue_under(
        role,
        issuer,
        issuer_key,
        subject_public_key_der,
        required_name(&p)?,
        not_before,
        not_after,
    )
}

/// Issue an issuer for the key in a request. The name comes from `p`, or from the request.
pub fn issuer_from_request(
    root: &Certificate,
    root_key: &dyn SigningKey,
    req: &Request,
    mut p: Params,
) -> Result<Certificate> {
    p.name.get_or_insert_with(|| req.name().to_string());
    issuer(root, root_key, req.public_key_der(), p)
}

/// Issue a signer for the key in a request. The name comes from `p`, or from the request.
pub fn signer_from_request(
    issuer: &Certificate,
    issuer_key: &dyn SigningKey,
    req: &Request,
    mut p: Params,
) -> Result<Certificate> {
    p.name.get_or_insert_with(|| req.name().to_string());
    signer(issuer, issuer_key, req.public_key_der(), p)
}

/// Re-issue `cert` with a later expiry: same key, name and start of validity, new
/// serial number. Needs only the parent's key. For a root, `parent` is the root itself.
pub fn renew(
    cert: &Certificate,
    parent: &Certificate,
    parent_key: &dyn SigningKey,
    not_after: OffsetDateTime,
) -> Result<Certificate> {
    let not_after = whole_seconds(not_after);
    if not_after <= cert.not_after() {
        return Err(Error::Issue(
            "a renewal must expire later than the certificate it replaces".into(),
        ));
    }
    cert.verify_issued_by(parent)?;
    let renewed = match cert.role() {
        Role::Root => {
            require_key(cert, parent_key)?;
            self_issue(
                cert.domain(),
                parent_key,
                cert.name(),
                cert.not_before(),
                not_after,
            )?
        }
        role => issue_under(
            role,
            parent,
            parent_key,
            cert.public_key_der(),
            cert.name(),
            cert.not_before(),
            not_after,
        )?,
    };
    debug_assert_eq!(renewed.key_id(), cert.key_id());
    Ok(renewed)
}

/// A PKCS#10 certificate request: a name and a public key, signed by that key.
///
/// The issuing side takes only those two things from it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    der: Vec<u8>,
    name: String,
    public_key_der: Vec<u8>,
}

impl Request {
    /// Create a request for `key`, asking for the name `name`.
    pub fn new(key: &dyn SigningKey, name: &str) -> Result<Request> {
        validate_name(name)?;
        let mut p = CertificateParams::default();
        p.distinguished_name = common_name(name);
        let csr = p
            .serialize_request(&Signing::new(key)?)
            .map_err(issue_error)?;
        Request::from_der(csr.der())
    }

    /// Parse a request and verify that it is signed by the key it carries.
    pub fn from_der(der: &[u8]) -> Result<Request> {
        let bad = |why: &str| Error::Request(why.to_string());
        let (rest, csr) =
            X509CertificationRequest::from_der(der).map_err(|_| bad("not a PKCS#10 request"))?;
        if !rest.is_empty() {
            return Err(bad("trailing data"));
        }
        let info = &csr.certification_request_info;
        let public_key_der = info.subject_pki.raw.to_vec();
        parse_public_key(&public_key_der)?;
        csr.verify_signature()
            .map_err(|_| bad("not signed by the key it carries"))?;
        let name = info
            .subject
            .iter_common_name()
            .next()
            .and_then(|cn| cn.as_str().ok())
            .ok_or_else(|| bad("the subject has no common name"))?
            .to_string();
        validate_name(&name)?;
        Ok(Request {
            der: der.to_vec(),
            name,
            public_key_der,
        })
    }

    /// Parse one `CERTIFICATE REQUEST` PEM block.
    pub fn from_pem(pem_text: &str) -> Result<Request> {
        let block = pem::parse(pem_text).map_err(|e| Error::Pem(e.to_string()))?;
        if block.tag() != "CERTIFICATE REQUEST" {
            return Err(Error::Pem(format!(
                "expected a CERTIFICATE REQUEST block, found {}",
                block.tag()
            )));
        }
        Request::from_der(block.contents())
    }

    pub fn to_der(&self) -> &[u8] {
        &self.der
    }

    pub fn to_pem(&self) -> String {
        pem::encode_config(
            &pem::Pem::new("CERTIFICATE REQUEST", self.der.clone()),
            pem::EncodeConfig::new().set_line_ending(pem::LineEnding::LF),
        )
    }

    /// The name the requester asks for.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The requester's public key as a DER `SubjectPublicKeyInfo`.
    pub fn public_key_der(&self) -> &[u8] {
        &self.public_key_der
    }
}
