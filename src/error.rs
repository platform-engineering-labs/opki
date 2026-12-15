use crate::{Algorithm, Domain, KeyId};

/// Everything that can go wrong in opki. One variant per verification step and
/// per failure class, so callers can tell them apart without parsing messages.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("invalid domain name {0:?}: {1}")]
    InvalidDomain(String, &'static str),
    #[error("invalid key id: {0}")]
    InvalidKeyId(&'static str),
    #[error("invalid digest: {0}")]
    InvalidDigest(&'static str),
    #[error("unknown algorithm {0:?}")]
    UnknownAlgorithm(String),
    #[error("unsupported RSA key size: {0} bits (2048, 3072 or 4096)")]
    RsaKeySize(usize),
    #[error("invalid private key: {0}")]
    InvalidKey(String),
    #[error("key generation failed")]
    KeyGeneration,
    #[error("signing failed")]
    Signing,
    #[error("invalid signature encoding")]
    SignatureEncoding,
    #[error("invalid PEM: {0}")]
    Pem(String),
    #[error("invalid public key: {0}")]
    InvalidPublicKey(&'static str),
    #[error("invalid certificate: {0}")]
    Certificate(String),
    #[error("certificate does not match the opki profile: {0}")]
    Profile(String),
    #[error("certificate chain: {0}")]
    Chain(String),
    #[error("invalid certificate name: {0}")]
    InvalidName(&'static str),
    #[error("the key does not match the certificate {0}")]
    KeyMismatch(String),
    #[error("expected a {expected} certificate, found a {found}")]
    WrongRole {
        expected: &'static str,
        found: String,
    },
    #[error("invalid certificate request: {0}")]
    Request(String),
    #[error("could not issue certificate: {0}")]
    Issue(String),
    #[error("invalid signature envelope: {0}")]
    Envelope(String),
    #[error("unsupported envelope version {0}")]
    UnsupportedVersion(u64),
    #[error("the signature is for a different artifact")]
    DigestMismatch,
    #[error("the trust snapshot is for {found}, not {expected}")]
    TrustDomainMismatch { expected: Domain, found: Domain },
    #[error("no published {role} certificate for key {key_id}")]
    CertificateNotFound { role: &'static str, key_id: KeyId },
    #[error("root {0} is not in the domain's root list")]
    RootNotListed(KeyId),
    #[error("the {role} certificate belongs to {found}, not to publisher {expected}")]
    PublisherMismatch {
        role: &'static str,
        expected: Domain,
        found: Domain,
    },
    #[error("the envelope says {envelope} but the signer's key is {key}")]
    AlgorithmMismatch { envelope: Algorithm, key: Algorithm },
    #[error("the {role} certificate {name:?} was not valid at the time of signing")]
    NotValidAtSigning { role: &'static str, name: String },
    #[error("the signature is dated in the future")]
    SignedInFuture,
    #[error("the trust snapshot has expired")]
    TrustExpired,
    #[error("the trust snapshot is older than the allowed maximum age")]
    TrustTooOld,
    #[error("the signature does not verify")]
    BadSignature,
    #[error("invalid trust snapshot: {0}")]
    Trust(String),
    #[error("cannot merge trust snapshots: {0}")]
    TrustMerge(&'static str),
    #[error("malformed opki DNS record: {0}")]
    Record(String),
    #[error("record too large: {0}")]
    RecordTooLarge(String),
    #[error("{0} publishes no opki records")]
    NoOpkiRecords(Domain),
    #[error("invalid delegation: {0}")]
    Delegation(String),
    #[error("the certificate published for key {expected} is for key {found}")]
    KeyIdMismatch { expected: KeyId, found: KeyId },
    #[error("DNS lookup failed: {0}")]
    Lookup(String),
    #[error("DNSSEC validation failed for {0}")]
    Bogus(String),
    #[error("{0} is not in a DNSSEC-signed zone")]
    Unsigned(String),
    #[error("the local resolver does not support DNSSEC and the fallback is turned off")]
    ResolverNoDnssec,
    #[error("no trust is held for {0} and the verifier is offline")]
    Offline(Domain),
    #[error("none of the {} signatures verifies", .0.len())]
    NoValidSignature(Vec<Error>),
    #[error("{0}")]
    Backend(String),
    #[error("could not read artifact: {0}")]
    Io(#[from] std::io::Error),
}

impl Error {
    /// A stable, machine-readable name for the kind of failure. The test
    /// vectors and other implementations are held to these.
    pub fn code(&self) -> &'static str {
        match self {
            Error::InvalidDomain(..) => "invalid-domain",
            Error::InvalidKeyId(..) => "invalid-key-id",
            Error::InvalidDigest(..) => "invalid-digest",
            Error::UnknownAlgorithm(..) => "unknown-algorithm",
            Error::RsaKeySize(..) => "rsa-key-size",
            Error::InvalidKey(..) => "invalid-key",
            Error::KeyGeneration => "key-generation",
            Error::Signing => "signing",
            Error::SignatureEncoding => "signature-encoding",
            Error::Pem(..) => "pem",
            Error::InvalidPublicKey(..) => "invalid-public-key",
            Error::Certificate(..) => "certificate",
            Error::Profile(..) => "profile",
            Error::Chain(..) => "chain",
            Error::InvalidName(..) => "invalid-name",
            Error::KeyMismatch(..) => "key-mismatch",
            Error::WrongRole { .. } => "wrong-role",
            Error::Request(..) => "request",
            Error::Issue(..) => "issue",
            Error::Envelope(..) => "envelope",
            Error::UnsupportedVersion(..) => "unsupported-version",
            Error::DigestMismatch => "digest-mismatch",
            Error::TrustDomainMismatch { .. } => "trust-domain-mismatch",
            Error::CertificateNotFound { .. } => "certificate-not-found",
            Error::RootNotListed(..) => "root-not-listed",
            Error::PublisherMismatch { .. } => "publisher-mismatch",
            Error::AlgorithmMismatch { .. } => "algorithm-mismatch",
            Error::NotValidAtSigning { .. } => "not-valid-at-signing",
            Error::SignedInFuture => "signed-in-future",
            Error::TrustExpired => "trust-expired",
            Error::TrustTooOld => "trust-too-old",
            Error::BadSignature => "bad-signature",
            Error::Trust(..) => "trust",
            Error::TrustMerge(..) => "trust-merge",
            Error::Record(..) => "record",
            Error::RecordTooLarge(..) => "record-too-large",
            Error::NoOpkiRecords(..) => "no-opki-records",
            Error::Delegation(..) => "delegation",
            Error::KeyIdMismatch { .. } => "key-id-mismatch",
            Error::Lookup(..) => "lookup",
            Error::Bogus(..) => "bogus",
            Error::Unsigned(..) => "unsigned",
            Error::ResolverNoDnssec => "resolver-no-dnssec",
            Error::Offline(..) => "offline",
            Error::NoValidSignature(..) => "no-valid-signature",
            Error::Backend(..) => "backend",
            Error::Io(..) => "io",
        }
    }
}

pub type Result<T, E = Error> = std::result::Result<T, E>;
