use crate::{Digest, Envelope, KeyId, PrivateKey, Result, SigningKey, envelope::sign_digest};
use std::io::Read;
use time::OffsetDateTime;

/// Signs artifacts. Holds a signing key and nothing else: the certificate is in
/// DNS, so signing needs no certificate and no publisher.
pub struct Signer {
    key: Box<dyn SigningKey + Send + Sync>,
}

impl Signer {
    pub fn new(key: impl SigningKey + Send + Sync + 'static) -> Signer {
        Signer { key: Box::new(key) }
    }

    /// Load the key from PKCS#8 PEM.
    pub fn from_key_pem(pkcs8_pem: &str) -> Result<Signer> {
        Ok(Signer::new(PrivateKey::from_pkcs8_pem(pkcs8_pem)?))
    }

    pub fn key_id(&self) -> KeyId {
        self.key.key_id()
    }

    /// Sign an artifact held in memory, dated now.
    pub fn sign(&self, artifact: &[u8]) -> Result<Envelope> {
        self.sign_digest(Digest::of(artifact))
    }

    /// Sign an artifact read from a stream, dated now.
    pub fn sign_reader(&self, artifact: impl Read) -> Result<Envelope> {
        self.sign_digest(Digest::from_reader(artifact)?)
    }

    /// Sign an artifact that has already been hashed, dated now.
    pub fn sign_digest(&self, digest: Digest) -> Result<Envelope> {
        sign_digest(digest, &*self.key, OffsetDateTime::now_utc())
    }
}

impl std::fmt::Debug for Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Signer({})", self.key_id())
    }
}
