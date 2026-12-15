use crate::{Error, Result};
use aws_lc_rs::digest;
use std::{fmt, str::FromStr};

/// SHA-256 of a key's DER `SubjectPublicKeyInfo`. Written as 64 lowercase hex
/// characters. The one identifier used in envelopes, certificates and DNS names.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct KeyId([u8; 32]);

impl KeyId {
    /// The KeyId of the key whose DER `SubjectPublicKeyInfo` this is.
    pub fn of_public_key_der(spki_der: &[u8]) -> KeyId {
        let d = digest::digest(&digest::SHA256, spki_der);
        KeyId(d.as_ref().try_into().expect("SHA-256 is 32 bytes"))
    }

    pub fn from_bytes(bytes: [u8; 32]) -> KeyId {
        KeyId(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The first 32 hex characters: the DNS label a certificate is published under.
    pub fn short(&self) -> String {
        hex::encode(&self.0[..16])
    }
}

impl FromStr for KeyId {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        if s.len() != 64 {
            return Err(Error::InvalidKeyId("must be 64 hex characters"));
        }
        if !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(Error::InvalidKeyId("must be lowercase hex"));
        }
        let mut out = [0u8; 32];
        hex::decode_to_slice(s, &mut out)
            .map_err(|_| Error::InvalidKeyId("must be lowercase hex"))?;
        Ok(KeyId(out))
    }
}

impl fmt::Display for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

impl fmt::Debug for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeyId({self})")
    }
}

impl serde::Serialize for KeyId {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> serde::Deserialize<'de> for KeyId {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = <std::borrow::Cow<'de, str>>::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_round_trip() {
        let id = KeyId::of_public_key_der(b"not really a key");
        let text = id.to_string();
        assert_eq!(text.len(), 64);
        assert_eq!(text.parse::<KeyId>().unwrap(), id);
        assert_eq!(id.short(), &text[..32]);
    }

    #[test]
    fn rejects_non_canonical() {
        let id = KeyId::from_bytes([0xab; 32]).to_string();
        assert!(id.to_uppercase().parse::<KeyId>().is_err());
        assert!(id[..62].parse::<KeyId>().is_err());
        assert!(format!("{id}00").parse::<KeyId>().is_err());
        assert!("zz".repeat(32).parse::<KeyId>().is_err());
    }
}
