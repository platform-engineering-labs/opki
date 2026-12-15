use crate::{Error, Result};
use aws_lc_rs::digest;
use std::{fmt, io::Read, str::FromStr};

/// The SHA-512 digest of an artifact. Written as `sha512:<128 hex>`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Digest([u8; 64]);

impl Digest {
    pub fn of(bytes: &[u8]) -> Digest {
        let d = digest::digest(&digest::SHA512, bytes);
        Digest(d.as_ref().try_into().expect("SHA-512 is 64 bytes"))
    }

    /// Hash everything a reader yields, without holding it in memory.
    pub fn from_reader(mut reader: impl Read) -> Result<Digest> {
        let mut ctx = digest::Context::new(&digest::SHA512);
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => ctx.update(&buf[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            }
        }
        Ok(Digest(
            ctx.finish()
                .as_ref()
                .try_into()
                .expect("SHA-512 is 64 bytes"),
        ))
    }

    pub fn from_bytes(bytes: [u8; 64]) -> Digest {
        Digest(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }
}

impl FromStr for Digest {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        let hex_part = s
            .strip_prefix("sha512:")
            .ok_or(Error::InvalidDigest("only sha512 is supported"))?;
        if hex_part.len() != 128
            || !hex_part
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(Error::InvalidDigest("must be 128 lowercase hex characters"));
        }
        let mut out = [0u8; 64];
        hex::decode_to_slice(hex_part, &mut out)
            .map_err(|_| Error::InvalidDigest("must be lowercase hex"))?;
        Ok(Digest(out))
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "sha512:{}", hex::encode(self.0))
    }
}

impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Digest({self})")
    }
}

impl serde::Serialize for Digest {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> serde::Deserialize<'de> for Digest {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = <std::borrow::Cow<'de, str>>::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_answer() {
        // SHA-512("abc"), FIPS 180-2
        assert_eq!(
            Digest::of(b"abc").to_string(),
            "sha512:ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
    }

    #[test]
    fn reader_matches_bytes() {
        let data = vec![7u8; 200_000];
        assert_eq!(Digest::from_reader(&data[..]).unwrap(), Digest::of(&data));
    }

    #[test]
    fn text_round_trip_and_rejects() {
        let d = Digest::of(b"x");
        assert_eq!(d.to_string().parse::<Digest>().unwrap(), d);
        assert!("sha256:00".parse::<Digest>().is_err());
        assert!(d.to_string().to_uppercase().parse::<Digest>().is_err());
        assert!(d.to_string()[..100].parse::<Digest>().is_err());
    }
}
