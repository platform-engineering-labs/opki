use crate::{Algorithm, Digest, Error, KeyId, Result, SigningKey};
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use time::{OffsetDateTime, UtcOffset, format_description::FormatItem, macros::format_description};

/// The only envelope version there is.
pub const ENVELOPE_VERSION: u64 = 1;

const TIMESTAMP: &[FormatItem<'static>] =
    format_description!("[year]-[month]-[day]T[hour]:[minute]:[second]Z");

/// RFC 3339, UTC, whole seconds, `Z` suffix: the one spelling opki writes and accepts.
pub(crate) fn format_timestamp(t: OffsetDateTime) -> String {
    t.to_offset(UtcOffset::UTC)
        .format(TIMESTAMP)
        .expect("a UTC time always formats")
}

pub(crate) fn parse_timestamp(s: &str) -> Option<OffsetDateTime> {
    time::PrimitiveDateTime::parse(s, TIMESTAMP)
        .ok()
        .map(|t| t.assume_utc())
}

pub(crate) fn whole_seconds(t: OffsetDateTime) -> OffsetDateTime {
    t.to_offset(UtcOffset::UTC)
        .replace_nanosecond(0)
        .expect("zero is a valid nanosecond")
}

/// The detached signature for one artifact by one signer.
///
/// It names the signing key and nothing else: no certificates and no publisher.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    pub alg: Algorithm,
    pub key_id: KeyId,
    pub signed_at: OffsetDateTime,
    pub digest: Digest,
    pub sig: Vec<u8>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Wire {
    v: u64,
    alg: String,
    key_id: String,
    signed_at: String,
    digest: String,
    sig: String,
}

impl Envelope {
    /// The exact bytes a signature is computed over.
    pub fn preimage(key_id: &KeyId, signed_at: OffsetDateTime, digest: &Digest) -> Vec<u8> {
        format!(
            "opki-signature-v1\nkey_id={key_id}\nsigned_at={}\ndigest={digest}\n",
            format_timestamp(signed_at)
        )
        .into_bytes()
    }

    /// The bytes this envelope's signature must verify over.
    pub fn signed_bytes(&self) -> Vec<u8> {
        Envelope::preimage(&self.key_id, self.signed_at, &self.digest)
    }

    pub fn to_json(&self) -> String {
        let wire = Wire {
            v: ENVELOPE_VERSION,
            alg: self.alg.to_string(),
            key_id: self.key_id.to_string(),
            signed_at: format_timestamp(self.signed_at),
            digest: self.digest.to_string(),
            sig: BASE64.encode(&self.sig),
        };
        let mut json = serde_json::to_string_pretty(&wire).expect("strings always serialise");
        json.push('\n');
        json
    }

    /// Parse an envelope. Unknown fields are ignored; an unknown version is rejected.
    pub fn from_json(json: &str) -> Result<Envelope> {
        let bad = |why: &str| Error::Envelope(why.to_string());
        let value: serde_json::Value =
            serde_json::from_str(json).map_err(|e| Error::Envelope(e.to_string()))?;
        // the version decides how everything else is read, so look at it first
        match value.get("v").and_then(|v| v.as_u64()) {
            Some(ENVELOPE_VERSION) => {}
            Some(other) => return Err(Error::UnsupportedVersion(other)),
            None => return Err(bad("missing or malformed version")),
        }
        let wire: Wire =
            serde_json::from_value(value).map_err(|e| Error::Envelope(e.to_string()))?;
        Ok(Envelope {
            alg: wire.alg.parse()?,
            key_id: wire.key_id.parse()?,
            signed_at: parse_timestamp(&wire.signed_at)
                .ok_or_else(|| bad("signed_at must be RFC 3339 in UTC with whole seconds, like 2026-12-14T15:04:05Z"))?,
            digest: wire.digest.parse()?,
            sig: BASE64.decode(wire.sig.as_bytes()).map_err(|_| bad("sig is not standard base64"))?,
        })
    }
}

impl serde::Serialize for Envelope {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        Wire {
            v: ENVELOPE_VERSION,
            alg: self.alg.to_string(),
            key_id: self.key_id.to_string(),
            signed_at: format_timestamp(self.signed_at),
            digest: self.digest.to_string(),
            sig: BASE64.encode(&self.sig),
        }
        .serialize(s)
    }
}

impl<'de> serde::Deserialize<'de> for Envelope {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let value = serde_json::Value::deserialize(d)?;
        Envelope::from_json(&value.to_string()).map_err(serde::de::Error::custom)
    }
}

/// Sign a digest with `key`, dated `signed_at` (truncated to whole seconds).
///
/// Pure: reads no clock. Needs only the key, because the certificate is in DNS.
pub fn sign_digest(
    digest: Digest,
    key: &dyn SigningKey,
    signed_at: OffsetDateTime,
) -> Result<Envelope> {
    let signed_at = whole_seconds(signed_at);
    let key_id = key.key_id();
    let sig = key.sign(&Envelope::preimage(&key_id, signed_at, &digest))?;
    Ok(Envelope {
        alg: key.algorithm(),
        key_id,
        signed_at,
        digest,
        sig,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    fn sample() -> Envelope {
        Envelope {
            alg: Algorithm::Ed25519,
            key_id: KeyId::from_bytes([0x9f; 32]),
            signed_at: datetime!(2026-12-14 15:04:05 UTC),
            digest: Digest::from_bytes([0xab; 64]),
            sig: vec![1, 2, 3, 4, 5],
        }
    }

    #[test]
    fn preimage_is_exactly_the_documented_bytes() {
        let e = sample();
        let want = format!(
            "opki-signature-v1\nkey_id={}\nsigned_at=2026-12-14T15:04:05Z\ndigest=sha512:{}\n",
            "9f".repeat(32),
            "ab".repeat(64)
        );
        assert_eq!(e.signed_bytes(), want.as_bytes());
    }

    #[test]
    fn json_round_trip() {
        let e = sample();
        let json = e.to_json();
        assert!(
            json.contains("\"v\": 1") && json.contains("\"signed_at\": \"2026-12-14T15:04:05Z\"")
        );
        assert!(json.contains("\"sig\": \"AQIDBAU=\""));
        assert_eq!(Envelope::from_json(&json).unwrap(), e);
        assert_eq!(
            serde_json::from_str::<Envelope>(&serde_json::to_string(&e).unwrap()).unwrap(),
            e
        );
    }

    fn with(field: &str, value: serde_json::Value) -> String {
        let mut v: serde_json::Value = serde_json::from_str(&sample().to_json()).unwrap();
        v[field] = value;
        v.to_string()
    }

    #[test]
    fn unknown_fields_are_ignored_and_unknown_versions_rejected() {
        assert_eq!(
            Envelope::from_json(&with("publisher", "evil.example".into())).unwrap(),
            sample()
        );
        assert!(matches!(
            Envelope::from_json(&with("v", 2.into())),
            Err(Error::UnsupportedVersion(2))
        ));
        assert!(matches!(
            Envelope::from_json(&with("v", "1".into())),
            Err(Error::Envelope(_))
        ));
    }

    #[test]
    fn malformed_fields_are_rejected() {
        for (field, value) in [
            ("alg", "ml-dsa-65"),
            ("key_id", "9f"),
            ("signed_at", "2026-12-14T15:04:05+00:00"),
            ("signed_at", "2026-12-14T15:04:05.5Z"),
            ("signed_at", "2026-12-14 15:04:05Z"),
            ("signed_at", "2026-13-14T15:04:05Z"),
            ("digest", "sha256:00"),
            ("sig", "not base64!"),
            ("sig", "AQIDBAU"),
        ] {
            assert!(
                Envelope::from_json(&with(field, value.into())).is_err(),
                "{field}={value}"
            );
        }
        assert!(Envelope::from_json("[]").is_err());
        assert!(Envelope::from_json("{").is_err());
    }

    #[test]
    fn timestamps_are_written_in_utc_whole_seconds() {
        let t = datetime!(2026-12-14 17:04:05.75 +2);
        assert_eq!(format_timestamp(whole_seconds(t)), "2026-12-14T15:04:05Z");
    }
}
