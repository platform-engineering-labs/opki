use crate::{
    Certificate, Digest, Domain, DomainTrust, Envelope, Error, LeafProfile, Result, Role,
    key::verify_signature,
};
use time::{Duration, OffsetDateTime};

/// The verifier's clock and tolerances.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifyPolicy {
    /// The verifier's clock. Used only for the future-date and snapshot-age
    /// checks: certificate validity is judged at the time of signing.
    pub now: OffsetDateTime,
    /// How far in the future a signature may be dated.
    pub max_clock_skew: Duration,
    /// `None`: honour the snapshot's own expiry. `Some(age)`: accept a snapshot
    /// up to that old instead, for offline use.
    pub max_trust_age: Option<Duration>,
}

impl VerifyPolicy {
    /// The default policy for a given clock: five minutes of skew, snapshot expiry honoured.
    pub fn at(now: OffsetDateTime) -> VerifyPolicy {
        VerifyPolicy {
            now,
            max_clock_skew: Duration::minutes(5),
            max_trust_age: None,
        }
    }
}

/// What a successful verification established.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verified {
    /// The publisher the signature was checked against.
    pub publisher: Domain,
    pub signer: Certificate,
    pub issuer: Certificate,
    pub root: Certificate,
    /// When the signer says it signed.
    pub signed_at: OffsetDateTime,
}

/// Verify that `envelope` is a signature over `digest` by a signer certified for
/// `publisher`, using only what is in `trust`.
///
/// Pure: reads no clock and does no I/O. It does not decide whether `publisher`
/// is one the caller should accept; that is the caller's question.
pub fn verify_digest(
    digest: Digest,
    envelope: &Envelope,
    publisher: &Domain,
    trust: &DomainTrust,
    policy: &VerifyPolicy,
) -> Result<Verified> {
    // 1. the envelope is about this artifact, and the snapshot about this publisher
    if envelope.digest != digest {
        return Err(Error::DigestMismatch);
    }
    if trust.domain != *publisher {
        return Err(Error::TrustDomainMismatch {
            expected: publisher.clone(),
            found: trust.domain.clone(),
        });
    }

    // 2. find the chain by key id
    let find = |role: &'static str, key_id| {
        trust
            .cert(&key_id)
            .ok_or(Error::CertificateNotFound { role, key_id })
    };
    let expect_role = |cert: &Certificate, role: Role, label: &'static str| {
        if cert.role() == role {
            Ok(())
        } else {
            Err(Error::WrongRole {
                expected: label,
                found: cert.role().to_string(),
            })
        }
    };
    let signer = find("signer", envelope.key_id)?;
    expect_role(signer, Role::Leaf(LeafProfile::Signer), "signer")?;
    let issuer = find("issuer", signer.issuer_key_id())?;
    expect_role(issuer, Role::Issuer, "issuer")?;
    let root = find("root", issuer.issuer_key_id())?;
    expect_role(root, Role::Root, "root")?;
    if !trust.roots.contains(&root.key_id()) {
        return Err(Error::RootNotListed(root.key_id()));
    }

    // 3. every certificate names the publisher (the profile itself was checked at parse time)
    for (role, cert) in [("signer", signer), ("issuer", issuer), ("root", root)] {
        if cert.domain() != publisher {
            return Err(Error::PublisherMismatch {
                role,
                expected: publisher.clone(),
                found: cert.domain().clone(),
            });
        }
    }

    // 4. the chain's signatures
    root.verify_issued_by(root)?;
    issuer.verify_issued_by(root)?;
    signer.verify_issued_by(issuer)?;

    // 5. the envelope's algorithm is the signer's
    if envelope.alg != signer.algorithm() {
        return Err(Error::AlgorithmMismatch {
            envelope: envelope.alg,
            key: signer.algorithm(),
        });
    }

    // 6. validity at the time of signing, which must not be in the future
    if envelope.signed_at > policy.now + policy.max_clock_skew {
        return Err(Error::SignedInFuture);
    }
    for (role, cert) in [("signer", signer), ("issuer", issuer), ("root", root)] {
        if !cert.is_valid_at(envelope.signed_at) {
            return Err(Error::NotValidAtSigning {
                role,
                name: cert.name().to_string(),
            });
        }
    }

    // 7. the snapshot is fresh
    match policy.max_trust_age {
        Some(max_age) => {
            if policy.now - trust.fetched_at > max_age {
                return Err(Error::TrustTooOld);
            }
        }
        None => {
            if policy.now > trust.expires_at {
                return Err(Error::TrustExpired);
            }
        }
    }

    // 8. the signature itself
    if !verify_signature(
        &signer.public_key(),
        &envelope.signed_bytes(),
        &envelope.sig,
    ) {
        return Err(Error::BadSignature);
    }

    Ok(Verified {
        publisher: publisher.clone(),
        signer: signer.clone(),
        issuer: issuer.clone(),
        root: root.clone(),
        signed_at: envelope.signed_at,
    })
}
