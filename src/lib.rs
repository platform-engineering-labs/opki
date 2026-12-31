//! opki distributes public keys through DNS: a domain has its own X.509 CA, its
//! certificates are published in DNSSEC-signed DNS, and artifacts are signed
//! and verified against them. See `Design.md`.
//!
//! The `opki` binary (`src/main.rs`, behind the `cli` feature) is a thin front
//! end over this crate.

pub mod ca;
mod cert;
mod digest;
pub mod dns;
mod domain;
mod envelope;
mod error;
mod key;
mod key_id;
mod signer;
mod trust;
mod verifier;
mod verify;

pub use cert::{Certificate, LeafProfile, Role};
pub use digest::Digest;
pub use domain::Domain;
pub use envelope::{ENVELOPE_VERSION, Envelope, sign_digest};
pub use error::{Error, Result};
pub use key::{Algorithm, PrivateKey, SigningKey};
pub use key_id::KeyId;
pub use signer::Signer;
pub use trust::DomainTrust;
pub use verifier::{Verifier, VerifierBuilder};
pub use verify::{Verified, VerifyPolicy, verify_chain, verify_digest};

/// Compiles the examples in the README as doctests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
