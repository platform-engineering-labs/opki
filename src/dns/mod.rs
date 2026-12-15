//! opki's DNS records: how certificates, root lists and delegations are written
//! as TXT records, read back, and published through a provider backend.
//!
//! Everything here is pure except [`TxtBackend`] implementations. Resolving
//! with DNSSEC is behind the `dns` feature.

mod publish;
mod records;

pub use publish::{Change, MemoryBackend, TxtBackend, plan};
pub use records::{
    Published, TxtRrset, cert_name, delegate_record, desired_records, opki_name, parse_cert,
    parse_published,
};
