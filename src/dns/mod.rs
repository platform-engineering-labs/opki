//! opki's DNS records: how certificates, root lists and delegations are written
//! as TXT records, read back, and published through a provider backend.
//!
//! Everything here is pure except [`TxtBackend`] implementations. Resolving
//! with DNSSEC is behind the `dns` feature.

mod publish;
mod records;
mod resolve;
#[cfg(feature = "dns")]
mod resolver;
#[cfg(feature = "route53")]
mod route53;

pub use publish::{Change, MemoryBackend, TxtBackend, plan};
pub use records::{
    Published, TxtRrset, cert_name, delegate_record, desired_records, opki_name, parse_cert,
    parse_published, txt_presentation,
};
pub use resolve::{Lookup, TxtAnswer, refresh, resolve_chain, resolve_roots};
#[cfg(feature = "dns")]
pub use resolver::{Resolver, ResolverBuilder, Upstream};
#[cfg(feature = "route53")]
pub use route53::Route53;
