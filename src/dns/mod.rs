//! opki's DNS records: how certificates, root lists, delegations, repositories
//! and file signatures are written as TXT records, read back, and published
//! through a provider backend.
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

pub use publish::{
    Change, MemoryBackend, TxtBackend, only_certificates, plan, plan_repos, plan_signed,
    plan_withdrawn,
};
pub use records::{
    Published, Repo, Signed, TxtRrset, cert_name, delegate_record, desired_records, opki_name,
    parse_cert, parse_published, parse_repos, parse_signed, repo_name, repo_records, sig_name,
    signed_records, txt_presentation,
};
pub use resolve::{
    Found, Lookup, TxtAnswer, refresh, resolve_chain, resolve_repos, resolve_roots, resolve_signed,
};
#[cfg(feature = "dns")]
pub use resolver::{Resolver, ResolverBuilder, Upstream};
#[cfg(feature = "route53")]
pub use route53::Route53;
