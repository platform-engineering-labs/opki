//! The DNSSEC-validating resolver.
//!
//! Validation always happens here, against the IANA root trust anchor. The
//! upstream resolvers are only a transport: their `AD` bit is never consulted.

use super::resolve::{self, Lookup, TxtAnswer};
use crate::{Domain, DomainTrust, Error, KeyId, Result};
use hickory_resolver::{
    TokioResolver,
    config::{CLOUDFLARE, GOOGLE, NameServerConfig, ResolverConfig, ResolverOpts},
    net::{DnsError, NetError, runtime::TokioRuntimeProvider},
    proto::{
        dnssec::Proof,
        rr::{RData, Record, RecordType},
    },
};
use std::{
    future::Future,
    net::IpAddr,
    pin::Pin,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use time::OffsetDateTime;
use tokio::sync::OnceCell;

/// How long one attempt at a query may take. A healthy validated lookup, cold, takes well
/// under two seconds; a longer wait only delays moving on to another upstream.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(2);

/// How long a proven absence is kept when the answer carries no SOA to say.
const DEFAULT_NEGATIVE_TTL: u32 = 300;

/// Which upstream answered, for reporting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Upstream {
    /// The resolvers the system is configured with.
    System,
    /// The public fallback resolvers.
    Fallback,
    /// Resolvers given explicitly.
    Explicit,
}

/// Configures a [`Resolver`].
#[derive(Clone, Debug)]
pub struct ResolverBuilder {
    upstreams: Option<Vec<IpAddr>>,
    fallback: Option<Vec<IpAddr>>,
    timeout: Duration,
}

impl ResolverBuilder {
    /// How long one attempt at a query may take before it counts as failed. Default: two seconds.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Use exactly these resolvers: no probe, no fallback.
    pub fn upstreams(mut self, addrs: impl IntoIterator<Item = IpAddr>) -> Self {
        self.upstreams = Some(addrs.into_iter().collect());
        self
    }

    /// Replace the list of resolvers fallen back to when the system's cannot do DNSSEC.
    pub fn fallback(mut self, addrs: impl IntoIterator<Item = IpAddr>) -> Self {
        self.fallback = Some(addrs.into_iter().collect());
        self
    }

    /// Use the system's resolvers or fail: lookup names are never sent to a public resolver.
    pub fn no_fallback(mut self) -> Self {
        self.fallback = None;
        self
    }

    pub fn build(self) -> Result<Resolver> {
        let from_addrs = |addrs: &[IpAddr]| {
            let mut config = ResolverConfig::default();
            config.name_servers = addrs
                .iter()
                .copied()
                .map(NameServerConfig::udp_and_tcp)
                .collect();
            build(config, self.timeout)
        };
        if let Some(addrs) = &self.upstreams {
            if addrs.is_empty() {
                return Err(Error::Lookup("no upstream resolvers were given".into()));
            }
            return Ok(Resolver {
                system: None,
                fallback: None,
                explicit: Some(from_addrs(addrs)?),
                probe: OnceCell::new(),
                demoted: AtomicBool::new(false),
            });
        }
        // an unreadable system configuration is treated like a resolver that failed the probe
        let system = hickory_resolver::system_conf::read_system_conf()
            .ok()
            .filter(|(config, _)| !config.name_servers.is_empty())
            .and_then(|(config, _)| build(config, self.timeout).ok());
        let fallback = match &self.fallback {
            Some(addrs) if !addrs.is_empty() => Some(from_addrs(addrs)?),
            _ => None,
        };
        if system.is_none() && fallback.is_none() {
            return Err(Error::ResolverNoDnssec);
        }
        Ok(Resolver {
            system,
            fallback,
            explicit: None,
            probe: OnceCell::new(),
            demoted: AtomicBool::new(false),
        })
    }
}

/// The UDP answer size advertised to resolvers reached over a network. Larger answers come
/// back truncated and are fetched again over TCP, which avoids IP fragmentation.
const NETWORK_PAYLOAD_LEN: u16 = 1232;
/// The size advertised to resolvers on this machine, where nothing can fragment.
const LOOPBACK_PAYLOAD_LEN: u16 = 4096;

fn build(config: ResolverConfig, timeout: Duration) -> Result<TokioResolver> {
    let loopback = config.name_servers.iter().all(|s| s.ip.is_loopback());
    let mut builder = TokioResolver::builder_with_config(config, TokioRuntimeProvider::default());
    let opts: &mut ResolverOpts = builder.options_mut();
    opts.validate = true;
    opts.timeout = timeout;
    // One upstream at a time. Asked two at once, hickory mistakes the second server's
    // truncated UDP answer for the result of the first one's TCP retry and gives up, so
    // any answer too large for a datagram fails. DNSSEC answers often are.
    opts.num_concurrent_reqs = 1;
    // hickory reads a UDP answer into a buffer of the size it advertised, so an answer
    // larger than that is cut short, fails to parse and is waited on until the timeout,
    // with no retry over TCP. A stub resolver on this machine (systemd-resolved, for one)
    // ignores the advertised size and sends the whole answer, so give it room.
    opts.edns_payload_len = if loopback {
        LOOPBACK_PAYLOAD_LEN
    } else {
        NETWORK_PAYLOAD_LEN
    };
    // names are always fully qualified; never apply search domains or the hosts file
    opts.ndots = 0;
    builder.build().map_err(|e| Error::Lookup(e.to_string()))
}

/// The public resolvers known to pass DNSSEC records through.
fn public_resolvers() -> Vec<IpAddr> {
    CLOUDFLARE.ips.iter().chain(GOOGLE.ips).copied().collect()
}

/// Resolves opki records with local DNSSEC validation.
///
/// By default it uses the system's resolvers if they pass DNSSEC data through
/// (checked once, by validating the root key set), and public resolvers
/// otherwise. See "DNS lookup rules" in the design.
pub struct Resolver {
    system: Option<TokioResolver>,
    fallback: Option<TokioResolver>,
    explicit: Option<TokioResolver>,
    /// Whether the system resolvers passed the probe.
    probe: OnceCell<bool>,
    /// Set once a lookup failed through the system resolvers and then succeeded through the
    /// fallback: from then on the fallback is asked first.
    demoted: AtomicBool,
}

/// A validated answer, or why there is none.
enum Outcome {
    Final(Result<TxtAnswer>),
    /// A transport or validation failure: another upstream might do better.
    Retry(Error),
}

fn all_secure<'a>(records: impl IntoIterator<Item = &'a Record>) -> Proof {
    records
        .into_iter()
        .map(|r| r.proof)
        .min()
        .unwrap_or(Proof::Indeterminate)
}

async fn query(resolver: &TokioResolver, name: &str, record_type: RecordType) -> Outcome {
    let fqdn = if name.ends_with('.') {
        name.to_string()
    } else {
        format!("{name}.")
    };
    match resolver.lookup(fqdn.as_str(), record_type).await {
        Ok(lookup) => match all_secure(lookup.answers()) {
            Proof::Secure => {
                let mut values = vec![];
                let mut ttl = u32::MAX;
                for record in lookup.answers() {
                    ttl = ttl.min(record.ttl);
                    if let RData::TXT(txt) = &record.data {
                        let bytes: Vec<u8> = txt
                            .txt_data
                            .iter()
                            .flat_map(|s| s.iter().copied())
                            .collect();
                        // an opki record is ASCII; anything else at the name is not ours
                        if let Ok(text) = String::from_utf8(bytes) {
                            values.push(text);
                        }
                    }
                }
                Outcome::Final(Ok(TxtAnswer::Records { values, ttl }))
            }
            // proven to be in an unsigned zone: no upstream will say otherwise
            Proof::Insecure => Outcome::Final(Err(Error::Unsigned(name.to_string()))),
            _ => Outcome::Retry(Error::Bogus(name.to_string())),
        },
        Err(NetError::Dns(DnsError::NoRecordsFound(none))) => {
            let authorities = none.authorities.as_deref().unwrap_or(&[]);
            let denial = authorities.iter().any(|r| {
                matches!(r.record_type(), RecordType::NSEC | RecordType::NSEC3)
                    && r.proof == Proof::Secure
            });
            match (denial, all_secure(authorities)) {
                (true, Proof::Secure) => {
                    let soa_ttl = authorities.iter().find_map(|r| match &r.data {
                        RData::SOA(soa) => Some(r.ttl.min(soa.minimum)),
                        _ => None,
                    });
                    let ttl = none
                        .negative_ttl
                        .or(soa_ttl)
                        .unwrap_or(DEFAULT_NEGATIVE_TTL);
                    Outcome::Final(Ok(TxtAnswer::Absent { ttl }))
                }
                (_, Proof::Insecure) => Outcome::Final(Err(Error::Unsigned(name.to_string()))),
                // "no records" with nothing proving it is a failed lookup, never an absence
                _ => Outcome::Retry(Error::Bogus(name.to_string())),
            }
        }
        Err(NetError::Dns(DnsError::DnssecBogus | DnsError::Nsec { .. })) => {
            Outcome::Retry(Error::Bogus(name.to_string()))
        }
        Err(e) => Outcome::Retry(Error::Lookup(format!("{name}: {e}"))),
    }
}

impl Resolver {
    /// System resolvers, probed, with the public fallback.
    pub fn new() -> Result<Resolver> {
        Resolver::builder().build()
    }

    pub fn builder() -> ResolverBuilder {
        ResolverBuilder {
            upstreams: None,
            fallback: Some(public_resolvers()),
            timeout: DEFAULT_TIMEOUT,
        }
    }

    /// Whether the system's resolvers pass enough DNSSEC data to validate
    /// through them: the root key set must validate. Checked once.
    async fn system_works(&self) -> bool {
        *self
            .probe
            .get_or_init(|| async {
                let Some(system) = &self.system else {
                    return false;
                };
                matches!(
                    query(system, ".", RecordType::DNSKEY).await,
                    Outcome::Final(Ok(TxtAnswer::Records { .. }))
                )
            })
            .await
    }

    /// Which upstream lookups currently go to first. This changes from the system resolvers to
    /// the fallback if the system resolvers fail a lookup that the fallback then answers.
    pub async fn upstream(&self) -> Upstream {
        if self.explicit.is_some() {
            Upstream::Explicit
        } else if self.system_works().await && !self.demoted.load(Ordering::Relaxed) {
            Upstream::System
        } else {
            Upstream::Fallback
        }
    }

    async fn txt_validated(&self, name: &str) -> Result<TxtAnswer> {
        if let Some(explicit) = &self.explicit {
            return match query(explicit, name, RecordType::TXT).await {
                Outcome::Final(answer) => answer,
                Outcome::Retry(e) => Err(e),
            };
        }
        if !self.system_works().await {
            let Some(fallback) = &self.fallback else {
                return Err(Error::ResolverNoDnssec);
            };
            return match query(fallback, name, RecordType::TXT).await {
                Outcome::Final(answer) => answer,
                Outcome::Retry(e) => Err(e),
            };
        }
        let system = self
            .system
            .as_ref()
            .expect("the probe only passes with a system resolver");
        let Some(fallback) = &self.fallback else {
            return match query(system, name, RecordType::TXT).await {
                Outcome::Final(answer) => answer,
                Outcome::Retry(e) => Err(e),
            };
        };
        // Both are usable. A lookup that fails through one is retried once through the other
        // before the failure is reported. The system resolvers go first until they fail a
        // lookup the fallback then answers; after that the fallback goes first, so the
        // timeout is paid once and not on every such lookup.
        let demoted = self.demoted.load(Ordering::Relaxed);
        let (first, second) = if demoted {
            (fallback, system)
        } else {
            (system, fallback)
        };
        let first_error = match query(first, name, RecordType::TXT).await {
            Outcome::Final(answer) => return answer,
            Outcome::Retry(e) => e,
        };
        match query(second, name, RecordType::TXT).await {
            Outcome::Final(answer) => {
                if !demoted {
                    self.demoted.store(true, Ordering::Relaxed);
                }
                answer
            }
            // report the failure of the upstream that was preferred
            Outcome::Retry(_) => Err(first_error),
        }
    }

    /// Where `domain` publishes, its root list and the listed roots.
    pub async fn resolve_roots(&self, domain: &Domain) -> Result<DomainTrust> {
        resolve::resolve_roots(self, domain, OffsetDateTime::now_utc()).await
    }

    /// The chain for one signer of `domain`.
    pub async fn resolve_chain(&self, domain: &Domain, signer: &KeyId) -> Result<DomainTrust> {
        resolve::resolve_chain(self, domain, signer, OffsetDateTime::now_utc()).await
    }

    /// Everything in `trust`, looked up again.
    pub async fn refresh(&self, trust: &DomainTrust) -> Result<DomainTrust> {
        resolve::refresh(self, trust, OffsetDateTime::now_utc()).await
    }

    /// The repositories `domain` publishes, by name.
    pub async fn resolve_repos(&self, domain: &Domain) -> Result<resolve::Found<super::Repo>> {
        resolve::resolve_repos(self, domain, OffsetDateTime::now_utc()).await
    }

    /// The signatures `domain` publishes over the builds of the file called `name`.
    pub async fn resolve_signed(
        &self,
        domain: &Domain,
        name: &str,
    ) -> Result<resolve::Found<super::Signed>> {
        resolve::resolve_signed(self, domain, name, OffsetDateTime::now_utc()).await
    }
}

impl Lookup for Resolver {
    fn txt<'a>(
        &'a self,
        name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<TxtAnswer>> + Send + 'a>> {
        Box::pin(self.txt_validated(name))
    }
}

impl std::fmt::Debug for Resolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Resolver")
            .field("explicit", &self.explicit.is_some())
            .field("fallback", &self.fallback.is_some())
            .field("system_passed_probe", &self.probe.get())
            .finish()
    }
}
