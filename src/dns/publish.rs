use super::records::{
    Repo, Signed, TxtRrset, opki_name, parse_repos, parse_signed, repo_name, repo_records,
    sig_name, signed_records,
};
use crate::{Domain, Error, Result};
use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    sync::Mutex,
};

/// One change to a provider's zone. Providers change whole record sets, so that is the unit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    /// Create the record set, or replace it if it exists.
    Upsert(TxtRrset),
    /// Remove the TXT record set at this name.
    Delete { name: String },
}

impl Change {
    pub fn name(&self) -> &str {
        match self {
            Change::Upsert(set) => &set.name,
            Change::Delete { name } => name,
        }
    }
}

/// The abstraction over DNS providers: read and write TXT record sets.
///
/// Names are fully qualified, lowercase, without a trailing dot. Values are
/// logical TXT contents; splitting them into 255-byte strings and any quoting
/// the provider wants is the backend's job.
pub trait TxtBackend {
    /// The most characters one value may hold.
    fn max_value_len(&self) -> usize;

    /// The most characters all values of one record set may hold together.
    fn max_rrset_len(&self) -> usize;

    /// Every TXT record set at `under` and at names below it.
    fn list(&self, under: &str) -> impl Future<Output = Result<Vec<TxtRrset>>> + Send;

    /// Apply the changes, returning once the provider has accepted them.
    fn apply(&self, changes: &[Change]) -> impl Future<Output = Result<()>> + Send;
}

fn is_opki_value(value: &str) -> bool {
    value.split(';').next().is_some_and(|first| {
        first
            .split_once('=')
            .is_some_and(|(tag, val)| tag.trim() == "v" && val.trim().starts_with("opki"))
    })
}

/// Work out what has to change under `_opki.<authority>` so that exactly
/// `desired` is published there.
///
/// Missing or different record sets are upserted. Record sets that hold opki
/// records and are no longer desired are deleted, which is how a revocation
/// reaches DNS. TXT records there that are not opki's are left alone.
pub async fn plan<B: TxtBackend + ?Sized>(
    backend: &B,
    authority: &Domain,
    desired: &[TxtRrset],
) -> Result<Vec<Change>> {
    let base = opki_name(authority);
    let suffix = format!(".{base}");
    let mut names = BTreeSet::new();
    for set in desired {
        if set.name != base && !set.name.ends_with(&suffix) {
            return Err(Error::Record(format!("{} is not under {base}", set.name)));
        }
        if !names.insert(set.name.as_str()) {
            return Err(Error::Record(format!("{} is listed twice", set.name)));
        }
        if set.values.is_empty() {
            return Err(Error::Record(format!("{} has no values", set.name)));
        }
        if let Some(long) = set
            .values
            .iter()
            .find(|v| v.len() > backend.max_value_len())
        {
            return Err(Error::RecordTooLarge(format!(
                "a value at {} is {} characters; the provider allows {}",
                set.name,
                long.len(),
                backend.max_value_len()
            )));
        }
        let total: usize = set.values.iter().map(String::len).sum();
        if total > backend.max_rrset_len() {
            return Err(Error::RecordTooLarge(format!(
                "the record set at {} is {total} characters; the provider allows {}",
                set.name,
                backend.max_rrset_len()
            )));
        }
    }

    let existing: BTreeMap<String, TxtRrset> = backend
        .list(&base)
        .await?
        .into_iter()
        .filter(|set| set.name == base || set.name.ends_with(&suffix))
        .map(|set| (set.name.clone(), set))
        .collect();

    let same = |a: &TxtRrset, b: &TxtRrset| {
        a.ttl == b.ttl
            && a.values.iter().collect::<BTreeSet<_>>() == b.values.iter().collect::<BTreeSet<_>>()
    };
    let mut changes = vec![];
    for set in desired {
        if !existing.get(&set.name).is_some_and(|have| same(have, set)) {
            changes.push(Change::Upsert(set.clone()));
        }
    }
    for (name, have) in &existing {
        if !names.contains(name.as_str()) && have.values.iter().any(|v| is_opki_value(v)) {
            changes.push(Change::Delete { name: name.clone() });
        }
    }
    Ok(changes)
}

/// Work out what has to change at a name's signature records so that `new`
/// are published there, with nothing else touched.
///
/// This is for whoever holds a signing key and no more of a PKI: a pipeline
/// that publishes the builds it has just signed. Only the record set at
/// `<name>._sig._opki.<authority>` is read, and only it is changed.
///
/// - A new record takes the place of every record that is there for the same
///   URI: what is at a URI is one file, and a signature over what was there
///   before says nothing of what is there now.
/// - Every other signature record that is there stays.
/// - Values at the name that are not signature records are left as they are.
///
/// Nothing is returned where the record set is already as it would be.
pub async fn plan_signed<B: TxtBackend + ?Sized>(
    backend: &B,
    authority: &Domain,
    name: &str,
    new: &[Signed],
    ttl: u32,
) -> Result<Vec<Change>> {
    if new.is_empty() {
        return Err(Error::Record("there are no signatures to publish".into()));
    }
    let at = sig_name(authority, name)?;
    let existing = backend
        .list(&at)
        .await?
        .into_iter()
        .find(|set| set.name == at);
    let mut kept: Vec<Signed> = match &existing {
        Some(set) => parse_signed(set)?,
        None => Vec::new(),
    };
    kept.retain(|was| !new.iter().any(|now| now.uri == was.uri));
    kept.extend(new.iter().cloned());
    let mut wanted = signed_records(authority, name, &kept, ttl)?;
    // what is there and is not opki's is somebody's, and stays
    if let Some(set) = &existing {
        for value in &set.values {
            if !is_opki_value(value) {
                wanted.values.push(value.clone());
            }
        }
    }
    if let Some(long) = wanted
        .values
        .iter()
        .find(|value| value.len() > backend.max_value_len())
    {
        return Err(Error::RecordTooLarge(format!(
            "a value at {at} is {} characters; the provider allows {}",
            long.len(),
            backend.max_value_len()
        )));
    }
    let total: usize = wanted.values.iter().map(String::len).sum();
    if total > backend.max_rrset_len() {
        return Err(Error::RecordTooLarge(format!(
            "the record set at {at} is {total} characters; the provider allows {}",
            backend.max_rrset_len()
        )));
    }
    let same = existing.as_ref().is_some_and(|have| {
        have.ttl == wanted.ttl
            && have.values.iter().collect::<BTreeSet<_>>()
                == wanted.values.iter().collect::<BTreeSet<_>>()
    });
    Ok(match same {
        true => Vec::new(),
        false => vec![Change::Upsert(wanted)],
    })
}

/// Work out what has to change at a name's signature records so that none
/// is published there for any of `uris`: a build that is withdrawn. Every
/// other record at the name stays. The record set is deleted where nothing
/// is left in it.
///
/// Nothing is returned where there was no record for any of them.
pub async fn plan_withdrawn<B: TxtBackend + ?Sized>(
    backend: &B,
    authority: &Domain,
    name: &str,
    uris: &[String],
) -> Result<Vec<Change>> {
    let at = sig_name(authority, name)?;
    let Some(existing) = backend
        .list(&at)
        .await?
        .into_iter()
        .find(|set| set.name == at)
    else {
        return Ok(Vec::new());
    };
    let before = parse_signed(&existing)?;
    let kept: Vec<Signed> = before
        .iter()
        .filter(|was| !uris.contains(&was.uri))
        .cloned()
        .collect();
    if kept.len() == before.len() {
        return Ok(Vec::new());
    }
    let mut values: Vec<String> = match kept.is_empty() {
        true => Vec::new(),
        false => signed_records(authority, name, &kept, existing.ttl)?.values,
    };
    // what is there and is not opki's is somebody's, and stays
    values.extend(
        existing
            .values
            .iter()
            .filter(|value| !is_opki_value(value))
            .cloned(),
    );
    Ok(vec![match values.is_empty() {
        true => Change::Delete { name: at },
        false => Change::Upsert(TxtRrset {
            name: at,
            ttl: existing.ttl,
            values,
        }),
    }])
}

/// Work out what has to change at a domain's repository records so that
/// `add` are published there and none is published under any of `remove`,
/// with nothing else touched.
///
/// A repository that is added takes the place of one of its name. Every
/// other repository stays, and so do values there that are not opki's. The
/// record set is deleted where nothing is left in it.
///
/// Nothing is returned where the record set is already as it would be.
pub async fn plan_repos<B: TxtBackend + ?Sized>(
    backend: &B,
    authority: &Domain,
    add: &[Repo],
    remove: &[String],
    ttl: u32,
) -> Result<Vec<Change>> {
    let at = repo_name(authority);
    let existing = backend
        .list(&at)
        .await?
        .into_iter()
        .find(|set| set.name == at);
    let mut kept: Vec<Repo> = match &existing {
        Some(set) => parse_repos(set)?,
        None => Vec::new(),
    };
    kept.retain(|was| !remove.contains(&was.name) && !add.iter().any(|now| now.name == was.name));
    kept.extend(add.iter().cloned());
    let ttl = match (&existing, add.is_empty()) {
        // what is only taken from keeps how long it is kept for
        (Some(set), true) => set.ttl,
        _ => ttl,
    };
    let mut values: Vec<String> = match kept.is_empty() {
        true => Vec::new(),
        false => repo_records(authority, &kept, ttl)?.values,
    };
    // what is there and is not opki's is somebody's, and stays
    if let Some(set) = &existing {
        values.extend(
            set.values
                .iter()
                .filter(|value| !is_opki_value(value))
                .cloned(),
        );
    }
    let total: usize = values.iter().map(String::len).sum();
    if total > backend.max_rrset_len() {
        return Err(Error::RecordTooLarge(format!(
            "the record set at {at} is {total} characters; the provider allows {}",
            backend.max_rrset_len()
        )));
    }
    Ok(match (&existing, values.is_empty()) {
        (None, true) => Vec::new(),
        (Some(_), true) => vec![Change::Delete { name: at }],
        (have, false) => {
            let same = have.as_ref().is_some_and(|have| {
                have.ttl == ttl
                    && have.values.iter().collect::<BTreeSet<_>>()
                        == values.iter().collect::<BTreeSet<_>>()
            });
            match same {
                true => Vec::new(),
                false => vec![Change::Upsert(TxtRrset {
                    name: at,
                    ttl,
                    values,
                })],
            }
        }
    })
}

/// Take out of `changes` whatever is not a certificate's: a signature
/// record, at any name, and the repository records. Those are published on
/// their own, with [`plan_signed`] and [`plan_repos`], and are no part of
/// what a PKI's certificates are published with. So a plan that makes a zone
/// match a PKI neither writes nor deletes them.
pub fn only_certificates(changes: Vec<Change>, authority: &Domain) -> Vec<Change> {
    let signatures = format!("._sig.{}", opki_name(authority));
    let repositories = repo_name(authority);
    changes
        .into_iter()
        .filter(|change| !change.name().ends_with(&signatures) && change.name() != repositories)
        .collect()
}

/// A backend that keeps record sets in memory, for tests and dry runs.
#[derive(Debug)]
pub struct MemoryBackend {
    sets: Mutex<BTreeMap<String, TxtRrset>>,
    max_value_len: usize,
    max_rrset_len: usize,
}

impl MemoryBackend {
    /// An empty zone with Route53's limits.
    pub fn new() -> MemoryBackend {
        MemoryBackend::with_limits(3953, 7 * 3953)
    }

    pub fn with_limits(max_value_len: usize, max_rrset_len: usize) -> MemoryBackend {
        MemoryBackend {
            sets: Mutex::new(BTreeMap::new()),
            max_value_len,
            max_rrset_len,
        }
    }

    /// Put a record set in the zone directly, as if something else had written it.
    pub fn insert(&self, set: TxtRrset) {
        self.sets.lock().unwrap().insert(set.name.clone(), set);
    }

    /// The record set at a name, if any.
    pub fn get(&self, name: &str) -> Option<TxtRrset> {
        self.sets.lock().unwrap().get(name).cloned()
    }

    /// Everything in the zone.
    pub fn all(&self) -> Vec<TxtRrset> {
        self.sets.lock().unwrap().values().cloned().collect()
    }
}

impl Default for MemoryBackend {
    fn default() -> Self {
        MemoryBackend::new()
    }
}

impl TxtBackend for MemoryBackend {
    fn max_value_len(&self) -> usize {
        self.max_value_len
    }

    fn max_rrset_len(&self) -> usize {
        self.max_rrset_len
    }

    async fn list(&self, under: &str) -> Result<Vec<TxtRrset>> {
        let suffix = format!(".{under}");
        Ok(self
            .sets
            .lock()
            .unwrap()
            .values()
            .filter(|s| s.name == under || s.name.ends_with(&suffix))
            .cloned()
            .collect())
    }

    async fn apply(&self, changes: &[Change]) -> Result<()> {
        let mut sets = self.sets.lock().unwrap();
        for change in changes {
            match change {
                Change::Upsert(set) => {
                    sets.insert(set.name.clone(), set.clone());
                }
                Change::Delete { name } => {
                    sets.remove(name);
                }
            }
        }
        Ok(())
    }
}
