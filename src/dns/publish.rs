use super::records::{TxtRrset, opki_name};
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
