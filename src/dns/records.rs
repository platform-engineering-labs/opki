use crate::{
    Certificate, Domain, Envelope, Error, KeyId, Result, Role,
    envelope::{format_timestamp, parse_timestamp},
};
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use std::collections::{BTreeMap, BTreeSet};

const VERSION: &str = "opki1";

/// The longest URI a record may carry.
const MAX_URI: usize = 2048;

/// The most parts a certificate record may have. Far more than any provider
/// allows; it only bounds what a reader will try to reassemble.
const MAX_PARTS: usize = 64;

/// One TXT record set: every value published at a name.
///
/// `name` is a fully qualified name in lowercase without a trailing dot. Each
/// value is the logical content of one TXT record; cutting it into 255-byte
/// strings is the backend's job. The order of values means nothing.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TxtRrset {
    pub name: String,
    pub ttl: u32,
    pub values: Vec<String>,
}

/// `_opki.<domain>`: where a domain's root list, or its delegate record, lives.
pub fn opki_name(domain: &Domain) -> String {
    format!("_opki.{domain}")
}

/// `<short-id>._opki.<authority>`: where the certificate for a key is published.
pub fn cert_name(authority: &Domain, key_id: &KeyId) -> String {
    format!("{}._opki.{authority}", key_id.short())
}

/// `_repo._opki.<authority>`: where a domain's repository records are published.
pub fn repo_name(authority: &Domain) -> String {
    format!("_repo._opki.{authority}")
}

/// `<name>._sig._opki.<authority>`: where the signatures over the builds of a
/// named file are published.
///
/// # Errors
///
/// If `name` is not a DNS label: 1 to 63 characters of `a-z`, `0-9` and `-`,
/// not starting or ending with a hyphen.
pub fn sig_name(authority: &Domain, name: &str) -> Result<String> {
    check_label(name)?;
    Ok(format!("{name}._sig._opki.{authority}"))
}

/// A name that is used as one DNS label.
fn check_label(name: &str) -> Result<()> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return Err(Error::InvalidName("must be 1 to 63 characters"));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    {
        return Err(Error::InvalidName(
            "may contain only lowercase letters, digits and hyphens",
        ));
    }
    if name.starts_with('-') || name.ends_with('-') {
        return Err(Error::InvalidName("must not start or end with a hyphen"));
    }
    Ok(())
}

/// Whether every byte is a visible ASCII character other than `;`, which
/// separates the tags of a record.
fn is_tag_text(text: &str) -> bool {
    text.bytes()
        .all(|b| (0x21..=0x7e).contains(&b) && b != b';')
}

/// A location as a record carries it: a URI with a scheme, opaque beyond that.
fn check_uri(uri: &str) -> std::result::Result<(), &'static str> {
    if uri.len() > MAX_URI {
        return Err("the URI is longer than 2048 characters");
    }
    if !is_tag_text(uri) {
        return Err("the URI has whitespace, a ';' or a character that is not visible ASCII");
    }
    let Some((scheme, rest)) = uri.split_once(':') else {
        return Err("the URI has no scheme");
    };
    let mut letters = scheme.bytes();
    let starts_with_a_letter = letters.next().is_some_and(|b| b.is_ascii_alphabetic());
    if !starts_with_a_letter
        || !letters.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return Err("the URI has no scheme");
    }
    if rest.is_empty() {
        return Err("the URI has nothing after its scheme");
    }
    Ok(())
}

fn record(why: impl Into<String>) -> Error {
    Error::Record(why.into())
}

/// Cut `data` into the fewest parts whose full record value fits `max_value_len`.
fn cert_values(data: &str, max_value_len: usize) -> Result<Vec<String>> {
    for n in 1..=MAX_PARTS {
        // the longest header any part of an n-part record has
        let header = format!("v={VERSION}; k=cert; p={n}/{n}; c=").len();
        let Some(room) = max_value_len.checked_sub(header).filter(|r| *r > 0) else {
            break;
        };
        if data.len() <= room * n {
            let size = data.len().div_ceil(n);
            return Ok(data
                .as_bytes()
                .chunks(size)
                .enumerate()
                .map(|(i, part)| {
                    format!(
                        "v={VERSION}; k=cert; p={}/{n}; c={}",
                        i + 1,
                        std::str::from_utf8(part).expect("base64 is ASCII")
                    )
                })
                .collect());
        }
    }
    Err(Error::RecordTooLarge(format!(
        "a certificate does not fit in {MAX_PARTS} values of {max_value_len} characters"
    )))
}

/// The record sets that publish `certs` under `authority`: one per certificate,
/// plus the root list naming every root among them.
///
/// The certificates say which domain they belong to; `authority` is only where
/// they are published. `max_value_len` is the provider's limit on one value.
pub fn desired_records(
    authority: &Domain,
    certs: &[Certificate],
    ttl: u32,
    max_value_len: usize,
) -> Result<Vec<TxtRrset>> {
    let mut by_key: BTreeMap<KeyId, &Certificate> = BTreeMap::new();
    for cert in certs {
        if by_key.insert(cert.key_id(), cert).is_some() {
            return Err(record(format!(
                "two certificates for key {}: a key has one certificate at a time",
                cert.key_id()
            )));
        }
    }
    // short ids are what name the records, so they must not collide either
    let mut short_ids = BTreeSet::new();
    for id in by_key.keys() {
        if !short_ids.insert(id.short()) {
            return Err(record(format!(
                "two keys share the short id {}",
                id.short()
            )));
        }
    }

    let mut sets = vec![];
    let roots: Vec<String> = by_key
        .values()
        .filter(|c| c.role() == Role::Root)
        .map(|c| format!("v={VERSION}; k=root; id={}", c.key_id()))
        .collect();
    if !roots.is_empty() {
        sets.push(TxtRrset {
            name: opki_name(authority),
            ttl,
            values: roots,
        });
    }
    for (id, cert) in &by_key {
        let values = cert_values(&BASE64.encode(cert.to_der()), max_value_len)?;
        sets.push(TxtRrset {
            name: cert_name(authority, id),
            ttl,
            values,
        });
    }
    Ok(sets)
}

/// The record a domain publishes to say its certificates live under `authority`.
pub fn delegate_record(domain: &Domain, authority: &Domain, ttl: u32) -> TxtRrset {
    TxtRrset {
        name: opki_name(domain),
        ttl,
        values: vec![format!("v={VERSION}; k=delegate; d={authority}")],
    }
}

/// The tags of one opki record, or `None` if the value is not an opki record of
/// a version this code reads (which is then ignored, so the format can grow).
fn tags(value: &str) -> Result<Option<BTreeMap<&str, &str>>> {
    let mut out = BTreeMap::new();
    for (i, pair) in value.split(';').enumerate() {
        let pair = pair.trim();
        if pair.is_empty() {
            // a trailing separator is fine; an empty pair elsewhere is not ours to judge yet
            continue;
        }
        let Some((tag, val)) = pair.split_once('=') else {
            if i == 0 {
                return Ok(None);
            }
            return Err(record(format!("malformed tag {pair:?}")));
        };
        let (tag, val) = (tag.trim(), val.trim());
        if i == 0 && (tag != "v" || val != VERSION) {
            return Ok(None);
        }
        if out.insert(tag, val).is_some() {
            return Err(record(format!("tag {tag:?} appears twice")));
        }
    }
    Ok(if out.is_empty() { None } else { Some(out) })
}

/// What an `_opki.<domain>` name says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Published {
    /// The domain publishes its own certificates; these are its roots.
    Roots(BTreeSet<KeyId>),
    /// The domain's certificates are published under this authority instead.
    Delegate(Domain),
}

/// Read the record set at `_opki.<domain>`.
///
/// Fails closed: more than one delegate record, a delegate record next to root
/// records, or anything malformed is an error. Values that are not opki records
/// are ignored.
pub fn parse_published(domain: &Domain, rrset: &TxtRrset) -> Result<Published> {
    let mut roots = BTreeSet::new();
    let mut delegates = vec![];
    for value in &rrset.values {
        let Some(tags) = tags(value)? else { continue };
        match tags.get("k").copied() {
            Some("root") => {
                let id = tags
                    .get("id")
                    .ok_or_else(|| record("root record without an id"))?;
                roots.insert(
                    id.parse::<KeyId>()
                        .map_err(|_| record("root record with a malformed id"))?,
                );
            }
            Some("delegate") => {
                let d = tags
                    .get("d")
                    .ok_or_else(|| record("delegate record without a d"))?;
                let authority: Domain = d
                    .parse()
                    .map_err(|_| Error::Delegation(format!("{d:?} is not a valid domain")))?;
                if authority.as_str() != *d {
                    return Err(Error::Delegation(format!(
                        "{d:?} is not in normalised form"
                    )));
                }
                delegates.push(authority);
            }
            Some(_) => {}
            None => return Err(record("record without a k")),
        }
    }
    match (roots.is_empty(), delegates.as_slice()) {
        (true, []) => Err(Error::NoOpkiRecords(domain.clone())),
        (false, []) => Ok(Published::Roots(roots)),
        (true, [one]) => {
            if one == domain {
                return Err(Error::Delegation(
                    "a domain cannot delegate to itself".into(),
                ));
            }
            Ok(Published::Delegate(one.clone()))
        }
        (true, _) => Err(Error::Delegation("more than one delegate record".into())),
        (false, _) => Err(Error::Delegation(
            "a delegate record next to root records".into(),
        )),
    }
}

/// Reassemble the certificate published at a certificate name and check that it
/// is the one for `expected`.
pub fn parse_cert(expected: &KeyId, rrset: &TxtRrset) -> Result<Certificate> {
    let mut parts: BTreeMap<usize, &str> = BTreeMap::new();
    let mut total = None;
    for value in &rrset.values {
        let Some(tags) = tags(value)? else { continue };
        match tags.get("k").copied() {
            Some("cert") => {}
            Some(_) => continue,
            None => return Err(record("record without a k")),
        }
        let p = tags
            .get("p")
            .ok_or_else(|| record("certificate record without a p"))?;
        let number = |s: &str| {
            // plain decimal only: no sign, no leading zero, no whitespace
            if s.is_empty()
                || s.len() > 3
                || !s.bytes().all(|b| b.is_ascii_digit())
                || s.starts_with('0')
            {
                return None;
            }
            s.parse::<usize>().ok()
        };
        let (i, n) = p
            .split_once('/')
            .and_then(|(i, n)| Some((number(i)?, number(n)?)))
            .ok_or_else(|| record(format!("malformed part number {p:?}")))?;
        if n > MAX_PARTS || i > n {
            return Err(record(format!("part number {p:?} out of range")));
        }
        if *total.get_or_insert(n) != n {
            return Err(record("parts disagree about how many there are"));
        }
        let c = tags
            .get("c")
            .ok_or_else(|| record("certificate record without a c"))?;
        if parts.insert(i, c).is_some() {
            return Err(record(format!("part {i} appears twice")));
        }
    }
    let Some(n) = total else {
        return Err(record("no certificate record at this name"));
    };
    if parts.len() != n {
        return Err(record(format!("{} of {n} parts are present", parts.len())));
    }
    let joined: String = parts.values().copied().collect();
    let der = BASE64
        .decode(joined.as_bytes())
        .map_err(|_| record("certificate is not valid base64"))?;
    let cert = Certificate::from_der(&der)?;
    if cert.key_id() != *expected {
        return Err(Error::KeyIdMismatch {
            expected: *expected,
            found: cert.key_id(),
        });
    }
    Ok(cert)
}

/// A repository a domain publishes: a name, and where it is.
///
/// The URI is opaque here. What its scheme and path mean is for whoever uses
/// the repository.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub struct Repo {
    /// 1 to 63 characters of `a-z`, `0-9` and `-`.
    pub name: String,
    pub uri: String,
}

impl Repo {
    /// # Errors
    ///
    /// If the name is not a label, or the URI has no scheme or has a
    /// character a record cannot hold.
    pub fn new(name: impl Into<String>, uri: impl Into<String>) -> Result<Repo> {
        let repo = Repo {
            name: name.into(),
            uri: uri.into(),
        };
        check_label(&repo.name)?;
        check_uri(&repo.uri).map_err(record)?;
        Ok(repo)
    }
}

/// The record set that publishes a domain's repositories under `authority`.
///
/// # Errors
///
/// If there are none, a repository is not valid, or two have the same name.
pub fn repo_records(authority: &Domain, repos: &[Repo], ttl: u32) -> Result<TxtRrset> {
    if repos.is_empty() {
        return Err(record("there are no repositories to publish"));
    }
    let mut names = BTreeSet::new();
    let mut values = vec![];
    for repo in repos {
        let repo = Repo::new(&repo.name, &repo.uri)?;
        if !names.insert(repo.name.clone()) {
            return Err(record(format!(
                "two repositories are named {:?}",
                repo.name
            )));
        }
        values.push(format!(
            "v={VERSION}; k=repo; n={}; u={}",
            repo.name, repo.uri
        ));
    }
    Ok(TxtRrset {
        name: repo_name(authority),
        ttl,
        values,
    })
}

/// Read the record set at `_repo._opki.<authority>`: the repositories, by name.
///
/// Fails closed: a malformed repository record, or two with the same name, is
/// an error. Values that are not repository records are ignored.
pub fn parse_repos(rrset: &TxtRrset) -> Result<Vec<Repo>> {
    let mut repos: BTreeMap<String, Repo> = BTreeMap::new();
    for value in &rrset.values {
        let Some(tags) = tags(value)? else { continue };
        match tags.get("k").copied() {
            Some("repo") => {}
            Some(_) => continue,
            None => return Err(record("record without a k")),
        }
        let name = tags
            .get("n")
            .ok_or_else(|| record("repository record without an n"))?;
        let uri = tags
            .get("u")
            .ok_or_else(|| record("repository record without a u"))?;
        check_label(name).map_err(|_| record(format!("{name:?} is not a repository name")))?;
        check_uri(uri).map_err(record)?;
        let repo = Repo {
            name: name.to_string(),
            uri: uri.to_string(),
        };
        if repos.insert(repo.name.clone(), repo).is_some() {
            return Err(record(format!("two repositories are named {name:?}")));
        }
    }
    Ok(repos.into_values().collect())
}

/// The tags of a signature record that say where the file is and who signed it.
const SIGNED_TAGS: [&str; 8] = ["v", "k", "u", "alg", "id", "at", "d", "s"];

/// A signature a domain publishes for one build of a named file: where the
/// build is, an envelope over its bytes, and whatever else the record says.
///
/// The other tags are handed back as they are written. They are for whoever
/// agrees on their meaning, such as a version and a platform by which to pick
/// a build. The signature does not cover them: they are to be trusted as far
/// as the record itself is, which is as far as the zone it was read from.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Signed {
    pub uri: String,
    pub envelope: Envelope,
    /// Every tag of the record that is not one of opki's own.
    pub tags: BTreeMap<String, String>,
}

impl Signed {
    /// The record's value: opki's tags in a fixed order, then the others by name.
    fn value(&self) -> String {
        let mut out = format!(
            "v={VERSION}; k=sig; u={}; alg={}; id={}; at={}; d={}; s={}",
            self.uri,
            self.envelope.alg,
            self.envelope.key_id,
            format_timestamp(self.envelope.signed_at),
            self.envelope.digest,
            BASE64.encode(&self.envelope.sig),
        );
        for (tag, value) in &self.tags {
            out.push_str(&format!("; {tag}={value}"));
        }
        out
    }

    /// Check that the record can be written and read back as itself.
    fn check(&self) -> Result<()> {
        check_uri(&self.uri).map_err(record)?;
        for (tag, value) in &self.tags {
            let mut letters = tag.bytes();
            let named = tag.len() <= 32
                && letters.next().is_some_and(|b| b.is_ascii_lowercase())
                && letters.all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_'
                });
            if !named {
                return Err(record(format!(
                    "{tag:?} is not a tag name: use up to 32 lowercase letters, digits, '-' and '_', starting with a letter"
                )));
            }
            if SIGNED_TAGS.contains(&tag.as_str()) {
                return Err(record(format!("the tag {tag:?} is one of opki's own")));
            }
            if value.is_empty() || value.len() > 255 || !is_tag_text(value) {
                return Err(record(format!(
                    "the value of {tag:?} must be 1 to 255 visible ASCII characters, without ';'"
                )));
            }
        }
        Ok(())
    }
}

/// The record set that publishes the signatures over the builds of the file
/// called `name` under `authority`.
///
/// # Errors
///
/// If there are none, the name is not a label, or a record cannot be written.
pub fn signed_records(
    authority: &Domain,
    name: &str,
    signed: &[Signed],
    ttl: u32,
) -> Result<TxtRrset> {
    if signed.is_empty() {
        return Err(record("there are no signatures to publish"));
    }
    let mut values = BTreeSet::new();
    for one in signed {
        one.check()?;
        values.insert(one.value());
    }
    Ok(TxtRrset {
        name: sig_name(authority, name)?,
        ttl,
        values: values.into_iter().collect(),
    })
}

/// Read the record set at a signature name: one entry per build, in a fixed
/// order.
///
/// A malformed signature record is an error. Values that are not signature
/// records are ignored.
pub fn parse_signed(rrset: &TxtRrset) -> Result<Vec<Signed>> {
    let mut signed: BTreeMap<String, Signed> = BTreeMap::new();
    for value in &rrset.values {
        let Some(tags) = tags(value)? else { continue };
        match tags.get("k").copied() {
            Some("sig") => {}
            Some(_) => continue,
            None => return Err(record("record without a k")),
        }
        let tag = |name: &'static str| {
            tags.get(name)
                .copied()
                .ok_or_else(|| record(format!("signature record without {name:?}")))
        };
        let uri = tag("u")?;
        check_uri(uri).map_err(record)?;
        let envelope = Envelope {
            alg: tag("alg")?
                .parse()
                .map_err(|_| record("signature record with an unknown algorithm"))?,
            key_id: tag("id")?
                .parse()
                .map_err(|_| record("signature record with a malformed id"))?,
            signed_at: parse_timestamp(tag("at")?).ok_or_else(|| {
                record("signature record with a time that is not like 2026-12-14T15:04:05Z")
            })?,
            digest: tag("d")?
                .parse()
                .map_err(|_| record("signature record with a malformed digest"))?,
            sig: BASE64
                .decode(tag("s")?.as_bytes())
                .map_err(|_| record("signature record with a signature that is not base64"))?,
        };
        let one = Signed {
            uri: uri.to_string(),
            envelope,
            tags: tags
                .iter()
                .filter(|(name, _)| !SIGNED_TAGS.contains(name))
                .map(|(name, value)| (name.to_string(), value.to_string()))
                .collect(),
        };
        signed.insert(one.value(), one);
    }
    Ok(signed.into_values().collect())
}

/// A TXT value in DNS presentation form, as a zone file or Route 53 wants it:
/// 255-byte strings, each quoted, separated by spaces.
pub fn txt_presentation(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + value.len() / 255 * 3 + 2);
    for (i, chunk) in value.as_bytes().chunks(255).enumerate() {
        if i > 0 {
            out.push(' ');
        }
        out.push('"');
        for &b in chunk {
            match b {
                b'"' | b'\\' => {
                    out.push('\\');
                    out.push(b as char);
                }
                0x20..=0x7e => out.push(b as char),
                other => out.push_str(&format!("\\{other:03o}")),
            }
        }
        out.push('"');
    }
    if value.is_empty() {
        out.push_str("\"\"");
    }
    out
}
