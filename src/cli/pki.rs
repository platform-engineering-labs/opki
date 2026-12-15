//! The PKI directory: plain files in `roots/`, `issuers/`, `signers/` and `revoked/`.

use super::{CliResult, fail};
use opki::{Certificate, KeyId, LeafProfile, PrivateKey, Role};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

pub struct PkiDir {
    pub root: PathBuf,
}

/// A certificate in the directory and where it lives.
#[derive(Clone)]
pub struct Entry {
    pub cert: Certificate,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
}

impl Entry {
    pub fn has_key(&self) -> bool {
        self.key_path.exists()
    }
}

fn subdir(role: Role) -> &'static str {
    match role {
        Role::Root => "roots",
        Role::Issuer => "issuers",
        Role::Leaf(LeafProfile::Signer) => "signers",
        _ => "signers",
    }
}

/// A certificate name as a file name: the directory is flat, so no separators.
fn file_stem(name: &str) -> CliResult<String> {
    if name.is_empty() || name.starts_with('.') || name.contains(['/', '\\', '\0']) {
        return fail(format!("{name:?} cannot be used as a file name"));
    }
    Ok(name.to_string())
}

pub fn read_key(path: &Path) -> CliResult<PrivateKey> {
    let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    PrivateKey::from_pkcs8_pem(&text).map_err(|e| format!("{}: {e}", path.display()).into())
}

pub fn read_cert(path: &Path) -> CliResult<Certificate> {
    let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Certificate::from_pem(&text).map_err(|e| format!("{}: {e}", path.display()).into())
}

/// Write a new file, refusing to replace one that exists.
pub fn write_new(path: &Path, contents: &str, private: bool) -> CliResult<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let _ = private;
    let mut file = options.open(path).map_err(|e| match e.kind() {
        std::io::ErrorKind::AlreadyExists => format!("{} already exists", path.display()),
        _ => format!("{}: {e}", path.display()),
    })?;
    file.write_all(contents.as_bytes())
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(())
}

/// Replace a file's contents in one step, so a reader never sees half of it.
pub fn replace(path: &Path, contents: &str) -> CliResult<()> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, contents).map_err(|e| format!("{}: {e}", tmp.display()))?;
    fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(())
}

pub fn write_key(path: &Path, key: &PrivateKey) -> CliResult<()> {
    write_new(path, &key.to_pkcs8_pem(), true)
}

impl PkiDir {
    pub fn new(root: PathBuf) -> PkiDir {
        PkiDir { root }
    }

    pub fn config_path(&self) -> PathBuf {
        self.root.join("opki.pkl")
    }

    pub fn paths(&self, role: Role, name: &str) -> CliResult<(PathBuf, PathBuf)> {
        let dir = self.root.join(subdir(role));
        let stem = file_stem(name)?;
        Ok((
            dir.join(format!("{stem}.cert.pem")),
            dir.join(format!("{stem}.key.pem")),
        ))
    }

    pub fn ensure(&self, role: Role) -> CliResult<()> {
        let dir = self.root.join(subdir(role));
        fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()).into())
    }

    /// Every certificate in `roots/`, `issuers/` and `signers/`: what is published.
    pub fn entries(&self) -> CliResult<Vec<Entry>> {
        let mut out = vec![];
        for role in [Role::Root, Role::Issuer, Role::Leaf(LeafProfile::Signer)] {
            let dir = self.root.join(subdir(role));
            let Ok(listing) = fs::read_dir(&dir) else {
                continue;
            };
            let mut paths: Vec<PathBuf> =
                listing.filter_map(|e| e.ok().map(|e| e.path())).collect();
            paths.sort();
            for cert_path in paths {
                let Some(file) = cert_path.file_name().and_then(|f| f.to_str()) else {
                    continue;
                };
                let Some(stem) = file.strip_suffix(".cert.pem") else {
                    continue;
                };
                let cert = read_cert(&cert_path)?;
                if cert.role() != role {
                    return fail(format!(
                        "{} holds a {} certificate; it belongs in {}/",
                        cert_path.display(),
                        cert.role(),
                        subdir(cert.role())
                    ));
                }
                let key_path = dir.join(format!("{stem}.key.pem"));
                out.push(Entry {
                    cert,
                    cert_path,
                    key_path,
                });
            }
        }
        Ok(out)
    }

    pub fn certs(&self) -> CliResult<Vec<Certificate>> {
        Ok(self.entries()?.into_iter().map(|e| e.cert).collect())
    }

    /// Find one certificate by name or by KeyId (whole, or a prefix of at least eight characters).
    pub fn find(&self, what: &str, role: Option<Role>) -> CliResult<Entry> {
        let entries = self.entries()?;
        let by_id = what.len() >= 8 && what.bytes().all(|b| b.is_ascii_hexdigit());
        let matches: Vec<&Entry> = entries
            .iter()
            .filter(|e| role.is_none_or(|r| e.cert.role() == r))
            .filter(|e| {
                e.cert.name() == what || (by_id && e.cert.key_id().to_string().starts_with(what))
            })
            .collect();
        let kind = role
            .map(|r| r.to_string())
            .unwrap_or_else(|| "certificate".into());
        match matches.as_slice() {
            [one] => Ok((*one).clone()),
            [] => fail(format!(
                "no {kind} named {what:?} in {}",
                self.root.display()
            )),
            _ => fail(format!(
                "{what:?} matches more than one {kind}; use its key id"
            )),
        }
    }

    /// The only certificate of a role, for when none is named.
    pub fn only(&self, role: Role, flag: &str) -> CliResult<Entry> {
        let all: Vec<Entry> = self
            .entries()?
            .into_iter()
            .filter(|e| e.cert.role() == role)
            .collect();
        match all.len() {
            1 => Ok(all.into_iter().next().expect("one element")),
            0 => fail(format!("there is no {role} in {}", self.root.display())),
            _ => fail(format!(
                "there is more than one {role}; choose one with {flag}"
            )),
        }
    }

    pub fn by_key_id(&self, id: &KeyId) -> CliResult<Option<Entry>> {
        Ok(self.entries()?.into_iter().find(|e| e.cert.key_id() == *id))
    }

    /// Everything issued beneath a certificate, directly or not.
    pub fn descendants(&self, of: &Certificate) -> CliResult<Vec<Entry>> {
        let entries = self.entries()?;
        let mut out: Vec<Entry> = vec![];
        let mut frontier = vec![of.key_id()];
        while let Some(parent) = frontier.pop() {
            for e in &entries {
                let is_child = e.cert.issuer_key_id() == parent && e.cert.key_id() != parent;
                if is_child && !out.iter().any(|o| o.cert_path == e.cert_path) {
                    frontier.push(e.cert.key_id());
                    out.push(e.clone());
                }
            }
        }
        Ok(out)
    }

    /// Move a certificate and its key, if it is here, into `revoked/`.
    pub fn revoke(&self, entry: &Entry) -> CliResult<()> {
        let dir = self.root.join("revoked");
        fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let tag = entry.cert.key_id().short();
        for path in [&entry.cert_path, &entry.key_path] {
            if !path.exists() {
                continue;
            }
            let file = path.file_name().and_then(|f| f.to_str()).unwrap_or("file");
            // the key id keeps two revoked certificates of the same name apart
            let to = dir.join(format!("{tag}.{file}"));
            fs::rename(path, &to).map_err(|e| format!("{}: {e}", path.display()))?;
        }
        Ok(())
    }
}
