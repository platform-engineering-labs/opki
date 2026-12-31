# Changelog

Notable changes to opki, newest first. Versions follow [semantic versioning](https://semver.org); while
the version is 0.x, a minor release may change the API.

## v0.7.0 - 2026-12-31

Added, for a signature that is kept in a format other than opki's envelope:

- **`verify_chain`** checks that a key is that of a signer certified for a publisher when it
  signed: the steps of the verification algorithm that find the chain in a snapshot, check
  it and check the times, without the envelope's own. `verify_digest` does as it did.
- **`Certificate::verify_signature`** checks a signature over bytes under a certificate's
  key, in the encoding `SigningKey::sign` gives.

## v0.6.0 - 2026-12-31

Changed, in what `opki` says to a person at a terminal. What it says to a pipe or a file, and
with `--json`, is as it was.

- **What is said is laid out to be read, as `ops` lays it out:** a step that finished is
  `✓` and what it was, tables have no borders and their headers are faint, a certificate's
  name is bold, and what to do next is under what was done.
- **`opki ca list`** says the day a certificate ends and the part of its key id that names
  it, and marks one that has ended or ends within thirty days.
- **Changes to a zone** are a row each, `+ upsert` or `− delete`.
- **`opki verify`** says `✓` or `✗` for each signature, with who signed it or why it does not
  hold under it.
- **What takes time is shown while it is done:** a spinner for a lookup and for applying
  changes, which gives way to a line that says it was done and how long it took.
- **An error** is a headline with the detail in under it.
- **A question** is asked as the rest is said.
- Marks have ASCII forms where the terminal's locale is not UTF-8, and nothing is said by
  color alone: with `NO_COLOR` set the layout is the same without it.

## v0.5.0 - 2026-12-28

- **The records of a PKI are published with a TTL of an hour** where none is said: it was five
  minutes. Those are the roots and certificates, and the record that delegates a domain.
  Repository and signature records keep five minutes, since they change with every release.
  The records a domain already has are given the new TTL the next time they are published,
  since a change of TTL is an update. A longer TTL means fewer lookups, and that a withdrawn
  key may take up to an hour to stop being served from a resolver's cache.
- **`dns.ttl` in `opki.pkl` is now said for each kind of record**, and this changes the file:

  ```pkl
  dns {
    ttl {
      pki = 3600      // roots, certificates and the delegate record
      records = 300   // repository and signature records
    }
  }
  ```

  Either may be left out. `ttl = 300`, one number, is an error that says how to write it.
  `--ttl` on a command is as before: the TTL of what that command publishes.

## v0.4.1 - 2026-12-24

- opki is an [Orbital](https://github.com/platform-engineering-labs/orbitalv3) package,
  `platform.engineering/opki`, for Linux on x86-64 and arm64 and macOS on arm64. A release builds
  and signs it with `ops`, publishes it to the `platform.engineering/pel` repository, and attaches
  the packages to the GitHub release. Install it with `ops install opki`.

## v0.4.0 - 2026-12-24

- pelz is v0.2.0. opki's errors carry their codes by pelz's `Code`, so a program that uses opki
  with pelz moves to pelz v0.2.0 with it.
- `opki.pkl` is evaluated with `pklr` 8.0.0, where it was 7, through pelz. pklr 8 refuses an
  inherited property that is left undefined, as Pkl does, so a configuration that pklr 7 accepted
  wrongly may now be refused.

## v0.3.0 - 2026-12-23

Managing a PKI's DNS is its certificates, and no more. Signatures and repositories are published
apart from it, each with commands of its own. This changes the command line of v0.2.0.

### Library

- `dns::plan_signed` works out what publishing the signatures of some builds changes: one name's
  record set, with a record taking the place of any for the same URI.
- `dns::plan_withdrawn` works out what withdrawing builds changes, by their URIs.
- `dns::plan_repos` works out what adding and removing repositories changes: the one record set.
- `dns::only_certificates` takes every signature and repository record out of a plan, so that making
  a zone match a PKI neither writes nor deletes one.
- `dns::plan` is as it was.

### Command line

- `sig publish`, `sig record`, `sig remove` and `sig list` publish, print, withdraw and look up the
  signatures of the builds of a named file. Publishing needs the signing key and no PKI directory.
- `repo add`, `repo record`, `repo remove` and `repo list` do the same for a domain's repositories.
  They need no PKI directory and no key.
- `dns plan`, `dns publish` and `dns records` are of certificates only, and leave signature and
  repository records alone.
- **Removed:** `sign --name`, the directory's `sigs/`, `dns sigs` (now `sig list`), `dns repos` (now
  `repo list`), and `repos` in `opki.pkl`, which is now an error that says to use `repo add`.

## v0.2.0 - 2026-12-21

Adds to the library and the command line. Nothing that existed changes.

### Library

- Repository records: a domain says where its repositories are, at `_repo._opki.<authority>`.
  `dns::Repo`, `repo_records`, `parse_repos` and `resolve_repos`.
- Signature records: a domain publishes signatures over the builds of a named file, at
  `<name>._sig._opki.<authority>`, with where each build is and any other tags to pick one by.
  `dns::Signed`, `signed_records`, `parse_signed` and `resolve_signed`.
- Both follow a domain's delegation, are validated like every other answer, and are published and
  pruned by `plan` with the certificates. Neither is part of a `DomainTrust`: a lookup returns a
  `dns::Found` with its own expiry.

### Command line

- `opki.pkl` takes `repos`, the domain's repositories by name.
- `sign --name <name> --uri <uri> [--tag key=value]...` keeps a signature in the directory for DNS.
- `verify --name <name>` checks a file against the publisher's signature records.
- `dns repos <domain>` and `dns sigs <domain> <name>` look the records up.

### Also

- `testdata/vectors/records.json` has cases for both kinds of record.

## v0.1.2 - 2026-12-21

No change to the library.

### Command line

- Help is in the colours the other tools use: orange headings, green commands.
- A duration is digits and a unit only: a leading `+` is no longer accepted, and nothing longer than
  292 years is.
- Replacing a file keeps its permissions and no longer goes through a fixed `.tmp` name beside it.

### Also

- The command line's help colours, logging, output, prompts and Pkl loading, and the tests'
  vector harness and sandbox, come from [pelz](https://github.com/platform-engineering-labs/pelz).
  The vectors are unchanged.

## v0.1.1 - 2026-12-19

No change to the library or the command line.

- The repository is now `platform-engineering-labs/opki` (it was `opki-rs`). The old address redirects.
- This changelog.

## v0.1.0 - 2026-12-15

The first release: public key distribution through DNS, as a Rust library and the `opki` command line.

### Library

- Keys and signatures in three algorithms: `ed25519` (the default), `ecdsa-p256` and `rsa-sha256`.
- A three-tier X.509 hierarchy for a domain (root, issuer, signer) with a strict certificate profile,
  authored with the `ca` module: from a key or from a PKCS #10 request, and renewed in place.
- Detached signature envelopes that name only the signing key, and verification against a publisher:
  `Signer` and `Verifier` for the common case, `sign_digest` and `verify_digest` as pure functions
  beneath them.
- Certificates, root lists and delegations as DNSSEC-signed TXT records, with multi-part certificate
  records. Being published is what makes a certificate trusted; deleting its record revokes it.
- Delegation, so that one party can host a PKI for another domain without being able to sign as it.
- A resolver that validates DNSSEC itself, including proven absence, using the system's resolvers with
  public ones as a fallback (`dns` feature).
- `Verifier` caching, `verify_any` for several signatures, trust snapshots for offline verification, and
  `refresh` to bring revocations into a stored snapshot.
- Publishing through a provider backend, with Route 53 as the first (`route53` feature): compute the
  records, plan the changes, apply them.
- Stable error codes, shared with other implementations.

### Command line

- `opki ca` to create, renew, revoke and list the certificates of a PKI directory described by an
  `opki.pkl`.
- `opki csr` to request a certificate for a key that never leaves its holder.
- `opki sign` and `opki verify`, online against DNS or offline against a saved snapshot.
- `opki dns` to print, plan and publish records, resolve and refresh trust, and delegate a domain.
- `--json` output on every command.

### Also

- Test vectors for other implementations in `testdata/vectors`.
- Release binaries for Linux x86_64 and macOS arm64.
