# Changelog

Notable changes to opki, newest first. Versions follow [semantic versioning](https://semver.org); while
the version is 0.x, a minor release may change the API.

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
