# opki

Public key distribution through DNS.

A domain runs its own X.509 certificate authority, publishes its certificates in DNSSEC-signed DNS, and
signs artifacts that anyone can verify against them. No outside authority signs the root: what makes a
key trusted for `acme.com` is that `acme.com`'s own signed zone publishes it.

opki is a Rust library with a command line tool on top. Its first use is signing binary packages,
manifests and metadata.

- [Design.md](Design.md) is the specification: formats, DNS records, the verification algorithm, and the
  reasons behind them.
- [testdata/vectors](testdata/vectors) holds the cases any other implementation has to agree on.

## How it works

1. A domain creates a three-tier hierarchy: a **root**, an **issuer** under it, and **signers** under
   the issuer. Every certificate names the domain.
2. Every certificate is published as a TXT record under `_opki.<domain>`, in a DNSSEC-signed zone.
3. A signer signs an artifact. The signature names only the signing key.
4. A verifier is told which domain the artifact should come from (the **publisher**). It looks the
   signer's certificate up under that domain by key id, follows it to the issuer and the root, and
   validates every answer with DNSSEC locally.

Being published is what makes a certificate trusted, and deleting its record is how it is revoked.

A domain can also **delegate**: one record at `_opki.<domain>` says its certificates are published under
another name. That is how someone can host a PKI for you. The certificates still name your domain, so a
host cannot use one publisher's signers for another.

## Install

With [Orbital](https://github.com/platform-engineering-labs/orbitalv3), from the
`platform.engineering/pel` repository, for Linux on x86-64 and arm64 and macOS on arm64:

```sh
ops install opki
```

Each release also has the program for Linux on x86-64 and macOS on arm64 as a `tar.gz`, on its
[page](https://github.com/platform-engineering-labs/opki/releases).

Or build it from source:

```sh
cargo install --git https://github.com/platform-engineering-labs/opki
```

Building needs a C compiler and CMake, for the cryptography library (`aws-lc-rs`).

## Command line

A PKI lives in a directory of plain files (`--dir`, default `./pki`) described by an `opki.pkl`:

```pkl
domain = "acme.com"

dns {
  backend = "route53"
}
```

Only `domain` is required. See [Design.md](Design.md#cli) for every field.

### Create a PKI and publish it

```sh
opki ca init                  # the root
opki ca issuer issuer-2027    # an issuer under it
opki ca signer release        # a signer under the issuer

opki dns plan                 # what would change in DNS
opki dns publish              # make the zone match the directory
```

The zone has to be DNSSEC-signed. For a DNS provider without a backend, `opki dns records` prints the
records in zone-file form to add by hand.

### Sign and verify

```sh
opki sign app.tar.gz                             # writes app.tar.gz.opki.json
opki verify app.tar.gz --publisher acme.com      # looks acme.com up in DNS
```

`verify` exits 0 and says who signed, or exits non-zero and says which check failed.

To verify without a network, save what DNS says and use it later:

```sh
opki dns resolve acme.com --key-id <signer key id> -o acme.json
opki verify app.tar.gz --publisher acme.com --trust acme.json
opki dns refresh acme.json                       # pick up revocations and renewals
```

### Publish a file's signature in DNS

Some files have to be checked before anything that could check them is installed: a program fetched
by a setup script, for one. Their signatures can go in DNS, beside the certificates, with where each
build is and tags to pick a build by:

```sh
opki sig publish ops-linux-arm64 --name ops \
    --uri https://downloads.acme.com/linux-arm64/ops \
    --tag ver=1.4.0 --tag os=linux --tag arch=arm64 \
    --key release.key.pem --domain acme.com       # adds it at ops._sig._opki.acme.com

opki sig list acme.com ops                        # what acme.com publishes for "ops"
opki verify ops-linux-arm64 --publisher acme.com --name ops
opki sig remove --name ops --uri https://downloads.acme.com/linux-arm64/ops   # withdraw a build
```

Each build is one record. A reader that validates DNSSEC can verify the signature, as `opki verify`
does, or compare the file's SHA-512 with the digest in the record, which a shell script with `curl`
and `shasum` can do. opki gives the tags no meaning; they are the publisher's.

Signatures are published apart from the PKI. `opki sig publish` needs the signing key and no PKI
directory, so a release pipeline can hold the one key and nothing else, and it changes the one
record set and nothing else. A record takes the place of any that is there for the same URI: what is
at a URI is one file. `opki dns publish` publishes certificates, and neither writes nor deletes a
signature record. `opki sig record` prints the record to add by hand, for a DNS
provider without a backend.

### Say where your repositories are

A domain can name its repositories, so that `acme.com/tools` can be turned into a location:

```sh
opki repo add tools https://packages.acme.com/acme.com/tools --domain acme.com
opki repo list acme.com                          # acme.com/tools  https://packages.acme.com/…
opki repo remove tools --domain acme.com
```

opki only carries the URI. What it means is for whoever uses the repository.

Like signatures, repositories are published apart from the PKI: `opki repo add` needs no PKI
directory and no key, changes the one record set, and `opki dns publish` neither writes nor deletes
it. `opki repo record` prints the record to add by hand.

### Give someone a signer without holding their key

The key holder makes a request; only the request travels.

```sh
# the key holder
opki csr ci                                      # writes ci.key.pem and ci.csr.pem

# whoever holds the issuer
opki ca signer ci --csr ci.csr.pem
opki dns publish

# the key holder signs with nothing but the key
opki sign app.tar.gz --key ci.key.pem
```

### Host a PKI for another domain

The host creates the hierarchy for the publisher's domain and publishes it under a name in its own zone:

```pkl
domain = "acme.com"
authority = "acme-com.hosted.example.net"

dns {
  backend = "route53"
}
```

The publisher adds one record to its own (DNSSEC-signed) zone, which `opki dns delegate` prints:

```sh
opki dns delegate acme.com --to acme-com.hosted.example.net
# _opki.acme.com. 3600 IN TXT "v=opki1; k=delegate; d=acme-com.hosted.example.net"
```

### Renew and revoke

```sh
opki ca renew release         # same key, later expiry; existing signatures keep verifying
opki ca revoke release        # withdraw it
opki dns publish              # either one takes effect here
```

Revoking a signer makes everything it ever signed stop verifying, because nothing proves when a
signature was really made. Revoking an issuer or a root takes everything beneath it along.

Every command takes `--json`, and `opki <command> --help` lists its flags.

## Library

```toml
[dependencies]
opki = { git = "https://github.com/platform-engineering-labs/opki", default-features = false, features = ["dns"] }
```

| Feature   | Adds                                         | Default |
|-----------|----------------------------------------------|---------|
| (none)    | keys, certificates, signing, verification, DNS record encoding | yes |
| `dns`     | the DNSSEC-validating resolver               | via `cli` |
| `route53` | the Route 53 publishing backend              | via `cli` |
| `cli`     | the `opki` binary                            | yes     |

Signing needs only a key:

```rust
# fn main() -> opki::Result<()> {
# let key_pem = opki::PrivateKey::generate(opki::Algorithm::Ed25519)?.to_pkcs8_pem();
# let artifact = b"bytes";
let signer = opki::Signer::from_key_pem(&key_pem)?;
let envelope = signer.sign(artifact)?;
let json = envelope.to_json();
# let _ = json;
# Ok(())
# }
```

Verifying needs the artifact, the envelope and the publisher it should be from:

```rust,no_run
# #[cfg(feature = "dns")]
# async fn example(artifact: &[u8], json: &str) -> opki::Result<()> {
let verifier = opki::Verifier::new()?;
let envelope = opki::Envelope::from_json(json)?;
let publisher: opki::Domain = "acme.com".parse()?;

let verified = verifier.verify(artifact, &envelope, &publisher).await?;
println!("signed by {:?} at {}", verified.signer.name(), verified.signed_at);
# Ok(())
# }
```

A `Verifier` caches what it looks up, so keep one and share it. It can also:

- verify several signatures over one artifact and return the valid ones (`verify_any`);
- hand out what it has cached for a publisher (`trust`), to store and seed a later verifier with;
- run offline from stored snapshots (`Verifier::builder().trust(snapshot).offline()`);
- look everything up again on demand (`refresh`), which is how a revocation reaches a stored snapshot.

Verification proves that a signer certified for the publisher signed these bytes. Whether that publisher
is one you should accept is your decision: compare it with what you expected before trusting the result.

Underneath are pure functions with no clock and no I/O, `sign_digest` and `verify_digest`, and the
`ca` and `dns` modules for authoring certificates and publishing records. `cargo doc --no-deps --open`
shows the whole API; [Design.md](Design.md#library-api) explains why it has the shape it does.

## DNS and DNSSEC

opki validates DNSSEC itself, down from the root trust anchor. It does not trust a resolver's word that
an answer was validated.

Some resolvers (home routers, VPN and corporate forwarders among them) drop the records that validation
needs. opki checks the system's resolvers once and, if they cannot pass DNSSEC data through, falls back
to public ones (`1.1.1.1`, `8.8.8.8`). The fallback only carries the queries; the answers are validated
the same way. Because it makes lookup names visible to those providers, it can be turned off
(`--no-dns-fallback`) or replaced with resolvers you choose (`--resolver <ip>`).

## Algorithms

`ed25519` (the default), `ecdsa-p256` and `rsa-sha256`. A chain may mix them. None is post-quantum:
trust flows through DNSSEC, which is not post-quantum either, so that is planned for a later version of
both.

## Development

```sh
cargo test                                   # everything that needs no network
cargo test --no-default-features             # the library alone
cargo clippy --all-targets
```

Tests that use real DNS and a real Route 53 zone are ignored by default:

```sh
cargo test --test live -- --ignored                        # DNS only
AWS_PROFILE=<profile> cargo test --test live -- --ignored  # also publishes to the test zone
```

They use `test.opki.platform.engineering`, a DNSSEC-signed zone kept for this, and remove what they
create.

The test vectors are generated from the same cases the tests run. After changing those cases:

```sh
cargo test --test verify -- --ignored regenerate_vectors
cargo test --test dns -- --ignored regenerate_vectors
```

## License

Apache License 2.0. See [LICENSE](LICENSE).
