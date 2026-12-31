# DESIGN

This describes opki as built: what it does, the formats and rules other implementations have to follow,
the shape of the library and the command line, and why it is the way it is. The "Formats" section is
normative. Version 1 is implemented in full; what is deliberately left for later is marked as such and
collected under "Not built".

### Goal

opki distributes public keys through DNS. A domain has its own X.509 certificate authority, run by the
domain or hosted for it, and its certificates (roots, issuers and signers) are published in
DNSSEC-signed DNS. The root needs no signature
from a commercial CA, because DNSSEC is what distributes it and vouches that it belongs to the domain.
Anyone can then check "this was signed by `platform.engineering`" with nothing configured ahead of time
except the DNS root of trust.

The first use, and the only one built in v1, is signing artifacts: binary packages, manifests and
metadata. A domain acting in that role is called a **publisher**; everywhere else it is just a
**domain**. The design keeps key distribution separate from that use so that others can be added later
without changing how certificates are published or found (see "Layers").

It is a Rust library first, with an `opki` CLI as a thin front end. A Go port is to follow, so the
"Formats" section is written as a spec and `testdata/vectors` holds the cases both must agree on.

### How it works

1. A domain creates a three-tier hierarchy: **root** -> **issuer** -> **signer**. The root key stays
   offline and only signs issuers. Issuers sign signers. Signers sign artifacts.
2. The domain publishes every certificate it stands behind as TXT records in DNS, one name per
   certificate, through a DNS backend (Route53 first). A certificate is trusted because it is there.
   Revoking one is deleting its record.
3. Signing produces a small JSON **signature envelope**: the signature and the id of the key that made
   it. It carries no certificates.
4. A verifier is told which publisher to check against. It looks up the signer's certificate by that id
   under the publisher's domain (or wherever that domain delegates to), follows it to the issuer and the
   root the same way, all with DNSSEC validation, then checks the chain and the signature. Every certificate in the chain must carry the
   publisher's domain name. A previously saved snapshot can stand in for the lookups.
5. A domain that does not run its own PKI can **delegate** hosting of it. An operator generates a root
   and issuer for that domain and publishes them, with its signers, under a name in the operator's own
   zone, such as `formae-io.hosted.platform.engineering`. The domain publishes one record pointing there.
   The certificates still carry the publisher's own name, `formae.io`: delegation changes where they are
   looked up, never whose they are.

### Layers

1. **Key distribution** - certificates, root listing and delegation in DNS; DNSSEC-validated lookup;
   publishing backends. Knows nothing about what the certificates are used for.
2. **Certificate authoring** - roots and issuers, plus leaf certificates built from a **leaf profile**.
   v1 has one leaf profile, `signer`. A new use is a new leaf profile.
3. **Uses** - what is done with a leaf. v1 has one: the signature envelope and its verification.

Layers 1 and 2 are meant to outlive layer 3's first use. Nothing about code signing appears in the DNS
records, the lookup rules, the root or issuer certificates, or the backend trait.

What a future use would and would not get for free:

- It gets certificate distribution, rotation, revocation and lookup unchanged, and a root whose name
  constraint already permits every name under the domain, so a leaf for `api.platform.engineering` needs
  no new root.
- It gets issuers with no extended-key-usage restriction, and roots and issuers that may sign CRLs, so
  certificates issued today do not have to be replaced to support it.
- It does **not** get verification by software that has never heard of opki. A browser or OS trust store
  will not consult `_opki` records. opki removes the commercial CA only for verifiers that look keys up
  through opki, or that are handed the roots `opki dns resolve` exports.
- It does not get revocation in standard X.509 stacks, which do not know that a deleted DNS record means
  revoked. That use would need CRLs or short lifetimes.
- It gets delegation unchanged. A hosted root is constrained to the publisher's own domain, so a later
  leaf for a host in that domain can be issued under it.

### Design influence

- orbital's `opm/pki` + `opm/security` and `ops pki` (the predecessor; opki keeps its
  certificates-in-DNS model and breaks from its formats)
- DKIM / DANE: keys discovered through the owner's own DNS zone

### Scope

In scope:

- **CA authoring** - generate root, issuer and signer keys and certificates, directly or from a signing
  request; revoke them. Replaces the cfssl Makefile in `orbital-pki`.
- **Sign / verify** - sign arbitrary bytes or streams; verify an envelope against a publisher's domain.
- **DNS lookup** - find a domain's certificates with DNSSEC validation.
- **DNS publishing** - compute the TXT records a domain needs and apply them through a pluggable backend.
  Route53 is the first backend.
- **What else a domain says in DNS** - where its repositories are, and signatures over files that
  carry none of their own. Both are published and looked up like certificates.

Out of scope:

- **Managed local stores.** opki has no keypair store or trust store (orbital's bbolt databases, and
  `keypair import|list|remove` / `trust import|list|remove`, do not come over). The library takes and
  returns bytes and serialisable values; each consumer persists them however it likes. The CLI works on
  plain files in a directory.
- Leaf certificates for anything other than signing, in v1. The only leaf profile is `signer`. TLS or
  identity certificates are a possible later profile, not a v1 feature.
- ACME, X.509 CRLs and OCSP.
- Compatibility with orbital's signature JSON, `O=`/`OU=` certificate convention, and `_ops_*` records.

### Logical entities

- **Domain** - a DNS domain name, normalised: lowercase, IDNA A-labels, no trailing dot. The unit of
  trust: a hierarchy belongs to one domain and its certificates carry that domain's name.
- **Publisher** - a domain in its signing role: the domain a signature is checked against. A signature
  does not name its publisher; the verifier supplies it.
- **Root** - self-signed CA certificate. A domain may have several at once (rotation).
- **Issuer** - intermediate CA signed by a root.
- **Signer** - leaf certificate signed by an issuer; its key signs artifacts.
- **KeyId** - lowercase hex SHA-256 of a certificate's DER `SubjectPublicKeyInfo` (64 chars). The one
  identifier used everywhere: in envelopes, certificates, DNS names and CLI arguments. A key has one
  certificate at a time.
- **Signature envelope** - the detached signature for one artifact by one signer.
- **Authority** - the DNS name under which a domain's certificates are published. Normally the domain
  itself; under delegation, the name its delegate record points to. It is only a location: certificates
  never carry it. They always carry the name of the domain they belong to.
- **DomainTrust** - a snapshot of what was looked up for one domain: its authority, its listed roots and
  whichever certificates were fetched, with when it was fetched and when it goes stale. This is what
  verification runs against, and what a consumer caches.

## Formats (normative)

### Algorithms

| Name         | Key            | Signature                                                    |
|--------------|----------------|--------------------------------------------------------------|
| `ed25519`    | Ed25519        | pure Ed25519 (RFC 8032), 64 bytes                            |
| `ecdsa-p256` | NIST P-256     | ECDSA with SHA-256, fixed-width `r || s`, 64 bytes           |
| `rsa-sha256` | RSA, 2048-4096 | RSASSA-PKCS1-v1_5 with SHA-256, modulus-length bytes         |

`ed25519` is the default for every tier. `ecdsa-p256` exists so keys can live in KMS/HSMs that lack
Ed25519. `rsa-sha256` exists because much X.509 software only handles RSA. RSA keys are generated at 3072
bits unless told otherwise; verifiers reject anything under 2048; RSA-issued certificates are signed
`sha256WithRSAEncryption` (PKCS#1 v1.5, not PSS, because it is what every X.509 stack and HSM accepts).

A chain may mix algorithms. Artifact digests are SHA-512. KeyId is SHA-256: it is an identifier, and
only second-preimage resistance matters for it.

None of these is quantum-safe. Post-quantum certificates are v2 (see "Post-quantum (v2)").

Private keys on disk are unencrypted PKCS#8 PEM, written with mode 0600.

In certificates, signatures follow X.509: ECDSA there is ASN.1 DER, not the fixed-width form the envelope
uses. One key produces both.

### Certificate profile

X.509 v3. Role is derived from the extensions below, never from subject fields.

|                             | Root                          | Issuer               | Signer              |
|-----------------------------|-------------------------------|----------------------|---------------------|
| Issued by                   | itself                        | a root               | an issuer           |
| basicConstraints (critical) | CA, pathLen 1                 | CA, pathLen 0        | not CA              |
| keyUsage (critical)         | keyCertSign, cRLSign          | keyCertSign, cRLSign | digitalSignature    |
| extendedKeyUsage            | absent                        | absent               | codeSigning         |
| nameConstraints (critical)  | permitted dNSName = domain    | absent               | absent              |
| subjectAltName              | dNSName = domain              | dNSName = domain     | dNSName = domain    |
| subject                     | CN = `<name>`                 | CN = `<name>`        | CN = `<name>`       |
| subjectKeyIdentifier        | own KeyId (32 bytes)          | own KeyId            | own KeyId           |
| authorityKeyIdentifier      | own KeyId                     | the root's KeyId     | the issuer's KeyId  |
| Default validity            | 10 years                      | 2 years              | 1 year              |

- "domain" is the domain the hierarchy belongs to, which is the publisher its signatures are checked
  against. It is the same whether the certificates are published under that domain or, by delegation,
  somewhere else.
- The key identifiers are what link a chain: a verifier reads a certificate's authorityKeyIdentifier to
  know which certificate to look up next.
- The chain is ordinary X.509, so standard tooling can parse and path-validate it; nothing in the profile
  is opki-specific. The root's name constraint means that even if someone adds it to a general-purpose
  trust store, it cannot vouch for names outside its own domain.
- Serial numbers are 16 bytes from a random source, with the top bit clear and the next one set, so they
  are always positive and always the same length: 126 random bits. The CN is a human label only (`root`, `release-2027`,
  `ci@platform.engineering`); nothing is decided from it. Exactly one SAN entry is allowed.

### Certificate signing requests

A key holder asks for a certificate with a standard PKCS#10 request in PEM, so the private key never has
to be generated by, or sent to, whoever holds the issuing key.

- The request is signed by the key it carries. The issuing side verifies that signature before issuing.
- The issuing side takes exactly two things from a request: the public key and the subject CN (which it
  may override). Everything else in the certificate (SAN, key usage, constraints, validity) comes from the
  certificate profile. Extensions and other subject fields in the request are ignored.
- The same mechanism issues an issuer under an offline root and a signer under an issuer.

### Signature envelope

JSON, UTF-8. Conventional file name: `<artifact>.opki.json`.

```json
{
  "v": 1,
  "alg": "ed25519",
  "key_id": "9f2c...64 hex...",
  "signed_at": "2026-12-14T15:04:05Z",
  "digest": "sha512:ab12...128 hex...",
  "sig": "<base64>"
}
```

`sig` is computed over exactly these bytes (ASCII, `\n` line endings, trailing newline included):

```
opki-signature-v1
key_id=<key_id>
signed_at=<signed_at>
digest=sha512:<hex>
```

- The envelope carries no certificates. `key_id` is how the verifier finds the signer's certificate in
  DNS.
- The publisher is neither in the envelope nor in the signed bytes, as in orbital. A signature covers the
  artifact, the key and the time. Which publisher it is checked against is the verifier's input, and it
  decides where the certificates are looked up and which name they must carry.
- `digest` is SHA-512 of the artifact bytes, so large files are signed by streaming. The prefix names the
  hash so it can change; v1 accepts only `sha512`.
- `signed_at` is RFC 3339, UTC, whole seconds, `Z` suffix.
- base64 is the standard alphabet with padding.
- Unknown JSON fields are ignored; an unknown `v` is rejected.
- An Ed25519 envelope is about 400 bytes; an RSA-3072 one about 800.

One envelope is one signature. A consumer wanting several signatures on an artifact keeps a list of
envelopes.

### DNS records

All records are TXT, tag-value like DKIM: `tag=value` pairs separated by `;`, optional whitespace around
separators, `v=opki1` first. A value longer than 255 bytes is split into several character-strings within
one record and re-joined by concatenation without separators.

| Name                           | Holds                          | Value                                         |
|--------------------------------|--------------------------------|-----------------------------------------------|
| `_opki.<domain>`               | exactly one delegate record    | `v=opki1; k=delegate; d=<authority>`          |
| `_opki.<authority>`            | one record per root            | `v=opki1; k=root; id=<KeyId>`                 |
| `<short-id>._opki.<authority>` | one certificate, in 1..n parts | `v=opki1; k=cert; p=<i>/<n>; c=<base64 part>` |
| `_repo._opki.<authority>`      | one record per repository      | `v=opki1; k=repo; n=<name>; u=<uri>`          |
| `<name>._sig._opki.<authority>` | one record per build of a file | `v=opki1; k=sig; u=<uri>; alg=…; id=<KeyId>; at=…; d=<digest>; s=<signature>` and any other tags |

`<authority>` is the domain itself unless the domain delegates, in which case the domain's `_opki` name
holds only the delegate record and everything else is under the authority it names. `<short-id>` is the
first 32 hex characters of the certificate's KeyId (a DNS label cannot hold all 64).

**Certificate records.** Every certificate the domain stands behind (root, issuer or signer) has its own
name.

- The DER certificate is base64-encoded and cut into `n` consecutive parts. Each part is one TXT record at
  the certificate's name, tagged `p=<i>/<n>` with `i` from 1 to `n`.
- To read one: fetch the RRset, require every record to carry the same `n` and each `i` exactly once, join
  the parts in order of `i`, base64-decode. Record order in the answer means nothing.
- A name holds exactly one certificate, and its full KeyId must be the one that was asked for.
- Because the name comes from the key, a key has one certificate at a time, and replacing the
  certificate at a name replaces it for every signature that key has made.
- **Renewal keeps the key.** A renewed certificate has the same key, the same subject and the same
  `notBefore` as the one it replaces, a later `notAfter`, and a new serial number. It is published at the
  same name, in place of the old one. Nothing else changes: the KeyId, the DNS name, the certificates
  issued beneath it and every existing signature all stay valid, because `signed_at` still falls inside
  the (now longer) validity window. Keeping `notBefore` is what makes that true.
- Rotation is the other thing: a new key, so a new certificate at a new name, published next to the old
  one.
- A domain chooses the part size to fit its DNS provider. Route53 allows 4,000 characters per TXT
  value counted in its quoted form, which leaves 3,953 characters of content, and 32,000 characters per
  record set, which is seven such parts (a certificate of about 20 KB). Every v1 certificate fits in one
  part: an Ed25519 signer is about 560 characters as a record value and an RSA-3072 one about 1,520. The
  multi-part form exists so that larger certificates can be published later without a format change.
  A reader accepts any `n` up to 64.
- Part numbers are plain decimal: no sign, no leading zero.
- RSA answers exceed one UDP packet and are fetched over TCP.

**Root records.** `_opki.<authority>` lists the KeyIds of the domain's roots. A self-signed certificate is a
root only if it is listed here. The list is also how software that has no envelope in hand finds a
domain's trust anchors.

An `_opki` name holds either root records or a single delegate record, never both.

**Trust and revocation are presence.**

- A certificate is trusted if and only if it is currently published under the authority's `_opki` name
  (and, for a root, listed there). There is no deny-list.
- Revoking a signer is deleting its record. Everything it ever signed stops verifying, because there are
  no trusted timestamps to tell old signatures from backdated ones.
- Revoking an issuer or a root is deleting its record (and, for a root, its line in the root list).
  Everything beneath it stops verifying.
- **A certificate must stay published for as long as signatures that depend on it should verify**,
  including after it expires. An expired certificate can no longer make new signatures, but the ones it
  made while valid still verify.
- Records with an unknown `v` or `k` are ignored, so the format can grow, as are TXT records at the
  name that are not opki's at all. A record that is opki's and malformed is an error, not ignored. Within
  a record, unknown tags are ignored, a tag given twice is an error, and a trailing `;` is allowed.

**Repository records.** `_repo._opki.<authority>` says where a domain's repositories are: one record for
each.

- `n` is the repository's name: 1 to 63 characters of `a-z`, `0-9` and `-`, not starting or ending with
  a hyphen. Two records with the same `n` make the lookup fail.
- `u` is where it is: a URI. It has a scheme, at most 2048 characters, and only visible ASCII characters
  other than `;`. opki looks no further into it: what the scheme and the path mean is for whoever uses
  the repository.
- A domain's repository is written `<domain>/<name>`, and this record is what turns that into a
  location.
- It is a lookup aid, not a statement of trust. What is fetched from a repository is verified by its
  own signatures.

**Signature records.** `<name>._sig._opki.<authority>` holds signatures over the builds of one file: one
record for each build. It is for a file that carries no signature of its own and has to be checked
before anything else is installed, such as a program fetched by a setup script.

- `<name>` is the file's name as a DNS label: 1 to 63 characters of `a-z`, `0-9` and `-`, not starting
  or ending with a hyphen.
- `u` is where the build is: a URI, under the same rules as a repository's.
- `alg`, `id`, `at`, `d` and `s` are the fields of a signature envelope over the build's bytes, each as
  the envelope writes it: the algorithm, the KeyId, the time of signing, the digest, and the signature
  in base64. The envelope's version is the record's.
- **Any other tag is the publisher's**, and is handed back as it is written. Tags are how a build is
  picked among the others: a version, an operating system, an architecture. opki gives them no meaning.
  When writing, a tag's name is up to 32 characters of `a-z`, `0-9`, `-` and `_`, starting with a
  letter, and its value 1 to 255 visible ASCII characters other than `;`.
- **The signature covers the file, not the record.** The location and the other tags are to be trusted
  as far as the zone they were read from. A reader that validates DNSSEC can therefore check a build
  two ways: against the envelope, like any signature, or against the digest alone, which is as much as
  a shell script with `curl` and `shasum` can do.
- Records are written with opki's tags first, in the order above, then the others by name. Two records
  with the same value are one.
- **Withdrawing a build is deleting its record.** That says the domain no longer offers it; it does not
  revoke the key that signed it. A set has room for a few dozen builds, so a publisher keeps the
  recent ones.

### Delegation

`_opki.<domain>` holding `v=opki1; k=delegate; d=<authority>` means: this domain's certificates are
published under `<authority>` instead of under the domain itself.

- Every lookup for the domain (root list, certificates, repositories and signatures) is made under the
  authority. Nothing else under the delegating domain's `_opki` name is consulted.
- **The name in a certificate must match the publisher, delegated or not.** The root, issuer and signers
  found under the authority carry the delegating domain's name in their SAN and, for the root, in its
  name constraint. The authority's name appears in no certificate.
- **That makes delegation scoped by construction.** A hierarchy belongs to exactly one domain. Certificates
  found under an authority that name some other domain are rejected, so whoever hosts the records cannot
  use one publisher's signers for another publisher.
- **One hop only.** The authority must list roots itself. An authority that in turn delegates is an
  error, which also rules out loops.
- **Fail closed on ambiguity.** More than one delegate record, a delegate record next to root records, or
  a `d` that is not a valid domain makes the lookup fail.
- Delegation is current state, not history. Removing the delegate record means signatures made under it
  stop verifying on the next refresh.
- Under delegation, two parties are needed to make something verify as a domain: the domain's own
  DNSSEC-signed zone must point at the authority, and the certificates published there must name the
  domain. Neither the domain owner nor the host can do it alone.

### Hosted PKI

The main reason delegation exists: an operator hosts the PKI for publishers that do not want to run one.
The hosted unit is the **publisher**, meaning one signing domain such as `acme.com`. Whoever controls
that domain ends up holding a signing key and one DNS record. The operator generates and holds the root
and issuer, and every certificate lives in the operator's zone.

1. The operator creates a hierarchy **for `acme.com`**: a root and an issuer whose certificates name
   `acme.com`. It publishes them under an authority name in its own zone, for example
   `acme-com.hosted.platform.engineering`.
2. The publisher generates its own key and sends the operator a certificate signing request.
3. The operator issues the signer certificate, also naming `acme.com`, and publishes it under the same
   authority. It gives the publisher the delegate record to publish:
   `_opki.acme.com TXT "v=opki1; k=delegate; d=acme-com.hosted.platform.engineering"`.
4. The publisher signs with its key. Verifiers checking for `acme.com` look it up, follow the
   delegation, and find the signer, issuer and root under the authority, each naming `acme.com`.

Publishing the delegate record is the proof that the requester controls the domain. The operator can
issue certificates naming `acme.com` for anyone who asks, and they are worthless until `acme.com`'s own
DNSSEC-signed zone points at them.

Publishers are isolated by their certificates: a signer issued for `acme.com` verifies for `acme.com` and
nothing else. Giving each publisher its own authority name is still the convention, because it keeps each
publisher's root list separate and makes removing a publisher a matter of deleting one subtree.

Consequences:

- The publisher's private key never leaves the publisher, and nothing secret crosses the boundary. To
  sign, the publisher needs only its key: the certificate lives in DNS.
- A signer can only sign while its certificate is valid. The operator renews it before it expires by
  re-issuing for the same key and publishing it in place. That needs nothing from the publisher, whose
  key and signatures are unaffected, so the key really is set up once.
- Revoking a publisher's signer, or the whole publisher, is the operator deleting records in its own
  zone; the publisher does nothing.
- The operator holds the publisher's root and issuer keys, so it can issue further signers for that
  domain. The publisher's control is the delegate record: withdrawing it ends the operator's ability to
  have anything verify as that domain.

### Post-quantum (v2)

v1 is classical throughout. Post-quantum certificates (ML-DSA, RFC 9881) are left for v2, to be done
when DNSSEC itself is post-quantum. opki distributes keys through DNS, so until zones and the DNS root
are signed with a post-quantum algorithm, an attacker able to break classical signatures could forge the
DNS answers anyway, and post-quantum certificates on their own would not change what a verifier can rely
on. As of late 2026 post-quantum DNSSEC exists only as IETF drafts and the root zone has not adopted it.

What v1 does so that v2 is an addition and not a redesign:

- **Algorithms are named** in the envelope (`alg`) and come from each certificate's key type; a new
  algorithm is a new name. A v1 verifier rejects an algorithm it does not know.
- **Certificate records are multi-part.** An ML-DSA-65 certificate is about 5.5 KB, which is two parts on
  Route53; the record format already carries that.
- **Digests are SHA-512 and tagged**, so the hash does not need to change with the signature algorithm.
- **Hierarchies coexist.** A domain can list several roots, so a post-quantum hierarchy is added next to
  the classical one and the classical one is retired by deleting its records.

**Planned for v2: a blockchain backend.** Alongside post-quantum certificates, v2 is planned to add a
backend that publishes and looks up certificates on a blockchain system, as a distribution channel next
to DNS. Which network has not been decided. Nothing in v1 is built for it, and two parts of v1 are DNS-shaped
and will need generalising when it is designed: the publishing trait works in TXT record sets, and lookup
and trust both rest on DNSSEC validation. The parts that carry over unchanged are the certificate
profile, KeyIds, the signature envelope and the verification steps, none of which mention DNS.

What v2 will have to deal with: because validity is checked at `signed_at`, which the signer asserts, a
broken classical key can forge backdated signatures indefinitely. Classical certificates therefore have
to be unpublished, and artifacts that still matter re-signed, before such attacks are practical.

### Trust snapshot

What was looked up for one domain, as JSON. It is what verification runs against, what a verifier caches
and what `opki dns resolve -o` writes.

```json
{
  "domain": "acme.com",
  "authority": "acme-com.hosted.platform.engineering",
  "roots": ["<KeyId>", "..."],
  "certs": ["<base64 DER certificate>", "..."],
  "fetched_at": "2026-12-14T15:04:05Z",
  "expires_at": "2026-12-14T15:09:05Z"
}
```

- `authority` equals `domain` unless the domain delegates.
- `roots` is the root list published at the authority. `certs` is whatever was fetched, in no particular
  order, at most one per key.
- The times are RFC 3339. `expires_at` is `fetched_at` plus the smallest TTL among the answers used.
- Merging two snapshots of the same domain and authority: the newer one's root list wins, a certificate
  replaces an older one for the same key, and the result takes the earlier `fetched_at` and the earlier
  `expires_at`, so merging never makes anything look fresher than it is.

### Verification algorithm

Inputs: artifact digest, envelope, expected publisher, a `DomainTrust` for that publisher, a policy.

1. `envelope.v == 1` (checked when the envelope is read); `envelope.digest` equals the artifact digest. The snapshot's domain equals the
   expected publisher.
2. Find the chain in the snapshot: the signer is the certificate whose KeyId is `envelope.key_id`; the
   issuer is the one whose KeyId is the signer's authorityKeyIdentifier; the root is the one whose KeyId
   is the issuer's authorityKeyIdentifier. The root's KeyId is in the snapshot's root list. A certificate
   that is not in the snapshot does not exist as far as verification is concerned.
3. Each of the three matches its certificate profile row, carries no critical extension outside the
   profile, and has a single SAN dNSName equal to the expected publisher. Where the certificates were
   found (the snapshot's authority) plays no part.
4. The root's self-signature verifies, the issuer verifies under the root's key, and the signer verifies
   under the issuer's key.
5. `envelope.alg` matches the signer's key type, and every algorithm in the chain is one the verifier
   implements.
6. Validity is checked at `signed_at`, not at the time of verification: root, issuer and signer are all
   within `notBefore..notAfter` at `signed_at`. `signed_at` must not be later than the verifier's clock
   plus the policy's allowed skew (default 5 minutes). A certificate expiring later does not invalidate
   signatures made while it was valid.
7. The snapshot is fresh: the verifier's clock is not past the snapshot's expiry, or, if the policy sets
   a maximum age (for offline use), the snapshot is not older than that.
8. `sig` verifies over the preimage under the signer's public key.

Any failure is a rejection with a specific error; there is no partial success. Each error has a stable
code (`digest-mismatch`, `certificate-not-found`, `root-not-listed`, `publisher-mismatch`, `chain`,
`algorithm-mismatch`, `signed-in-future`, `not-valid-at-signing`, `trust-expired`, `trust-too-old`,
`bad-signature`, and so on) which the test vectors name and another implementation has to reproduce.

In the Rust implementation the profile half of step 3 happens earlier: a certificate that does not match
its profile row cannot be parsed at all, so one never reaches a snapshot.

**Where the publisher comes from.** A signature does not name it, so the caller always supplies it. A
consumer such as orbital takes it from the signed content itself (a manifest header's publisher field) or
from its own configuration (a repository's publisher) and passes it to `Verifier::verify`, which uses it
to look up trust. Verification then proves that a signer certified for that publisher signed these bytes. It does
not decide whether that publisher is acceptable: checking it against what was wanted (the repository's
configured publisher, the one the user asked for, an allow-list) is the consumer's job.

### DNS lookup rules

- Every answer must be DNSSEC-validated **locally**, chaining to the IANA root trust anchor. orbital
  trusted the `AD` bit from 1.1.1.1 / 8.8.8.8 over plain UDP, which an on-path attacker can forge; opki
  does not.
- **The resolver opki asks is only a transport.** Validating locally needs the raw DNSSEC records
  (RRSIG, DNSKEY, DS, NSEC/NSEC3) and working TCP for large answers. A resolver that drops those
  records, truncates without offering TCP, or ignores the DNSSEC flag makes validation through it fail
  for every name. opki therefore picks its upstream like this:
  1. Probe the system-configured resolvers once: fetch the root `DNSKEY` set and validate it against the
     built-in trust anchor.
  2. If the probe passes, use them.
  3. If it fails, fall back to public resolvers known to pass DNSSEC data through: `1.1.1.1`, `1.0.0.1`,
     `8.8.8.8`, `8.8.4.4` and their IPv6 addresses, over UDP and TCP.
  4. If a lookup through the system resolvers later fails for a transport or validation reason, it is
     retried once through the fallback before the failure is reported. If the fallback then answers,
     the fallback is asked first for the rest of the process, so the wait is paid once.
  5. One attempt at a query may take two seconds. A healthy validated lookup takes well under that
     even with nothing cached; a longer wait only delays moving to the other upstream.
  6. Upstreams are asked one at a time, and an answer truncated over UDP is fetched again over TCP.
     DNSSEC answers are often too large for a datagram, so this path is the common one, not a corner.
  7. The UDP answer size advertised is 1,232 bytes, so that larger answers arrive truncated and are
     fetched over TCP instead of being fragmented; for resolvers on the same machine it is 4,096.

  Falling back does not weaken anything: the fallback's answers are validated exactly like any other,
  and its `AD` bit is ignored. What it costs is that the lookup names become visible to that provider,
  so the fallback list can be replaced or turned off, and explicit upstreams skip the probe entirely.
  With the fallback off, a failed probe is a clear error ("the local resolver does not support DNSSEC"),
  not a rejected signature. A validated answer, including a proven absence or a proven-unsigned zone, is
  final and is never retried.
- **Absence must be proven.** A missing certificate or root list counts as "not published" only with a
  validated denial of existence (NSEC/NSEC3). An answer that is missing without that proof is a lookup
  failure, not a revocation. Both end in rejection, but they are reported differently.
- Resolving a chain for a domain and a KeyId is: read `_opki.<domain>`; if it is a delegate record, switch
  to the authority and read its `_opki` name, which must hold roots; then fetch the signer by KeyId, the
  issuer it names, and the root that issuer names. Up to five lookups, all cacheable.
- Looking up a domain without an envelope in hand reads the root list the same way and then fetches
  each listed root's certificate. A root that is listed but not published is skipped: it cannot anchor
  anything.
- No validated root list means the domain has no opki trust: the lookup fails, it does not return an
  empty snapshot.
- Looking up a domain's repositories, or the signatures for a named file, reads `_opki.<domain>` to
  find the authority and then the one record set. A name that is proven absent gives an empty answer:
  the domain publishes none. These answers are not part of a snapshot. They come back with their own
  expiry, the smallest TTL on the way to them, for whoever asked to keep.
- The snapshot's expiry is the smallest TTL among all answers used. How quickly a revocation reaches
  verifiers is bounded by that TTL and by the verifier's maximum snapshot age.

## Library API

One crate, `opki`. Core code is synchronous and does no I/O. Anything touching the network is async
(tokio) and behind a feature.

| Feature   | Adds                                                              | Default      |
|-----------|-------------------------------------------------------------------|--------------|
| (none)    | types, authoring, sign, verify, `Verifier`, record encoding and planning, lookup logic | always |
| `dns`     | the DNSSEC-validating `dns::Resolver` and `Verifier::new()`       | through `cli` |
| `route53` | the Route53 publishing backend                                    | through `cli` |
| `cli`     | the `opki` binary (pulls in `dns`, `route53` and Pkl)             | yes          |

A library consumer that only verifies depends on opki with `default-features = false, features = ["dns"]`.

There are two levels. The **high-level API** is `Signer` and `Verifier`: bytes in, envelope out, and
envelope plus publisher in, verdict out. It is what a consumer such as orbital calls. Everything below it
is the **low-level API** it is built from, public for callers that need to hash, cache or resolve their
own way.

```rust
// high level: sign
let signer = opki::Signer::from_key_pem(&key_pem)?;
let envelope = signer.sign(&artifact)?;                       // signed_at = now

// high level: verify (feature "dns")
let verifier = opki::Verifier::new()?;
let verified = verifier.verify(&artifact, &envelope, &"formae.io".parse()?).await?;
let valid = verifier.verify_any(&artifact, &envelopes, &publisher).await?;   // several signatures
verifier.refresh(&publisher).await?;                          // pick up revocations now
```

The API itself is documented in the code: `cargo doc --no-deps --open`. What follows is the reasoning
behind its shape.

- **`Signer` and `Verifier` are the front door.** `Signer::sign` is `Digest::of`, the current time and
  `sign_digest`. `Verifier::verify` hashes the artifact, takes the chain for `envelope.key_id` from its
  cache or resolves it for the publisher (following delegation), merges it into the cache, and runs
  `verify_digest` with the current time. It holds no state beyond that cache, so a long-lived `Verifier`
  resolves each chain once per TTL. An expired cache entry is resolved again; with `.offline()` it is an
  error instead.
- **Several signatures: any valid one is enough.** orbital's manifests and metadata carry a list of
  signatures and accept the content if at least one verifies. `verify_any` is that rule, so consumers do
  not each write the loop: it hashes once, verifies every envelope against the same publisher, and
  returns the ones that pass. A consumer that needs more (a threshold, a particular signer) applies it
  to the returned list. Envelopes that fail are not an error as long as one passes.
- **Refresh is how a revocation reaches a kept snapshot.** A snapshot is re-resolved on its own once it
  expires; `refresh` does it on demand. It re-reads the delegate record, the root list and every
  certificate in the snapshot. What is proven absent is dropped, along with any certificate left without
  a chain to a listed root; what is renewed is replaced. A lookup that fails without proof of absence
  fails the refresh and leaves the cache as it was. On an offline `Verifier` it is an error.
- **`matches_key` guards against mismatched files.** The `ca` functions that take a certificate and its
  key (`issuer`, `signer`, the `_from_request` pair, `renew`) return an error when they do not match,
  instead of issuing a certificate whose AKI points at the wrong key.
- **The low-level functions are pure.** `sign_digest` and `verify_digest` take the time and the trust
  snapshot as arguments, read no clock and do no I/O. That is what the test vectors exercise and what the
  Go port has to match exactly. The high-level types add only hashing, the clock, resolution and caching.
- **`Verifier` is in the core; its default resolver is not.** A `Verifier` works with anything that
  implements `dns::Lookup` (one method: a validated TXT query), or offline from seeded snapshots.
  `Verifier::new()` and the DNSSEC `dns::Resolver` behind it need the `dns` feature. The lookup logic
  itself (`resolve_roots`, `resolve_chain`, `refresh`) is generic over `Lookup`, which is also how it
  is tested without a network.
- **Signing needs only a key.** The KeyId comes from the key, and the certificate is in DNS, so signing
  takes no certificate.
- **Backends work on whole RRsets**, because that is the unit providers (Route53 included) actually
  change. A backend states its per-value size limit; `desired_records` cuts certificates to fit.
  Splitting values into 255-byte strings and provider quoting is the backend's job.
- **Publishing is plan then apply.** `desired_records` is pure. `plan` lists what is under
  `_opki.<authority>`, and produces upserts for what is missing or different and deletes for what should no
  longer be there, which is how a revocation reaches DNS. It deletes only record sets that hold opki
  records, leaves any other TXT record under the name alone, and checks every record against the
  backend's two size limits before anything is submitted. The CLI shows the plan before applying, and
  tests need no AWS.
- **Repositories and file signatures are records beside the trust, not part of it.** `dns::Repo` and
  `dns::Signed` are written with `repo_records` and `signed_records`, read with `parse_repos` and
  `parse_signed`, and looked up with `resolve_repos` and `resolve_signed`, which return a `dns::Found`
  holding the records, the authority and an expiry. A `Signed` holds an ordinary `Envelope`, verified
  like any other. Nothing about a `DomainTrust` changes.
- **`DomainTrust` is the seam for persistence.** opki keeps no store on disk. A consumer that wants one
  (orbital's "trust store") saves `Verifier::trust(publisher)` wherever it likes and seeds the next
  `Verifier` with `.trust(snapshot)`. Offline verification works for any signer already in a seeded
  snapshot.
- **`SigningKey` is a trait** so a KMS or HSM key can be added without touching `ca` or `Signer`.
- **A `Certificate` value always matches the profile.** Parsing enforces it, so no later code has to ask
  whether a certificate is well-formed for its role, and every `ca` function parses what it issued and
  checks it against its parent before returning it.
- Route53 finds the hosted zone by longest-suffix match on the record name among the account's public
  zones unless a zone id is given, waits for each change to report in sync (about 25 seconds), and
  defaults the SDK's region to `us-west-2` when none is configured.

## CLI

`opki` works on a **PKI directory** of plain files (`--dir`, env `OPKI_DIR`, default `./pki`). It is a
working directory for authoring, not a store: every command also accepts explicit paths, which is how the
root key is kept somewhere else.

```
pki/
  opki.pkl                       the description of this PKI, written by hand (below)
  roots/<name>.cert.pem          <name>.key.pem
  issuers/<name>.cert.pem        <name>.key.pem
  signers/<name>.cert.pem        <name>.key.pem unless issued from a CSR
  revoked/                       certificates (and keys) moved here by `ca revoke`; never published
```

The directory is described by `opki.pkl`, a [Pkl](https://pkl-lang.org) file a person writes. It is the
only description input; commands read their defaults from it and flags override it.

```pkl
domain = "acme.com"
authority = "acme-com.hosted.platform.engineering"   // omit when the domain publishes its own records

algorithm = "ed25519"       // default for new keys
rsaBits = 3072              // only used with rsa-sha256

validity {
  root = "10y"
  issuer = "2y"
  signer = "1y"
}

dns {
  ttl {
    pki = 3600                // roots, certificates and the delegate record
    records = 300             // repository and signature records
  }
  backend = "route53"
  zoneId = "Z0123456789ABC"   // optional; found by name when omitted
}
```

Only `domain` is required. A TTL is said for each kind of record, and either may be left out. The
records of the PKI (the roots and certificates, and the record that delegates a domain) are
published with a TTL of an hour where none is said: they change seldom, and are looked up for every
verification. Repository and signature records are published with five minutes, since those change
with every release. `--ttl` on a command is the TTL of what that command publishes. `dns.ttl` as one
number, as it was before v0.5.0, is an error that says how to write it. Being Pkl, a host with many publishers can keep one shared module of defaults
and a few lines per publisher that amend it.

What stays JSON: files opki writes for itself or for other programs, namely signature
envelopes and trust snapshots. Pkl is for what people write; JSON is for what tools exchange.

```
opki ca init [--name root] [--alg <algorithm>] [--validity 10y]
opki ca issuer <name> [--csr <path>] [--root <name>] [--root-key <path>] [--alg ...] [--validity 2y]
opki ca signer <name> [--csr <path>] [--issuer <name>] [--issuer-key <path>] [--alg ...] [--validity 1y]
opki ca renew <name|key-id> [--validity <duration>] [--key <issuing key path>]
opki ca revoke <name|key-id> [--yes]
opki ca list                                   role, name, KeyId, algorithm, expiry

opki cert show <file>                          role, domain, name, KeyId, algorithm, validity, issuer KeyId

opki csr <name> [--key <path>] [--alg <algorithm>] [-o <name>.csr.pem]

opki sign <file> [--signer <name> | --key <path>] [-o <file>.opki.json]
opki verify <file> [--sig <path> ...] --publisher <domain> [--trust <snapshot.json> [--max-trust-age 7d]]

opki dns records                               print the TXT records to publish, zone-file style
opki dns plan    [--backend route53] [--zone-id <id>]
opki dns publish [--backend route53] [--zone-id <id>] [--yes]
opki dns resolve <domain> [--key-id <id> ...] [-o <snapshot.json>] [--roots-pem <roots.pem>]
opki dns refresh <snapshot.json>               re-resolve a saved snapshot in place
opki dns delegate <domain> --to <authority> [--backend route53 [--zone-id <id>] [--yes]]
```

- `--alg` takes any name from the Algorithms table. With no flag and no `algorithm` in `opki.pkl` it is
  `ed25519`.
- `csr` is the key holder's side and needs no PKI directory. It uses `--key` if the file exists, otherwise
  generates a key there (default `<name>.key.pem`), and writes the request.
- `ca issuer` / `ca signer` with `--csr` issue for the key in the request and write only the certificate.
  Without `--csr` they generate the key locally, for the case where one party holds both.
- Durations are a number and a unit: `10y`, `90d`, `12h`. A year is 365 days.
- A certificate is named by its name or by its KeyId, whole or a prefix of at least eight characters.
- `ca renew` counts the new validity from now (default: the role's validity), and
  re-issues a certificate for the same key with a later expiry and replaces the file; the next
  `dns publish` replaces the record. It needs the issuing key (the root's own key for a root), not the
  certificate holder's.
- A new or renewed certificate takes effect only once `dns publish` has run.
- `ca revoke` moves a certificate's files into `revoked/`; the next `dns publish` deletes its record.
  There is no revocation list: what is published is exactly the certificates in `roots/`, `issuers/` and
  `signers/`, and `revoked/` is only a record of what was withdrawn.
  Revoking an issuer or root says how many certificates beneath it die with it and asks first
  (`--yes` skips the question; without a terminal and without `--yes` it refuses). Those certificates
  are moved to `revoked/` with it, since nothing beneath a withdrawn certificate can verify. Expired
  certificates keep being published until revoked.
- `sign --key` is how someone outside the PKI directory signs: just their key. `--signer <name>` is the
  shorthand for a signer that lives in the PKI directory. Signing takes no publisher and does not check
  that the certificate is published; `verify` does.
- `ca init` reads `opki.pkl` and creates the first root; running it again with a new `--name` adds a root
  for rotation. `domain` is the name the certificates carry. `authority` is where they are published when
  that is somewhere else, which is the hosted case; it defaults to the domain.
- `--alg` and `--validity` on any `ca` command override `opki.pkl` for that one certificate. Commands that
  do not use the directory (`csr`, `sign --key`, `verify`, `dns resolve`, `dns refresh`, `dns delegate`) need no
  `opki.pkl`.
- `verify` looks the chain up in DNS unless `--trust` gives a snapshot (offline verification). It exits 0
  and prints who signed, or exits non-zero with the failed step.
- `dns records`, `dns plan` and `dns publish` work on the directory's authority, and take the backend,
  zone and TTL from `opki.pkl` unless flags say otherwise.
- `dns records` needs no credentials: it is the manual path for a provider with no backend yet. It cuts
  values for the tightest limit known (Route53's), so the output works with any provider.
- `dns publish` and `dns records` refuse to run if the directory holds a certificate for a different
  domain than `opki.pkl` names.
- `dns publish` prints the plan, deletions included, and asks before applying; `--yes` skips the prompt
  for CI.
- Every command that reads DNS (`verify`, `dns resolve`, `dns refresh`) takes `--resolver <ip>`
  (repeatable; use exactly these) and `--no-dns-fallback`, with `OPKI_RESOLVER` and
  `OPKI_NO_DNS_FALLBACK` as env equivalents. `dns resolve` reports which upstream was used and whether
  the system resolver passed the probe.
- `dns resolve` shows a domain's authority and roots, and with `--key-id` also fetches those chains. `-o`
  saves the snapshot for offline verification; `--roots-pem` exports the roots for other X.509 software.
  It doubles as the post-publish check: it fails unless the records resolve with valid DNSSEC.
- `dns delegate` is run by the delegating domain and needs no PKI directory. Without `--backend` it
  prints the record; with one it plans and applies like `dns publish`. It refuses if the name already
  holds root records.
- `verify` with `--sig` given more than once succeeds if any of the signatures verifies, and prints each
  one's result.
- `sign --signer <name>` checks that the signer's key and certificate in the directory match before
  signing, as does every `ca` command that loads a certificate with its key.
- `dns refresh` updates a snapshot written by `dns resolve -o`: revoked certificates leave it, renewed
  ones are replaced. It needs no PKI directory.
- **What `dns` manages is the PKI: its certificates.** They are what the directory says, and
  `dns plan` and `dns publish` make the zone match them. Those neither write nor delete a signature
  record, at any name, nor the repository records: managing a PKI is one thing, and saying what it
  signed and where its repositories are is another, done by whoever has those to say.
- **Signatures have commands of their own,** which change one name's record set and nothing else:
  - `sig publish <file> --name <name> --uri <uri> [--tag key=value]... --key <path>` signs a build
    and publishes its record. It needs the signing key and no PKI directory: the domain is said
    with `--domain`, or read from an `opki.pkl` where there is one. This is what a release
    pipeline runs.
  - **A record takes the place of any that is there for the same URI,** and the others stay: what
    is at a URI is one file, and a signature over what was there before says nothing of what is
    there now.
  - `sig record` signs a build and prints its record, to add by hand.
  - `sig remove --name <name> --uri <uri>` withdraws a build. The record set is deleted where
    nothing is left in it.
  - `sig list <domain> <name>` looks a name's signature records up, with DNSSEC.
- **Repositories have commands of their own,** which change the domain's repository record set and
  nothing else. They need no PKI directory and no key: a repository record is not signed, and is
  trusted because the zone is.
  - `repo add <name> <uri>` publishes where a repository is. One of the name that is there is
    replaced, and the others stay.
  - `repo record <name> <uri>` prints the record, to add by hand.
  - `repo remove <name>` takes one out. The record set is deleted where nothing is left in it.
  - `repo list <domain>` looks a domain's repositories up, with DNSSEC.
  - **`repos` in `opki.pkl` is an error,** which says to publish each with `repo add`: they were
    said there in v0.2.0.
- `sign` and `verify` are thin wrappers over the library's `Signer` and `Verifier`; `--trust` maps to a
  seeded, offline `Verifier`.
- With no `--signer` and no `--key`, `sign` uses the directory's signer if there is exactly one.
- Global: `--json` for machine-readable output, errors included. `sign`/`verify` accept `-` for stdin.
- What is said to a person at a terminal is laid out to be read, as `ops` lays it out: marks,
  tables without borders, a spinner for what takes time, an error as a headline and its detail.
  What is said to a pipe or a file is plain and stays as it is, so that what reads it does not
  have it changed under it. Standard output and standard error are each taken as what they are.
  Color never says a thing alone, and `NO_COLOR` takes it away and leaves the layout.
- Environment equivalents: `OPKI_DIR`, `OPKI_JSON`, `OPKI_ALG`, `OPKI_KEY`, `OPKI_PUBLISHER`,
  `OPKI_RESOLVER`, `OPKI_NO_DNS_FALLBACK`, `OPKI_DNS_BACKEND`, `OPKI_DNS_ZONE_ID`.
- `opki.pkl` is read strictly: a field it does not know is an error, so a misspelt one is not silently
  ignored.
- Nothing is overwritten: creating a certificate or key under a name that exists is refused. `ca renew`
  is the one command that replaces a file.

## Decisions

- **DNS is the key distribution channel, for every certificate.** Roots, issuers and signers are all
  published in DNS and found by KeyId. A signature carries only a KeyId. This is orbital's model
  (`_ops_u_<ski>` and friends) kept on purpose: it is the point of the project. Putting certificates in
  the signature, or only fingerprints in DNS, was considered and rejected for that reason.
- **Certificate records are multi-part TXT.** v1 certificates fit in one part, but a post-quantum one
  will not fit in a single TXT value on Route53, and Route53 has no CERT record type. Numbering the parts
  now means v2 changes no record format. TXT keeps the backend abstraction to one record type that every
  provider supports.
- **Renewal keeps the key; rotation changes it.** Certificates are named by key in DNS, so a renewed
  certificate lands at the same name and every signature and child certificate carries on working. It
  keeps the original `notBefore` so signatures made before the renewal still fall inside its validity.
- **Presence is trust; deletion is revocation.** No deny-list and no separate allow-list to keep in sync
  with the certificates. A stolen root or issuer key cannot mint anything usable without also writing to
  the zone. The price is that certificates stay published as long as their signatures should verify, and
  verification needs DNS or a snapshot that already holds the chain.
- **Roots are listed explicitly** at the authority's `_opki` name, so a trust anchor is a deliberate
  statement and not just any self-signed certificate found there, and so roots can be found without an envelope.
- **Post-quantum certificates wait for post-quantum DNSSEC (v2).** Trust flows through DNSSEC, so
  hardening the certificates first would add size and immature dependencies without making verification
  any stronger. v1 keeps the door open instead: named algorithms, multi-part records, SHA-512 digests.
- **RSA is supported** (PKCS#1 v1.5, SHA-256, 2048-bit minimum) so that opki roots can serve X.509
  software that only handles RSA.
- **Validity is checked at `signed_at`; revocation is what invalidates a signer.** Artifacts stay
  verifiable after their signer certificate expires, with no re-signing. `signed_at` is asserted by the
  signer, so whoever holds a signer key can backdate: certificate expiry therefore limits nothing about a
  compromised key, and deleting its record is the only remedy. Expiry still bounds how long an honest
  signer keeps signing.
- **Role comes from X.509 extensions**, and the domain from the SAN. orbital read both from `OU=` and
  `O=`, which nothing enforces.
- **Roots are name-constrained to their own domain.** Every certificate already names that domain, so the
  constraint costs nothing, and it limits the damage if a root ends up in a trust store it was never
  meant for.
- **Roots and issuers get `cRLSign` now**, although v1 issues no CRLs. A root lives ten years and its key
  usage cannot be changed after issue, so the bit is set in case a later use needs CRLs.
- **v1 issues signing leaves only**, on a plain X.509 chain that other X.509 software can consume. Other
  leaf profiles are added later as new profiles, not by loosening this one.
- **Local DNSSEC validation**, with proven absence, as above.
- **Public resolvers as a fallback transport.** A local resolver that breaks DNSSEC would otherwise make
  opki unusable on its network, and trusting its `AD` bit instead would
  give up the security the design rests on. Falling back to resolvers that pass the records through,
  while still validating locally, keeps both. System resolvers are tried first so that split-horizon and
  private setups keep working where they can.
- **Delegation moves where certificates are published, not whose they are.** Certificates always name the
  publisher's domain, hosted or not. A delegating domain needs no keys of its own beyond its signers',
  only one record, and can withdraw it at any time. One hop only.
- **Delegation is scoped by the certificate name.** A hosted hierarchy is generated for one domain and
  verifies for that domain alone, so isolation between hosted publishers does not depend on how the host
  lays out its zone.
- **Keys are requested by CSR, not handed out.** A signer's key is generated where it will be used and
  only a PKCS#10 request travels. This is what makes hosting someone else's PKI acceptable, and it also
  lets an online machine hold an issuer key under a root kept offline. Generating key and certificate
  together stays available for a single party doing both.
- **v1 keys are unencrypted files.** Protecting the root key means keeping its file offline. Deferred:
  KMS/HSM-held keys (the `SigningKey` trait is the hook) and passphrase-encrypted PKCS#8.
- **"Domain" in the distribution layer, "publisher" in the signing layer.** Records, lookup, snapshot and
  certificates speak of domains, because they are not specific to signing. Verification speaks of the
  publisher, which is the domain an artifact is checked against. Both are the same `Domain` type.
- **A signature does not name a publisher**, matching orbital's signature action. The publisher is the
  verifier's input: it selects where trust is looked up, and the certificates found must name it. The tie
  between a signature and its publisher is the signer's certificate.
- **Pkl for description input, JSON for machine formats.** A PKI is described in `opki.pkl`, evaluated
  with the pure-Rust `pklr` crate as appshuttle does, so no JVM or `pkl` binary is needed. Envelopes,
  snapshots stay JSON because programs, including the Go port, read and write them.
  Reading `opki.pkl` is part of the CLI, not the library: the library takes plain values.
- **Two API levels.** `Signer` and `Verifier` cover the common case in one call each. The pure functions
  beneath them stay public, so behaviour is specified and tested without a clock or a network, and so a
  consumer with its own hashing, caching or resolver is not forced through the convenience layer.
- **Own envelope rather than JWS/COSE/DSSE.** The format is a dozen lines of spec and trivially portable
  to Go; the standards bring header negotiation and canonicalisation questions that buy nothing here.
- **Fixed three-tier chain.** The validator checks one known shape instead of doing general path building,
  which keeps the Rust and Go implementations small and identical in behaviour.
- **One crate with features.** A workspace split (`opki`, `opki-route53`, `opki-cli`) only if the AWS
  dependency weight becomes a problem for library users.
- **No managed store**, per scope.
- **Errors have stable codes.** Messages are for people and may change; `Error::code` is what the test
  vectors, `--json` output and another implementation are held to.
- **One attempt at a DNS query gets two seconds, and a failing system resolver is demoted.** A healthy
  validated lookup takes well under two seconds even with nothing cached. Waiting longer only delays the
  move to the fallback, and once the system resolvers have failed a lookup the fallback answered, asking
  them first again would pay that wait every time.

## Implementation notes

What opki is built on, and what building it showed that is not obvious from the formats.

| Part | Crate |
|---|---|
| Signing, verifying, key generation, hashing | `aws-lc-rs` |
| Issuing certificates and requests | `rcgen` (with `aws_lc_rs`) |
| Parsing certificates and requests | `x509-parser` |
| DNSSEC-validating resolver | `hickory-resolver` (`dnssec-aws-lc-rs`) |
| Route53 | `aws-sdk-route53`, `aws-config` |
| `opki.pkl` | `pklr` (pure Rust; local files only, no HTTP or package fetching) |
| Command line | `clap` |

**DNSSEC**

- With validation on, every record in an answer carries a proof. A TXT answer from a signed zone is
  secure; from an unsigned zone it is insecure and still returned, so opki requires secure itself.
- A missing name in a signed zone comes back as "no records" with secure NSEC or NSEC3 records in the
  authority section: that is proven absence. In an unsigned zone the authority section is insecure: that
  is "this domain has no DNSSEC", which is an error (`unsigned`), not absence. A denial that does not
  validate is a failed lookup (`bogus`).
- Validation is local. With a made-up root trust anchor, names that otherwise validate all fail: the
  upstream resolver is only a transport.
- Negative answers carry no TTL in the resolver's result; a proven absence takes its lifetime from the
  SOA in the authority section.
- **Upstreams have to be asked one at a time.** `hickory-resolver` asks two servers at once by default.
  When both truncate over UDP, it takes the second server's truncated UDP answer for the result of the
  first one's TCP retry and gives up, so every answer too large for a datagram fails. For a while this
  looked like broken local resolvers: on the development machine (a VPN forwarder and a home router)
  every validated lookup failed, and the same resolvers turned out to answer correctly over TCP. opki
  sets the concurrency to one, after which those resolvers validate everything with no fallback.
- **A resolver on the same machine is offered a larger UDP answer size.** `hickory-resolver` reads a
  UDP answer into a buffer of the size it advertised (1,232 bytes by default). An answer larger than
  that is cut short, fails to parse and is waited on until the timeout, with no retry over TCP because
  nothing said "truncated". GitHub's hosted runners showed this: their stub resolver (systemd-resolved
  on 127.0.0.53) ignores the advertised size and sent a 2,728-byte answer. opki advertises 4,096 bytes
  when every configured resolver is a loopback address, where nothing can fragment, and keeps 1,232 for
  resolvers reached over a network. After that the runner validates large answers through its own
  resolver.
- The probe, the fallback, the per-lookup retry and the demotion in "DNS lookup rules" are for resolvers
  that cannot be validated through at all. Both failures that prompted them turned out to be the two
  library behaviours above, and no such resolver has been observed since. One loose end from a runner:
  a single denial that did not validate through its stub resolver, not reproduced with a name nothing
  had cached.
- `hickory-proto` needs `critical-section` with its `std` feature enabled by the final crate, or linking
  fails. The `dns` feature carries that dependency for this reason alone.

**Certificates and keys**

- `rcgen` produces every row of the profile table, including a subjectKeyIdentifier and
  authorityKeyIdentifier that opki chooses, issuing from a parsed request, and signing through a key
  that is not an `rcgen` key pair (which is how `SigningKey` plugs in).
- A signer certificate is 399 bytes (Ed25519), 463 (P-256) or 1,115 (RSA-3072).
- One key signs in two ECDSA encodings: ASN.1 DER for certificates, fixed-width `r || s` for envelopes.
  A `SigningKey` backed by a KMS gets DER back and has to convert for envelopes.
- RSA key generation takes well under a second at 3072 bits.
- OpenSSL (`-x509_strict -purpose codesign -verify_hostname`) and Go (`Verify` with the domain and the
  code-signing EKU) accept chains in all three algorithms and reject them for another domain. A test
  runs the OpenSSL check, and also has OpenSSL load the keys, verify a request and verify envelope
  signatures.

**Route53**

- A TXT record set written through the API reads back byte-identical through the API and through
  validated DNS, and values come back in no particular order.
- The 4,000-character limit is on a value as submitted: content cut into 255-byte strings, each quoted,
  separated by spaces. That leaves 3,953 characters of content (3,954 is rejected). A record set is
  limited to 32,000 characters: four full values were accepted and eight rejected, so seven is taken as
  the ceiling without five to seven having been tried.
- Changes take about 25 seconds to report in sync.
- The SDK needs a region even though Route53 is global. Whatever the region, calls go to the one global
  endpoint and are signed for `us-east-1`, where Route53's control plane lives.

**Testing**

- Everything pure is tested without a network, including the `Verifier` and the lookup logic, which run
  against a fake zone, and the command line, which runs end to end against a temporary directory.
- Tests against real DNS and a real Route53 zone (`test.opki.platform.engineering`, DNSSEC-signed) are
  ignored by default. They publish a hierarchy under a hosted authority with a delegate record, verify
  through DNS, revoke, and see the revocation.
- CI runs format, lint on each feature set, the tests on Linux and macOS and a dependency audit on every
  push, and the live tests nightly.

## Not built

- **A Go implementation.** The formats and vectors are written for it.
- **Post-quantum certificates and a blockchain backend** (v2; see "Post-quantum (v2)").
- **Keys in a KMS or HSM, and passphrase-encrypted key files.** `SigningKey` is the hook for the first.
- **Leaf profiles other than `signer`.**
- **DNS backends other than Route53.** `opki dns records` covers any other provider by hand.
- **DNS over TLS.** Where a network intercepts port 53 to the public resolvers too, the fallback does not
  help. This has not been seen or tested.
- **Windows.** Untested; key files get no restrictive permissions there.

## Test vectors

`testdata/vectors/` holds the cases every implementation must agree on. The Go port must pass the same
set.

- `verify.json`: an array of verification cases. Each has a publisher, an artifact, an envelope exactly
  as it would be read from a file, a trust snapshot, the verifier's clock and tolerances, and the
  expected outcome: `"ok"` or the stable code of the error (`Error::code`). There is at least one
  rejecting case for every step of the verification algorithm, and accepting cases for each algorithm,
  a mixed-algorithm chain, a delegated authority, an expired signer, and a renewed one.
- `records.json`: an array of record-parsing cases. Each gives the TXT values found at a name and
  either the domain asked about (for an `_opki.<domain>` name) or the KeyId asked for (for a certificate
  name), with the expected outcome and, when accepted, the roots, delegate or certificate read. It
  covers every delegation rule and every way a multi-part record can be malformed. The kinds `repos`
  and `signed` give the values at a repository name and at a signature name, with the repositories or
  the builds read.

The file is generated from the same code that the tests run (`cargo test --test verify -- --ignored
regenerate_vectors`), and a test fails if the committed copy no longer matches the cases in the code.
