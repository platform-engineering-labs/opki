# DESIGN

Status: draft for discussion. Nothing here is implemented yet. Undecided items are listed under
"Open questions".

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

It is a Rust library first, with an `opki` CLI as a thin front end. A Go port follows later, so the
"Formats" section is written as a spec: two implementations that follow it must interoperate.

### How it works

1. A domain creates a three-tier hierarchy: **root** -> **issuer** -> **signer**. The root key stays
   offline and only signs issuers. Issuers sign signers. Signers sign artifacts.
2. The domain publishes every certificate it stands behind as TXT records in DNS, one name per
   certificate, through a DNS backend (Route53 first). A certificate is trusted because it is there.
   Revoking one is deleting its record.
3. Signing produces a small JSON **signature envelope**: the signature and the id of the key that made
   it. It carries no certificates.
4. A verifier is told which publisher to check against. It looks up the signer's certificate by that id
   under the publisher's domain (or wherever that domain delegates to), follows it to the issuer and the root the same way, all with DNSSEC
   validation, then checks the chain and the signature. Every certificate in the chain must carry the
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
- Serial numbers are 128 random bits. The CN is a human label only (`root`, `release-2027`,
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
  record set, which is seven such parts (a certificate of about 20 KB). Every v1 certificate fits in one part: an Ed25519 certificate is about 550 base64 characters, an
  RSA-4096 one about 1,900. The multi-part form exists so that larger certificates can be published later
  without a format change, and verifiers must accept any `n`.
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
- Records with an unknown `v` or `k` are ignored, so the format can grow.

### Delegation

`_opki.<domain>` holding `v=opki1; k=delegate; d=<authority>` means: this domain's certificates are
published under `<authority>` instead of under the domain itself.

- Every lookup for the domain (root list and certificates) is made under the authority. Nothing else
  under the delegating domain's `_opki` name is consulted.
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

v1 is classical throughout. Post-quantum certificates (ML-DSA, RFC 9881) are deferred to v2, to be done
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
to DNS. Which network is to be decided. Nothing in v1 is built for it, and two parts of v1 are DNS-shaped
and will need generalising when it is designed: the publishing trait works in TXT record sets, and lookup
and trust both rest on DNSSEC validation. The parts that carry over unchanged are the certificate
profile, KeyIds, the signature envelope and the verification steps, none of which mention DNS.

What v2 will have to deal with: because validity is checked at `signed_at`, which the signer asserts, a
broken classical key can forge backdated signatures indefinitely. Classical certificates therefore have
to be unpublished, and artifacts that still matter re-signed, before such attacks are practical.

### Verification algorithm

Inputs: artifact digest, envelope, expected publisher, a `DomainTrust` for that publisher, a policy.

1. `envelope.v == 1`; `envelope.digest` equals the artifact digest. The snapshot's domain equals the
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

Any failure is a rejection with a specific error; there is no partial success.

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
  (RRSIG, DNSKEY, DS, NSEC/NSEC3) and working TCP for large answers. Many networks' resolvers (home
  routers, VPN and corporate forwarders) drop those records, truncate without TCP, or ignore the DNSSEC
  flag, so validation through them fails for every name. opki therefore picks its upstream like this:
  1. Probe the system-configured resolvers once: fetch the root `DNSKEY` set and validate it against the
     built-in trust anchor.
  2. If the probe passes, use them.
  3. If it fails, fall back to public resolvers known to pass DNSSEC data through: `1.1.1.1`, `1.0.0.1`,
     `8.8.8.8`, `8.8.4.4` and their IPv6 addresses, over UDP and TCP.
  4. If a lookup through the system resolvers later fails for a transport or validation reason, it is
     retried once through the fallback before the failure is reported. If the fallback then answers,
     the fallback is asked first for the rest of the process, so the wait is paid once. (Seen on
     GitHub's runners: the system resolver passes the probe but times out on large answers.)
  5. One attempt at a query may take two seconds. A healthy validated lookup takes well under that
     even with nothing cached; a longer wait only delays moving to the other upstream.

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
- No validated root list means the domain has no opki trust: the lookup fails, it does not return an
  empty snapshot.
- The snapshot's expiry is the smallest TTL among all answers used. How quickly a revocation reaches
  verifiers is bounded by that TTL and by the verifier's maximum snapshot age.

## Library API

One crate, `opki`. Core code is synchronous and does no I/O. Anything touching the network is async
(tokio) and behind a feature.

| Feature   | Adds                                             | Default |
|-----------|--------------------------------------------------|---------|
| (none)    | types, authoring, sign, verify, record encoding  | yes     |
| `dns`     | DNSSEC-validating resolver, `Verifier`           | yes     |
| `route53` | Route53 publishing backend                       | no      |
| `cli`     | the `opki` binary (pulls in `dns`, `route53`, Pkl) | yes     |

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

Shape (names are the proposal; signatures abbreviated):

```rust
// ---- high level ----

pub struct Signer;          // holds a signing key and nothing else
impl Signer {
    pub fn new(key: impl SigningKey + 'static) -> Signer;
    pub fn from_key_pem(pkcs8_pem: &str) -> Result<Signer>;
    pub fn key_id(&self) -> KeyId;
    pub fn sign(&self, artifact: &[u8]) -> Result<Envelope>;            // hashes, stamps now, signs
    pub fn sign_reader(&self, artifact: impl Read) -> Result<Envelope>; // for large artifacts
    pub fn sign_digest(&self, digest: Digest) -> Result<Envelope>;      // already hashed
}

pub struct Verifier;        // resolver + in-memory trust cache + policy; cheap to clone, share one
impl Verifier {
    pub fn new() -> Result<Verifier>;               // feature "dns": system resolvers, default policy
    pub fn builder() -> VerifierBuilder;            // .resolver(impl dns::Lookup)
                                                    // .max_clock_skew(d) .max_trust_age(d)
                                                    // .trust(snapshot)  seed the cache (repeatable)
                                                    // .offline()        never touch the network
    pub async fn verify(&self, artifact: &[u8], envelope: &Envelope,
                        publisher: &Domain) -> Result<Verified>;
    pub async fn verify_reader(&self, artifact: impl Read, envelope: &Envelope,
                               publisher: &Domain) -> Result<Verified>;
    pub async fn verify_digest(&self, digest: Digest, envelope: &Envelope,
                               publisher: &Domain) -> Result<Verified>;
    // several signatures over one artifact: every envelope that verifies, in input order.
    // Ok means at least one did; Err(Error::NoValidSignature) carries each envelope's failure.
    pub async fn verify_any(&self, artifact: &[u8], envelopes: &[Envelope],
                            publisher: &Domain) -> Result<Vec<Verified>>;
    pub async fn verify_any_digest(&self, digest: Digest, envelopes: &[Envelope],
                                   publisher: &Domain) -> Result<Vec<Verified>>;

    pub fn trust(&self, publisher: &Domain) -> Option<DomainTrust>;   // what is cached, to persist
    // re-resolve everything cached for a publisher now, dropping what is no longer published
    pub async fn refresh(&self, publisher: &Domain) -> Result<DomainTrust>;
}

// ---- low level ----

// identity
pub struct Domain(/* normalised DNS name */);       // FromStr, Display, serde
pub struct KeyId([u8; 32]);                         // FromStr/Display as hex, short(), serde
pub enum Algorithm { Ed25519, EcdsaP256, RsaSha256 }   // non_exhaustive: v2 adds ML-DSA
pub enum Role { Root, Issuer, Leaf(LeafProfile) }
pub enum LeafProfile { Signer }                     // non_exhaustive: a new use adds a variant

// keys and certificates
pub struct PrivateKey;      // generate(alg), from_pkcs8_pem, to_pkcs8_pem
pub trait SigningKey {      // implemented by PrivateKey; later by KMS/HSM keys
    fn algorithm(&self) -> Algorithm;
    fn public_key_der(&self) -> Vec<u8>;
    fn key_id(&self) -> KeyId;
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error>;
}
pub struct Certificate;     // from_pem, from_der, to_pem, to_der, role(), key_id(), issuer_key_id(),
                            // domain(), name(), algorithm(), not_before(), not_after()
impl Certificate {
    pub fn matches_key(&self, key: &dyn SigningKey) -> bool;   // the certificate is for this key
}

// authoring
pub mod ca {
    pub struct Params { pub name: Option<String>,             // required, except from a Request
                        pub validity: Option<Duration>,       // default per role
                        pub not_before: Option<OffsetDateTime> }   // default now
                            // Params::named("release").validity(d).not_before(t)
    pub fn root(domain: &Domain, key: &dyn SigningKey, p: Params) -> Result<Certificate>;
    pub fn issuer(root: &Certificate, root_key: &dyn SigningKey,
                  subject_public_key_der: &[u8], p: Params) -> Result<Certificate>;
    pub fn signer(issuer: &Certificate, issuer_key: &dyn SigningKey,
                  subject_public_key_der: &[u8], p: Params) -> Result<Certificate>;

    pub struct Request;     // PKCS#10: new(key: &dyn SigningKey, name: &str), from_pem, to_pem,
                            // name(), public_key_der(); parsing verifies the self-signature
    pub fn issuer_from_request(root: &Certificate, root_key: &dyn SigningKey,
                               req: &Request, p: Params) -> Result<Certificate>;
    pub fn signer_from_request(issuer: &Certificate, issuer_key: &dyn SigningKey,
                               req: &Request, p: Params) -> Result<Certificate>;

    // renewal: same key, subject and notBefore; new notAfter and serial. Needs only the parent's key.
    pub fn renew(cert: &Certificate, parent: &Certificate, parent_key: &dyn SigningKey,
                 not_after: OffsetDateTime) -> Result<Certificate>;   // for a root, parent is itself
}

// signing: needs only the key; the caller supplies the time
pub struct Digest([u8; 64]);                        // Digest::of(bytes), Digest::from_reader(r)
pub struct Envelope { /* the JSON above */ }        // serde, to_json, from_json
pub fn sign_digest(digest: Digest, key: &dyn SigningKey,
                   signed_at: OffsetDateTime) -> Result<Envelope>;

// verifying
pub struct DomainTrust {                            // serde: this is the cacheable snapshot
    pub domain: Domain,
    pub authority: Domain,                          // where the records were found; == domain unless delegated
    pub roots: BTreeSet<KeyId>,                     // the authority's root list
    pub certs: Vec<Certificate>,                    // whatever was fetched
    pub fetched_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
}
impl DomainTrust {
    pub fn merge(&mut self, other: DomainTrust) -> Result<()>;   // same domain; grows a cache
    pub fn roots_pem(&self) -> String;                           // for other X.509 software
}
pub struct VerifyPolicy { pub now: OffsetDateTime,          // only for the future-date and age checks
                          pub max_clock_skew: Duration,     // default 5 minutes
                          pub max_trust_age: Option<Duration> }   // None: honour expires_at
pub struct Verified { pub publisher: Domain, pub signer: Certificate,
                      pub issuer: Certificate, pub root: Certificate, pub signed_at: OffsetDateTime }
pub fn verify_digest(digest: Digest, envelope: &Envelope, publisher: &Domain,   // pure: no clock, no I/O
                     trust: &DomainTrust, policy: &VerifyPolicy) -> Result<Verified>;

// dns: record encoding (always available)
pub mod dns {
    pub struct TxtRrset { pub name: String, pub ttl: u32, pub values: Vec<String> }
    pub fn opki_name(domain: &Domain) -> String;                        // _opki.<domain>
    pub fn cert_name(authority: &Domain, key_id: &KeyId) -> String;     // <short-id>._opki.<authority>
    pub fn desired_records(authority: &Domain, certs: &[Certificate],   // certs name their own domain
                           ttl: u32, max_value_len: usize) -> Result<Vec<TxtRrset>>;
    pub fn delegate_record(domain: &Domain, authority: &Domain, ttl: u32) -> TxtRrset;
    pub enum Published { Roots(BTreeSet<KeyId>), Delegate(Domain) }
    pub fn parse_published(domain: &Domain, rrset: &TxtRrset) -> Result<Published>;
    pub fn parse_cert(expected: &KeyId, rrset: &TxtRrset) -> Result<Certificate>;

    // resolving: generic over anything that answers validated TXT queries
    pub enum TxtAnswer { Records { values: Vec<String>, ttl: u32 }, Absent { ttl: u32 } }   // Absent = proven
    pub trait Lookup { fn txt(&self, name: &str) -> /* future of */ Result<TxtAnswer>; }
    pub async fn resolve_roots(l: &dyn Lookup, d: &Domain, now: OffsetDateTime) -> Result<DomainTrust>;
    pub async fn resolve_chain(l: &dyn Lookup, d: &Domain, signer: &KeyId,
                               now: OffsetDateTime) -> Result<DomainTrust>;
    pub async fn refresh(l: &dyn Lookup, trust: &DomainTrust, now: OffsetDateTime) -> Result<DomainTrust>;

    // feature "dns": the DNSSEC-validating Lookup, with the same three as methods
    pub struct Resolver;                            // Resolver::new(): system resolvers, probed, with
                                                    //   public fallback (see "DNS lookup rules")
                                                    // Resolver::builder()
                                                    //   .upstreams(addrs)   use exactly these, no probe
                                                    //   .fallback(addrs)    replace the fallback list
                                                    //   .no_fallback()      system resolvers or fail
                                                    //   .timeout(d)         per attempt, default 2s
    impl Resolver {
        pub async fn resolve_roots(&self, d: &Domain) -> Result<DomainTrust>;   // authority, roots
        pub async fn resolve_chain(&self, d: &Domain, signer: &KeyId) -> Result<DomainTrust>;
        pub async fn refresh(&self, trust: &DomainTrust) -> Result<DomainTrust>;   // same contents, re-read
    }                                               // all follow one delegation hop

    // publishing
    pub enum Change { Upsert(TxtRrset), Delete { name: String } }
    pub trait TxtBackend {                          // async; the abstraction over DNS providers
        fn max_value_len(&self) -> usize;           // content chars per value: 3953 for Route53
        fn max_rrset_len(&self) -> usize;           // all values of one RRset: 7 * 3953 for Route53
        async fn list(&self, under: &str) -> Result<Vec<TxtRrset>>;   // every TXT RRset below a name
        async fn apply(&self, changes: &[Change]) -> Result<()>;
    }
    pub async fn plan(backend: &impl TxtBackend, authority: &Domain,
                      desired: &[TxtRrset]) -> Result<Vec<Change>>;
    pub struct MemoryBackend;                       // an in-memory zone, for tests and dry runs

    // feature "route53"
    pub struct Route53;                             // Route53::new(aws_config, zone_id: Option<..>)
}

pub enum Error { /* one variant per verification step and per failure class; non_exhaustive */ }
impl Error { pub fn code(&self) -> &'static str; }   // stable kebab-case name, e.g. "root-not-listed"
```

Notes on the shape:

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
  longer be there, which is how a revocation reaches DNS. The CLI shows the plan before applying, and
  tests need no AWS.
- **`DomainTrust` is the seam for persistence.** opki keeps no store on disk. A consumer that wants one
  (orbital's "trust store") saves `Verifier::trust(publisher)` wherever it likes and seeds the next
  `Verifier` with `.trust(snapshot)`. Offline verification works for any signer already in a seeded
  snapshot.
- **`SigningKey` is a trait** so a KMS or HSM key can be added without touching `ca` or `Signer`.
- Route53 finds the hosted zone by longest-suffix match on the record name unless a zone id is given.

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
  ttl = 300
  backend = "route53"
  zoneId = "Z0123456789ABC"   // optional; found by name when omitted
}
```

Only `domain` is required. Being Pkl, a host with many publishers can keep one shared module of defaults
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
- `sign` and `verify` are thin wrappers over the library's `Signer` and `Verifier`; `--trust` maps to a
  seeded, offline `Verifier`.
- Global: `--json` for machine-readable output; flags have `OPKI_*` env equivalents; `sign`/`verify`
  accept `-` for stdin.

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
- **Public resolvers as a fallback transport.** Local resolvers that break DNSSEC are common enough that
  failing on them would make opki unusable on many networks, and trusting their `AD` bit instead would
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

## Open questions

None for v1.

For v2: which blockchain network the planned backend targets (see "Post-quantum (v2)").

## Spikes

Assumptions the design leans on, tested with throwaway code before implementation. Crate versions are
the ones tested.

| Spike | Result | Crates |
|---|---|---|
| Local DNSSEC validation, proven absence | passed | `hickory-resolver` 0.26.4 (`dnssec-aws-lc-rs`) |
| Certificate profile, three algorithms, from a CSR | passed | `rcgen` 0.14.12 (`aws_lc_rs`), `x509-parser` 0.18.1 |
| Crypto backend, RSA key generation included | passed | `aws-lc-rs` 1.x |
| Go and OpenSSL accept the chains | passed | Go 1.26 `crypto/x509`, OpenSSL 4.1 |
| `pklr` evaluates `opki.pkl` | passed | `pklr` 7.0.1 |
| Route53 TXT round trip | passed | `aws-sdk-route53` 1.142 |

What each one showed, and what it means for the implementation:

- **DNSSEC.** With validation on, every answer record carries a proof. A TXT answer from a signed zone
  is `Secure`; from an unsigned zone it is `Insecure` and still returned, so opki must require `Secure`
  itself. A missing name in a signed zone comes back as "no records" with `Secure` NSEC or NSEC3 records
  in the authority section (seen for both, and for NXDOMAIN and NODATA): that is proven absence. In an
  unsigned zone the authority section is `Insecure`: that is "this domain has no DNSSEC", not absence. A
  denial that does not validate is a distinct bogus error.
- **Validation is local.** With a made-up root trust anchor, names that validated before all fail. The
  upstream resolver is only a transport; its `AD` bit is not what is trusted.
- **A broken local resolver is the normal case, not the exception.** Run against the system resolvers
  of the development machine (a home router and a VPN forwarder), the same lookups all failed: truncated
  answers with no TCP, and "validation failed" for a name that is provably absent. This is what the
  probe-and-fall-back rule in "DNS lookup rules" is for. Still to try: whether port 53 to the public
  resolvers is itself intercepted on some networks, in which case DNS over TLS to the same resolvers is
  the next step.
- **Negative answers carry no TTL** in the resolver's result. A proven absence takes its lifetime from
  the SOA in the authority section.
- **Build note.** `hickory-proto` needs `critical-section` with its `std` feature enabled by the final
  crate, or linking fails.
- **Certificate profile.** `rcgen` produces every row of the profile table: critical basicConstraints,
  keyUsage and nameConstraints; a subjectKeyIdentifier we choose (the 32-byte KeyId); an
  authorityKeyIdentifier equal to the parent's KeyId with no issuer or serial fields; 128-bit serials.
  Issuing from a parsed PKCS#10 request works, as does signing through a key that is not an `rcgen` key
  pair (the hook for `SigningKey`), and renewal with the same key and `notBefore`.
- **Sizes.** A signer certificate is 399 bytes (Ed25519), 463 (P-256) and 1,115 (RSA-3072), so 562 to
  1,518 characters as a TXT value: one part each, as the design assumes.
- **Interop.** OpenSSL (`-x509_strict -purpose codesign -verify_hostname`) and Go (`Verify` with the
  domain and the code-signing EKU) accept all three chains, and Go rejects them for another domain.
- **Route53 round trip.** Run against a DNSSEC-signed test zone. A TXT record set written through the
  API reads back byte-identical through the API and through locally validated DNS, as one value and as
  two and four values of maximum size. Deleting it leaves a proven absence. Zone lookup by name works.
- **Route53's real limits.** The 4,000-character limit is on the value as submitted: content cut into
  255-byte strings, each in quotes, separated by spaces. That overhead is 47 characters at full size, so
  the most content one value holds is 3,953 characters (3,954 is rejected). A record set is limited to
  32,000 characters in total: four full values were accepted and eight rejected, so seven should be the ceiling (five to seven were
  not tried).
  `plan` must check a certificate against both limits before submitting.
- **Values come back in no particular order**, which the `p=<i>/<n>` numbering already handles.
- **Route53 changes take about 25 seconds** to report in sync. `dns publish` should wait for that before
  saying it is done, and the post-publish check should come after it.
- **The AWS SDK needs a region** even though Route53 is global; a profile without one fails. The
  backend defaults to `us-west-2` when none is configured. The choice affects nothing but SDK
  configuration: whatever the region, calls go to the one global endpoint (`route53.amazonaws.com`) and
  are signed for `us-east-1`, where Route53's control plane lives.
- **One key, two ECDSA encodings.** X.509 requires ECDSA certificate signatures in ASN.1 DER; the
  envelope uses fixed-width `r || s`. The same PKCS#8 key signs both ways with `aws-lc-rs`. A `SigningKey`
  backed by a KMS will get DER back and has to convert for envelopes.
- **RSA key generation** takes well under a second at 3072 bits with `aws-lc-rs`, which also loads the
  generated PKCS#8 for signing and verifies from the public key alone. No second crypto backend is
  needed.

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
  covers every delegation rule and every way a multi-part record can be malformed.

The file is generated from the same code that the tests run (`cargo test --test verify -- --ignored
regenerate_vectors`), and a test fails if the committed copy no longer matches the cases in the code.
