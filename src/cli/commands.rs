use super::out::{Mark, Out};
use super::{
    CliResult,
    config::{Config, parse_duration},
    fail,
    pki::{self, Entry, PkiDir},
};
use crate::{
    BackendArgs, Ca, Cert, Command, CsrArgs, Dns, RepoCommand, ResolverArgs, Sig, SigBuild, SigOf,
    SignArgs, VerifyArgs,
};
use opki::{
    Algorithm, Certificate, Digest, Domain, DomainTrust, Envelope, LeafProfile, PrivateKey, Role,
    Signer, SigningKey, Verified, Verifier, ca,
    dns::{self, Change, Repo, Resolver, Route53, Signed, TxtBackend, TxtRrset},
};
use pelz::path::with_suffix;
use serde_json::json;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};
use time::OffsetDateTime;

pub struct Context {
    pub dir: PkiDir,
    pub json: bool,
    /// How what is said is said: to a person, a pipe or a program.
    pub term: Out,
}

impl Context {
    fn config(&self) -> CliResult<Config> {
        Config::load(&self.dir.config_path())
    }

    /// Print a result: the JSON value with `--json`, the text otherwise,
    /// which is the same to a person and to a pipe: a zone file, which is
    /// what it is wherever it goes.
    fn out(&self, value: serde_json::Value, text: impl FnOnce() -> String) {
        self.term.say(value, |_| text());
    }

    /// Print a result: the JSON value with `--json`, `rich` to a person at
    /// a terminal, and `plain` to a pipe or a file, as it has always been.
    fn say(
        &self,
        value: serde_json::Value,
        plain: impl FnOnce() -> String,
        rich: impl FnOnce(&Out) -> String,
    ) {
        self.term.say(value, |out| match out.is_rich() {
            true => rich(out),
            false => plain(),
        });
    }
}

pub async fn run(ctx: &Context, command: Command) -> CliResult<()> {
    match command {
        Command::Ca(c) => ca_command(ctx, c),
        Command::Cert(Cert::Show { file }) => cert_show(ctx, &file),
        Command::Csr(args) => csr(ctx, args),
        Command::Sign(args) => sign(ctx, args),
        Command::Verify(args) => verify(ctx, args).await,
        Command::Dns(d) => dns_command(ctx, d).await,
        Command::Sig(s) => sig_command(ctx, s).await,
        Command::Repo(r) => repo_command(ctx, r).await,
    }
}

// ---- shared helpers ----

fn timestamp(t: OffsetDateTime) -> String {
    t.format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| t.to_string())
}

fn cert_json(cert: &Certificate) -> serde_json::Value {
    json!({
        "role": cert.role().to_string(),
        "domain": cert.domain(),
        "name": cert.name(),
        "key_id": cert.key_id(),
        "issuer_key_id": cert.issuer_key_id(),
        "algorithm": cert.algorithm(),
        "serial": hex::encode(cert.serial()),
        "not_before": timestamp(cert.not_before()),
        "not_after": timestamp(cert.not_after()),
    })
}

fn cert_text(cert: &Certificate) -> String {
    format!(
        "role        {}\ndomain      {}\nname        {}\nkey id      {}\nissuer key  {}\nalgorithm   {}\nserial      {}\nvalid from  {}\nvalid until {}\n",
        cert.role(),
        cert.domain(),
        cert.name(),
        cert.key_id(),
        cert.issuer_key_id(),
        cert.algorithm(),
        hex::encode(cert.serial()),
        timestamp(cert.not_before()),
        timestamp(cert.not_after()),
    )
}

/// A time as its day, `2026-12-31`: what a person reads of when a
/// certificate ends.
fn day(t: OffsetDateTime) -> String {
    format!("{:04}-{:02}-{:02}", t.year(), u8::from(t.month()), t.day())
}

/// A certificate as a person reads one: each thing it says, a row each.
fn cert_rich(out: &Out, cert: &Certificate) -> String {
    let fields = out.fields(vec![
        ("role", cert.role().to_string()),
        ("domain", cert.domain().to_string()),
        ("name", out.name(cert.name())),
        ("key id", cert.key_id().to_string()),
        ("issuer key", cert.issuer_key_id().to_string()),
        ("algorithm", cert.algorithm().to_string()),
        ("serial", hex::encode(cert.serial())),
        ("valid from", timestamp(cert.not_before())),
        ("valid until", timestamp(cert.not_after())),
    ]);
    format!("{fields}\n")
}

/// What to do next, under what was done: of less weight than it.
fn next(out: &Out, text: &str) -> String {
    format!("  {}\n", out.faint(text))
}

/// A line that says something was done.
fn done(out: &Out, text: &str) -> String {
    format!("{} {text}\n", out.mark(Mark::Ok))
}

fn generate_key(alg: Option<Algorithm>, config: Option<&Config>) -> CliResult<PrivateKey> {
    let alg = alg
        .or(config.and_then(|c| c.algorithm))
        .unwrap_or(Algorithm::Ed25519);
    Ok(match (alg, config.and_then(|c| c.rsa_bits)) {
        (Algorithm::RsaSha256, Some(bits)) => PrivateKey::generate_rsa(bits)?,
        (alg, _) => PrivateKey::generate(alg)?,
    })
}

fn params(
    name: Option<&str>,
    role: Role,
    flag: Option<&str>,
    config: &Config,
) -> CliResult<ca::Params> {
    let validity = match flag {
        Some(text) => Some(parse_duration(text)?),
        None => config.validity_for(role)?,
    };
    Ok(ca::Params {
        name: name.map(str::to_string),
        validity,
        not_before: None,
    })
}

/// The digest of a file, or of standard input for `-`.
fn read_input(path: &Path) -> CliResult<Digest> {
    Ok(Digest::from_reader(pelz::cli::input(path)?)?)
}

// ---- ca ----

fn ca_command(ctx: &Context, command: Ca) -> CliResult<()> {
    match command {
        Ca::Init {
            name,
            alg,
            validity,
        } => {
            let config = ctx.config()?;
            ctx.dir.ensure(Role::Root)?;
            let (cert_path, key_path) = ctx.dir.paths(Role::Root, &name)?;
            if cert_path.exists() || key_path.exists() {
                return fail(format!(
                    "a root named {name:?} already exists; choose another --name to add a root"
                ));
            }
            let key = generate_key(alg, Some(&config))?;
            let cert = ca::root(
                &config.domain,
                &key,
                params(Some(&name), Role::Root, validity.as_deref(), &config)?,
            )?;
            pki::write_key(&key_path, &key)?;
            pki::write_new(&cert_path, &cert.to_pem(), false)?;
            created(ctx, &cert, &cert_path, Some(&key_path));
            Ok(())
        }
        Ca::Issuer {
            name,
            csr,
            root,
            root_key,
            alg,
            validity,
        } => {
            let config = ctx.config()?;
            let parent = match root {
                Some(name) => ctx.dir.find(&name, Some(Role::Root))?,
                None => ctx.dir.only(Role::Root, "--root")?,
            };
            issue(
                ctx,
                &config,
                Role::Issuer,
                &name,
                csr,
                &parent,
                root_key,
                alg,
                validity,
            )
        }
        Ca::Signer {
            name,
            csr,
            issuer,
            issuer_key,
            alg,
            validity,
        } => {
            let config = ctx.config()?;
            let parent = match issuer {
                Some(name) => ctx.dir.find(&name, Some(Role::Issuer))?,
                None => ctx.dir.only(Role::Issuer, "--issuer")?,
            };
            issue(
                ctx,
                &config,
                Role::Leaf(LeafProfile::Signer),
                &name,
                csr,
                &parent,
                issuer_key,
                alg,
                validity,
            )
        }
        Ca::Renew {
            target,
            validity,
            key,
        } => {
            let config = ctx.config()?;
            let entry = ctx.dir.find(&target, None)?;
            let cert = &entry.cert;
            let parent = if cert.role() == Role::Root {
                entry.clone()
            } else {
                ctx.dir.by_key_id(&cert.issuer_key_id())?.ok_or_else(|| {
                    format!(
                        "the certificate that issued {:?} is not in the directory",
                        cert.name()
                    )
                })?
            };
            let parent_key = parent_key(&parent, key)?;
            let length = match validity.as_deref() {
                Some(text) => parse_duration(text)?,
                None => config
                    .validity_for(cert.role())?
                    .unwrap_or_else(|| ca::default_validity(cert.role())),
            };
            let renewed = ca::renew(
                cert,
                &parent.cert,
                &parent_key,
                OffsetDateTime::now_utc() + length,
            )?;
            pki::replace(&entry.cert_path, &renewed.to_pem())?;
            ctx.say(
                json!({ "renewed": cert_json(&renewed), "path": entry.cert_path }),
                || {
                    format!(
                        "renewed {} {:?}: valid until {}\nrun `opki dns publish` to replace its record\n",
                        renewed.role(),
                        renewed.name(),
                        timestamp(renewed.not_after())
                    )
                },
                |out| {
                    done(
                        out,
                        &format!(
                            "renewed {} {}  {}",
                            renewed.role(),
                            out.name(renewed.name()),
                            out.faint(&format!("valid until {}", day(renewed.not_after())))
                        ),
                    ) + &next(out, "run `opki dns publish` to replace its record")
                },
            );
            Ok(())
        }
        Ca::Revoke { target, yes } => {
            let entry = ctx.dir.find(&target, None)?;
            let beneath = ctx.dir.descendants(&entry.cert)?;
            if !beneath.is_empty() && !yes {
                let question = format!(
                    "Revoking {} {:?} also revokes the {} certificate(s) beneath it. Continue?",
                    entry.cert.role(),
                    entry.cert.name(),
                    beneath.len()
                );
                if !ctx.term.confirm(&question)? {
                    return fail("nothing was revoked");
                }
            }
            for e in beneath.iter().chain([&entry]) {
                ctx.dir.revoke(e)?;
            }
            let all: Vec<&Certificate> = [&entry]
                .into_iter()
                .chain(&beneath)
                .map(|e| &e.cert)
                .collect();
            ctx.say(
                json!({ "revoked": all.iter().map(|c| cert_json(c)).collect::<Vec<_>>() }),
                || {
                    let mut text = String::new();
                    for c in &all {
                        text.push_str(&format!(
                            "revoked {} {:?} ({})\n",
                            c.role(),
                            c.name(),
                            c.key_id()
                        ));
                    }
                    text.push_str("run `opki dns publish` to delete the record(s)\n");
                    text
                },
                |out| {
                    let rows = all
                        .iter()
                        .map(|c| {
                            vec![
                                out.mark(Mark::Remove),
                                c.role().to_string(),
                                out.name(c.name()),
                                out.faint(&c.key_id().short()),
                            ]
                        })
                        .collect();
                    format!(
                        "{}{}\n{}",
                        done(out, &format!("revoked {} certificate(s)", all.len())),
                        out.table(&["", "", "", ""], rows),
                        next(out, "run `opki dns publish` to delete the record(s)")
                    )
                },
            );
            Ok(())
        }
        Ca::List => {
            let entries = ctx.dir.entries()?;
            ctx.say(
                json!(
                    entries
                        .iter()
                        .map(|e| cert_json(&e.cert))
                        .collect::<Vec<_>>()
                ),
                || {
                    let mut text = format!(
                        "{:<7} {:<24} {:<11} {:<20} {}\n",
                        "ROLE", "NAME", "ALGORITHM", "EXPIRES", "KEY ID"
                    );
                    for e in &entries {
                        let c = &e.cert;
                        text.push_str(&format!(
                            "{:<7} {:<24} {:<11} {:<20} {}\n",
                            c.role().to_string(),
                            c.name(),
                            c.algorithm().to_string(),
                            timestamp(c.not_after()),
                            c.key_id()
                        ));
                    }
                    text
                },
                |out| {
                    if entries.is_empty() {
                        return format!("{} no certificates\n", out.mark(Mark::Other));
                    }
                    // a key id is said as far as names it: a certificate is
                    // found by eight characters of it or more
                    let now = OffsetDateTime::now_utc();
                    let rows = entries
                        .iter()
                        .map(|e| {
                            let c = &e.cert;
                            let expires = day(c.not_after());
                            vec![
                                c.role().to_string(),
                                out.name(c.name()),
                                c.algorithm().to_string(),
                                match c.not_after() {
                                    end if end < now => out.bad(&format!("{expires} expired")),
                                    end if end < now + time::Duration::days(30) => {
                                        out.note(&format!("{expires} soon"))
                                    }
                                    _ => expires,
                                },
                                out.faint(&c.key_id().short()),
                            ]
                        })
                        .collect();
                    let table =
                        out.table(&["role", "name", "algorithm", "expires", "key id"], rows);
                    format!("{table}\n")
                },
            );
            Ok(())
        }
    }
}

/// The key of a parent certificate: from the given path, or next to the certificate.
fn parent_key(parent: &Entry, path: Option<PathBuf>) -> CliResult<PrivateKey> {
    let path = path.unwrap_or_else(|| parent.key_path.clone());
    if !path.exists() {
        return fail(format!(
            "the key of {} {:?} is not at {}; say where it is",
            parent.cert.role(),
            parent.cert.name(),
            path.display()
        ));
    }
    let key = pki::read_key(&path)?;
    if !parent.cert.matches_key(&key) {
        return fail(format!(
            "{} is not the key of {} {:?}",
            path.display(),
            parent.cert.role(),
            parent.cert.name()
        ));
    }
    Ok(key)
}

fn created(ctx: &Context, cert: &Certificate, cert_path: &Path, key_path: Option<&Path>) {
    ctx.say(
        json!({ "created": cert_json(cert), "path": cert_path, "key_path": key_path }),
        || {
            let mut text = format!(
                "created {} {:?} for {}\n  key id       {}\n  certificate  {}\n",
                cert.role(),
                cert.name(),
                cert.domain(),
                cert.key_id(),
                cert_path.display()
            );
            if let Some(k) = key_path {
                text.push_str(&format!("  key          {}\n", k.display()));
            }
            text.push_str("run `opki dns publish` for it to take effect\n");
            text
        },
        |out| {
            let mut rows = vec![
                ("key id", cert.key_id().to_string()),
                ("valid until", day(cert.not_after())),
                ("certificate", cert_path.display().to_string()),
            ];
            if let Some(k) = key_path {
                rows.push(("key", k.display().to_string()));
            }
            format!(
                "{}{}\n{}",
                done(
                    out,
                    &format!(
                        "created {} {} for {}",
                        cert.role(),
                        out.name(cert.name()),
                        cert.domain()
                    )
                ),
                out.fields(rows),
                next(out, "run `opki dns publish` for it to take effect")
            )
        },
    );
}

#[allow(clippy::too_many_arguments)]
fn issue(
    ctx: &Context,
    config: &Config,
    role: Role,
    name: &str,
    csr: Option<PathBuf>,
    parent: &Entry,
    parent_key_path: Option<PathBuf>,
    alg: Option<Algorithm>,
    validity: Option<String>,
) -> CliResult<()> {
    ctx.dir.ensure(role)?;
    let (cert_path, key_path) = ctx.dir.paths(role, name)?;
    if cert_path.exists() || key_path.exists() {
        return fail(format!("a {role} named {name:?} already exists"));
    }
    let signing_key = parent_key(parent, parent_key_path)?;
    let p = params(Some(name), role, validity.as_deref(), config)?;
    let from_request = |req: &ca::Request| match role {
        Role::Issuer => ca::issuer_from_request(&parent.cert, &signing_key, req, p.clone()),
        _ => ca::signer_from_request(&parent.cert, &signing_key, req, p.clone()),
    };
    match csr {
        Some(path) => {
            // the key stays with whoever made the request; only the certificate is written
            let text =
                std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            let req =
                ca::Request::from_pem(&text).map_err(|e| format!("{}: {e}", path.display()))?;
            let cert = from_request(&req)?;
            pki::write_new(&cert_path, &cert.to_pem(), false)?;
            created(ctx, &cert, &cert_path, None);
        }
        None => {
            let key = generate_key(alg, Some(config))?;
            let cert = from_request(&ca::Request::new(&key, name)?)?;
            pki::write_key(&key_path, &key)?;
            pki::write_new(&cert_path, &cert.to_pem(), false)?;
            created(ctx, &cert, &cert_path, Some(&key_path));
        }
    }
    Ok(())
}

// ---- cert, csr ----

fn cert_show(ctx: &Context, file: &Path) -> CliResult<()> {
    let cert = pki::read_cert(file)?;
    ctx.say(
        cert_json(&cert),
        || cert_text(&cert),
        |out| cert_rich(out, &cert),
    );
    Ok(())
}

fn csr(ctx: &Context, args: CsrArgs) -> CliResult<()> {
    let key_path = args
        .key
        .unwrap_or_else(|| PathBuf::from(format!("{}.key.pem", args.name)));
    let output = args
        .output
        .unwrap_or_else(|| PathBuf::from(format!("{}.csr.pem", args.name)));
    let (key, generated) = if key_path.exists() {
        (pki::read_key(&key_path)?, false)
    } else {
        let key = generate_key(args.alg, None)?;
        pki::write_key(&key_path, &key)?;
        (key, true)
    };
    let request = ca::Request::new(&key, &args.name)?;
    std::fs::write(&output, request.to_pem()).map_err(|e| format!("{}: {e}", output.display()))?;
    ctx.say(
        json!({ "name": args.name, "key_id": key.key_id(), "algorithm": key.algorithm(), "key_path": key_path, "key_generated": generated, "request_path": output }),
        || {
            format!(
                "{} {}\nwrote request {}\n  key id  {}\nsend the request, not the key, to whoever issues your certificate\n",
                if generated { "generated key" } else { "using key" },
                key_path.display(),
                output.display(),
                key.key_id()
            )
        },
        |out| {
            format!(
                "{}{}\n{}",
                done(out, &format!("wrote request {}", out.name(&output.display().to_string()))),
                out.fields(vec![
                    (
                        if generated { "generated key" } else { "using key" },
                        key_path.display().to_string()
                    ),
                    ("key id", key.key_id().to_string()),
                ]),
                next(
                    out,
                    "send the request, not the key, to whoever issues your certificate"
                )
            )
        },
    );
    Ok(())
}

// ---- sign, verify ----

fn sign(ctx: &Context, args: SignArgs) -> CliResult<()> {
    let key = match (&args.signer, &args.key) {
        (Some(name), _) => {
            let entry = ctx.dir.find(name, Some(Role::Leaf(LeafProfile::Signer)))?;
            if !entry.has_key() {
                return fail(format!(
                    "the key of signer {name:?} is not in the directory; sign with --key"
                ));
            }
            let key = pki::read_key(&entry.key_path)?;
            if !entry.cert.matches_key(&key) {
                return fail(format!(
                    "{} is not the key of signer {name:?}",
                    entry.key_path.display()
                ));
            }
            key
        }
        (None, Some(path)) => pki::read_key(path)?,
        (None, None) => {
            let entry = ctx
                .dir
                .only(Role::Leaf(LeafProfile::Signer), "--signer")
                .map_err(|e| format!("{e}; or sign with --key"))?;
            pki::read_key(&entry.key_path)?
        }
    };
    let envelope = Signer::new(key).sign_digest(read_input(&args.file)?)?;
    let stdin = args.file == Path::new("-");
    match (&args.output, stdin) {
        (None, true) => print!("{}", envelope.to_json()),
        (output, _) => {
            let path = output
                .clone()
                .unwrap_or_else(|| with_suffix(&args.file, ".opki.json"));
            if path == Path::new("-") {
                print!("{}", envelope.to_json());
            } else {
                std::fs::write(&path, envelope.to_json())
                    .map_err(|e| format!("{}: {e}", path.display()))?;
                ctx.say(
                    json!({ "signature_path": path, "key_id": envelope.key_id, "signed_at": timestamp(envelope.signed_at) }),
                    || format!("signed with key {}\nwrote {}\n", envelope.key_id, path.display()),
                    |out| {
                        format!(
                            "{}{}\n",
                            done(out, &format!("wrote {}", out.name(&path.display().to_string()))),
                            out.fields(vec![
                                ("signed with key", envelope.key_id.to_string()),
                                ("signed at", timestamp(envelope.signed_at)),
                            ])
                        )
                    },
                );
            }
        }
    }
    Ok(())
}

/// The tags of a signature record, from how they are given: TAG=VALUE, each once.
fn tag_map(given: &[String]) -> CliResult<BTreeMap<String, String>> {
    let mut tags = BTreeMap::new();
    for tag in given {
        let Some((key, value)) = tag.split_once('=') else {
            return fail(format!("--tag {tag:?} is not TAG=VALUE"));
        };
        if tags.insert(key.to_string(), value.to_string()).is_some() {
            return fail(format!("--tag {key} is given twice"));
        }
    }
    Ok(tags)
}

fn resolver(args: &ResolverArgs) -> CliResult<Resolver> {
    let mut builder = Resolver::builder();
    if !args.resolvers.is_empty() {
        builder = builder.upstreams(args.resolvers.iter().copied());
    }
    if args.no_dns_fallback {
        builder = builder.no_fallback();
    }
    Ok(builder.build()?)
}

fn verified_json(v: &Verified) -> serde_json::Value {
    json!({
        "publisher": v.publisher,
        "signed_at": timestamp(v.signed_at),
        "signer": cert_json(&v.signer),
        "issuer": cert_json(&v.issuer),
        "root": cert_json(&v.root),
    })
}

/// One signature and whether it holds, as a person reads it: a mark and
/// what was signed, and under it who signed it, or why it does not hold.
fn verified_rich(out: &Out, what: &str, result: &opki::Result<Verified>) -> String {
    match result {
        Ok(v) => format!(
            "{} {}\n{}\n",
            out.mark(Mark::Ok),
            out.name(what),
            indented(&out.fields(vec![
                ("signed for", v.publisher.to_string()),
                ("signed by", out.name(v.signer.name())),
                ("signed at", timestamp(v.signed_at)),
                ("signer key", v.signer.key_id().to_string()),
                ("issuer", v.issuer.name().to_string()),
                ("root", v.root.name().to_string()),
            ]))
        ),
        Err(e) => format!(
            "{} {}\n    {}\n",
            out.mark(Mark::Failed),
            out.name(what),
            out.bad(&e.to_string())
        ),
    }
}

/// Lines, each two spaces further in: what is under a line that heads it.
fn indented(text: &str) -> String {
    text.lines()
        .map(|line| format!("  {line}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Verify a file against the signature records its publisher has in DNS.
async fn verify_published(ctx: &Context, args: &VerifyArgs, name: &str) -> CliResult<()> {
    let digest = read_input(&args.file)?;
    let resolver = resolver(&args.resolver)?;
    let found = ctx
        .term
        .doing(
            &format!("looking up the signatures of {name} at {}", args.publisher),
            resolver.resolve_signed(&args.publisher, name),
        )
        .await?;
    // a name has a record per build: the ones for this file are those over its digest
    let builds: Vec<&Signed> = found
        .records
        .iter()
        .filter(|signed| signed.envelope.digest == digest)
        .collect();
    if builds.is_empty() {
        return fail(format!(
            "{} publishes {} signature(s) for {name:?}, none of them for this file",
            args.publisher,
            found.records.len()
        ));
    }
    let verifier = Verifier::builder().resolver(resolver).build()?;
    let mut results = vec![];
    for signed in &builds {
        results.push((
            *signed,
            verifier
                .verify_digest(digest, &signed.envelope, &args.publisher)
                .await,
        ));
    }
    let any_valid = results.iter().any(|(_, r)| r.is_ok());
    let report: Vec<_> = results
        .iter()
        .map(|(signed, r)| match r {
            Ok(v) => json!({ "uri": signed.uri, "tags": signed.tags, "valid": true, "verified": verified_json(v) }),
            Err(e) => json!({ "uri": signed.uri, "tags": signed.tags, "valid": false, "error": e.to_string(), "code": e.code() }),
        })
        .collect();
    ctx.say(json!({ "valid": any_valid, "publisher": args.publisher, "name": name, "signatures": report }), || {
        let mut text = String::new();
        for (signed, r) in &results {
            match r {
                Ok(v) => text.push_str(&format!(
                    "OK  {}\n    signed for {} by {:?} at {}\n    signer key {}\n",
                    signed.uri,
                    v.publisher,
                    v.signer.name(),
                    timestamp(v.signed_at),
                    v.signer.key_id()
                )),
                Err(e) => text.push_str(&format!("BAD {}\n    {e}\n", signed.uri)),
            }
        }
        text
    }, |out| {
        results
            .iter()
            .map(|(signed, r)| verified_rich(out, &signed.uri, r))
            .collect()
    });
    if any_valid {
        Ok(())
    } else {
        fail(format!("no valid signature for {}", args.publisher))
    }
}

async fn verify(ctx: &Context, args: VerifyArgs) -> CliResult<()> {
    if let Some(name) = args.name.clone() {
        return verify_published(ctx, &args, &name).await;
    }
    let sig_paths = if args.sig.is_empty() {
        if args.file == Path::new("-") {
            return fail("--sig is required when the file is standard input");
        }
        vec![with_suffix(&args.file, ".opki.json")]
    } else {
        args.sig.clone()
    };
    let mut envelopes = vec![];
    for path in &sig_paths {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        envelopes.push(Envelope::from_json(&text).map_err(|e| format!("{}: {e}", path.display()))?);
    }
    let digest = read_input(&args.file)?;

    let mut builder = Verifier::builder();
    match &args.trust {
        Some(path) => {
            let text =
                std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
            let snapshot =
                DomainTrust::from_json(&text).map_err(|e| format!("{}: {e}", path.display()))?;
            builder = builder.trust(snapshot).offline();
            if let Some(age) = &args.max_trust_age {
                builder = builder.max_trust_age(parse_duration(age)?);
            }
        }
        None => builder = builder.resolver(resolver(&args.resolver)?),
    }
    let verifier = builder.build()?;

    // each signature's own result, so that a failure says which one and why
    let mut results = vec![];
    for (path, envelope) in sig_paths.iter().zip(&envelopes) {
        results.push((
            path,
            verifier
                .verify_digest(digest, envelope, &args.publisher)
                .await,
        ));
    }
    let any_valid = results.iter().any(|(_, r)| r.is_ok());
    let report: Vec<_> = results
        .iter()
        .map(|(path, r)| match r {
            Ok(v) => json!({ "signature": path, "valid": true, "verified": verified_json(v) }),
            Err(e) => json!({ "signature": path, "valid": false, "error": e.to_string(), "code": e.code() }),
        })
        .collect();
    ctx.say(json!({ "valid": any_valid, "publisher": args.publisher, "signatures": report }), || {
        let mut text = String::new();
        for (path, r) in &results {
            match r {
                Ok(v) => text.push_str(&format!(
                    "OK  {}\n    signed for {} by {:?} at {}\n    signer key {}\n    issuer {:?}, root {:?}\n",
                    path.display(),
                    v.publisher,
                    v.signer.name(),
                    timestamp(v.signed_at),
                    v.signer.key_id(),
                    v.issuer.name(),
                    v.root.name()
                )),
                Err(e) => text.push_str(&format!("BAD {}\n    {e}\n", path.display())),
            }
        }
        text
    }, |out| {
        results
            .iter()
            .map(|(path, r)| verified_rich(out, &path.display().to_string(), r))
            .collect()
    });
    if any_valid {
        Ok(())
    } else {
        fail(format!("no valid signature for {}", args.publisher))
    }
}

// ---- dns ----

fn desired(
    ctx: &Context,
    config: &Config,
    ttl: Option<u32>,
    max_value_len: usize,
) -> CliResult<Vec<TxtRrset>> {
    let certs = ctx.dir.certs()?;
    if let Some(stray) = certs.iter().find(|c| c.domain() != &config.domain) {
        return fail(format!(
            "{} {:?} belongs to {}, but this directory is for {}",
            stray.role(),
            stray.name(),
            stray.domain(),
            config.domain
        ));
    }
    let ttl = ttl.unwrap_or(config.ttl());
    let sets = dns::desired_records(config.authority(), &certs, ttl, max_value_len)?;
    Ok(sets)
}

fn zone_file(sets: &[TxtRrset]) -> String {
    let mut text = String::new();
    for set in sets {
        for value in &set.values {
            text.push_str(&format!(
                "{}. {} IN TXT {}\n",
                set.name,
                set.ttl,
                dns::txt_presentation(value)
            ));
        }
    }
    text
}

fn changes_json(changes: &[Change]) -> serde_json::Value {
    json!(
        changes
            .iter()
            .map(|c| match c {
                Change::Upsert(set) => json!({ "action": "upsert", "name": set.name, "ttl": set.ttl, "values": set.values }),
                Change::Delete { name } => json!({ "action": "delete", "name": name }),
            })
            .collect::<Vec<_>>()
    )
}

fn changes_text(changes: &[Change]) -> String {
    if changes.is_empty() {
        return "nothing to change: the zone already matches\n".into();
    }
    let mut text = String::new();
    for c in changes {
        match c {
            Change::Upsert(set) => text.push_str(&format!(
                "  upsert  {} ({} value(s), ttl {})\n",
                set.name,
                set.values.len(),
                set.ttl
            )),
            Change::Delete { name } => text.push_str(&format!("  delete  {name}\n")),
        }
    }
    text
}

/// Changes to a zone as a person reads them: a row each, with a mark for
/// what is written and what is deleted.
fn changes_rich(out: &Out, changes: &[Change]) -> String {
    if changes.is_empty() {
        return format!(
            "{} nothing to change  {}\n",
            out.mark(Mark::Ok),
            out.faint("the zone already matches")
        );
    }
    let rows = changes
        .iter()
        .map(|c| match c {
            Change::Upsert(set) => vec![
                out.mark(Mark::Add),
                out.good("upsert"),
                set.name.to_string(),
                out.faint(&format!("{} value(s), ttl {}", set.values.len(), set.ttl)),
            ],
            Change::Delete { name } => vec![
                out.mark(Mark::Remove),
                out.bad("delete"),
                name.to_string(),
                String::new(),
            ],
        })
        .collect();
    format!("{}\n", out.table(&["", "", "", ""], rows))
}

async fn backend(args: &BackendArgs, config: Option<&Config>) -> CliResult<Route53> {
    let name = args
        .backend
        .as_deref()
        .or(config.and_then(|c| c.dns.backend.as_deref()));
    match name {
        Some("route53") => {
            let zone_id = args
                .zone_id
                .clone()
                .or(config.and_then(|c| c.dns.zone_id.clone()));
            Ok(Route53::from_env(zone_id).await)
        }
        Some(other) => fail(format!(
            "unknown DNS backend {other:?}: the only one so far is route53"
        )),
        None => fail(
            "no DNS backend: set dns.backend in opki.pkl or pass --backend. `opki dns records` prints the records for any other provider",
        ),
    }
}

async fn apply(
    ctx: &Context,
    backend: &impl TxtBackend,
    changes: &[Change],
    yes: bool,
) -> CliResult<()> {
    if !ctx.json {
        print!(
            "{}",
            match ctx.term.is_rich() {
                true => changes_rich(&ctx.term, changes),
                false => changes_text(changes),
            }
        );
    }
    if changes.is_empty() {
        if ctx.json {
            println!("{}", json!({ "changes": [], "applied": false }));
        }
        return Ok(());
    }
    if !yes && !ctx.term.confirm("Apply these changes?")? {
        return fail("nothing was changed");
    }
    ctx.term
        .doing(
            &format!("applying {} change(s)", changes.len()),
            backend.apply(changes),
        )
        .await?;
    ctx.say(
        json!({ "changes": changes_json(changes), "applied": true }),
        || "applied; the provider reports the changes in sync\n".into(),
        |out| {
            done(
                out,
                &format!(
                    "applied  {}",
                    out.faint("the provider reports the changes in sync")
                ),
            )
        },
    );
    Ok(())
}

fn trust_text(trust: &DomainTrust) -> String {
    let mut text = format!(
        "domain     {}\nauthority  {}\n",
        trust.domain, trust.authority
    );
    for id in &trust.roots {
        text.push_str(&format!("root       {id}\n"));
    }
    for cert in &trust.certs {
        text.push_str(&format!(
            "  {:<7} {:<24} {} until {}\n",
            cert.role().to_string(),
            cert.name(),
            cert.key_id().short(),
            timestamp(cert.not_after())
        ));
    }
    text.push_str(&format!(
        "fetched    {}\nexpires    {}\n",
        timestamp(trust.fetched_at),
        timestamp(trust.expires_at)
    ));
    text
}

/// A domain's trust as a person reads it: what it is, and its certificates
/// under it.
fn trust_rich(out: &Out, trust: &DomainTrust) -> String {
    let mut rows = vec![
        ("domain", out.name(&trust.domain.to_string())),
        ("authority", trust.authority.to_string()),
    ];
    for id in &trust.roots {
        rows.push(("root", id.to_string()));
    }
    rows.push(("fetched", timestamp(trust.fetched_at)));
    rows.push(("expires", timestamp(trust.expires_at)));
    let mut text = format!("{}\n", out.fields(rows));
    let certs: Vec<Vec<String>> = trust
        .certs
        .iter()
        .map(|cert| {
            vec![
                cert.role().to_string(),
                out.name(cert.name()),
                day(cert.not_after()),
                out.faint(&cert.key_id().short()),
            ]
        })
        .collect();
    if !certs.is_empty() {
        text.push_str(&format!(
            "\n{}\n",
            out.table(&["role", "name", "expires", "key id"], certs)
        ));
    }
    text
}

/// Where a name's signature records are published, and with what: what was
/// said, and otherwise what the directory's `opki.pkl` says, where there is
/// one. A directory is not needed.
fn sig_of(ctx: &Context, of: &SigOf) -> CliResult<(Domain, Option<Config>)> {
    published_at(ctx, of.domain.clone(), of.authority.clone())
}

/// Where a domain's records are published: under the authority that was
/// said, or the directory's, or the domain itself. With what the directory's
/// `opki.pkl` says, where there is one.
fn published_at(
    ctx: &Context,
    domain: Option<Domain>,
    authority: Option<Domain>,
) -> CliResult<(Domain, Option<Config>)> {
    let config = match ctx.dir.config_path().exists() {
        true => Some(ctx.config()?),
        false => None,
    };
    let Some(domain) = domain.or(config.as_ref().map(|c| c.domain.clone())) else {
        return fail("no domain: pass --domain, or run this where there is an opki.pkl");
    };
    let authority = authority
        .or(config.as_ref().and_then(|c| c.authority.clone()))
        .unwrap_or(domain);
    Ok((authority, config))
}

async fn repo_command(ctx: &Context, command: RepoCommand) -> CliResult<()> {
    match command {
        RepoCommand::Add {
            name,
            uri,
            of,
            backend: args,
            ttl,
            yes,
        } => {
            let (authority, config) = published_at(ctx, of.domain, of.authority)?;
            let ttl = ttl
                .or(config.as_ref().map(Config::record_ttl))
                .unwrap_or(super::config::RECORD_TTL);
            let repo = Repo::new(&name, &uri)?;
            let backend = backend(&args, config.as_ref()).await?;
            let changes = dns::plan_repos(&backend, &authority, &[repo], &[], ttl).await?;
            apply(ctx, &backend, &changes, yes).await
        }
        RepoCommand::Record { name, uri, of, ttl } => {
            let (authority, config) = published_at(ctx, of.domain, of.authority)?;
            let ttl = ttl
                .or(config.as_ref().map(Config::record_ttl))
                .unwrap_or(super::config::RECORD_TTL);
            let set = dns::repo_records(&authority, &[Repo::new(&name, &uri)?], ttl)?;
            ctx.out(json!({ "record": set }), || {
                zone_file(std::slice::from_ref(&set))
            });
            Ok(())
        }
        RepoCommand::Remove {
            name,
            of,
            backend: args,
            yes,
        } => {
            let (authority, config) = published_at(ctx, of.domain, of.authority)?;
            let backend = backend(&args, config.as_ref()).await?;
            let changes = dns::plan_repos(
                &backend,
                &authority,
                &[],
                &[name],
                super::config::RECORD_TTL,
            )
            .await?;
            apply(ctx, &backend, &changes, yes).await
        }
        RepoCommand::List {
            domain,
            resolver: args,
        } => {
            let resolver = resolver(&args)?;
            let found = ctx
                .term
                .doing(
                    &format!("looking up the repositories of {domain}"),
                    resolver.resolve_repos(&domain),
                )
                .await?;
            ctx.say(
                json!({ "domain": found.domain, "authority": found.authority, "repos": found.records, "expires_at": timestamp(found.expires_at) }),
                || {
                    let mut text = String::new();
                    for repo in &found.records {
                        text.push_str(&format!("{}/{}  {}\n", found.domain, repo.name, repo.uri));
                    }
                    if found.records.is_empty() {
                        text.push_str(&format!("{} publishes no repositories\n", found.domain));
                    }
                    text
                },
                |out| {
                    if found.records.is_empty() {
                        return format!(
                            "{} {} publishes no repositories\n",
                            out.mark(Mark::Other),
                            found.domain
                        );
                    }
                    let rows = found
                        .records
                        .iter()
                        .map(|repo| {
                            vec![
                                out.name(&format!("{}/{}", found.domain, repo.name)),
                                repo.uri.to_string(),
                            ]
                        })
                        .collect();
                    format!("{}\n", out.table(&["repository", "uri"], rows))
                },
            );
            Ok(())
        }
    }
}

/// Sign one build of a file.
fn sig_build(build: &SigBuild) -> CliResult<Signed> {
    Ok(Signed {
        uri: build.uri.clone(),
        envelope: Signer::new(pki::read_key(&build.key)?).sign_digest(read_input(&build.file)?)?,
        tags: tag_map(&build.tags)?,
    })
}

async fn sig_command(ctx: &Context, command: Sig) -> CliResult<()> {
    match command {
        Sig::Publish {
            build,
            of,
            backend: args,
            ttl,
            yes,
        } => {
            let (authority, config) = sig_of(ctx, &of)?;
            let ttl = ttl
                .or(config.as_ref().map(Config::record_ttl))
                .unwrap_or(super::config::RECORD_TTL);
            let signed = sig_build(&build)?;
            let backend = backend(&args, config.as_ref()).await?;
            let changes = dns::plan_signed(
                &backend,
                &authority,
                &of.name,
                std::slice::from_ref(&signed),
                ttl,
            )
            .await?;
            apply(ctx, &backend, &changes, yes).await
        }
        Sig::Record { build, of, ttl } => {
            let (authority, config) = sig_of(ctx, &of)?;
            let ttl = ttl
                .or(config.as_ref().map(Config::record_ttl))
                .unwrap_or(super::config::RECORD_TTL);
            let signed = sig_build(&build)?;
            let set =
                dns::signed_records(&authority, &of.name, std::slice::from_ref(&signed), ttl)?;
            ctx.out(json!({ "record": set, "signed": signed }), || {
                zone_file(std::slice::from_ref(&set))
            });
            Ok(())
        }
        Sig::Remove {
            uris,
            of,
            backend: args,
            yes,
        } => {
            let (authority, config) = sig_of(ctx, &of)?;
            let backend = backend(&args, config.as_ref()).await?;
            let changes = dns::plan_withdrawn(&backend, &authority, &of.name, &uris).await?;
            apply(ctx, &backend, &changes, yes).await
        }
        Sig::List {
            domain,
            name,
            resolver: args,
        } => {
            let resolver = resolver(&args)?;
            let found = ctx
                .term
                .doing(
                    &format!("looking up the signatures of {name} at {domain}"),
                    resolver.resolve_signed(&domain, &name),
                )
                .await?;
            ctx.say(
                json!({ "domain": found.domain, "authority": found.authority, "name": name, "signed": found.records, "expires_at": timestamp(found.expires_at) }),
                || {
                    let mut text = String::new();
                    for signed in &found.records {
                        let tags: Vec<String> =
                            signed.tags.iter().map(|(tag, value)| format!("{tag}={value}")).collect();
                        text.push_str(&format!(
                            "{}\n    {}\n    signed at {} with key {}\n    {}\n",
                            signed.uri,
                            tags.join(" "),
                            timestamp(signed.envelope.signed_at),
                            signed.envelope.key_id,
                            signed.envelope.digest
                        ));
                    }
                    if found.records.is_empty() {
                        text.push_str(&format!("{} publishes no signatures for {name:?}\n", found.domain));
                    }
                    text
                },
                |out| {
                    if found.records.is_empty() {
                        return format!(
                            "{} {} publishes no signatures for {}\n",
                            out.mark(Mark::Other),
                            found.domain,
                            out.name(&name)
                        );
                    }
                    let each: Vec<String> = found
                        .records
                        .iter()
                        .map(|signed| {
                            let tags: Vec<String> = signed
                                .tags
                                .iter()
                                .map(|(tag, value)| format!("{tag}={value}"))
                                .collect();
                            let mut rows = Vec::new();
                            if !tags.is_empty() {
                                rows.push(("tags", tags.join(" ")));
                            }
                            rows.push(("signed at", timestamp(signed.envelope.signed_at)));
                            rows.push(("key", signed.envelope.key_id.to_string()));
                            rows.push(("digest", signed.envelope.digest.to_string()));
                            format!(
                                "{}\n{}\n",
                                out.name(&signed.uri.to_string()),
                                indented(&out.fields(rows))
                            )
                        })
                        .collect();
                    each.join("\n")
                },
            );
            Ok(())
        }
    }
}

async fn dns_command(ctx: &Context, command: Dns) -> CliResult<()> {
    match command {
        Dns::Records { ttl } => {
            let config = ctx.config()?;
            // no provider is in play, so cut for the tightest limit known (Route 53's): the
            // records then work anywhere
            let sets = desired(ctx, &config, ttl, 3953)?;
            ctx.out(json!(sets), || zone_file(&sets));
            Ok(())
        }
        Dns::Plan { backend: args, ttl } => {
            let config = ctx.config()?;
            let backend = backend(&args, Some(&config)).await?;
            let sets = desired(ctx, &config, ttl, backend.max_value_len())?;
            let changes = dns::plan(&backend, config.authority(), &sets).await?;
            // repositories and signatures are published on their own, and are
            // not this directory's
            let changes = dns::only_certificates(changes, config.authority());
            ctx.say(
                json!({ "changes": changes_json(&changes) }),
                || changes_text(&changes),
                |out| changes_rich(out, &changes),
            );
            Ok(())
        }
        Dns::Publish {
            backend: args,
            ttl,
            yes,
        } => {
            let config = ctx.config()?;
            let backend = backend(&args, Some(&config)).await?;
            let sets = desired(ctx, &config, ttl, backend.max_value_len())?;
            let changes = dns::plan(&backend, config.authority(), &sets).await?;
            // repositories and signatures are published on their own, and are
            // not this directory's
            let changes = dns::only_certificates(changes, config.authority());
            apply(ctx, &backend, &changes, yes).await
        }
        Dns::Resolve {
            domain,
            key_ids,
            output,
            roots_pem,
            resolver: args,
        } => {
            let resolver = resolver(&args)?;
            let mut trust = ctx
                .term
                .doing(
                    &format!("looking up the roots of {domain}"),
                    resolver.resolve_roots(&domain),
                )
                .await?;
            for id in &key_ids {
                let chain = ctx
                    .term
                    .doing(
                        &format!("looking up the chain of {}", id.short()),
                        resolver.resolve_chain(&domain, id),
                    )
                    .await?;
                trust.merge(chain)?;
            }
            let upstream = format!("{:?}", resolver.upstream().await).to_lowercase();
            if let Some(path) = &output {
                std::fs::write(path, trust.to_json())
                    .map_err(|e| format!("{}: {e}", path.display()))?;
            }
            if let Some(path) = &roots_pem {
                std::fs::write(path, trust.roots_pem())
                    .map_err(|e| format!("{}: {e}", path.display()))?;
            }
            ctx.say(
                json!({ "trust": trust, "upstream": upstream }),
                || {
                    format!(
                        "{}resolved through the {upstream} resolver(s), validated locally\n",
                        trust_text(&trust)
                    )
                },
                |out| {
                    let mut text = trust_rich(out, &trust);
                    for (what, path) in [("snapshot", &output), ("roots", &roots_pem)] {
                        if let Some(path) = path {
                            text.push_str(&done(
                                out,
                                &format!("wrote the {what} to {}", path.display()),
                            ));
                        }
                    }
                    text + &next(
                        out,
                        &format!("resolved through the {upstream} resolver(s), validated locally"),
                    )
                },
            );
            Ok(())
        }
        Dns::Refresh {
            snapshot,
            resolver: args,
        } => {
            let text = std::fs::read_to_string(&snapshot)
                .map_err(|e| format!("{}: {e}", snapshot.display()))?;
            let old = DomainTrust::from_json(&text)
                .map_err(|e| format!("{}: {e}", snapshot.display()))?;
            let resolver = resolver(&args)?;
            let fresh = ctx
                .term
                .doing(
                    &format!("looking up {} again", old.domain),
                    resolver.refresh(&old),
                )
                .await?;
            pki::replace(&snapshot, &fresh.to_json())?;
            let dropped: Vec<&Certificate> = old
                .certs
                .iter()
                .filter(|c| fresh.cert(&c.key_id()).is_none())
                .collect();
            ctx.say(json!({ "trust": fresh, "dropped": dropped.iter().map(|c| cert_json(c)).collect::<Vec<_>>() }), || {
                let mut text = trust_text(&fresh);
                for c in &dropped {
                    text.push_str(&format!("dropped {} {:?} ({}): no longer published\n", c.role(), c.name(), c.key_id()));
                }
                text
            }, |out| {
                let mut text = trust_rich(out, &fresh);
                for c in &dropped {
                    text.push_str(&format!(
                        "{} dropped {} {}  {}\n",
                        out.mark(Mark::Remove),
                        c.role(),
                        out.name(c.name()),
                        out.faint("no longer published")
                    ));
                }
                text
            });
            Ok(())
        }
        Dns::Delegate {
            domain,
            to,
            backend: args,
            ttl,
            yes,
        } => delegate(ctx, &domain, &to, &args, ttl, yes).await,
    }
}

async fn delegate(
    ctx: &Context,
    domain: &Domain,
    to: &Domain,
    args: &BackendArgs,
    ttl: u32,
    yes: bool,
) -> CliResult<()> {
    if domain == to {
        return fail("a domain cannot delegate to itself");
    }
    let record = dns::delegate_record(domain, to, ttl);
    if args.backend.is_none() {
        ctx.out(json!(record), || zone_file(std::slice::from_ref(&record)));
        return Ok(());
    }
    let backend = backend(args, None).await?;
    let existing = backend
        .list(&record.name)
        .await?
        .into_iter()
        .find(|s| s.name == record.name);
    if let Some(existing) = &existing {
        if let Ok(dns::Published::Roots(_)) = dns::parse_published(domain, existing) {
            return fail(format!(
                "{} holds root records: a domain either publishes its own roots or delegates, never both",
                record.name
            ));
        }
        if existing.values == record.values && existing.ttl == record.ttl {
            return apply(ctx, &backend, &[], yes).await;
        }
    }
    apply(ctx, &backend, &[Change::Upsert(record)], yes).await
}
