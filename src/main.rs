use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand};
use pelz::cli::styles;
use std::{net::IpAddr, path::PathBuf};

mod cli;

/// opki - public key distribution through DNS.
///
/// A domain runs its own X.509 CA, publishes its certificates in DNSSEC-signed
/// DNS, and signs artifacts that anyone can verify against them.
#[derive(Debug, Parser)]
#[command(name = "opki", version)]
struct Cli {
    /// The PKI directory.
    #[arg(
        long,
        global = true,
        env = "OPKI_DIR",
        default_value = "pki",
        value_name = "DIR"
    )]
    dir: PathBuf,

    /// Machine-readable output.
    #[arg(long, global = true, env = "OPKI_JSON")]
    json: bool,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Create and manage the certificates of a PKI directory.
    #[command(subcommand)]
    Ca(Ca),
    /// Inspect certificates.
    #[command(subcommand)]
    Cert(Cert),
    /// Create a certificate request for a key you hold.
    Csr(CsrArgs),
    /// Sign a file.
    Sign(SignArgs),
    /// Verify a file's signature against a publisher's DNS.
    Verify(VerifyArgs),
    /// Publish and look up a PKI's DNS records: its certificates.
    #[command(subcommand)]
    Dns(Dns),
    /// Say where a domain's repositories are, in DNS, and look them up.
    ///
    /// These are apart from a PKI's own records: they need no PKI directory and no key, and
    /// `opki dns publish` neither writes nor deletes them.
    #[command(subcommand)]
    Repo(RepoCommand),
    /// Publish and look up the signatures of the builds of a named file, in DNS.
    ///
    /// These are apart from a PKI's own records: they need the signing key and no PKI
    /// directory, and `opki dns publish` neither writes nor deletes them.
    #[command(subcommand)]
    Sig(Sig),
}

/// Whose repository records, and where they are published.
#[derive(Debug, Args)]
struct RepoOf {
    /// The domain whose repositories they are. Default: the one in opki.pkl.
    #[arg(long, value_name = "DOMAIN", env = "OPKI_DOMAIN")]
    domain: Option<opki::Domain>,
    /// Where the domain's records are, when it delegates. Default: the one in opki.pkl, or
    /// the domain.
    #[arg(long, value_name = "AUTHORITY")]
    authority: Option<opki::Domain>,
}

#[derive(Debug, Subcommand)]
enum RepoCommand {
    /// Publish where a repository is, changing only the domain's repository records. One of
    /// the name that is there is replaced. The others stay.
    Add {
        /// The repository's name: a DNS label.
        name: String,
        /// Where it is.
        uri: String,
        #[command(flatten)]
        of: RepoOf,
        #[command(flatten)]
        backend: BackendArgs,
        #[arg(long)]
        ttl: Option<u32>,
        /// Apply without asking.
        #[arg(long)]
        yes: bool,
    },
    /// Print a repository's record, zone-file style, to add by hand. Needs no credentials.
    Record {
        name: String,
        uri: String,
        #[command(flatten)]
        of: RepoOf,
        #[arg(long)]
        ttl: Option<u32>,
    },
    /// Take a repository out of the domain's repository records.
    Remove {
        name: String,
        #[command(flatten)]
        of: RepoOf,
        #[command(flatten)]
        backend: BackendArgs,
        /// Apply without asking.
        #[arg(long)]
        yes: bool,
    },
    /// Look up the repositories a domain publishes, with DNSSEC.
    List {
        domain: opki::Domain,
        #[command(flatten)]
        resolver: ResolverArgs,
    },
}

/// Whose signature records, and where they are published.
#[derive(Debug, Args)]
struct SigOf {
    /// The name the file is published under: a DNS label.
    #[arg(long, value_name = "NAME")]
    name: String,
    /// The domain that publishes it. Default: the one in opki.pkl.
    #[arg(long, value_name = "DOMAIN", env = "OPKI_DOMAIN")]
    domain: Option<opki::Domain>,
    /// Where the domain's records are, when it delegates. Default: the one in opki.pkl, or
    /// the domain.
    #[arg(long, value_name = "AUTHORITY")]
    authority: Option<opki::Domain>,
}

/// One build of a file, to sign.
#[derive(Debug, Args)]
struct SigBuild {
    /// The file to sign.
    file: PathBuf,
    /// Where this build can be fetched.
    #[arg(long, value_name = "URI")]
    uri: String,
    /// A tag for the record, like ver=1.4.0. May be given more than once.
    #[arg(long = "tag", value_name = "TAG=VALUE")]
    tags: Vec<String>,
    /// The signing key file. It is all that is needed to sign.
    #[arg(long, value_name = "PATH", env = "OPKI_KEY")]
    key: PathBuf,
}

#[derive(Debug, Subcommand)]
enum Sig {
    /// Sign a build and publish its signature, changing only the name's signature records.
    ///
    /// The record takes the place of any that is there for the same URI. The others stay.
    Publish {
        #[command(flatten)]
        build: SigBuild,
        #[command(flatten)]
        of: SigOf,
        #[command(flatten)]
        backend: BackendArgs,
        #[arg(long)]
        ttl: Option<u32>,
        /// Apply without asking.
        #[arg(long)]
        yes: bool,
    },
    /// Sign a build and print its signature record, zone-file style, to add by hand. Needs
    /// no credentials.
    Record {
        #[command(flatten)]
        build: SigBuild,
        #[command(flatten)]
        of: SigOf,
        #[arg(long)]
        ttl: Option<u32>,
    },
    /// Withdraw a build: take the signature records for a URI out of the name's records.
    Remove {
        /// The URI of the build. May be given more than once.
        #[arg(long = "uri", value_name = "URI", required = true)]
        uris: Vec<String>,
        #[command(flatten)]
        of: SigOf,
        #[command(flatten)]
        backend: BackendArgs,
        /// Apply without asking.
        #[arg(long)]
        yes: bool,
    },
    /// Look up the signatures a domain publishes over the builds of a named file, with DNSSEC.
    List {
        domain: opki::Domain,
        /// The file's name, as it was published.
        name: String,
        #[command(flatten)]
        resolver: ResolverArgs,
    },
}

#[derive(Debug, Subcommand)]
enum Ca {
    /// Create a root. Run again with a new --name to add one for rotation.
    Init {
        #[arg(long, default_value = "root")]
        name: String,
        /// Key algorithm: ed25519, ecdsa-p256 or rsa-sha256.
        #[arg(long, env = "OPKI_ALG")]
        alg: Option<opki::Algorithm>,
        /// How long it is valid, like 10y or 90d.
        #[arg(long)]
        validity: Option<String>,
    },
    /// Issue an issuer under a root.
    Issuer {
        name: String,
        /// Issue for the key in this request instead of generating one.
        #[arg(long, value_name = "PATH")]
        csr: Option<PathBuf>,
        /// The root to issue under, when there is more than one.
        #[arg(long, value_name = "NAME")]
        root: Option<String>,
        /// The root's key, when it is kept outside the directory.
        #[arg(long, value_name = "PATH")]
        root_key: Option<PathBuf>,
        #[arg(long, env = "OPKI_ALG")]
        alg: Option<opki::Algorithm>,
        #[arg(long)]
        validity: Option<String>,
    },
    /// Issue a signer under an issuer.
    Signer {
        name: String,
        /// Issue for the key in this request instead of generating one.
        #[arg(long, value_name = "PATH")]
        csr: Option<PathBuf>,
        /// The issuer to issue under, when there is more than one.
        #[arg(long, value_name = "NAME")]
        issuer: Option<String>,
        /// The issuer's key, when it is kept outside the directory.
        #[arg(long, value_name = "PATH")]
        issuer_key: Option<PathBuf>,
        #[arg(long, env = "OPKI_ALG")]
        alg: Option<opki::Algorithm>,
        #[arg(long)]
        validity: Option<String>,
    },
    /// Re-issue a certificate for the same key with a later expiry.
    Renew {
        /// A certificate's name or key id.
        target: String,
        /// How long from now the renewed certificate is valid. Default: the role's validity.
        #[arg(long)]
        validity: Option<String>,
        /// The issuing key, when it is kept outside the directory.
        #[arg(long, value_name = "PATH")]
        key: Option<PathBuf>,
    },
    /// Withdraw a certificate: the next `dns publish` deletes its record.
    Revoke {
        /// A certificate's name or key id.
        target: String,
        /// Do not ask before revoking certificates beneath it.
        #[arg(long)]
        yes: bool,
    },
    /// List the certificates that are published from this directory.
    List,
}

#[derive(Debug, Subcommand)]
enum Cert {
    /// Show what a certificate says.
    Show { file: PathBuf },
}

#[derive(Debug, Args)]
struct CsrArgs {
    /// The name to ask for.
    name: String,
    /// The key to request a certificate for. Generated here if the file does not exist.
    #[arg(long, value_name = "PATH")]
    key: Option<PathBuf>,
    #[arg(long, env = "OPKI_ALG")]
    alg: Option<opki::Algorithm>,
    /// Where to write the request. Default: <name>.csr.pem
    #[arg(short, long, value_name = "PATH")]
    output: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct SignArgs {
    /// The file to sign, or - for standard input.
    file: PathBuf,
    /// A signer in the PKI directory.
    #[arg(long, value_name = "NAME", conflicts_with = "key")]
    signer: Option<String>,
    /// A signing key file. This is all that is needed to sign.
    #[arg(long, value_name = "PATH", env = "OPKI_KEY")]
    key: Option<PathBuf>,
    /// Where to write the signature. Default: <file>.opki.json
    #[arg(short, long, value_name = "PATH")]
    output: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct ResolverArgs {
    /// Use exactly these DNS resolvers instead of the system's.
    #[arg(
        long = "resolver",
        value_name = "IP",
        env = "OPKI_RESOLVER",
        value_delimiter = ','
    )]
    resolvers: Vec<IpAddr>,
    /// Never fall back to public resolvers when the system's cannot do DNSSEC.
    #[arg(long, env = "OPKI_NO_DNS_FALLBACK")]
    no_dns_fallback: bool,
}

#[derive(Debug, Args)]
struct VerifyArgs {
    /// The file to verify, or - for standard input.
    file: PathBuf,
    /// A signature file. May be given more than once: any valid one is enough.
    /// Default: <file>.opki.json
    #[arg(long, value_name = "PATH")]
    sig: Vec<PathBuf>,
    /// The domain the file must be signed for.
    #[arg(long, value_name = "DOMAIN", env = "OPKI_PUBLISHER")]
    publisher: opki::Domain,
    /// Verify against the signature records the publisher has in DNS for the file with this
    /// name, instead of a signature file.
    #[arg(long, value_name = "NAME", conflicts_with_all = ["sig", "trust"])]
    name: Option<String>,
    /// Verify offline against this trust snapshot instead of DNS.
    #[arg(long, value_name = "PATH")]
    trust: Option<PathBuf>,
    /// With --trust: accept a snapshot up to this old, like 7d, instead of honouring its expiry.
    #[arg(long, value_name = "DURATION", requires = "trust")]
    max_trust_age: Option<String>,
    #[command(flatten)]
    resolver: ResolverArgs,
}

#[derive(Debug, Args)]
struct BackendArgs {
    /// The DNS provider. Default: the one in opki.pkl.
    #[arg(long, env = "OPKI_DNS_BACKEND")]
    backend: Option<String>,
    /// The provider's zone, when it should not be found by name.
    #[arg(long, env = "OPKI_DNS_ZONE_ID")]
    zone_id: Option<String>,
}

#[derive(Debug, Subcommand)]
enum Dns {
    /// Print the TXT records to publish, zone-file style. Needs no credentials.
    Records {
        #[arg(long)]
        ttl: Option<u32>,
    },
    /// Show what `dns publish` would change.
    Plan {
        #[command(flatten)]
        backend: BackendArgs,
        #[arg(long)]
        ttl: Option<u32>,
    },
    /// Make the provider's zone match the directory, deletions included.
    Publish {
        #[command(flatten)]
        backend: BackendArgs,
        #[arg(long)]
        ttl: Option<u32>,
        /// Apply without asking.
        #[arg(long)]
        yes: bool,
    },
    /// Look up a domain's roots, and optionally signers' chains, with DNSSEC.
    Resolve {
        domain: opki::Domain,
        /// Also fetch the chain for this signer. May be given more than once.
        #[arg(long = "key-id", value_name = "ID")]
        key_ids: Vec<opki::KeyId>,
        /// Save the snapshot, for offline verification.
        #[arg(short, long, value_name = "PATH")]
        output: Option<PathBuf>,
        /// Export the roots as PEM, for other X.509 software.
        #[arg(long, value_name = "PATH")]
        roots_pem: Option<PathBuf>,
        #[command(flatten)]
        resolver: ResolverArgs,
    },
    /// Look a saved snapshot up again and update it in place.
    Refresh {
        snapshot: PathBuf,
        #[command(flatten)]
        resolver: ResolverArgs,
    },
    /// Point a domain at the authority that publishes its certificates.
    Delegate {
        domain: opki::Domain,
        #[arg(long, value_name = "AUTHORITY")]
        to: opki::Domain,
        #[command(flatten)]
        backend: BackendArgs,
        #[arg(long, default_value_t = cli::config::DEFAULT_TTL)]
        ttl: u32,
        /// Apply without asking.
        #[arg(long)]
        yes: bool,
    },
}

fn main() {
    pelz::cli::init_tracing();

    let mut matches = Cli::command().styles(styles()).get_matches();
    let cli = match Cli::from_arg_matches_mut(&mut matches) {
        Ok(cli) => cli,
        Err(err) => err.exit(),
    };

    let Some(command) = cli.command else {
        Cli::command()
            .styles(styles())
            .print_help()
            .expect("failed to print help");
        return;
    };

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("failed to start the async runtime");
    let ctx = cli::commands::Context {
        dir: cli::pki::PkiDir::new(cli.dir),
        json: cli.json,
        term: cli::out::Out::new(cli.json),
    };
    if let Err(err) = runtime.block_on(cli::commands::run(&ctx, command)) {
        ctx.term.failed(&err);
        std::process::exit(1);
    }
}
