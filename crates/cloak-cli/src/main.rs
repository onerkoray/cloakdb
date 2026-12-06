use clap::{Parser, Subcommand, ValueEnum};
use cloak_core::timestamp;
use cloak_core::{InputFormat, Options, RiskAnalyzer, RiskReport, Severity, Summary};
use cloak_crypto::RootKey;
use cloak_crypto::audit::{self, Attestation, AuditSigner, Trust};
use cloak_policy::{Catalog, MAX_POLICY_BYTES, Policy, Report};
use serde_json::{Value, json};
use std::fs::{File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::SystemTime;

mod effective;

const IO_BUFFER: usize = 256 * 1024;
const MAX_SMALL_FILE: usize = 64 * 1024;

#[derive(Parser)]
#[command(
    version,
    about = "Deterministic, policy-driven anonymisation of PostgreSQL dumps",
    long_about = "CloakDB rewrites PostgreSQL COPY data under a versioned policy. \
                  Equal values in a shared domain stay equal (joins survive), \
                  formats and check digits stay valid, and nothing is written to disk."
)]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    /// COPY blocks only; any other statement is rejected.
    Copy,
    /// Plain `pg_dump` output; SQL outside COPY blocks passes through unchanged.
    PgDump,
}

#[derive(Clone, Copy, ValueEnum)]
enum Level {
    /// Stop on high findings: kept linkage keys, >= 5% of rows below k.
    High,
    /// Also stop on medium findings: any row below k.
    Medium,
}

impl Level {
    const fn severity(self) -> Severity {
        match self {
            Level::High => Severity::High,
            Level::Medium => Severity::Medium,
        }
    }
}

#[derive(clap::Args)]
struct StreamArgs {
    #[arg(long)]
    policy: PathBuf,
    /// Run plan checks first and refuse before reading any input.
    #[arg(long)]
    catalog: Option<PathBuf>,
    #[arg(long, value_enum, default_value_t = Format::Copy)]
    format: Format,
    /// Read a 64-hex-character run key from this environment variable instead
    /// of generating an ephemeral one. Outputs then repeat across runs.
    #[arg(long, value_name = "VAR")]
    key_env: Option<String>,
    /// Write a JSON attestation after a successful run.
    #[arg(long, value_name = "FILE")]
    audit_out: Option<PathBuf>,
    /// Ed25519 signing key (from `cloak keygen`) for the attestation.
    #[arg(long, value_name = "FILE", requires = "audit_out")]
    signing_key: Option<PathBuf>,
    /// Write the re-identification risk report (JSON) after the run.
    #[arg(long, value_name = "FILE")]
    risk_out: Option<PathBuf>,
    /// Withhold COMMIT, so the load rolls back, when risk reaches this level.
    #[arg(long, value_enum)]
    risk_gate: Option<Level>,
    /// Load WebAssembly plugins (`*.wasm`) from this directory.
    #[arg(long, value_name = "DIR")]
    plugin_dir: Option<PathBuf>,
}

#[derive(Subcommand)]
enum UserAction {
    /// Add a user. The password is read from CLOAK_PASSWORD, or from the first
    /// line of standard input.
    Add {
        #[arg(long, default_value = "cloak-data")]
        data_dir: PathBuf,
        #[arg(long)]
        name: String,
        /// admin, developer, approver or viewer.
        #[arg(long)]
        role: String,
    },
    /// Set a user's password and re-enable the account (same password source).
    Passwd {
        #[arg(long, default_value = "cloak-data")]
        data_dir: PathBuf,
        #[arg(long)]
        name: String,
    },
}

/// CLOAK_PASSWORD, or one line of standard input.
fn read_password() -> Result<String, String> {
    if let Ok(p) = std::env::var("CLOAK_PASSWORD")
        && !p.is_empty()
    {
        return Ok(p);
    }
    let mut line = String::new();
    io::stdin()
        .read_line(&mut line)
        .map_err(|e| format!("cannot read the password: {e}"))?;
    let line = line.trim_end_matches(['\r', '\n']).to_owned();
    if line.is_empty() {
        return Err("no password: set CLOAK_PASSWORD or pipe it on standard input".into());
    }
    Ok(line)
}

#[derive(Subcommand)]
enum PluginAction {
    /// Check a plugin (`.wasm`, or `.wat` text) and install it into a data
    /// directory; prints the rule that uses it.
    Add {
        #[arg(long, default_value = "cloak-data")]
        data_dir: PathBuf,
        /// Plugin name; defaults to the file stem.
        #[arg(long)]
        name: Option<String>,
        file: PathBuf,
    },
    /// List the plugins installed in a data directory.
    List {
        #[arg(long, default_value = "cloak-data")]
        data_dir: PathBuf,
    },
}

#[derive(Subcommand)]
enum Command {
    /// Export resolved policy behavior as a Config Replay JSON snapshot.
    EffectivePolicy {
        #[arg(long)]
        policy: PathBuf,
    },
    /// Validate a policy without reading any data.
    Check {
        #[arg(long)]
        policy: PathBuf,
    },
    /// Check policy coverage and rule compatibility against a catalog export.
    Plan {
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        catalog: PathBuf,
    },
    /// Draft a policy from a catalog export (column names and types only, no rows).
    Discover {
        #[arg(long)]
        catalog: PathBuf,
    },
    /// Transform a stream from stdin to stdout.
    Stream(StreamArgs),
    /// Analyse re-identification risk of a stream without writing SQL.
    /// Prints a JSON report; exits 1 if a finding reaches --fail-on.
    Risk {
        #[arg(long)]
        policy: PathBuf,
        #[arg(long, value_enum, default_value_t = Format::Copy)]
        format: Format,
        #[arg(long, value_enum)]
        fail_on: Option<Level>,
    },
    /// Run the web application: connections, jobs, runs and the policy editor.
    Serve {
        /// Where the metadata database and master key live.
        #[arg(long, default_value = "cloak-data")]
        data_dir: PathBuf,
        /// Address to listen on. Anything but loopback needs CLOAK_SERVER_TOKEN.
        #[arg(long, default_value = "127.0.0.1:7171")]
        listen: std::net::SocketAddr,
        /// Extra Host header names to accept, e.g. a reverse proxy's name.
        #[arg(long = "allowed-host", value_name = "NAME")]
        allowed_hosts: Vec<String>,
        /// UTC offset at which job schedules are read. Türkiye has used +03:00
        /// all year since 2016.
        #[arg(long, default_value = "+03:00", allow_hyphen_values = true)]
        utc_offset: String,
        /// Mark the session cookie Secure; use when the app is served over HTTPS.
        #[arg(long)]
        secure_cookies: bool,
    },
    /// Manage WebAssembly transformer plugins in a data directory.
    Plugin {
        #[command(subcommand)]
        action: PluginAction,
    },
    /// Manage web app users in a data directory (run while the server is stopped
    /// or alongside it; SQLite serialises the writes).
    User {
        #[command(subcommand)]
        action: UserAction,
    },
    /// Generate an Ed25519 key pair for signing attestations: PREFIX.key, PREFIX.pub.
    Keygen {
        #[arg(long, value_name = "PREFIX")]
        out: PathBuf,
    },
    /// Verify an attestation's signature, optionally against a trusted public key.
    Verify {
        #[arg(long)]
        report: PathBuf,
        #[arg(long, value_name = "FILE")]
        pubkey: Option<PathBuf>,
    },
}

fn read_file(path: &Path, limit: usize, label: &str) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| file.take(limit as u64 + 1).read_to_end(&mut bytes))
        .map_err(|error| format!("cannot read {label} ({:?})", error.kind()))?;
    if bytes.len() > limit {
        return Err(format!("{label} exceeds the size limit"));
    }
    Ok(bytes)
}

fn read_text(path: &Path, label: &str) -> Result<String, String> {
    String::from_utf8(read_file(path, MAX_SMALL_FILE, label)?)
        .map_err(|_| format!("{label} is not UTF-8"))
}

fn load_policy(path: &Path) -> Result<(Policy, Vec<u8>), String> {
    let bytes = read_file(path, MAX_POLICY_BYTES, "policy")?;
    let policy = Policy::parse(&bytes).map_err(|error| error.to_string())?;
    Ok((policy, bytes))
}

fn load_catalog(path: &Path) -> Result<(Catalog, Vec<u8>), String> {
    let bytes = read_file(path, Catalog::MAX_BYTES, "catalog")?;
    let catalog = Catalog::parse(&bytes).map_err(|error| error.to_string())?;
    Ok((catalog, bytes))
}

fn plan(policy: &Policy, path: &Path) -> Result<(Report, Vec<u8>), String> {
    let (catalog, bytes) = load_catalog(path)?;
    Ok((catalog.plan(policy), bytes))
}

struct RunInfo<'a> {
    started: SystemTime,
    format: Format,
    root: &'a RootKey,
    policy_bytes: &'a [u8],
    catalog_bytes: Option<&'a [u8]>,
}

fn payload(info: &RunInfo, summary: &Summary, risk: Option<&RiskReport>) -> Value {
    let columns: Vec<Value> = summary
        .columns
        .iter()
        .map(|c| {
            json!({
                "table": c.table, "column": c.column, "rule": c.rule,
                "transformed": c.transformed, "nulls": c.nulls, "invalid": c.invalid,
            })
        })
        .collect();
    json!({
        "tool": { "name": "cloakdb", "version": env!("CARGO_PKG_VERSION") },
        "status": "committed",
        "run": {
            "started_at": timestamp(info.started),
            "finished_at": timestamp(SystemTime::now()),
            "input_format": match info.format { Format::Copy => "copy", Format::PgDump => "pg_dump" },
            "key_mode": info.root.mode().as_str(),
            "key_fingerprint": info.root.fingerprint(),
        },
        "policy": { "sha256": audit::sha256_hex(info.policy_bytes) },
        "catalog": info.catalog_bytes.map(|b| json!({ "sha256": audit::sha256_hex(b) })),
        "input": { "bytes": summary.input_bytes },
        "output": { "bytes": summary.output_bytes, "blake3": summary.output_blake3 },
        "totals": {
            "tables": summary.tables,
            "rows": summary.rows,
            "passthrough_lines": summary.passthrough_lines,
        },
        "columns": columns,
        "risk": risk.map(|r| serde_json::to_value(r).expect("risk report serialises")),
    })
}

fn print_findings(report: &RiskReport) {
    if report.findings.is_empty() {
        eprintln!("cloak: risk: no findings (k = {})", report.k);
    }
    for finding in &report.findings {
        eprintln!("cloak: risk [{}] {}", finding.severity, finding.message);
    }
}

fn input_format(format: Format) -> InputFormat {
    match format {
        Format::Copy => InputFormat::Copy,
        Format::PgDump => InputFormat::PgDump,
    }
}

fn create_new(path: &Path, secret: bool) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if secret {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = secret;
    options.open(path)
}

fn with_suffix(prefix: &Path, suffix: &str) -> PathBuf {
    let mut name = prefix.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

fn stream(args: StreamArgs) -> Result<(), String> {
    let StreamArgs {
        policy: policy_path,
        catalog,
        format,
        key_env,
        audit_out,
        signing_key,
        risk_out,
        risk_gate,
        plugin_dir,
    } = args;
    if let Some(dir) = &plugin_dir {
        cloak_core::plugin::load_dir(dir)?;
    }
    let started = SystemTime::now();
    let (policy, policy_bytes) = load_policy(&policy_path)?;
    let catalog_bytes = match &catalog {
        Some(path) => {
            let (report, bytes) = plan(&policy, path)?;
            if !report.is_ready() {
                return Err("plan contains blocking issues; run cloak plan for details".into());
            }
            Some(bytes)
        }
        None => None,
    };
    let signer = signing_key
        .map(|path| {
            AuditSigner::from_hex(&read_text(&path, "signing key")?).map_err(|e| e.to_string())
        })
        .transpose()?;
    // Create the report file before touching data, so a bad path fails fast
    // and an existing report is never overwritten.
    let report_file = audit_out
        .as_ref()
        .map(|path| {
            create_new(path, false)
                .map_err(|e| format!("cannot create audit report ({:?})", e.kind()))
        })
        .transpose()?;
    let root = match key_env {
        Some(var) => {
            let value = std::env::var(&var)
                .map_err(|_| format!("environment variable {var} is not set"))?;
            RootKey::from_hex(&value).map_err(|e| e.to_string())?
        }
        None => RootKey::ephemeral().map_err(|e| e.to_string())?,
    };
    let risk_file = risk_out
        .as_ref()
        .map(|path| {
            create_new(path, false)
                .map_err(|e| format!("cannot create risk report ({:?})", e.kind()))
        })
        .transpose()?;
    let analyse = risk_file.is_some() || risk_gate.is_some() || policy.risk().is_some();
    let mut analyzer = analyse.then(|| RiskAnalyzer::new(&root, &policy));
    let stdin = BufReader::with_capacity(IO_BUFFER, io::stdin().lock());
    let stdout = BufWriter::with_capacity(IO_BUFFER, io::stdout().lock());
    let options = Options {
        format: input_format(format),
        risk: analyzer.as_mut(),
        risk_gate: risk_gate.map(Level::severity),
    };
    let result = cloak_core::transform_with(stdin, stdout, &policy, &root, options);
    let risk = analyzer.as_ref().map(RiskAnalyzer::report);
    if let Some(report) = &risk {
        print_findings(report);
    }
    // The risk report is written even when the gate rejected the run: it
    // explains why. It never contains values.
    if let (Some(mut file), Some(report)) = (risk_file, &risk) {
        let text = serde_json::to_string_pretty(report).map_err(|e| e.to_string())?;
        file.write_all(text.as_bytes())
            .and_then(|()| file.write_all(b"\n"))
            .map_err(|e| format!("cannot write risk report ({:?})", e.kind()))?;
    }
    let summary = match result {
        Ok(summary) => summary,
        Err(error) => {
            // No attestation for a run that did not commit.
            if let (Some(file), Some(path)) = (report_file, &audit_out) {
                drop(file);
                let _ = std::fs::remove_file(path);
            }
            return Err(error.to_string());
        }
    };

    if let Some(mut file) = report_file {
        let info = RunInfo {
            started,
            format,
            root: &root,
            policy_bytes: &policy_bytes,
            catalog_bytes: catalog_bytes.as_deref(),
        };
        let attestation = audit::attest(payload(&info, &summary, risk.as_ref()), signer.as_ref());
        let text = serde_json::to_string_pretty(&attestation).map_err(|e| e.to_string())?;
        file.write_all(text.as_bytes())
            .and_then(|()| file.write_all(b"\n"))
            .map_err(|e| format!("cannot write audit report ({:?})", e.kind()))?;
    }
    eprintln!(
        "cloak: committed {} tables, {} rows ({} bytes out){}",
        summary.tables,
        summary.rows,
        summary.output_bytes,
        if signer.is_some() {
            ", attestation signed"
        } else {
            ""
        }
    );
    Ok(())
}

fn run(args: Args) -> Result<(), String> {
    match args.command {
        Command::EffectivePolicy { policy } => {
            let bytes = read_file(&policy, MAX_POLICY_BYTES, "policy")?;
            let snapshot = effective::snapshot(&bytes)?;
            let mut output = io::stdout().lock();
            serde_json::to_writer_pretty(&mut output, &snapshot)
                .map_err(|_| "cannot write effective policy")?;
            writeln!(output).map_err(|_| "cannot write effective policy")?;
        }
        Command::Check { policy } => {
            let (policy, _) = load_policy(&policy)?;
            eprintln!("Policy valid ({} tables)", policy.tables().len());
        }
        Command::Plan { policy, catalog } => {
            let (report, _) = plan(&load_policy(&policy)?.0, &catalog)?;
            let yaml = report
                .to_yaml()
                .map_err(|_| "cannot serialize plan".to_owned())?;
            io::stdout()
                .lock()
                .write_all(yaml.as_bytes())
                .map_err(|_| "cannot write plan".to_owned())?;
            if !report.is_ready() {
                return Err("plan contains blocking issues".into());
            }
        }
        Command::Discover { catalog } => {
            let (catalog, _) = load_catalog(&catalog)?;
            io::stdout()
                .lock()
                .write_all(catalog.discover().as_bytes())
                .map_err(|_| "cannot write policy".to_owned())?;
        }
        Command::Stream(args) => stream(args)?,
        Command::Risk {
            policy,
            format,
            fail_on,
        } => {
            let (policy, _) = load_policy(&policy)?;
            let root = RootKey::ephemeral().map_err(|e| e.to_string())?;
            let mut analyzer = RiskAnalyzer::new(&root, &policy);
            let stdin = BufReader::with_capacity(IO_BUFFER, io::stdin().lock());
            let options = Options {
                format: input_format(format),
                risk: Some(&mut analyzer),
                risk_gate: None,
            };
            cloak_core::transform_with(stdin, io::sink(), &policy, &root, options)
                .map_err(|error| error.to_string())?;
            let report = analyzer.report();
            print_findings(&report);
            let text = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
            println!("{text}");
            if fail_on.is_some_and(|level| report.reaches(level.severity())) {
                return Err("risk findings reach the --fail-on level".into());
            }
        }
        Command::Serve {
            data_dir,
            listen,
            allowed_hosts,
            utc_offset,
            secure_cookies,
        } => {
            let utc_offset = cloak_server::parse_offset(&utc_offset)?;
            let token = std::env::var("CLOAK_SERVER_TOKEN")
                .ok()
                .filter(|t| !t.is_empty());
            if token.as_ref().is_some_and(|t| t.len() < 24) {
                return Err("CLOAK_SERVER_TOKEN must be at least 24 characters".into());
            }
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?;
            runtime.block_on(cloak_server::serve(cloak_server::ServeConfig {
                data_dir,
                listen,
                token,
                allowed_hosts,
                utc_offset,
                secure_cookies,
            }))?;
        }
        Command::Plugin { action } => match action {
            PluginAction::Add {
                data_dir,
                name,
                file,
            } => {
                let source =
                    std::fs::read(&file).map_err(|e| format!("{}: {e}", file.display()))?;
                let bytes = if file.extension().and_then(|e| e.to_str()) == Some("wat") {
                    wat::parse_bytes(&source)
                        .map_err(|e| format!("{}: {e}", file.display()))?
                        .into_owned()
                } else {
                    source
                };
                let name = match name {
                    Some(n) => n,
                    None => file
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .ok_or("cannot derive a plugin name from the file name; pass --name")?
                        .to_owned(),
                };
                let sha = cloak_core::plugin::register(&name, &bytes)?;
                let dir = data_dir.join("plugins");
                std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
                let target = dir.join(format!("{name}.wasm"));
                std::fs::write(&target, &bytes)
                    .map_err(|e| format!("{}: {e}", target.display()))?;
                eprintln!(
                    "cloak: plugin {name} installed at {}; restart the server to load it",
                    target.display()
                );
                println!("{{ action: plugin, name: {name}, sha256: '{sha}', domain: <domain> }}");
            }
            PluginAction::List { data_dir } => {
                for (name, sha) in cloak_core::plugin::load_dir(&data_dir.join("plugins"))? {
                    println!("{name}\t{sha}");
                }
            }
        },
        Command::User { action } => match action {
            UserAction::Add {
                data_dir,
                name,
                role,
            } => {
                cloak_server::add_user(&data_dir, &name, &role, &read_password()?)?;
                eprintln!("cloak: user {name} added");
            }
            UserAction::Passwd { data_dir, name } => {
                cloak_server::set_password(&data_dir, &name, &read_password()?)?;
                eprintln!("cloak: password for {name} set; their sessions were ended");
            }
        },
        Command::Keygen { out } => {
            let signer = AuditSigner::generate().map_err(|e| e.to_string())?;
            let (secret, public) = (with_suffix(&out, ".key"), with_suffix(&out, ".pub"));
            let write = |path: &Path, text: &str, secret: bool| {
                create_new(path, secret)
                    .and_then(|mut f| {
                        f.write_all(text.as_bytes())
                            .and_then(|()| f.write_all(b"\n"))
                    })
                    .map_err(|e| format!("cannot create {} ({:?})", path.display(), e.kind()))
            };
            write(&secret, &signer.secret_hex(), true)?;
            write(&public, &signer.public_hex(), false)?;
            eprintln!(
                "cloak: wrote {} (keep private) and {}",
                secret.display(),
                public.display()
            );
        }
        Command::Verify { report, pubkey } => {
            let bytes = read_file(&report, 16 * 1024 * 1024, "report")?;
            let attestation: Attestation = serde_json::from_slice(&bytes)
                .map_err(|_| "report is not a CloakDB attestation")?;
            let trusted = pubkey.map(|p| read_text(&p, "public key")).transpose()?;
            match audit::verify(&attestation, trusted.as_deref()).map_err(|e| e.to_string())? {
                Trust::Trusted => {
                    eprintln!("cloak: signature valid; signer matches the trusted key")
                }
                Trust::SelfSigned => eprintln!(
                    "cloak: signature valid against the embedded key; pass --pubkey to check the signer"
                ),
            }
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    match run(Args::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("cloak: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    #[test]
    fn timestamps_are_rfc3339() {
        assert_eq!(timestamp(UNIX_EPOCH), "1970-01-01T00:00:00Z");
        let leap = UNIX_EPOCH + Duration::from_secs(951_782_400 + 3_723);
        assert_eq!(timestamp(leap), "2000-02-29T01:02:03Z");
    }
}
