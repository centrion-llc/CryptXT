use cryptxt::{archive, config, crypto, diagnostics, generator, manifest, sarif, scanner, vault};

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use age::secrecy::ExposeSecret;
use age::x25519::Identity;
use anyhow::{bail, Context, Result};
use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use digest::Digest;
use sha2::{Sha256, Sha512};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(name = "cryptxt", version, about = "Stream files and messages through age encryption", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Encrypt a file, directory, or standard input.
    Encrypt {
        /// Input file or directory. Reads standard input when omitted or set to '-'.
        input: Option<PathBuf>,
        /// Output path. Writes standard output when set to '-'.
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// age recipient key. Repeat to allow multiple recipients.
        #[arg(short = 'r', long = "recipient", action = clap::ArgAction::Append)]
        recipients: Vec<String>,
        /// Use a configured public recipient group from `cryptxt vault config`.
        #[arg(long, conflicts_with = "recipients")]
        profile: Option<String>,
        /// Write age ASCII armor, useful for encrypted text messages.
        #[arg(long)]
        armor: bool,
        /// Replace an existing output file.
        #[arg(short, long)]
        force: bool,
        /// Include paths matching this relative glob; repeat to add patterns.
        #[arg(long = "include", action = clap::ArgAction::Append)]
        include_patterns: Vec<String>,
        /// Exclude paths matching this relative glob; repeat to add patterns.
        #[arg(long = "exclude", action = clap::ArgAction::Append)]
        exclude_patterns: Vec<String>,
        /// Maximum total uncompressed directory size in bytes.
        #[arg(long)]
        max_archive_bytes: Option<u64>,
        /// Maximum number of files to include from a directory.
        #[arg(long)]
        max_archive_files: Option<usize>,
    },
    /// Decrypt an age file or a legacy CryptXT v1 file/message.
    Decrypt {
        /// Input file. Reads standard input when omitted or set to '-'.
        input: Option<PathBuf>,
        /// Output path. Writes standard output when set to '-'.
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// age identity file. Repeat to try multiple identities.
        #[arg(short = 'i', long = "identity", action = clap::ArgAction::Append)]
        identities: Vec<PathBuf>,
        /// Decrypt a tar archive into a new directory. Symlinks and unsafe paths are rejected.
        #[arg(long)]
        unpack: bool,
        /// Replace an existing output file. Directory extraction always requires a new directory.
        #[arg(short, long)]
        force: bool,
        /// Maximum total extracted bytes for directory archives.
        #[arg(long)]
        max_extracted_bytes: Option<u64>,
    },
    /// Generate a new age X25519 identity file and print its public recipient key.
    Keygen {
        /// Private identity output file; will never overwrite an existing file.
        #[arg(short, long, default_value = "cryptxt-identity.txt")]
        output: PathBuf,
    },
    /// Derive the public recipient key from an age identity file.
    Keyinfo {
        /// Path to a classic age X25519 identity file.
        identity: PathBuf,
    },
    /// Print a cryptographic digest for a file or standard input.
    Hash {
        /// Input file. Reads standard input when omitted or set to '-'.
        input: Option<PathBuf>,
        /// Digest algorithm.
        #[arg(short, long, value_enum, default_value_t = HashAlgorithm::Sha256)]
        algorithm: HashAlgorithm,
        /// Compare with this expected hex digest and return an error on mismatch.
        #[arg(long)]
        check: Option<String>,
    },
    /// Verify a file against an expected digest.
    Verify {
        /// Input file.
        input: PathBuf,
        /// Expected hex digest.
        checksum: String,
        /// Digest algorithm.
        #[arg(short, long, value_enum, default_value_t = HashAlgorithm::Sha256)]
        algorithm: HashAlgorithm,
    },
    /// Authenticate encrypted data without writing decrypted bytes to disk or standard output.
    VerifyEncrypted {
        input: PathBuf,
        #[arg(short = 'i', long = "identity", action = clap::ArgAction::Append)]
        identities: Vec<PathBuf>,
    },
    /// Inspect an age or legacy CryptXT encrypted file without decrypting it.
    Inspect {
        /// Encrypted file to inspect.
        input: PathBuf,
    },
    /// Generate a password using the operating system's cryptographic random source.
    Password {
        /// Number of characters to generate (16 through 4096).
        #[arg(short, long, default_value_t = 32)]
        length: usize,
        /// Use letters and digits only.
        #[arg(long)]
        no_symbols: bool,
        /// Remove visually similar characters such as 0, O, 1, l, and I.
        #[arg(long)]
        no_ambiguous: bool,
    },
    /// Generate a memorable multiword passphrase with a published entropy estimate.
    Passphrase {
        #[arg(short, long, default_value_t = 12)]
        words: usize,
        #[arg(long, default_value = "-")]
        separator: String,
        #[arg(long)]
        capitalize_random_words: bool,
        #[arg(long)]
        append_two_digits: bool,
        #[arg(long)]
        unique_words: bool,
    },
    /// Manage an encrypted password, credential and secret vault.
    Vault {
        #[command(subcommand)]
        command: vault::VaultCommand,
    },
    /// Scan local source files for common exposed credential formats.
    Scan {
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        #[arg(long, conflicts_with_all = ["sarif", "human"])]
        json: bool,
        /// Force human-readable output even when the config defaults to JSON.
        #[arg(long, conflicts_with_all = ["json", "sarif"])]
        human: bool,
        /// Emit GitHub Code Scanning compatible SARIF 2.1.0 JSON.
        #[arg(long)]
        sarif: bool,
        #[arg(long)]
        include_hidden: bool,
        #[arg(long, default_value_t = 5 * 1024 * 1024)]
        max_file_size_bytes: u64,
        #[arg(long)]
        fail_on_critical: bool,
        /// Return a non-zero status for findings at or above this severity.
        #[arg(long, value_enum, conflicts_with = "fail_on_critical")]
        fail_on: Option<scanner::SecretSeverity>,
        /// Return a non-zero status when scanning reports access errors or incomplete results.
        #[arg(long)]
        fail_on_issues: bool,
        #[arg(long)]
        scan_binary_files: bool,
        #[arg(long)]
        max_files: Option<usize>,
        #[arg(long)]
        max_findings: Option<usize>,
        #[arg(long = "exclude-name", action = clap::ArgAction::Append)]
        exclude_names: Vec<String>,
    },
    /// Inspect local CryptXT configuration, vault headers, identities and permissions.
    Doctor {
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long = "identity", action = clap::ArgAction::Append)]
        identities: Vec<PathBuf>,
        #[arg(long)]
        json: bool,
        /// Return a non-zero status when a permission warning is found.
        #[arg(long)]
        strict: bool,
    },
    /// Create or verify a versioned local file integrity manifest.
    Manifest {
        #[command(subcommand)]
        command: ManifestCommand,
    },
    /// Generate shell completion definitions for the CryptXT command line.
    Completions {
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
}

#[derive(Subcommand)]
enum ManifestCommand {
    /// Hash regular files in a directory and write a new manifest.
    Create {
        root: PathBuf,
        #[arg(short, long, default_value = "cryptxt-manifest.json")]
        output: PathBuf,
        #[arg(long, value_enum)]
        algorithm: Option<ManifestAlgorithmArg>,
        #[arg(long)]
        include_hidden: bool,
    },
    /// Compare a directory with a previously created manifest.
    Verify {
        root: PathBuf,
        #[arg(short, long, default_value = "cryptxt-manifest.json")]
        manifest: PathBuf,
        #[arg(long)]
        include_hidden: bool,
        #[arg(long)]
        ignore_untracked: bool,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ManifestAlgorithmArg {
    Sha256,
    Blake3,
}

impl From<ManifestAlgorithmArg> for manifest::ManifestAlgorithm {
    fn from(value: ManifestAlgorithmArg) -> Self {
        match value {
            ManifestAlgorithmArg::Sha256 => Self::Sha256,
            ManifestAlgorithmArg::Blake3 => Self::Blake3,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum HashAlgorithm {
    Sha256,
    Sha512,
    Blake3,
}

struct EncryptCommandOptions {
    input: Option<PathBuf>,
    output: Option<PathBuf>,
    recipients: Vec<String>,
    profile: Option<String>,
    armor: bool,
    force: bool,
    include_patterns: Vec<String>,
    exclude_patterns: Vec<String>,
    max_archive_bytes: Option<u64>,
    max_archive_files: Option<usize>,
}

struct ScanCommandOptions {
    json: bool,
    human: bool,
    sarif: bool,
    include_hidden: bool,
    max_file_size_bytes: u64,
    fail_on_critical: bool,
    fail_on: Option<scanner::SecretSeverity>,
    fail_on_issues: bool,
    scan_binary_files: bool,
    max_files: Option<usize>,
    max_findings: Option<usize>,
    exclude_names: Vec<String>,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("cryptxt: {error:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    match Cli::parse().command {
        Command::Encrypt {
            input,
            output,
            recipients,
            profile,
            armor,
            force,
            include_patterns,
            exclude_patterns,
            max_archive_bytes,
            max_archive_files,
        } => encrypt_command(EncryptCommandOptions {
            input,
            output,
            recipients,
            profile,
            armor,
            force,
            include_patterns,
            exclude_patterns,
            max_archive_bytes,
            max_archive_files,
        }),
        Command::Decrypt {
            input,
            output,
            identities,
            unpack,
            force,
            max_extracted_bytes,
        } => decrypt_command(
            input,
            output,
            identities,
            unpack,
            force,
            max_extracted_bytes,
        ),
        Command::Keygen { output } => keygen_command(&output),
        Command::Keyinfo { identity } => keyinfo_command(&identity),
        Command::Hash {
            input,
            algorithm,
            check,
        } => hash_command(input.as_deref(), algorithm, check.as_deref()),
        Command::Verify {
            input,
            checksum,
            algorithm,
        } => hash_command(Some(&input), algorithm, Some(&checksum)),
        Command::VerifyEncrypted { input, identities } => {
            verify_encrypted_command(&input, &identities)
        }
        Command::Inspect { input } => inspect_command(&input),
        Command::Password {
            length,
            no_symbols,
            no_ambiguous,
        } => password_command(length, no_symbols, no_ambiguous),
        Command::Passphrase {
            words,
            separator,
            capitalize_random_words,
            append_two_digits,
            unique_words,
        } => passphrase_command(
            words,
            separator,
            capitalize_random_words,
            append_two_digits,
            unique_words,
        ),
        Command::Vault { command } => vault::run_cli(command),
        Command::Scan {
            paths,
            json,
            human,
            sarif,
            include_hidden,
            max_file_size_bytes,
            fail_on_critical,
            fail_on,
            fail_on_issues,
            scan_binary_files,
            max_files,
            max_findings,
            exclude_names,
        } => scan_command(
            paths,
            ScanCommandOptions {
                json,
                human,
                sarif,
                include_hidden,
                max_file_size_bytes,
                fail_on_critical,
                fail_on,
                fail_on_issues,
                scan_binary_files,
                max_files,
                max_findings,
                exclude_names,
            },
        ),
        Command::Doctor {
            vault,
            identities,
            json,
            strict,
        } => doctor_command(vault.as_deref(), &identities, json, strict),
        Command::Manifest { command } => manifest_command(command),
        Command::Completions { shell } => {
            clap_complete::generate(shell, &mut Cli::command(), "cryptxt", &mut io::stdout());
            Ok(())
        }
    }
}

fn doctor_command(
    vault_path: Option<&Path>,
    identities: &[PathBuf],
    as_json: bool,
    strict: bool,
) -> Result<()> {
    let config_path = diagnostics::default_config_path()?;
    let report = diagnostics::diagnose(&config_path, vault_path, identities);
    if as_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "CryptXT {} on {} ({})",
            report.version, report.operating_system, report.architecture
        );
        for check in &report.checks {
            println!(
                "[{}] {}: {}",
                check.status.label(),
                check.name,
                check.detail
            );
        }
        println!("{}", report.summary());
    }
    if !report.passes(strict) {
        bail!("CryptXT diagnostics found issues");
    }
    Ok(())
}

fn scan_command(paths: Vec<PathBuf>, command: ScanCommandOptions) -> Result<()> {
    let ScanCommandOptions {
        json,
        human,
        sarif: sarif_output,
        include_hidden,
        max_file_size_bytes,
        fail_on_critical,
        fail_on,
        fail_on_issues,
        scan_binary_files,
        max_files,
        max_findings,
        exclude_names,
    } = command;
    let user_config = config::ConfigStore::default_path()
        .ok()
        .map(config::ConfigStore::new)
        .map(|store| store.load())
        .transpose()?
        .unwrap_or_default();
    let configured_output_mode = user_config.output_mode;
    let mut scan_config = user_config.scanner;
    if max_file_size_bytes != 5 * 1024 * 1024 {
        scan_config.max_file_bytes = max_file_size_bytes;
    }
    if let Some(max_files) = max_files {
        scan_config.max_files = max_files;
    }
    if let Some(max_findings) = max_findings {
        scan_config.max_findings = max_findings;
    }
    scan_config.include_hidden |= include_hidden;
    scan_config.scan_binary_files |= scan_binary_files;
    scan_config.excluded_names.extend(exclude_names);
    let options = scanner::ScanOptions {
        include_hidden: scan_config.include_hidden,
        scan_binary_files: scan_config.scan_binary_files,
        max_file_bytes: scan_config.max_file_bytes,
        max_files: scan_config.max_files,
        max_findings: scan_config.max_findings,
        excluded_names: scan_config.excluded_names,
        custom_rules: scan_config.custom_rules,
    };
    let report = scanner::scan_paths(&paths, &options)?;
    if sarif_output {
        println!("{}", sarif::to_sarif(&report)?);
    } else if json || (!human && configured_output_mode == config::OutputMode::Json) {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "Scanned {} files ({} bytes); {} finding(s), {} issue(s)",
            report.files_examined,
            report.bytes_examined,
            report.findings.len(),
            report.issues.len()
        );
        for finding in &report.findings {
            println!(
                "[{}] {}:{}:{} {} ({:}% confidence) {}",
                finding.severity.label(),
                finding.path.display(),
                finding.line,
                finding.column,
                finding.rule_id,
                finding.confidence,
                finding.redacted_excerpt
            );
        }
        for issue in &report.issues {
            eprintln!("scan: {}: {}", issue.path.display(), issue.message);
        }
        if report.truncated {
            eprintln!("scan: result limit reached; some files or findings may not be included");
        }
    }
    let minimum_severity =
        fail_on.or_else(|| fail_on_critical.then_some(scanner::SecretSeverity::Critical));
    if let Some(minimum_severity) = minimum_severity {
        if report
            .findings
            .iter()
            .any(|finding| finding.severity >= minimum_severity)
        {
            bail!(
                "credential findings at or above {} severity were detected",
                minimum_severity.label()
            );
        }
    }
    if fail_on_issues && (!report.issues.is_empty() || report.truncated) {
        bail!("scan was incomplete or reported file access issues");
    }
    Ok(())
}

fn manifest_command(command: ManifestCommand) -> Result<()> {
    match command {
        ManifestCommand::Create {
            root,
            output,
            algorithm,
            include_hidden,
        } => {
            let configured = config::ConfigStore::default_path()
                .ok()
                .map(config::ConfigStore::new)
                .map(|store| store.load())
                .transpose()?
                .unwrap_or_default();
            let algorithm = algorithm
                .map(Into::into)
                .unwrap_or(configured.manifest_algorithm);
            let result = manifest::create_manifest(
                &root,
                &output,
                &manifest::ManifestOptions {
                    algorithm,
                    include_hidden,
                    ..manifest::ManifestOptions::default()
                },
            )?;
            println!(
                "Created {} manifest with {} files ({} bytes): {}",
                result.algorithm.label(),
                result.file_count,
                result.total_bytes,
                output.display()
            );
            Ok(())
        }
        ManifestCommand::Verify {
            root,
            manifest: manifest_path,
            include_hidden,
            ignore_untracked,
            json,
        } => {
            let report = manifest::verify_manifest(
                &root,
                &manifest_path,
                !ignore_untracked,
                &manifest::ManifestOptions {
                    include_hidden,
                    ..manifest::ManifestOptions::default()
                },
            )?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Verified {} files: {} unchanged, {} modified, {} missing, {} untracked",
                    report.checked,
                    report.unchanged,
                    report.modified.len(),
                    report.missing.len(),
                    report.untracked.len()
                );
                for change in &report.modified {
                    println!("modified: {}", change.path);
                }
                for change in &report.missing {
                    println!("missing: {}", change.path);
                }
                for path in &report.untracked {
                    println!("untracked: {path}");
                }
                for issue in &report.issues {
                    eprintln!("manifest: {issue}");
                }
            }
            if !report.passed() {
                bail!("manifest verification found changes or integrity issues");
            }
            Ok(())
        }
    }
}

fn encrypt_command(command: EncryptCommandOptions) -> Result<()> {
    let EncryptCommandOptions {
        input,
        output,
        recipients,
        profile,
        armor,
        force,
        include_patterns,
        exclude_patterns,
        max_archive_bytes,
        max_archive_files,
    } = command;
    let input_path = input.filter(|path| path != Path::new("-"));
    let is_directory = input_path.as_deref().is_some_and(Path::is_dir);
    let output_path = output.or_else(|| {
        input_path
            .as_deref()
            .map(|path| default_encrypted_path(path, is_directory))
    });

    if let (Some(source), Some(destination)) = (input_path.as_deref(), output_path.as_deref()) {
        ensure_different_paths(source, destination)?;
        if is_directory && destination != Path::new("-") {
            ensure_output_outside_directory(source, destination)?;
        }
    }

    let configured = config::ConfigStore::default_path()
        .ok()
        .map(config::ConfigStore::new)
        .map(|store| store.load())
        .transpose()?
        .unwrap_or_default();
    let effective_recipients = if let Some(profile_name) = profile.as_deref() {
        configured.recipients_for_profile(profile_name)?.to_vec()
    } else {
        recipients
    };
    let passphrase = if effective_recipients.is_empty() {
        Some(prompt_new_passphrase()?)
    } else {
        None
    };

    let mut pack_options = archive::ArchivePackOptions {
        include_patterns: configured.archive.include_patterns,
        exclude_patterns: configured.archive.exclude_patterns,
        excluded_directory_names: configured.archive.excluded_directory_names,
        max_files: configured.archive.max_files,
        max_total_bytes: configured.archive.max_total_bytes,
    };
    if !include_patterns.is_empty() {
        pack_options.include_patterns = include_patterns;
    }
    pack_options.exclude_patterns.extend(exclude_patterns);
    if let Some(max_bytes) = max_archive_bytes {
        pack_options.max_total_bytes = max_bytes;
    }
    if let Some(max_files) = max_archive_files {
        pack_options.max_files = max_files;
    }

    let encrypt = |writer: &mut dyn Write| -> Result<()> {
        if let Some(source) = input_path.as_deref() {
            if is_directory {
                crypto::encrypt_with_source(
                    writer,
                    &effective_recipients,
                    passphrase,
                    armor,
                    |age_writer| {
                        archive::write_directory_with_options(source, age_writer, &pack_options)
                    },
                )
            } else {
                let mut file = File::open(source)
                    .with_context(|| format!("cannot open input file {}", source.display()))?;
                crypto::encrypt(&mut file, writer, &effective_recipients, passphrase, armor)
            }
        } else {
            let stdin = io::stdin();
            let mut locked = stdin.lock();
            crypto::encrypt(
                &mut locked,
                writer,
                &effective_recipients,
                passphrase,
                armor,
            )
        }
    };

    match output_path {
        Some(path) if path == Path::new("-") => {
            let stdout = io::stdout();
            let mut locked = stdout.lock();
            encrypt(&mut locked)?;
        }
        Some(path) => {
            write_atomic(&path, force, |file| encrypt(file))
                .with_context(|| format!("cannot write encrypted output {}", path.display()))?;
            eprintln!("Encrypted output: {}", path.display());
        }
        None => {
            let stdout = io::stdout();
            let mut locked = stdout.lock();
            encrypt(&mut locked)?;
        }
    }
    Ok(())
}

fn decrypt_command(
    input: Option<PathBuf>,
    output: Option<PathBuf>,
    identities: Vec<PathBuf>,
    unpack: bool,
    force: bool,
    max_extracted_bytes: Option<u64>,
) -> Result<()> {
    let input_path = input.filter(|path| path != Path::new("-"));
    if unpack {
        let source = input_path
            .as_deref()
            .context("--unpack requires a named input file")?;
        let output_dir = output.unwrap_or_else(|| default_unpacked_path(source));
        if output_dir == Path::new("-") {
            bail!("--unpack cannot write a directory to standard output");
        }
        ensure_different_paths(source, &output_dir)?;

        let mut encrypted = File::open(source)
            .with_context(|| format!("cannot open encrypted input {}", source.display()))?;
        let configured = config::ConfigStore::default_path()
            .ok()
            .map(config::ConfigStore::new)
            .map(|store| store.load())
            .transpose()?
            .unwrap_or_default();
        let limits = archive::ArchiveLimits {
            max_entries: configured.archive.extract_max_entries,
            max_file_bytes: configured.archive.extract_max_file_bytes,
            max_total_bytes: max_extracted_bytes
                .unwrap_or(configured.archive.extract_max_total_bytes),
            ..archive::ArchiveLimits::default()
        };
        if let Err(error) = crypto::decrypt_auto_to(&mut encrypted, &identities, |tar_stream| {
            archive::unpack_tar_with_limits(tar_stream, &output_dir, &limits)
        }) {
            let _ = fs::remove_dir_all(&output_dir);
            return Err(error).with_context(|| {
                format!(
                    "cannot safely decrypt and extract archive to {}",
                    output_dir.display()
                )
            });
        }
        eprintln!("Extracted directory: {}", output_dir.display());
        return Ok(());
    }

    let output_path = output.or_else(|| input_path.as_deref().map(default_decrypted_path));
    if let (Some(source), Some(destination)) = (input_path.as_deref(), output_path.as_deref()) {
        ensure_different_paths(source, destination)?;
    }

    let decrypt = |writer: &mut dyn Write| -> Result<()> {
        if let Some(source) = input_path.as_deref() {
            let mut file = File::open(source)
                .with_context(|| format!("cannot open encrypted input {}", source.display()))?;
            crypto::decrypt_auto(&mut file, writer, &identities)
        } else {
            let stdin = io::stdin();
            let mut locked = stdin.lock();
            crypto::decrypt_auto(&mut locked, writer, &identities)
        }
    };

    match output_path {
        Some(path) if path == Path::new("-") => {
            let stdout = io::stdout();
            let mut locked = stdout.lock();
            decrypt(&mut locked)?;
        }
        Some(path) => {
            write_atomic(&path, force, |file| decrypt(file))
                .with_context(|| format!("cannot write decrypted output {}", path.display()))?;
            eprintln!("Decrypted output: {}", path.display());
        }
        None => {
            let stdout = io::stdout();
            let mut locked = stdout.lock();
            decrypt(&mut locked)?;
        }
    }
    Ok(())
}

fn keygen_command(path: &Path) -> Result<()> {
    let identity = Identity::generate();
    let private = identity.to_string();
    let public = identity.to_public();
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).with_context(|| {
        format!(
            "cannot create identity file {} (it may already exist)",
            path.display()
        )
    })?;
    writeln!(
        file,
        "# Keep this private identity secret. Anyone with it can decrypt your files."
    )?;
    writeln!(file, "{}", private.expose_secret())?;
    file.sync_all()?;
    println!("Public recipient: {public}");
    eprintln!("Private identity saved to {}", path.display());
    Ok(())
}

fn keyinfo_command(path: &Path) -> Result<()> {
    println!("{}", crypto::recipient_from_identity_file(path)?);
    Ok(())
}

fn hash_command(
    input: Option<&Path>,
    algorithm: HashAlgorithm,
    expected: Option<&str>,
) -> Result<()> {
    let digest = match input {
        Some(path) if path != Path::new("-") => {
            let file =
                File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
            hash_reader(file, algorithm)?
        }
        _ => {
            let stdin = io::stdin();
            hash_reader(stdin.lock(), algorithm)?
        }
    };
    let label = match algorithm {
        HashAlgorithm::Sha256 => "sha256",
        HashAlgorithm::Sha512 => "sha512",
        HashAlgorithm::Blake3 => "blake3",
    };
    if let Some(expected) = expected {
        let expected = expected
            .trim()
            .strip_prefix(&format!("{label}:"))
            .unwrap_or(expected.trim());
        if !digest.eq_ignore_ascii_case(expected) {
            bail!("checksum mismatch: expected {expected}, got {digest}");
        }
        println!("Checksum verified ({label})");
    } else {
        println!("{label}:{digest}");
    }
    Ok(())
}

fn verify_encrypted_command(input: &Path, identities: &[PathBuf]) -> Result<()> {
    let mut file = File::open(input)
        .with_context(|| format!("cannot open encrypted input {}", input.display()))?;
    verify_encrypted_stream(&mut file, identities)
        .context("encrypted file authentication failed")?;
    println!("Encrypted data authenticated; plaintext was discarded.");
    Ok(())
}

fn verify_encrypted_stream<R: Read>(input: &mut R, identities: &[PathBuf]) -> Result<()> {
    crypto::decrypt_auto(input, &mut io::sink(), identities)
}

fn hash_reader<R: Read>(mut input: R, algorithm: HashAlgorithm) -> Result<String> {
    let mut buffer = [0u8; 64 * 1024];
    match algorithm {
        HashAlgorithm::Sha256 => {
            let mut hasher = Sha256::new();
            loop {
                let count = input.read(&mut buffer)?;
                if count == 0 {
                    break;
                }
                hasher.update(&buffer[..count]);
            }
            Ok(hex::encode(hasher.finalize()))
        }
        HashAlgorithm::Sha512 => {
            let mut hasher = Sha512::new();
            loop {
                let count = input.read(&mut buffer)?;
                if count == 0 {
                    break;
                }
                hasher.update(&buffer[..count]);
            }
            Ok(hex::encode(hasher.finalize()))
        }
        HashAlgorithm::Blake3 => {
            let mut hasher = blake3::Hasher::new();
            loop {
                let count = input.read(&mut buffer)?;
                if count == 0 {
                    break;
                }
                hasher.update(&buffer[..count]);
            }
            Ok(hasher.finalize().to_hex().to_string())
        }
    }
}

fn inspect_command(path: &Path) -> Result<()> {
    let mut file = File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
    let size = file.metadata()?.len();
    let mut prefix = [0u8; 64];
    let count = file.read(&mut prefix)?;
    let bytes = &prefix[..count];
    println!("File: {}", path.display());
    println!("Size: {size} bytes");
    if bytes.starts_with(b"age-encryption.org/v1\n")
        || bytes.starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----")
    {
        let mut file = File::open(path)?;
        let decryptor = age::Decryptor::new(age::armor::ArmoredReader::new(&mut file))
            .context("recognized age header but could not parse its encryption header")?;
        println!(
            "Format: age v1{}",
            if bytes.starts_with(b"-----BEGIN") {
                " (ASCII armored)"
            } else {
                " (binary)"
            }
        );
        if decryptor.is_scrypt() {
            println!("Recipient mode: passphrase");
        } else {
            println!("Recipient mode: public-key recipient(s)");
            println!("Recipient identities are not exposed by this format inspection.");
        }
    } else if size >= 92 {
        println!("Format: possible legacy CryptXT v1 ciphertext");
        println!("KDF: Argon2id or PBKDF2-SHA256; the legacy format has no public header.");
    } else {
        bail!("file does not look like an age or legacy CryptXT encrypted file");
    }
    Ok(())
}

fn password_command(length: usize, no_symbols: bool, no_ambiguous: bool) -> Result<()> {
    if !(16..=4096).contains(&length) {
        bail!("password length must be between 16 and 4096 characters");
    }
    let generated = generator::generate_password(&generator::PasswordOptions {
        length,
        symbols: !no_symbols,
        avoid_ambiguous: no_ambiguous,
        ..generator::PasswordOptions::default()
    })?;
    println!("{}", generated.expose());
    Ok(())
}

fn passphrase_command(
    words: usize,
    separator: String,
    capitalize_random_words: bool,
    append_two_digits: bool,
    unique_words: bool,
) -> Result<()> {
    let mut chars = separator.chars();
    let separator = chars.next().context("separator cannot be empty")?;
    if chars.next().is_some() {
        bail!("separator must be exactly one character");
    }
    let generated = generator::generate_passphrase(&generator::PassphraseOptions {
        words,
        separator,
        capitalize_random_words,
        append_two_digits,
        unique_words,
    })?;
    println!("{}", generated.expose());
    Ok(())
}

fn prompt_new_passphrase() -> Result<String> {
    let first = Zeroizing::new(rpassword::prompt_password("New passphrase: ")?);
    if first.is_empty() {
        bail!("passphrase cannot be empty");
    }
    let confirmation = Zeroizing::new(rpassword::prompt_password("Confirm passphrase: ")?);
    if first != confirmation {
        bail!("passphrases did not match");
    }
    Ok(first.to_string())
}

fn default_encrypted_path(input: &Path, directory: bool) -> PathBuf {
    let name = input.file_name().unwrap_or_default().to_string_lossy();
    let suffix = if directory { ".tar.age" } else { ".age" };
    input.with_file_name(format!("{name}{suffix}"))
}

fn default_decrypted_path(input: &Path) -> PathBuf {
    let name = input.file_name().unwrap_or_default().to_string_lossy();
    let output_name = name
        .strip_suffix(".age")
        .or_else(|| name.strip_suffix(".cryptxt"))
        .map(str::to_owned)
        .unwrap_or_else(|| format!("{name}.decrypted"));
    input.with_file_name(output_name)
}

fn default_unpacked_path(input: &Path) -> PathBuf {
    let name = input.file_name().unwrap_or_default().to_string_lossy();
    let without_age = name.strip_suffix(".age").unwrap_or(&name);
    let output_name = without_age.strip_suffix(".tar").unwrap_or(without_age);
    input.with_file_name(output_name)
}

fn ensure_different_paths(input: &Path, output: &Path) -> Result<()> {
    let source = fs::canonicalize(input)
        .with_context(|| format!("cannot resolve input path {}", input.display()))?;
    let destination = if output.exists() {
        fs::canonicalize(output)
            .with_context(|| format!("cannot resolve output path {}", output.display()))?
    } else {
        let parent = output
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        fs::canonicalize(parent)
            .with_context(|| format!("cannot resolve output directory {}", parent.display()))?
            .join(output.file_name().context("output path has no file name")?)
    };
    if source == destination {
        bail!("input and output refer to the same path");
    }
    Ok(())
}

fn ensure_output_outside_directory(input: &Path, output: &Path) -> Result<()> {
    let source = fs::canonicalize(input)
        .with_context(|| format!("cannot resolve input directory {}", input.display()))?;
    let destination = if output.exists() {
        fs::canonicalize(output)?
    } else {
        let parent = output
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        fs::canonicalize(parent)?.join(output.file_name().context("output path has no file name")?)
    };
    if destination.starts_with(&source) {
        bail!("directory encryption output must be outside the source directory");
    }
    Ok(())
}

fn write_atomic<F>(path: &Path, force: bool, operation: F) -> Result<()>
where
    F: FnOnce(&mut File) -> Result<()>,
{
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if !parent.is_dir() {
        bail!("output directory {} does not exist", parent.display());
    }
    if path.exists() && !force {
        bail!("output already exists; choose another path or pass --force");
    }
    let mut temporary =
        NamedTempFile::new_in(parent).context("cannot create temporary output file")?;
    operation(temporary.as_file_mut())?;
    temporary.as_file_mut().flush()?;
    if force {
        temporary.persist(path).map_err(|error| error.error)?;
    } else {
        temporary
            .persist_noclobber(path)
            .map_err(|error| error.error)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use age::secrecy::ExposeSecret;
    use std::io::Cursor;
    use tempfile::{tempdir, NamedTempFile};

    fn identity_file(identity: &Identity) -> NamedTempFile {
        let secret = identity.to_string();
        let mut file = NamedTempFile::new().unwrap();
        writeln!(file, "{}", secret.expose_secret()).unwrap();
        file
    }

    #[test]
    fn directory_encryption_and_authenticated_extraction_work_end_to_end() {
        let workspace = tempdir().unwrap();
        let source = workspace.path().join("project");
        fs::create_dir_all(source.join("src")).unwrap();
        fs::write(source.join("README.md"), b"project note").unwrap();
        fs::write(source.join("src/main.rs"), b"fn main() {}\n").unwrap();
        let identity = Identity::generate();
        let recipients = vec![identity.to_public().to_string()];
        let mut ciphertext = Vec::new();
        crypto::encrypt_with_source(&mut ciphertext, &recipients, None, false, |age_stream| {
            archive::write_directory(&source, age_stream)
        })
        .unwrap();

        let identity_file = identity_file(&identity);
        let destination = workspace.path().join("restored");
        let identity_paths = vec![identity_file.path().to_owned()];
        crypto::decrypt_auto_to(
            &mut Cursor::new(ciphertext),
            &identity_paths,
            |tar_stream| archive::unpack_tar(tar_stream, &destination),
        )
        .unwrap();
        assert_eq!(
            fs::read(destination.join("README.md")).unwrap(),
            b"project note"
        );
        assert_eq!(
            fs::read(destination.join("src/main.rs")).unwrap(),
            b"fn main() {}\n"
        );
    }

    #[test]
    fn failed_authentication_does_not_publish_extracted_files() {
        let workspace = tempdir().unwrap();
        let source = workspace.path().join("project");
        fs::create_dir(&source).unwrap();
        fs::write(source.join("private.txt"), b"must not be published").unwrap();
        let identity = Identity::generate();
        let recipients = vec![identity.to_public().to_string()];
        let mut ciphertext = Vec::new();
        crypto::encrypt_with_source(&mut ciphertext, &recipients, None, false, |age_stream| {
            archive::write_directory(&source, age_stream)
        })
        .unwrap();
        let last = ciphertext.len() - 1;
        ciphertext[last] ^= 0x01;

        let identity_file = identity_file(&identity);
        let destination = workspace.path().join("restored");
        let identity_paths = vec![identity_file.path().to_owned()];
        let result = crypto::decrypt_auto_to(
            &mut Cursor::new(ciphertext),
            &identity_paths,
            |tar_stream| archive::unpack_tar(tar_stream, &destination),
        );
        assert!(result.is_err());
        assert!(!destination.exists());
    }

    #[test]
    fn encrypted_verification_authenticates_without_returning_plaintext() {
        let identity = Identity::generate();
        let recipients = vec![identity.to_public().to_string()];
        let mut encrypted = Vec::new();
        crypto::encrypt(
            &mut Cursor::new(b"sensitive content"),
            &mut encrypted,
            &recipients,
            None,
            false,
        )
        .unwrap();
        let key_file = identity_file(&identity);
        let identities = vec![key_file.path().to_owned()];
        assert!(verify_encrypted_stream(&mut Cursor::new(&encrypted), &identities).is_ok());

        let end = encrypted.len() - 1;
        encrypted[end] ^= 0x80;
        assert!(verify_encrypted_stream(&mut Cursor::new(encrypted), &identities).is_err());
    }

    #[test]
    fn atomic_output_refuses_overwrite_and_discards_partial_files() {
        let workspace = tempdir().unwrap();
        let existing = workspace.path().join("existing.txt");
        fs::write(&existing, b"keep").unwrap();
        let result = write_atomic(&existing, false, |file| {
            file.write_all(b"replacement")?;
            Ok(())
        });
        assert!(result.is_err());
        assert_eq!(fs::read(&existing).unwrap(), b"keep");

        let partial = workspace.path().join("partial.txt");
        let result = write_atomic(&partial, false, |file| {
            file.write_all(b"partial")?;
            bail!("simulate a failed operation")
        });
        assert!(result.is_err());
        assert!(!partial.exists());
    }

    #[test]
    fn github_scan_format_and_encrypted_verification_are_cli_commands() {
        assert!(Cli::try_parse_from(["cryptxt", "scan", "src", "--sarif"]).is_ok());
        assert!(Cli::try_parse_from([
            "cryptxt",
            "verify-encrypted",
            "bundle.age",
            "--identity",
            "identity.txt",
        ])
        .is_ok());
        assert!(Cli::try_parse_from([
            "cryptxt",
            "encrypt",
            "release.zip",
            "--profile",
            "release-team",
        ])
        .is_ok());
        assert!(Cli::try_parse_from([
            "cryptxt",
            "encrypt",
            "release.zip",
            "--profile",
            "release-team",
            "--recipient",
            "age1example",
        ])
        .is_err());
    }
}
