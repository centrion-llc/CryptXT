use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use clap::{Args, Subcommand, ValueEnum};
use serde::Serialize;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::audit::FindingSeverity;
use super::backup;
use super::import_export::{self, DuplicatePolicy};
use super::migration;
use super::model::{
    ApiTokenData, DatabaseData, EntryData, EntryKind, IdentityData, LoginData, PaymentCardData,
    SecretText, SecureNoteData, SoftwareLicenseData, SshKeyData, VaultEntry, MAX_SECRET_BYTES,
};
use super::policy::{self, PolicyProfile};
use super::query::{self, QueryOptions};
use super::repository::VaultRepository;
use super::storage;
use super::totp::{self, TotpConfig};
use crate::config::ConfigStore;
use crate::generator::{self, PassphraseOptions, PasswordOptions};

#[derive(Clone, Debug, Subcommand)]
pub enum VaultCommand {
    /// Create a new encrypted password and secret vault.
    Init {
        #[arg(default_value = "cryptxt-vault.age")]
        vault: PathBuf,
    },
    /// List entries without revealing secret values.
    List {
        #[command(flatten)]
        vault: VaultPathArgs,
        #[arg(long)]
        json: bool,
    },
    /// Summarize vault contents and security posture without showing entry names or secrets.
    Summary {
        #[command(flatten)]
        vault: VaultPathArgs,
        #[arg(long)]
        json: bool,
    },
    /// Review credential reuse, weak patterns, expiry and MFA coverage without revealing values.
    Health {
        #[command(flatten)]
        vault: VaultPathArgs,
        #[arg(long)]
        json: bool,
        /// Return a non-zero status if any critical credential finding is reported.
        #[arg(long)]
        fail_on_critical: bool,
        /// Minimum password length to flag, counted as Unicode characters.
        #[arg(long, default_value_t = 14)]
        minimum_password_length: usize,
    },
    /// Search titles, tags and public metadata.
    Search {
        #[command(flatten)]
        vault: VaultPathArgs,
        query: String,
        /// Include secret fields in matching. Results still never print those fields.
        #[arg(long)]
        include_secrets: bool,
        /// Match tags as whole values instead of prefixes/substrings.
        #[arg(long)]
        exact_tags: bool,
        #[arg(long)]
        json: bool,
    },
    /// Add a typed secret record. Sensitive values are read from a hidden prompt.
    Add {
        #[command(flatten)]
        vault: VaultPathArgs,
        #[command(subcommand)]
        entry: AddCommand,
    },
    /// Show an entry with secret fields redacted unless --reveal is provided.
    Show {
        #[command(flatten)]
        vault: VaultPathArgs,
        id: Uuid,
        #[arg(long)]
        reveal: bool,
    },
    /// List retained encrypted revisions for one entry without revealing values.
    Versions {
        #[command(flatten)]
        vault: VaultPathArgs,
        id: Uuid,
    },
    /// Restore a retained entry revision after explicit confirmation.
    Rollback {
        #[command(flatten)]
        vault: VaultPathArgs,
        id: Uuid,
        /// Vault revision number shown by `vault versions`.
        revision: u64,
        #[arg(long)]
        yes: bool,
    },
    /// Remove an entry after an explicit confirmation flag.
    Remove {
        #[command(flatten)]
        vault: VaultPathArgs,
        id: Uuid,
        #[arg(long)]
        yes: bool,
    },
    /// Update tags, favorite state or expiry metadata.
    Set {
        #[command(flatten)]
        vault: VaultPathArgs,
        id: Uuid,
        #[arg(long = "tag", action = clap::ArgAction::Append)]
        tags: Vec<String>,
        #[arg(long)]
        favorite: Option<bool>,
        /// Unix timestamp in seconds; use `never` to clear expiration.
        #[arg(long)]
        expires: Option<String>,
    },
    /// Preview a tag update for entries matching a query; pass --apply to save it.
    BulkTag {
        #[command(flatten)]
        vault: VaultPathArgs,
        query: String,
        #[arg(long = "add-tag", action = clap::ArgAction::Append)]
        add_tags: Vec<String>,
        #[arg(long = "remove-tag", action = clap::ArgAction::Append)]
        remove_tags: Vec<String>,
        #[arg(long)]
        apply: bool,
    },
    /// Preview favorite-state changes for entries matching a query; pass --apply to save them.
    BulkFavorite {
        #[command(flatten)]
        vault: VaultPathArgs,
        query: String,
        #[arg(long, value_enum)]
        state: FavoriteState,
        #[arg(long)]
        apply: bool,
    },
    /// Preview expired-entry removal; pass --apply to delete matching entries.
    PurgeExpired {
        #[command(flatten)]
        vault: VaultPathArgs,
        #[arg(long)]
        before: Option<i64>,
        #[arg(long)]
        apply: bool,
    },
    /// Set or remove an encrypted custom field on an entry.
    Field {
        #[command(flatten)]
        vault: VaultPathArgs,
        #[command(subcommand)]
        command: CustomFieldCommand,
    },
    /// Search the vault and report weak, reused, expired or stale secrets.
    Audit {
        #[command(flatten)]
        vault: VaultPathArgs,
        #[arg(long)]
        json: bool,
    },
    /// Show the hash-chained audit timeline without displaying secret values.
    Events {
        #[command(flatten)]
        vault: VaultPathArgs,
        #[arg(long, default_value_t = 0)]
        after: u64,
        #[arg(long, default_value_t = 100)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Generate an RFC 6238 time-based one-time password for a login entry.
    Totp {
        #[command(flatten)]
        vault: VaultPathArgs,
        id: Uuid,
    },
    /// Generate and save a new TOTP secret, then print an enrollment URI.
    TotpSetup {
        #[command(flatten)]
        vault: VaultPathArgs,
        id: Uuid,
        #[arg(long)]
        account: Option<String>,
        #[arg(long, default_value = "CryptXT")]
        issuer: String,
    },
    /// Verify a one-time code against a saved login secret.
    TotpVerify {
        #[command(flatten)]
        vault: VaultPathArgs,
        id: Uuid,
    },
    /// Generate a cryptographically random password without opening a vault.
    GeneratePassword {
        #[arg(short, long, default_value_t = 32)]
        length: usize,
        #[arg(long)]
        no_symbols: bool,
        #[arg(long)]
        no_ambiguous: bool,
    },
    /// Generate a memorable passphrase from the bundled word list.
    GeneratePassphrase {
        #[arg(short, long, default_value_t = 12)]
        words: usize,
        #[arg(long, default_value = "-")]
        separator: char,
        #[arg(long)]
        capitalize_random_words: bool,
        #[arg(long)]
        append_two_digits: bool,
        #[arg(long)]
        unique_words: bool,
    },
    /// Rotate the vault's encryption passphrase.
    RotatePassphrase(VaultPathArgs),
    /// List verified encrypted snapshots for a vault.
    History {
        #[command(flatten)]
        vault: VaultPathArgs,
        #[arg(long)]
        json: bool,
    },
    /// Restore a verified encrypted snapshot.
    Restore {
        #[command(flatten)]
        vault: VaultPathArgs,
        snapshot: PathBuf,
        #[arg(long)]
        yes: bool,
    },
    /// Import a validated JSON or supported CSV export into the vault.
    Import {
        #[command(flatten)]
        vault: VaultPathArgs,
        input: PathBuf,
        #[arg(long, value_enum, default_value_t = CliDuplicatePolicy::Skip)]
        duplicates: CliDuplicatePolicy,
        #[arg(long, value_enum, default_value_t = ImportFormat::CryptxtJson)]
        format: ImportFormat,
        /// Validate conflicts and report counts without writing changes.
        #[arg(long)]
        dry_run: bool,
    },
    /// Export a redacted summary, or plaintext JSON with explicit confirmation.
    Export {
        #[command(flatten)]
        vault: VaultPathArgs,
        output: PathBuf,
        #[arg(long)]
        plaintext: bool,
        #[arg(long)]
        i_understand_plaintext: bool,
    },
    /// Check encrypted file integrity without printing vault contents.
    Verify(VaultPathArgs),
    /// Evaluate the vault against a reusable security policy profile.
    Policy {
        #[command(flatten)]
        vault: VaultPathArgs,
        #[arg(long, value_enum, conflicts_with = "policy_file")]
        profile: Option<CliSecurityProfile>,
        #[arg(long)]
        policy_file: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Create a combined, redacted vault health and policy report.
    Posture {
        #[command(flatten)]
        vault: VaultPathArgs,
        #[arg(long, value_enum)]
        profile: Option<CliSecurityProfile>,
        #[arg(long)]
        json: bool,
        /// Return a non-zero status when a finding meets this severity.
        #[arg(long, value_enum, default_value_t = CliPostureThreshold::Critical)]
        fail_on: CliPostureThreshold,
    },
    /// Write an editable JSON security policy based on a built-in profile.
    PolicyTemplate {
        output: PathBuf,
        #[arg(long, value_enum)]
        profile: Option<CliSecurityProfile>,
    },
    /// Inspect or update user-level CryptXT preferences.
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
}

#[derive(Clone, Debug, Subcommand)]
pub enum ConfigCommand {
    /// Print the user config path.
    Path,
    /// Print validated non-secret settings as JSON.
    Show,
    /// Create the config file with private filesystem permissions.
    Init,
    /// Set the default encrypted vault path.
    SetDefaultVault { path: PathBuf },
    /// Remove the configured default vault path.
    ClearDefaultVault,
    /// Choose a security policy profile for policy checks.
    SetPolicyProfile {
        #[arg(value_enum)]
        profile: CliSecurityProfile,
    },
    /// Set snapshot retention for newly created vaults.
    SetHistoryLimit { revisions: usize },
    /// Set entry-level rollback retention for newly created vaults (0 through 100).
    SetEntryHistoryLimit { revisions: usize },
    /// Choose the default output format for scans.
    SetOutputMode {
        #[arg(value_enum)]
        mode: CliOutputMode,
    },
    /// Choose the default digest for newly created integrity manifests.
    SetManifestAlgorithm {
        #[arg(value_enum)]
        algorithm: CliManifestAlgorithm,
    },
    /// Add a provider-specific token prefix rule to local source scans.
    AddScanRule {
        id: String,
        prefix: String,
        #[arg(long)]
        minimum_token_length: usize,
        #[arg(long, value_enum, default_value_t = crate::scanner::SecretSeverity::High)]
        severity: crate::scanner::SecretSeverity,
        #[arg(
            long,
            default_value = "Rotate the matching credential and store it outside source control."
        )]
        recommendation: String,
    },
    /// Remove a custom token rule by its identifier.
    RemoveScanRule { id: String },
    /// Add a public age recipient to a named encryption profile.
    AddRecipient { profile: String, recipient: String },
    /// Remove a public age recipient from a named encryption profile.
    RemoveRecipient { profile: String, recipient: String },
    /// List configured encryption profiles and their public recipients.
    ListRecipientProfiles,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum CliOutputMode {
    Human,
    Json,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum CliManifestAlgorithm {
    Sha256,
    Blake3,
}

#[derive(Clone, Debug, Subcommand)]
pub enum CustomFieldCommand {
    /// Add or replace a field value. The value is read from a hidden prompt.
    Set { id: Uuid, name: String },
    /// Remove a custom field by its name.
    Remove { id: Uuid, name: String },
}

#[derive(Clone, Debug, Args)]
pub struct VaultPathArgs {
    #[arg(short, long, default_value = "cryptxt-vault.age", global = false)]
    pub vault: PathBuf,
}

#[derive(Clone, Debug, Subcommand)]
pub enum AddCommand {
    /// Add a website, service or application login.
    Login {
        title: String,
        #[arg(long)]
        username: Option<String>,
        #[arg(long = "url", action = clap::ArgAction::Append)]
        urls: Vec<String>,
        #[arg(long)]
        tags: Vec<String>,
        #[arg(long)]
        totp: bool,
    },
    /// Add a confidential text note.
    Note {
        title: String,
        #[arg(long)]
        category: Option<String>,
        #[arg(long)]
        tags: Vec<String>,
    },
    /// Add an API token or access key.
    ApiToken {
        title: String,
        #[arg(long)]
        endpoint: Option<String>,
        #[arg(long = "scope", action = clap::ArgAction::Append)]
        scopes: Vec<String>,
        #[arg(long)]
        expires_at: Option<i64>,
        #[arg(long)]
        tags: Vec<String>,
    },
    /// Add a payment card. The card number and verification code are hidden prompts.
    Card {
        title: String,
        #[arg(long)]
        brand: Option<String>,
        #[arg(long)]
        month: u8,
        #[arg(long)]
        year: u16,
        #[arg(long)]
        tags: Vec<String>,
    },
    /// Add an SSH private key from a hidden prompt.
    SshKey {
        title: String,
        /// Path to the existing private key file; key material is never accepted as an argument.
        #[arg(long)]
        private_key_file: PathBuf,
        #[arg(long)]
        public_key: Option<String>,
        #[arg(long)]
        algorithm: Option<String>,
        #[arg(long)]
        tags: Vec<String>,
    },
    /// Add a database connection credential.
    Database {
        title: String,
        #[arg(long)]
        engine: String,
        #[arg(long)]
        host: Option<String>,
        #[arg(long)]
        port: Option<u16>,
        #[arg(long)]
        database: Option<String>,
        #[arg(long)]
        username: Option<String>,
        #[arg(long)]
        tags: Vec<String>,
    },
    /// Add an identity profile with sensitive contact details.
    Identity {
        title: String,
        #[arg(long)]
        company: Option<String>,
        #[arg(long)]
        tags: Vec<String>,
    },
    /// Add a software product license key.
    License {
        title: String,
        #[arg(long)]
        product: Option<String>,
        #[arg(long)]
        vendor: Option<String>,
        #[arg(long)]
        expires_at: Option<i64>,
        #[arg(long)]
        tags: Vec<String>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum CliDuplicatePolicy {
    Skip,
    Replace,
    Fail,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum FavoriteState {
    Favorite,
    Unfavorite,
}

impl FavoriteState {
    fn value(self) -> bool {
        self == Self::Favorite
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum ImportFormat {
    CryptxtJson,
    BitwardenCsv,
    LastpassCsv,
    KeepassCsv,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum CliSecurityProfile {
    Personal,
    Team,
    HighSecurity,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum CliPostureThreshold {
    Never,
    Critical,
    Warning,
}

impl From<CliSecurityProfile> for PolicyProfile {
    fn from(value: CliSecurityProfile) -> Self {
        match value {
            CliSecurityProfile::Personal => Self::Personal,
            CliSecurityProfile::Team => Self::Team,
            CliSecurityProfile::HighSecurity => Self::HighSecurity,
        }
    }
}

impl From<CliDuplicatePolicy> for DuplicatePolicy {
    fn from(value: CliDuplicatePolicy) -> Self {
        match value {
            CliDuplicatePolicy::Skip => Self::Skip,
            CliDuplicatePolicy::Replace => Self::Replace,
            CliDuplicatePolicy::Fail => Self::Fail,
        }
    }
}

pub fn run(command: VaultCommand) -> Result<()> {
    match command {
        VaultCommand::Init { vault } => initialize(&resolve_vault_path(&vault)?),
        VaultCommand::List { vault, json } => {
            list_entries(&resolve_vault_path(&vault.vault)?, json)
        }
        VaultCommand::Summary { vault, json } => {
            show_summary(&resolve_vault_path(&vault.vault)?, json)
        }
        VaultCommand::Health {
            vault,
            json,
            minimum_password_length,
            fail_on_critical,
        } => show_health(
            &resolve_vault_path(&vault.vault)?,
            json,
            minimum_password_length,
            fail_on_critical,
        ),
        VaultCommand::Search {
            vault,
            query: input,
            include_secrets,
            exact_tags,
            json,
        } => search_entries(
            &resolve_vault_path(&vault.vault)?,
            &input,
            include_secrets,
            exact_tags,
            json,
        ),
        VaultCommand::Add { vault, entry } => add_entry(&resolve_vault_path(&vault.vault)?, entry),
        VaultCommand::Show { vault, id, reveal } => {
            show_entry(&resolve_vault_path(&vault.vault)?, id, reveal)
        }
        VaultCommand::Versions { vault, id } => {
            show_entry_revisions(&resolve_vault_path(&vault.vault)?, id)
        }
        VaultCommand::Rollback {
            vault,
            id,
            revision,
            yes,
        } => restore_entry_revision(&resolve_vault_path(&vault.vault)?, id, revision, yes),
        VaultCommand::Remove { vault, id, yes } => {
            remove_entry(&resolve_vault_path(&vault.vault)?, id, yes)
        }
        VaultCommand::Set {
            vault,
            id,
            tags,
            favorite,
            expires,
        } => update_metadata(
            &resolve_vault_path(&vault.vault)?,
            id,
            tags,
            favorite,
            expires,
        ),
        VaultCommand::BulkTag {
            vault,
            query,
            add_tags,
            remove_tags,
            apply,
        } => bulk_tag_entries(
            &resolve_vault_path(&vault.vault)?,
            &query,
            &add_tags,
            &remove_tags,
            apply,
        ),
        VaultCommand::BulkFavorite {
            vault,
            query,
            state,
            apply,
        } => bulk_favorite_entries(
            &resolve_vault_path(&vault.vault)?,
            &query,
            state.value(),
            apply,
        ),
        VaultCommand::PurgeExpired {
            vault,
            before,
            apply,
        } => purge_expired_entries(&resolve_vault_path(&vault.vault)?, before, apply),
        VaultCommand::Field { vault, command } => {
            custom_field(&resolve_vault_path(&vault.vault)?, command)
        }
        VaultCommand::Audit { vault, json } => {
            audit_vault(&resolve_vault_path(&vault.vault)?, json)
        }
        VaultCommand::Events {
            vault,
            after,
            limit,
            json,
        } => show_events(&resolve_vault_path(&vault.vault)?, after, limit, json),
        VaultCommand::Totp { vault, id } => generate_totp(&resolve_vault_path(&vault.vault)?, id),
        VaultCommand::TotpSetup {
            vault,
            id,
            account,
            issuer,
        } => enroll_totp(&resolve_vault_path(&vault.vault)?, id, account, &issuer),
        VaultCommand::TotpVerify { vault, id } => {
            verify_totp(&resolve_vault_path(&vault.vault)?, id)
        }
        VaultCommand::GeneratePassword {
            length,
            no_symbols,
            no_ambiguous,
        } => print_password(length, no_symbols, no_ambiguous),
        VaultCommand::GeneratePassphrase {
            words,
            separator,
            capitalize_random_words,
            append_two_digits,
            unique_words,
        } => print_passphrase(
            words,
            separator,
            capitalize_random_words,
            append_two_digits,
            unique_words,
        ),
        VaultCommand::RotatePassphrase(args) => {
            rotate_passphrase(&resolve_vault_path(&args.vault)?)
        }
        VaultCommand::History { vault, json } => {
            show_history(&resolve_vault_path(&vault.vault)?, json)
        }
        VaultCommand::Restore {
            vault,
            snapshot,
            yes,
        } => restore(&resolve_vault_path(&vault.vault)?, &snapshot, yes),
        VaultCommand::Import {
            vault,
            input,
            duplicates,
            format,
            dry_run,
        } => import(
            &resolve_vault_path(&vault.vault)?,
            &input,
            duplicates.into(),
            format,
            dry_run,
        ),
        VaultCommand::Export {
            vault,
            output,
            plaintext,
            i_understand_plaintext,
        } => export(
            &resolve_vault_path(&vault.vault)?,
            &output,
            plaintext,
            i_understand_plaintext,
        ),
        VaultCommand::Verify(args) => verify_vault(&resolve_vault_path(&args.vault)?),
        VaultCommand::Policy {
            vault,
            profile,
            policy_file,
            json,
        } => {
            let selected_policy = if let Some(path) = policy_file {
                super::policy::load_policy(&path)?
            } else {
                let profile = match profile {
                    Some(profile) => profile.into(),
                    None => configured_policy_profile()?,
                };
                profile.policy()
            };
            evaluate_policy(&resolve_vault_path(&vault.vault)?, selected_policy, json)
        }
        VaultCommand::Posture {
            vault,
            profile,
            json,
            fail_on,
        } => {
            let profile = match profile {
                Some(profile) => profile.into(),
                None => configured_policy_profile()?,
            };
            show_posture(
                &resolve_vault_path(&vault.vault)?,
                profile,
                json,
                match fail_on {
                    CliPostureThreshold::Never => super::posture::FailThreshold::Never,
                    CliPostureThreshold::Critical => super::posture::FailThreshold::Critical,
                    CliPostureThreshold::Warning => super::posture::FailThreshold::Warning,
                },
            )
        }
        VaultCommand::PolicyTemplate { output, profile } => {
            let profile = match profile {
                Some(profile) => profile.into(),
                None => configured_policy_profile()?,
            };
            super::policy::write_policy_template(&output, profile)?;
            println!(
                "Wrote {} policy template to {}",
                profile.label(),
                output.display()
            );
            Ok(())
        }
        VaultCommand::Config { command } => config_command(command),
    }
}

fn configured_policy_profile() -> Result<PolicyProfile> {
    let path = ConfigStore::default_path()?;
    Ok(ConfigStore::new(path).load()?.policy_profile)
}

fn resolve_vault_path(path: &Path) -> Result<PathBuf> {
    if path != Path::new("cryptxt-vault.age") {
        return Ok(path.to_path_buf());
    }
    if let Ok(config_path) = ConfigStore::default_path() {
        let config = ConfigStore::new(config_path).load()?;
        if let Some(default_vault) = config.default_vault {
            return Ok(default_vault);
        }
    }
    Ok(path.to_path_buf())
}

fn config_command(command: ConfigCommand) -> Result<()> {
    let store = ConfigStore::new(ConfigStore::default_path()?);
    match command {
        ConfigCommand::Path => println!("{}", store.path().display()),
        ConfigCommand::Show => {
            let config = store.load()?;
            println!("{}", serde_json::to_string_pretty(&config)?);
        }
        ConfigCommand::Init => {
            store.ensure()?;
            println!("Initialized private config at {}", store.path().display());
        }
        ConfigCommand::SetDefaultVault { path } => {
            let mut config = store.load()?;
            config.default_vault = Some(path.clone());
            store.save(&config)?;
            println!("Default vault set to {}", path.display());
        }
        ConfigCommand::ClearDefaultVault => {
            let mut config = store.load()?;
            config.default_vault = None;
            store.save(&config)?;
            println!("Default vault path cleared");
        }
        ConfigCommand::SetPolicyProfile { profile } => {
            let mut config = store.load()?;
            config.policy_profile = profile.into();
            store.save(&config)?;
            println!("Policy profile set to {}", config.policy_profile.label());
        }
        ConfigCommand::SetHistoryLimit { revisions } => {
            if revisions > 1000 {
                bail!("snapshot history limit cannot exceed 1000 revisions");
            }
            let mut config = store.load()?;
            config.vault.history_limit = revisions;
            store.save(&config)?;
            println!("History retention set to {revisions} revisions for newly created vaults");
        }
        ConfigCommand::SetEntryHistoryLimit { revisions } => {
            if revisions > 100 {
                bail!("entry revision retention cannot exceed 100 revisions per entry");
            }
            let mut config = store.load()?;
            config.vault.entry_history_limit = revisions;
            store.save(&config)?;
            println!("Entry revision retention set to {revisions} for newly created vaults");
        }
        ConfigCommand::AddRecipient { profile, recipient } => {
            let mut config = store.load()?;
            config.add_recipient(&profile, &recipient)?;
            store.save(&config)?;
            println!(
                "Added public recipient to encryption profile `{}`",
                profile.to_lowercase()
            );
        }
        ConfigCommand::SetOutputMode { mode } => {
            let mut config = store.load()?;
            config.output_mode = match mode {
                CliOutputMode::Human => crate::config::OutputMode::Human,
                CliOutputMode::Json => crate::config::OutputMode::Json,
            };
            store.save(&config)?;
            println!("Default scan output set to {mode:?}");
        }
        ConfigCommand::SetManifestAlgorithm { algorithm } => {
            let mut config = store.load()?;
            config.manifest_algorithm = match algorithm {
                CliManifestAlgorithm::Sha256 => crate::manifest::ManifestAlgorithm::Sha256,
                CliManifestAlgorithm::Blake3 => crate::manifest::ManifestAlgorithm::Blake3,
            };
            store.save(&config)?;
            println!(
                "Default manifest algorithm set to {}",
                config.manifest_algorithm.label()
            );
        }
        ConfigCommand::AddScanRule {
            id,
            prefix,
            minimum_token_length,
            severity,
            recommendation,
        } => {
            let mut config = store.load()?;
            let rule = crate::scanner::CustomTokenRule {
                id: id.clone(),
                prefix,
                minimum_token_length,
                severity,
                recommendation,
            };
            rule.validate()?;
            if config
                .scanner
                .custom_rules
                .iter()
                .any(|current| current.id == rule.id)
            {
                bail!("a custom scan rule with that identifier already exists");
            }
            config.scanner.custom_rules.push(rule);
            store.save(&config)?;
            println!("Added custom source scan rule `{id}`");
        }
        ConfigCommand::RemoveScanRule { id } => {
            let mut config = store.load()?;
            let before = config.scanner.custom_rules.len();
            config.scanner.custom_rules.retain(|rule| rule.id != id);
            if before == config.scanner.custom_rules.len() {
                bail!("custom scan rule `{id}` does not exist");
            }
            store.save(&config)?;
            println!("Removed custom source scan rule `{id}`");
        }
        ConfigCommand::RemoveRecipient { profile, recipient } => {
            let mut config = store.load()?;
            config.remove_recipient(&profile, &recipient)?;
            store.save(&config)?;
            println!(
                "Removed public recipient from encryption profile `{}`",
                profile.to_lowercase()
            );
        }
        ConfigCommand::ListRecipientProfiles => {
            let config = store.load()?;
            if config.recipient_profiles.is_empty() {
                println!("No recipient profiles are configured.");
            }
            for (name, recipients) in config.recipient_profiles {
                println!("{name}:");
                for recipient in recipients {
                    println!("  {recipient}");
                }
            }
        }
    }
    Ok(())
}

fn custom_field(path: &Path, command: CustomFieldCommand) -> Result<()> {
    let mut repository = unlock(path)?;
    match command {
        CustomFieldCommand::Set { id, name } => {
            let mut entry = repository.get(id)?.clone();
            entry.add_custom_field(
                name.clone(),
                SecretText::from_zeroizing(prompt_secret("Custom field value: ")?)?,
            )?;
            repository.update(entry)?;
            repository.commit()?;
            println!("Stored custom field `{name}` on {id}");
        }
        CustomFieldCommand::Remove { id, name } => {
            let mut entry = repository.get(id)?.clone();
            if !entry.remove_custom_field(&name) {
                bail!("custom field `{name}` does not exist on entry {id}");
            }
            repository.update(entry)?;
            repository.commit()?;
            println!("Removed custom field `{name}` from {id}");
        }
    }
    Ok(())
}

fn evaluate_policy(
    path: &Path,
    selected_policy: super::policy::SecurityPolicy,
    as_json: bool,
) -> Result<()> {
    let repository = unlock(path)?;
    let label = selected_policy
        .profile
        .map(PolicyProfile::label)
        .unwrap_or("custom");
    let report = policy::evaluate(repository.document(), &selected_policy, now_seconds()?)?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "Policy `{}` checked {} entries at revision {}",
            label, report.checked_entries, report.revision
        );
        for violation in &report.violations {
            println!(
                "[{}] {} — {}: {} Fix: {}",
                violation.severity.label(),
                violation.rule_id,
                violation.entry_title,
                violation.message,
                violation.remediation
            );
        }
        if report.passed() {
            println!("All configured policy checks passed.");
        } else {
            println!("{} policy checks need attention.", report.violations.len());
        }
    }
    if !report.passed() {
        bail!("vault does not satisfy the selected policy profile");
    }
    Ok(())
}

fn show_posture(
    path: &Path,
    profile: PolicyProfile,
    as_json: bool,
    threshold: super::posture::FailThreshold,
) -> Result<()> {
    let repository = unlock(path)?;
    let report =
        super::posture::evaluate(repository.document(), &profile.policy(), now_seconds()?)?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        let critical = report
            .credential_health
            .findings
            .by_severity
            .get("critical")
            .copied()
            .unwrap_or_default();
        let warnings = report
            .credential_health
            .findings
            .by_severity
            .get("warning")
            .copied()
            .unwrap_or_default();
        let information = report
            .credential_health
            .findings
            .by_severity
            .get("information")
            .copied()
            .unwrap_or_default();
        println!("Vault posture at revision {}", report.revision);
        println!(
            "Inventory: {} entries, {} expired, {} expiring within 30 days, {} logins without TOTP",
            report.inventory.total_entries,
            report.inventory.expired_entries,
            report.inventory.expiring_within_30_days,
            report.inventory.login_entries_without_totp
        );
        println!("Audit history: valid ({} events)", report.audit_event_count);
        println!(
            "Credential health: {} critical, {} warning, {} informational findings",
            critical, warnings, information
        );
        println!(
            "Policy `{}`: {} violation(s)",
            report.policy.profile,
            report.policy.violations.by_severity.values().sum::<usize>()
        );
    }
    if !report.passes(threshold) {
        bail!("vault posture findings meet the configured failure threshold");
    }
    Ok(())
}

fn initialize(path: &Path) -> Result<()> {
    let first = prompt_secret("New vault passphrase: ")?;
    let confirmation = prompt_secret("Confirm vault passphrase: ")?;
    if first != confirmation {
        bail!("passphrases did not match");
    }
    let settings = ConfigStore::default_path()
        .ok()
        .map(ConfigStore::new)
        .map(|store| store.load())
        .transpose()?
        .map(|config| config.vault)
        .unwrap_or_default();
    let repository = VaultRepository::initialize_with_settings(path, first.to_string(), settings)?;
    println!("Created encrypted vault: {}", repository.path().display());
    Ok(())
}

#[derive(Clone, Debug, Serialize)]
struct EntryListRow {
    id: Uuid,
    kind: EntryKind,
    title: String,
    tags: Vec<String>,
    favorite: bool,
    created_at: i64,
    updated_at: i64,
    expires_at: Option<i64>,
    has_totp: bool,
    custom_field_count: usize,
}

fn entry_list_rows(document: &super::model::VaultDocument) -> Vec<EntryListRow> {
    let mut entries: Vec<_> = document.entries.values().collect();
    entries.sort_by(|left, right| {
        right
            .favorite
            .cmp(&left.favorite)
            .then_with(|| left.title.to_lowercase().cmp(&right.title.to_lowercase()))
    });
    entries
        .into_iter()
        .map(|entry| EntryListRow {
            id: entry.id,
            kind: entry.kind,
            title: entry.title.clone(),
            tags: entry.tags.iter().cloned().collect(),
            favorite: entry.favorite,
            created_at: entry.created_at,
            updated_at: entry.updated_at,
            expires_at: entry.expires_at,
            has_totp: matches!(
                &entry.data,
                EntryData::Login(login) if login.totp_secret.is_some()
            ),
            custom_field_count: entry.custom_fields.len(),
        })
        .collect()
}

fn list_entries(path: &Path, as_json: bool) -> Result<()> {
    let repository = unlock(path)?;
    let entries = entry_list_rows(repository.document());
    if as_json {
        println!("{}", serde_json::to_string_pretty(&entries)?);
        return Ok(());
    }
    if entries.is_empty() {
        println!("Vault is empty. Add an entry with `cryptxt vault add`.");
        return Ok(());
    }
    for entry in entries {
        let favorite = if entry.favorite { "*" } else { " " };
        let tags = if entry.tags.is_empty() {
            String::new()
        } else {
            format!(" [{}]", entry.tags.to_vec().join(", "))
        };
        println!(
            "{favorite} {}  {:<18} {}{tags}",
            entry.id,
            entry.kind.label(),
            entry.title
        );
    }
    Ok(())
}

fn show_summary(path: &Path, as_json: bool) -> Result<()> {
    let repository = unlock(path)?;
    let report = super::summary::summarize(repository.document(), now_seconds()?)?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }
    println!("Vault {} at revision {}", report.vault_id, report.revision);
    println!(
        "Entries: {} ({} favorites); {} expired; {} expiring within 30 days",
        report.total_entries,
        report.favorite_entries,
        report.expired_entries,
        report.expiring_within_30_days
    );
    println!(
        "Logins without TOTP: {}; entries with custom fields: {}; retained entry revisions: {}",
        report.login_entries_without_totp,
        report.entries_with_custom_fields,
        report.retained_entry_revisions
    );
    println!("Entry types:");
    for (kind, count) in &report.entry_type_counts {
        println!("  {kind}: {count}");
    }
    println!("Audit events: {}", report.audit_event_count);
    Ok(())
}

fn show_health(
    path: &Path,
    as_json: bool,
    minimum_password_length: usize,
    fail_on_critical: bool,
) -> Result<()> {
    let repository = unlock(path)?;
    let report = super::health::analyze(
        repository.document(),
        super::health::HealthOptions {
            minimum_password_length,
            ..super::health::HealthOptions::default()
        },
        now_seconds()?,
    )?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }
    println!(
        "Security review: {} entries, {} credential fields, {} findings",
        report.scanned_entries,
        report.password_fields_checked,
        report.findings.len()
    );
    println!(
        "Critical: {}; warnings: {}; information: {}",
        report.critical_findings, report.warning_findings, report.information_findings
    );
    println!("Secret values are never included in this report.");
    for finding in &report.findings {
        println!(
            "[{}] {} — {} ({})",
            finding.severity.label(),
            finding.rule_id,
            finding.title,
            finding.entry_id
        );
        println!("  {}", finding.message);
        println!("  Recommended: {}", finding.recommendation);
    }
    if fail_on_critical && report.has_critical_findings() {
        bail!(
            "security review found {} critical credential issue(s)",
            report.critical_findings
        );
    }
    Ok(())
}

fn search_entries(
    path: &Path,
    input: &str,
    include_secrets: bool,
    exact_tags: bool,
    as_json: bool,
) -> Result<()> {
    let repository = unlock(path)?;
    let parsed = query::parse(input)?;
    let matches = repository.search(
        &parsed,
        now_seconds()?,
        &QueryOptions {
            include_secrets,
            exact_tags,
            ..QueryOptions::default()
        },
    );
    if as_json {
        println!("{}", serde_json::to_string_pretty(&matches)?);
        return Ok(());
    }
    for item in &matches {
        println!(
            "{}  {:<18} {} (score {})",
            item.entry_id,
            item.kind.label(),
            item.title,
            item.score
        );
    }
    println!("{} matching entries", matches.len());
    Ok(())
}

fn add_entry(path: &Path, command: AddCommand) -> Result<()> {
    let mut repository = unlock(path)?;
    let (mut entry, tags) = match command {
        AddCommand::Login {
            title,
            username,
            urls,
            tags,
            totp,
        } => {
            let password = prompt_secret("Password: ")?;
            let totp_secret = if totp {
                Some(SecretText::from_zeroizing(prompt_secret(
                    "TOTP Base32 secret: ",
                )?)?)
            } else {
                None
            };
            (
                VaultEntry::new(
                    EntryKind::Login,
                    title,
                    EntryData::Login(LoginData {
                        username: username.map(SecretText::new).transpose()?,
                        password: SecretText::from_zeroizing(password)?,
                        urls,
                        totp_secret,
                        notes: None,
                    }),
                )?,
                tags,
            )
        }
        AddCommand::Note {
            title,
            category,
            tags,
        } => {
            let body = prompt_secret("Secure note body: ")?;
            (
                VaultEntry::new(
                    EntryKind::SecureNote,
                    title,
                    EntryData::SecureNote(SecureNoteData {
                        body: SecretText::from_zeroizing(body)?,
                        category,
                    }),
                )?,
                tags,
            )
        }
        AddCommand::ApiToken {
            title,
            endpoint,
            scopes,
            expires_at,
            tags,
        } => (
            {
                let mut entry = VaultEntry::new(
                    EntryKind::ApiToken,
                    title,
                    EntryData::ApiToken(ApiTokenData {
                        token: SecretText::from_zeroizing(prompt_secret("API token: ")?)?,
                        endpoint,
                        scopes: scopes.into_iter().collect(),
                        expires_at,
                    }),
                )?;
                entry.expires_at = expires_at;
                entry
            },
            tags,
        ),
        AddCommand::Card {
            title,
            brand,
            month,
            year,
            tags,
        } => (
            VaultEntry::new(
                EntryKind::PaymentCard,
                title,
                EntryData::PaymentCard(PaymentCardData {
                    cardholder: Some(SecretText::from_zeroizing(prompt_secret("Cardholder: ")?)?),
                    number: SecretText::from_zeroizing(prompt_secret("Card number: ")?)?,
                    brand,
                    expiration_month: month,
                    expiration_year: year,
                    verification_code: Some(SecretText::from_zeroizing(prompt_secret(
                        "Verification code: ",
                    )?)?),
                    notes: None,
                }),
            )?,
            tags,
        ),
        AddCommand::SshKey {
            title,
            private_key_file,
            public_key,
            algorithm,
            tags,
        } => (
            VaultEntry::new(
                EntryKind::SshKey,
                title,
                EntryData::SshKey(SshKeyData {
                    public_key,
                    private_key: SecretText::from_zeroizing(read_secret_file(&private_key_file)?)?,
                    passphrase: if prompt_yes_no("Does the key have a passphrase? [y/N]: ")? {
                        Some(SecretText::from_zeroizing(prompt_secret(
                            "SSH key passphrase: ",
                        )?)?)
                    } else {
                        None
                    },
                    algorithm,
                }),
            )?,
            tags,
        ),
        AddCommand::Database {
            title,
            engine,
            host,
            port,
            database,
            username,
            tags,
        } => (
            VaultEntry::new(
                EntryKind::Database,
                title,
                EntryData::Database(DatabaseData {
                    engine,
                    host,
                    port,
                    database,
                    username: username.map(SecretText::new).transpose()?,
                    password: SecretText::from_zeroizing(prompt_secret("Database password: ")?)?,
                }),
            )?,
            tags,
        ),
        AddCommand::Identity {
            title,
            company,
            tags,
        } => {
            let email = prompt_optional_secret("Email (leave blank to skip): ")?;
            let phone = prompt_optional_secret("Phone (leave blank to skip): ")?;
            (
                VaultEntry::new(
                    EntryKind::Identity,
                    title,
                    EntryData::Identity(IdentityData {
                        email,
                        phone,
                        company,
                        notes: None,
                    }),
                )?,
                tags,
            )
        }
        AddCommand::License {
            title,
            product,
            vendor,
            expires_at,
            tags,
        } => {
            let mut entry = VaultEntry::new(
                EntryKind::SoftwareLicense,
                title,
                EntryData::SoftwareLicense(SoftwareLicenseData {
                    product,
                    license_key: SecretText::from_zeroizing(prompt_secret(
                        "Software license key: ",
                    )?)?,
                    vendor,
                    expires_at,
                }),
            )?;
            entry.expires_at = expires_at;
            (entry, tags)
        }
    };
    entry.set_tags(tags)?;
    let id = repository.add(entry)?;
    repository.commit()?;
    println!("Added entry {id}");
    Ok(())
}

fn show_entry(path: &Path, id: Uuid, reveal: bool) -> Result<()> {
    let mut repository = unlock(path)?;
    let entry = repository.get(id)?.clone();
    if reveal {
        repository.record_view(id)?;
        repository.commit()?;
    }
    println!("Title: {}", entry.title);
    println!("Type: {}", entry.kind.label());
    println!("ID: {}", entry.id);
    println!(
        "Tags: {}",
        entry.tags.iter().cloned().collect::<Vec<_>>().join(", ")
    );
    println!("Favorite: {}", entry.favorite);
    println!("Created: {}", entry.created_at);
    println!("Updated: {}", entry.updated_at);
    if let Some(expires) = entry.expires_at {
        println!("Expires: {expires}");
    }
    for (name, value) in entry.data.secret_values() {
        if reveal {
            println!("{name}: {}", value.expose());
        } else {
            println!("{name}: [REDACTED]");
        }
    }
    for (name, value) in &entry.custom_fields {
        println!(
            "custom:{name}: {}",
            if reveal { value.expose() } else { "[REDACTED]" }
        );
    }
    if !reveal {
        println!("Secret values are hidden. Re-run with --reveal to display them.");
    }
    Ok(())
}

fn show_entry_revisions(path: &Path, id: Uuid) -> Result<()> {
    let repository = unlock(path)?;
    let revisions = repository.entry_revisions(id)?;
    if revisions.is_empty() {
        println!("No retained revisions are available for entry {id}.");
        return Ok(());
    }
    for revision in revisions {
        println!(
            "revision={} captured_at={} type={} title={:?} deleted={}",
            revision.revision,
            revision.captured_at,
            revision.snapshot.kind.label(),
            revision.snapshot.title,
            revision.deleted
        );
    }
    println!("Secret values are never shown in revision listings.");
    Ok(())
}

fn restore_entry_revision(path: &Path, id: Uuid, revision: u64, confirmed: bool) -> Result<()> {
    if !confirmed {
        bail!("restoring an entry revision requires --yes");
    }
    let mut repository = unlock(path)?;
    repository.restore_entry_revision(id, revision)?;
    repository.commit()?;
    println!("Restored entry {id} from revision {revision}");
    Ok(())
}

fn remove_entry(path: &Path, id: Uuid, confirmed: bool) -> Result<()> {
    if !confirmed {
        bail!("removing an entry requires --yes");
    }
    let mut repository = unlock(path)?;
    repository.delete(id)?;
    repository.commit()?;
    println!("Removed entry {id}");
    Ok(())
}

fn update_metadata(
    path: &Path,
    id: Uuid,
    tags: Vec<String>,
    favorite: Option<bool>,
    expires: Option<String>,
) -> Result<()> {
    if tags.is_empty() && favorite.is_none() && expires.is_none() {
        bail!("specify at least one of --tag, --favorite, or --expires");
    }
    let mut repository = unlock(path)?;
    let mut entry = repository.get(id)?.clone();
    if !tags.is_empty() {
        entry.set_tags(tags)?;
    }
    if let Some(favorite) = favorite {
        entry.favorite = favorite;
    }
    if let Some(expires) = expires {
        entry.expires_at = if expires == "never" {
            None
        } else {
            Some(
                expires
                    .parse()
                    .context("--expires must be a Unix timestamp or `never`")?,
            )
        };
    }
    repository.update(entry)?;
    repository.commit()?;
    println!("Updated entry {id}");
    Ok(())
}

fn bulk_tag_entries(
    path: &Path,
    input: &str,
    add_tags: &[String],
    remove_tags: &[String],
    apply: bool,
) -> Result<()> {
    if add_tags.is_empty() && remove_tags.is_empty() {
        bail!("specify at least one --add-tag or --remove-tag value");
    }
    let mut repository = unlock(path)?;
    let parsed = query::parse(input)?;
    let matches = repository.search(&parsed, now_seconds()?, &QueryOptions::default());
    let ids: Vec<Uuid> = matches.iter().map(|item| item.entry_id).collect();
    if !apply {
        println!(
            "Matched {} entr(y/ies); no changes were made. Pass --apply to continue.",
            ids.len()
        );
        return Ok(());
    }
    let changed = repository.bulk_tag(&ids, add_tags, remove_tags)?;
    if changed > 0 {
        repository.commit()?;
    }
    println!("Updated tags on {changed} entr(y/ies)");
    Ok(())
}

fn bulk_favorite_entries(path: &Path, input: &str, favorite: bool, apply: bool) -> Result<()> {
    let mut repository = unlock(path)?;
    let parsed = query::parse(input)?;
    let matches = repository.search(&parsed, now_seconds()?, &QueryOptions::default());
    let ids: Vec<Uuid> = matches.iter().map(|item| item.entry_id).collect();
    let pending = ids
        .iter()
        .filter(|id| repository.document().entries[id].favorite != favorite)
        .count();
    if !apply {
        println!(
            "Matched {} entr(y/ies); {pending} would change. No changes were made. Pass --apply to continue.",
            ids.len()
        );
        return Ok(());
    }
    let changed = repository.bulk_favorite(&ids, favorite)?;
    if changed > 0 {
        repository.commit()?;
    }
    println!("Updated favorite state on {changed} entr(y/ies)");
    Ok(())
}

fn purge_expired_entries(path: &Path, before: Option<i64>, apply: bool) -> Result<()> {
    let cutoff = before.unwrap_or(now_seconds()?);
    let mut repository = unlock(path)?;
    let ids: Vec<Uuid> = repository
        .document()
        .entries
        .values()
        .filter(|entry| entry.is_expired_at(cutoff))
        .map(|entry| entry.id)
        .collect();
    if !apply {
        println!(
            "{} entr(y/ies) expired by {cutoff}; no entries were deleted. Pass --apply to continue.",
            ids.len()
        );
        return Ok(());
    }
    let deleted = repository.bulk_delete(&ids)?;
    if deleted > 0 {
        repository.commit()?;
    }
    println!("Deleted {deleted} expired entr(y/ies)");
    Ok(())
}

fn audit_vault(path: &Path, as_json: bool) -> Result<()> {
    let repository = unlock(path)?;
    let report = repository.audit(now_seconds()?);
    if as_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        if report.has_blocking_findings() {
            bail!("vault integrity audit has critical findings");
        }
        return Ok(());
    }
    println!(
        "Reviewed {} entries at revision {}",
        report.entries_reviewed, report.revision
    );
    for finding in &report.findings {
        let title = finding.title.as_deref().unwrap_or("Vault");
        println!(
            "[{}] {} — {}: {}",
            finding.severity.label(),
            finding.rule,
            title,
            finding.message
        );
    }
    println!(
        "Findings: {} critical, {} warning, {} recommendation, {} info",
        report.count(FindingSeverity::Critical),
        report.count(FindingSeverity::Warning),
        report.count(FindingSeverity::Recommendation),
        report.count(FindingSeverity::Info)
    );
    if report.has_blocking_findings() {
        bail!("vault integrity audit has critical findings");
    }
    Ok(())
}

fn show_events(path: &Path, after: u64, limit: usize, as_json: bool) -> Result<()> {
    if !(1..=10_000).contains(&limit) {
        bail!("event limit must be between 1 and 10,000");
    }
    let repository = unlock(path)?;
    let events = repository
        .document()
        .audit_events
        .iter()
        .filter(|event| event.sequence > after)
        .rev()
        .take(limit)
        .collect::<Vec<_>>();
    if as_json {
        println!("{}", serde_json::to_string_pretty(&events)?);
        return Ok(());
    }
    for event in events.iter().rev() {
        let entry = event
            .entry_id
            .map(|id| format!(" entry={id}"))
            .unwrap_or_default();
        println!(
            "{} {} {}{} | {} | sha256:{}",
            event.sequence,
            event.timestamp,
            event.action.label(),
            entry,
            event.summary,
            event.event_hash
        );
    }
    println!("{} audit event(s)", events.len());
    Ok(())
}

fn generate_totp(path: &Path, id: Uuid) -> Result<()> {
    let mut repository = unlock(path)?;
    let entry = repository.get(id)?;
    let EntryData::Login(login) = &entry.data else {
        bail!("TOTP is only supported for login entries");
    };
    let secret = login
        .totp_secret
        .as_ref()
        .context("entry does not contain a TOTP secret")?;
    let now = now_seconds()? as u64;
    let settings = repository.document().settings.clone();
    let code = totp::generate(
        secret.expose(),
        now,
        TotpConfig {
            digits: settings.default_totp_digits,
            period: settings.default_totp_period,
            algorithm: totp::TotpAlgorithm::Sha1,
        },
    )?;
    repository.record_totp_generated(id)?;
    repository.commit()?;
    println!(
        "{} (valid for {} seconds)",
        code.value, code.valid_for_seconds
    );
    Ok(())
}

fn enroll_totp(path: &Path, id: Uuid, account: Option<String>, issuer: &str) -> Result<()> {
    let mut repository = unlock(path)?;
    let mut entry = repository.get(id)?.clone();
    let account = account.unwrap_or_else(|| entry.title.clone());
    let settings = repository.document().settings.clone();
    let config = TotpConfig {
        digits: settings.default_totp_digits,
        period: settings.default_totp_period,
        algorithm: totp::TotpAlgorithm::Sha1,
    };
    let secret = totp::generate_secret();
    let uri = totp::provisioning_uri(&secret, &account, issuer, config)?;
    let EntryData::Login(login) = &mut entry.data else {
        bail!("TOTP can only be enrolled on login entries");
    };
    login.totp_secret = Some(SecretText::new(secret)?);
    repository.update(entry)?;
    repository.record_totp_generated(id)?;
    repository.commit()?;
    println!("Enrollment URI (contains the TOTP secret):\n{uri}");
    println!("Add this URI to the remote account's authenticator settings.");
    Ok(())
}

fn verify_totp(path: &Path, id: Uuid) -> Result<()> {
    let mut repository = unlock(path)?;
    let entry = repository.get(id)?;
    let EntryData::Login(login) = &entry.data else {
        bail!("TOTP is only supported for login entries");
    };
    let secret = login
        .totp_secret
        .as_ref()
        .context("entry does not contain a TOTP secret")?;
    let settings = repository.document().settings.clone();
    let candidate = prompt_secret("One-time code: ")?;
    let successful = totp::verify(
        secret.expose(),
        candidate.as_str(),
        now_seconds()? as u64,
        TotpConfig {
            digits: settings.default_totp_digits,
            period: settings.default_totp_period,
            algorithm: totp::TotpAlgorithm::Sha1,
        },
        1,
    )?;
    repository.record_totp_attempt(id, successful)?;
    repository.commit()?;
    if !successful {
        bail!("one-time code did not match");
    }
    println!("One-time code verified");
    Ok(())
}

fn rotate_passphrase(path: &Path) -> Result<()> {
    let mut repository = unlock(path)?;
    let first = prompt_secret("New vault passphrase: ")?;
    let confirmation = prompt_secret("Confirm new vault passphrase: ")?;
    if first != confirmation {
        bail!("passphrases did not match");
    }
    repository.change_passphrase(first.to_string())?;
    repository.commit()?;
    println!("Vault passphrase changed");
    Ok(())
}

fn show_history(path: &Path, as_json: bool) -> Result<()> {
    let repository = unlock(path)?;
    let snapshots = repository.snapshots()?;
    if as_json {
        #[derive(Serialize)]
        struct SnapshotHistoryRow {
            created_at: i64,
            encrypted_bytes: u64,
            sha256: String,
            file_name: String,
        }
        let rows: Vec<_> = snapshots
            .iter()
            .map(|snapshot| SnapshotHistoryRow {
                created_at: snapshot.metadata.created_at,
                encrypted_bytes: snapshot.metadata.encrypted_bytes,
                sha256: snapshot.metadata.sha256.clone(),
                file_name: snapshot
                    .ciphertext_path
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned(),
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&rows)?);
        return Ok(());
    }
    if snapshots.is_empty() {
        println!("No snapshots are available.");
        return Ok(());
    }
    for snapshot in &snapshots {
        println!(
            "{}  {} bytes  sha256:{}",
            snapshot.ciphertext_path.display(),
            snapshot.metadata.encrypted_bytes,
            snapshot.metadata.sha256
        );
    }
    Ok(())
}

fn restore(path: &Path, snapshot: &Path, confirmed: bool) -> Result<()> {
    if !confirmed {
        bail!("restoring a snapshot requires --yes");
    }
    let passphrase = prompt_secret("Current vault passphrase: ")?;
    let state = storage::VaultFileState::inspect(path)?;
    let (current, _) = storage::load(path, passphrase.to_string())?;
    let (restored, _) = storage::load(snapshot, passphrase.to_string())
        .context("snapshot cannot be opened with the current passphrase")?;
    if current.vault_id != restored.vault_id {
        bail!("snapshot belongs to a different vault");
    }
    if !state.still_matches()? {
        bail!("vault changed while the restore operation was being prepared");
    }
    backup::create_snapshot(path, current.settings.history_limit)?;
    backup::restore_snapshot(path, snapshot, true)?;
    let mut restored_repository = VaultRepository::open(path, passphrase.to_string())?;
    restored_repository.record_restored()?;
    restored_repository.commit()?;
    println!("Restored snapshot {}", snapshot.display());
    Ok(())
}

fn import(
    path: &Path,
    input: &Path,
    policy: DuplicatePolicy,
    format: ImportFormat,
    dry_run: bool,
) -> Result<()> {
    let mut repository = unlock(path)?;
    match format {
        ImportFormat::CryptxtJson => {
            let source = import_export::load_plaintext(input)?;
            let summary = repository.merge_import(&source, policy)?;
            if !dry_run {
                repository.commit()?;
            }
            println!(
                "{} {} entries and skipped {} conflicts from vault {}",
                if dry_run { "Would import" } else { "Imported" },
                summary.entries_imported,
                summary.entries_skipped,
                summary.source_vault_id
            );
        }
        ImportFormat::BitwardenCsv => {
            let table = migration::load_bitwarden_csv(input)?;
            let summary = repository.merge_bitwarden_csv(&table, policy)?;
            if !dry_run {
                repository.commit()?;
            }
            println!(
                "{} {} entries, replaced {}, skipped {}, and ignored {} unsupported record(s)",
                if dry_run { "Would import" } else { "Imported" },
                summary.entries_imported,
                summary.entries_replaced,
                summary.entries_skipped,
                summary.unsupported_records
            );
            for warning in &summary.warnings {
                eprintln!("import: {warning}");
            }
        }
        ImportFormat::LastpassCsv => {
            let table = migration::load_lastpass_csv(input)?;
            let summary = repository.merge_lastpass_csv(&table, policy)?;
            if !dry_run {
                repository.commit()?;
            }
            println!(
                "{} {} entries, replaced {}, skipped {}, and ignored {} unsupported record(s)",
                if dry_run { "Would import" } else { "Imported" },
                summary.entries_imported,
                summary.entries_replaced,
                summary.entries_skipped,
                summary.unsupported_records
            );
            for warning in &summary.warnings {
                eprintln!("import: {warning}");
            }
        }
        ImportFormat::KeepassCsv => {
            let table = migration::load_keepass_csv(input)?;
            let summary = repository.merge_keepass_csv(&table, policy)?;
            if !dry_run {
                repository.commit()?;
            }
            println!(
                "{} {} entries, replaced {}, skipped {}, and ignored {} unsupported record(s)",
                if dry_run { "Would import" } else { "Imported" },
                summary.entries_imported,
                summary.entries_replaced,
                summary.entries_skipped,
                summary.unsupported_records
            );
            for warning in &summary.warnings {
                eprintln!("import: {warning}");
            }
        }
    }
    Ok(())
}

fn export(path: &Path, output: &Path, plaintext: bool, confirmed: bool) -> Result<()> {
    let mut repository = unlock(path)?;
    let document = repository.export_snapshot()?;
    if plaintext {
        import_export::export_plaintext(&document, output, confirmed)?;
        repository.record_export_created("plaintext vault export created")?;
        repository.commit()?;
    } else {
        import_export::export_redacted(&document, output)?;
    }
    println!("Wrote export to {}", output.display());
    Ok(())
}

fn verify_vault(path: &Path) -> Result<()> {
    let passphrase = prompt_secret("Vault passphrase: ")?;
    let (document, state) = storage::load(path, passphrase.to_string())?;
    document.validate()?;
    println!(
        "Vault is valid: {} entries, revision {}, sha256:{}",
        document.entries.len(),
        document.revision,
        state.fingerprint
    );
    Ok(())
}

fn print_password(length: usize, no_symbols: bool, no_ambiguous: bool) -> Result<()> {
    if !(16..=4096).contains(&length) {
        bail!("password length must be between 16 and 4096 characters");
    }
    let generated = generator::generate_password(&PasswordOptions {
        length,
        symbols: !no_symbols,
        avoid_ambiguous: no_ambiguous,
        ..PasswordOptions::default()
    })?;
    println!("{}", generated.expose());
    Ok(())
}

fn print_passphrase(
    words: usize,
    separator: char,
    capitalize_random_words: bool,
    append_two_digits: bool,
    unique_words: bool,
) -> Result<()> {
    let generated = generator::generate_passphrase(&PassphraseOptions {
        words,
        separator,
        capitalize_random_words,
        append_two_digits,
        unique_words,
    })?;
    println!("{}", generated.expose());
    Ok(())
}

fn unlock(path: &Path) -> Result<VaultRepository> {
    let passphrase = prompt_secret("Vault passphrase: ")?;
    VaultRepository::open(path, passphrase.to_string())
}

fn prompt_secret(prompt: &str) -> Result<Zeroizing<String>> {
    let value =
        Zeroizing::new(rpassword::prompt_password(prompt).context("cannot read hidden input")?);
    if value.is_empty() {
        bail!("input cannot be empty");
    }
    Ok(value)
}

fn prompt_optional_secret(prompt: &str) -> Result<Option<SecretText>> {
    let value =
        Zeroizing::new(rpassword::prompt_password(prompt).context("cannot read hidden input")?);
    if value.is_empty() {
        Ok(None)
    } else {
        Ok(Some(SecretText::from_zeroizing(value)?))
    }
}

fn read_secret_file(path: &Path) -> Result<Zeroizing<String>> {
    storage::reject_symlink(path)?;
    let metadata = std::fs::metadata(path)
        .with_context(|| format!("cannot inspect private key file {}", path.display()))?;
    if !metadata.is_file() {
        bail!("private key input must be a regular file");
    }
    if metadata.len() > MAX_SECRET_BYTES as u64 {
        bail!("private key file exceeds the 1 MiB safety limit");
    }
    let file = std::fs::File::open(path)
        .with_context(|| format!("cannot open private key file {}", path.display()))?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(metadata.len() as usize));
    file.take(MAX_SECRET_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .context("cannot read private key file")?;
    if bytes.len() > MAX_SECRET_BYTES {
        bail!("private key file exceeds the 1 MiB safety limit");
    }
    let value = std::str::from_utf8(&bytes).context("private key file must use UTF-8 encoding")?;
    Ok(Zeroizing::new(value.to_owned()))
}

fn prompt_yes_no(prompt: &str) -> Result<bool> {
    print!("{prompt}");
    std::io::stdout()
        .flush()
        .context("cannot display confirmation prompt")?;
    let mut answer = String::new();
    std::io::stdin()
        .read_line(&mut answer)
        .context("cannot read confirmation")?;
    Ok(matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

fn now_seconds() -> Result<i64> {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before the Unix epoch")?
        .as_secs();
    i64::try_from(seconds).context("system clock value is outside the supported range")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::totp::TotpAlgorithm;
    use clap::Parser;

    #[derive(clap::Parser)]
    struct TestCli {
        #[command(subcommand)]
        command: RootCommand,
    }

    #[derive(clap::Subcommand)]
    enum RootCommand {
        Vault {
            #[command(subcommand)]
            command: VaultCommand,
        },
    }

    #[test]
    fn generated_password_policy_has_a_minimum_and_maximum() {
        assert!(print_password(15, false, false).is_err());
        assert!(print_password(4097, false, false).is_err());
    }

    #[test]
    fn vault_subcommands_parse_without_secret_arguments() {
        let parsed = TestCli::try_parse_from([
            "cryptxt",
            "vault",
            "add",
            "--vault",
            "vault.age",
            "login",
            "mail",
            "--username",
            "operator",
            "--url",
            "https://example.invalid",
        ]);
        assert!(parsed.is_ok());
    }

    #[test]
    fn safe_bulk_and_revision_commands_parse_with_explicit_apply_flags() {
        assert!(TestCli::try_parse_from([
            "cryptxt",
            "vault",
            "bulk-tag",
            "--vault",
            "vault.age",
            "type:login",
            "--add-tag",
            "team",
        ])
        .is_ok());
        assert!(TestCli::try_parse_from([
            "cryptxt",
            "vault",
            "purge-expired",
            "--vault",
            "vault.age",
            "--apply",
        ])
        .is_ok());
        assert!(TestCli::try_parse_from([
            "cryptxt",
            "vault",
            "bulk-favorite",
            "--vault",
            "vault.age",
            "type:login",
            "--state",
            "favorite",
        ])
        .is_ok());
        assert!(TestCli::try_parse_from([
            "cryptxt",
            "vault",
            "bulk-favorite",
            "--vault",
            "vault.age",
            "tag:old",
            "--state",
            "unfavorite",
            "--apply",
        ])
        .is_ok());
        let id = Uuid::new_v4().to_string();
        assert!(TestCli::try_parse_from([
            "cryptxt",
            "vault",
            "versions",
            "--vault",
            "vault.age",
            &id,
        ])
        .is_ok());
        assert!(TestCli::try_parse_from([
            "cryptxt",
            "vault",
            "rollback",
            "--vault",
            "vault.age",
            &id,
            "3",
            "--yes",
        ])
        .is_ok());
    }

    #[test]
    fn import_formats_and_recipient_profile_commands_are_available() {
        assert!(TestCli::try_parse_from([
            "cryptxt",
            "vault",
            "import",
            "--vault",
            "vault.age",
            "export.csv",
            "--format",
            "lastpass-csv",
        ])
        .is_ok());
        assert!(TestCli::try_parse_from([
            "cryptxt",
            "vault",
            "import",
            "--vault",
            "vault.age",
            "keepass-export.csv",
            "--format",
            "keepass-csv",
            "--dry-run",
        ])
        .is_ok());
        assert!(TestCli::try_parse_from([
            "cryptxt",
            "vault",
            "config",
            "add-recipient",
            "release-team",
            "age1example",
        ])
        .is_ok());
        assert!(TestCli::try_parse_from([
            "cryptxt",
            "vault",
            "config",
            "set-entry-history-limit",
            "40",
        ])
        .is_ok());
        assert!(TestCli::try_parse_from([
            "cryptxt",
            "vault",
            "config",
            "add-scan-rule",
            "custom.centrion.token",
            "ctrn_live_",
            "--minimum-token-length",
            "32",
            "--severity",
            "critical",
        ])
        .is_ok());
    }

    #[test]
    fn audit_events_and_summary_commands_support_machine_output() {
        assert!(TestCli::try_parse_from([
            "cryptxt",
            "vault",
            "list",
            "--vault",
            "vault.age",
            "--json",
        ])
        .is_ok());
        assert!(TestCli::try_parse_from([
            "cryptxt",
            "vault",
            "search",
            "--vault",
            "vault.age",
            "type:login",
            "--json",
        ])
        .is_ok());
        assert!(TestCli::try_parse_from([
            "cryptxt",
            "vault",
            "audit",
            "--vault",
            "vault.age",
            "--json",
        ])
        .is_ok());
        assert!(TestCli::try_parse_from([
            "cryptxt",
            "vault",
            "events",
            "--vault",
            "vault.age",
            "--after",
            "12",
            "--limit",
            "50",
            "--json",
        ])
        .is_ok());
        assert!(TestCli::try_parse_from(["cryptxt", "vault", "summary", "--json",]).is_ok());
        assert!(TestCli::try_parse_from([
            "cryptxt",
            "vault",
            "health",
            "--vault",
            "vault.age",
            "--minimum-password-length",
            "20",
            "--fail-on-critical",
            "--json",
        ])
        .is_ok());
        assert!(TestCli::try_parse_from([
            "cryptxt",
            "vault",
            "policy",
            "--vault",
            "vault.age",
            "--policy-file",
            "team.json",
            "--json",
        ])
        .is_ok());
        assert!(TestCli::try_parse_from([
            "cryptxt",
            "vault",
            "policy-template",
            "team-policy.json",
            "--profile",
            "team",
        ])
        .is_ok());
    }

    #[test]
    fn machine_readable_list_and_search_rows_never_include_secrets() {
        let mut document = super::super::model::VaultDocument::new().unwrap();
        let entry = VaultEntry::new(
            EntryKind::Login,
            "mail",
            EntryData::Login(LoginData {
                username: Some(SecretText::new("operator@example.invalid").unwrap()),
                password: SecretText::new("private-password-value").unwrap(),
                urls: vec!["https://mail.example.invalid".to_owned()],
                totp_secret: None,
                notes: None,
            }),
        )
        .unwrap();
        document.insert_entry(entry).unwrap();

        let rows = entry_list_rows(&document);
        let query = query::parse("mail").unwrap();
        let matches = query::search(
            &document,
            &query,
            now_seconds().unwrap(),
            &QueryOptions::default(),
        );
        let json = format!(
            "{}{}",
            serde_json::to_string(&rows).unwrap(),
            serde_json::to_string(&matches).unwrap()
        );
        assert!(json.contains("mail"));
        assert!(!json.contains("operator@example.invalid"));
        assert!(!json.contains("private-password-value"));
    }

    #[test]
    fn duplicate_policy_maps_without_ambiguity() {
        assert_eq!(
            DuplicatePolicy::from(CliDuplicatePolicy::Fail),
            DuplicatePolicy::Fail
        );
    }

    #[test]
    fn default_totp_configuration_remains_interoperable() {
        let config = TotpConfig::default();
        assert_eq!(config.algorithm, TotpAlgorithm::Sha1);
        assert_eq!(totp::generate_secret().len(), 32);
    }
}
