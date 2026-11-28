use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use age::x25519::Recipient;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

use crate::manifest::ManifestAlgorithm;
use crate::scanner::CustomTokenRule;
use crate::vault::model::VaultSettings;
use crate::vault::policy::PolicyProfile;

pub const CONFIG_SCHEMA_VERSION: u16 = 1;
const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutputMode {
    Human,
    Json,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ScannerConfig {
    pub include_hidden: bool,
    pub scan_binary_files: bool,
    pub max_file_bytes: u64,
    pub max_files: usize,
    pub max_findings: usize,
    pub excluded_names: BTreeSet<String>,
    pub custom_rules: Vec<CustomTokenRule>,
}

impl Default for ScannerConfig {
    fn default() -> Self {
        Self {
            include_hidden: false,
            scan_binary_files: false,
            max_file_bytes: 5 * 1024 * 1024,
            max_files: 100_000,
            max_findings: 10_000,
            excluded_names: [
                ".git",
                ".hg",
                ".svn",
                "target",
                "node_modules",
                ".next",
                ".venv",
                "venv",
                "vendor",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
            custom_rules: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ArchiveConfig {
    pub excluded_directory_names: Vec<String>,
    pub include_patterns: Vec<String>,
    pub exclude_patterns: Vec<String>,
    pub max_files: usize,
    pub max_total_bytes: u64,
    pub extract_max_entries: usize,
    pub extract_max_file_bytes: u64,
    pub extract_max_total_bytes: u64,
}

impl Default for ArchiveConfig {
    fn default() -> Self {
        Self {
            excluded_directory_names: vec![
                ".git".to_owned(),
                "target".to_owned(),
                "node_modules".to_owned(),
                ".next".to_owned(),
            ],
            include_patterns: Vec::new(),
            exclude_patterns: Vec::new(),
            max_files: 100_000,
            max_total_bytes: 1024 * 1024 * 1024 * 1024,
            extract_max_entries: 100_000,
            extract_max_file_bytes: 2 * 1024 * 1024 * 1024,
            extract_max_total_bytes: 20 * 1024 * 1024 * 1024,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct CryptxtConfig {
    pub schema_version: u16,
    pub default_vault: Option<PathBuf>,
    pub policy_profile: PolicyProfile,
    pub output_mode: OutputMode,
    pub manifest_algorithm: ManifestAlgorithm,
    pub vault: VaultSettings,
    pub scanner: ScannerConfig,
    pub archive: ArchiveConfig,
    pub recipient_profiles: BTreeMap<String, Vec<String>>,
}

impl Default for CryptxtConfig {
    fn default() -> Self {
        Self {
            schema_version: CONFIG_SCHEMA_VERSION,
            default_vault: None,
            policy_profile: PolicyProfile::Personal,
            output_mode: OutputMode::Human,
            manifest_algorithm: ManifestAlgorithm::Sha256,
            vault: VaultSettings::default(),
            scanner: ScannerConfig::default(),
            archive: ArchiveConfig::default(),
            recipient_profiles: BTreeMap::new(),
        }
    }
}

impl CryptxtConfig {
    pub fn validate(&self) -> Result<()> {
        if self.schema_version != CONFIG_SCHEMA_VERSION {
            bail!(
                "unsupported CryptXT config schema {}; this build supports {}",
                self.schema_version,
                CONFIG_SCHEMA_VERSION
            );
        }
        if self
            .default_vault
            .as_ref()
            .is_some_and(|path| path.as_os_str().is_empty())
        {
            bail!("default vault path cannot be empty");
        }
        if !(6..=8).contains(&self.vault.default_totp_digits) {
            bail!("default TOTP digits must be between 6 and 8");
        }
        if !(15..=120).contains(&self.vault.default_totp_period) {
            bail!("default TOTP period must be between 15 and 120 seconds");
        }
        if self.vault.history_limit > 1000 {
            bail!("snapshot history limit cannot exceed 1000 revisions");
        }
        if self.scanner.max_file_bytes == 0 || self.scanner.max_file_bytes > 1024 * 1024 * 1024 {
            bail!("scan max file size must be between 1 byte and 1 GiB");
        }
        if self.scanner.max_files == 0 || self.scanner.max_files > 1_000_000 {
            bail!("scan max file count must be between 1 and 1,000,000");
        }
        if self.scanner.max_findings == 0 || self.scanner.max_findings > 100_000 {
            bail!("scan max findings must be between 1 and 100,000");
        }
        validate_names(&self.scanner.excluded_names)?;
        if self.scanner.custom_rules.len() > 256 {
            bail!("configuration cannot contain more than 256 custom scan rules");
        }
        let mut rule_ids = BTreeSet::new();
        for rule in &self.scanner.custom_rules {
            rule.validate()?;
            if !rule_ids.insert(&rule.id) {
                bail!("configuration contains duplicate custom scan rule IDs");
            }
        }
        validate_names(
            &self
                .archive
                .excluded_directory_names
                .iter()
                .cloned()
                .collect(),
        )?;
        if self.archive.max_files == 0 || self.archive.max_files > 1_000_000 {
            bail!("archive max files must be between 1 and 1,000,000");
        }
        if self.archive.extract_max_entries == 0 || self.archive.extract_max_entries > 1_000_000 {
            bail!("archive extract entry limit must be between 1 and 1,000,000");
        }
        if self.archive.max_total_bytes == 0
            || self.archive.extract_max_file_bytes == 0
            || self.archive.extract_max_total_bytes == 0
        {
            bail!("archive byte limits must be greater than zero");
        }
        for pattern in self
            .archive
            .include_patterns
            .iter()
            .chain(&self.archive.exclude_patterns)
        {
            validate_pattern(pattern)?;
        }
        validate_recipient_profiles(&self.recipient_profiles)?;
        Ok(())
    }

    pub fn add_recipient(&mut self, profile: &str, recipient: &str) -> Result<()> {
        let profile = normalize_profile_name(profile)?;
        validate_recipient_key(recipient)?;
        let recipients = self.recipient_profiles.entry(profile).or_default();
        if recipients.iter().any(|current| current == recipient) {
            bail!("recipient is already in that encryption profile");
        }
        if recipients.len() >= 64 {
            bail!("an encryption profile cannot contain more than 64 recipients");
        }
        recipients.push(recipient.to_owned());
        Ok(())
    }

    pub fn remove_recipient(&mut self, profile: &str, recipient: &str) -> Result<()> {
        let profile = normalize_profile_name(profile)?;
        let recipients = self
            .recipient_profiles
            .get_mut(&profile)
            .context("encryption profile does not exist")?;
        let before = recipients.len();
        recipients.retain(|current| current != recipient);
        if recipients.len() == before {
            bail!("recipient is not in that encryption profile");
        }
        if recipients.is_empty() {
            self.recipient_profiles.remove(&profile);
        }
        Ok(())
    }

    pub fn recipients_for_profile(&self, profile: &str) -> Result<&[String]> {
        let profile = normalize_profile_name(profile)?;
        self.recipient_profiles
            .get(&profile)
            .map(Vec::as_slice)
            .context("encryption profile does not exist")
    }
}

fn validate_recipient_profiles(profiles: &BTreeMap<String, Vec<String>>) -> Result<()> {
    if profiles.len() > 128 {
        bail!("configuration cannot contain more than 128 encryption profiles");
    }
    for (name, recipients) in profiles {
        if normalize_profile_name(name)? != *name {
            bail!("encryption profile names must be lowercase and normalized");
        }
        if recipients.is_empty() || recipients.len() > 64 {
            bail!("each encryption profile must contain between 1 and 64 recipients");
        }
        let mut unique = BTreeSet::new();
        for recipient in recipients {
            validate_recipient_key(recipient)?;
            if !unique.insert(recipient) {
                bail!("encryption profile contains a duplicate recipient");
            }
        }
    }
    Ok(())
}

fn normalize_profile_name(profile: &str) -> Result<String> {
    let normalized = profile.trim().to_ascii_lowercase();
    if normalized.is_empty()
        || normalized.len() > 64
        || !normalized
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"-_".contains(&byte))
        || !normalized
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_lowercase)
    {
        bail!("profile name must start with a letter and contain only letters, digits, '-' or '_'");
    }
    Ok(normalized)
}

fn validate_recipient_key(recipient: &str) -> Result<()> {
    if recipient.trim() != recipient || Recipient::from_str(recipient).is_err() {
        bail!("recipient must be a valid age X25519 public key");
    }
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConfigStore {
    path: PathBuf,
}

impl ConfigStore {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    pub fn default_path() -> Result<PathBuf> {
        if let Some(path) = env::var_os("XDG_CONFIG_HOME") {
            return Ok(PathBuf::from(path).join("centrion/cryptxt/config.json"));
        }
        #[cfg(windows)]
        if let Some(path) = env::var_os("APPDATA") {
            return Ok(PathBuf::from(path).join("Centrion/CryptXT/config.json"));
        }
        let home = env::var_os("HOME").context("HOME is not set; pass an explicit config path")?;
        Ok(PathBuf::from(home).join(".config/centrion/cryptxt/config.json"))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn load(&self) -> Result<CryptxtConfig> {
        match fs::symlink_metadata(&self.path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(CryptxtConfig::default()),
            Err(error) => {
                Err(error).with_context(|| format!("cannot inspect config {}", self.path.display()))
            }
            Ok(metadata) if metadata.file_type().is_symlink() => {
                bail!(
                    "refusing to follow symbolic link config {}",
                    self.path.display()
                )
            }
            Ok(metadata) if !metadata.is_file() => bail!("config path must be a regular file"),
            Ok(metadata) if metadata.len() > MAX_CONFIG_BYTES => {
                bail!("config exceeds the 1 MiB safety limit")
            }
            Ok(_) => {
                let config: CryptxtConfig = serde_json::from_slice(
                    &fs::read(&self.path)
                        .with_context(|| format!("cannot read config {}", self.path.display()))?,
                )
                .context("config file is not valid CryptXT JSON")?;
                config.validate()?;
                Ok(config)
            }
        }
    }

    pub fn save(&self, config: &CryptxtConfig) -> Result<()> {
        config.validate()?;
        let parent = self
            .path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .context("config path must include a parent directory")?;
        create_private_directories(parent)?;
        match fs::symlink_metadata(&self.path) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                bail!(
                    "refusing to replace symbolic link config {}",
                    self.path.display()
                )
            }
            Ok(metadata) if !metadata.is_file() => {
                bail!("config destination must be a regular file")
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("cannot inspect config destination"),
            Ok(_) => {}
        }
        let mut temporary =
            NamedTempFile::new_in(parent).context("cannot create config staging file")?;
        set_private_file(temporary.as_file())?;
        serde_json::to_writer_pretty(&mut temporary, config).context("cannot encode config")?;
        temporary
            .as_file()
            .sync_all()
            .context("cannot flush config")?;
        temporary
            .persist(&self.path)
            .with_context(|| format!("cannot publish config {}", self.path.display()))?;
        sync_directory(parent)?;
        Ok(())
    }

    pub fn ensure(&self) -> Result<CryptxtConfig> {
        let config = self.load()?;
        if !self.path.exists() {
            self.save(&config)?;
        }
        Ok(config)
    }
}

fn validate_names(names: &BTreeSet<String>) -> Result<()> {
    if names.len() > 1024 {
        bail!("configuration contains too many excluded directory names");
    }
    for name in names {
        if name.is_empty() || name.len() > 255 || name.contains('/') || name.contains('\\') {
            bail!("excluded names must be simple file or directory names");
        }
    }
    Ok(())
}

fn validate_pattern(pattern: &str) -> Result<()> {
    if pattern.is_empty()
        || pattern.len() > 4096
        || pattern.starts_with('/')
        || pattern.contains('\\')
        || pattern.contains('\0')
        || pattern.split('/').any(|part| part == "..")
    {
        bail!("archive pattern is empty, absolute, or unsafe");
    }
    Ok(())
}

fn create_private_directories(path: &Path) -> Result<()> {
    if path.exists() {
        let metadata = fs::symlink_metadata(path)
            .with_context(|| format!("cannot inspect config directory {}", path.display()))?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            bail!("config parent must be a real directory");
        }
        return Ok(());
    }
    fs::create_dir_all(path)
        .with_context(|| format!("cannot create config directory {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .context("cannot restrict config directory permissions")?;
    }
    Ok(())
}

#[cfg(unix)]
fn set_private_file(file: &File) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .context("cannot restrict config file permissions")
}

#[cfg(not(unix))]
fn set_private_file(_file: &File) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
fn sync_directory(path: &Path) -> Result<()> {
    File::open(path)
        .and_then(|directory| directory.sync_all())
        .with_context(|| format!("cannot sync config directory {}", path.display()))
}

#[cfg(not(unix))]
fn sync_directory(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn config_round_trip_contains_settings_but_no_secret_values() {
        let directory = tempdir().unwrap();
        let store = ConfigStore::new(directory.path().join("nested/config.json"));
        let mut config = CryptxtConfig {
            default_vault: Some(PathBuf::from("./private-vault.age")),
            policy_profile: PolicyProfile::HighSecurity,
            ..CryptxtConfig::default()
        };
        config.scanner.max_files = 20_000;
        store.save(&config).unwrap();
        let loaded = store.load().unwrap();
        assert_eq!(loaded, config);
        let encoded = fs::read_to_string(store.path()).unwrap();
        assert!(!encoded.to_ascii_lowercase().contains("passphrase"));
    }

    #[test]
    fn recipient_profiles_validate_public_keys_and_normalize_names() {
        let identity = age::x25519::Identity::generate();
        let recipient = identity.to_public().to_string();
        let mut config = CryptxtConfig::default();
        config.add_recipient(" Team-A ", &recipient).unwrap();
        config.validate().unwrap();
        assert_eq!(
            config.recipients_for_profile("team-a").unwrap(),
            std::slice::from_ref(&recipient)
        );
        assert!(config.add_recipient("team-a", &recipient).is_err());
        assert!(config.add_recipient("team-a", "not-a-recipient").is_err());
        assert!(config.add_recipient("../team", &recipient).is_err());

        config.remove_recipient("TEAM-A", &recipient).unwrap();
        assert!(config.recipient_profiles.is_empty());
        assert!(config.recipients_for_profile("team-a").is_err());
    }

    #[test]
    fn recipient_profile_round_trip_preserves_only_public_keys() {
        let directory = tempdir().unwrap();
        let store = ConfigStore::new(directory.path().join("config.json"));
        let identity = age::x25519::Identity::generate();
        let recipient = identity.to_public().to_string();
        let mut config = CryptxtConfig::default();
        config.add_recipient("release-team", &recipient).unwrap();
        store.save(&config).unwrap();

        let encoded = fs::read_to_string(store.path()).unwrap();
        assert!(encoded.contains(&recipient));
        assert!(!encoded.contains("AGE-SECRET-KEY"));
        assert_eq!(store.load().unwrap(), config);
    }

    #[test]
    fn malformed_or_oversized_recipient_profiles_fail_config_validation() {
        let identity = age::x25519::Identity::generate();
        let recipient = identity.to_public().to_string();
        let mut config = CryptxtConfig::default();
        config
            .recipient_profiles
            .insert("Bad Name".to_owned(), vec![recipient.clone()]);
        assert!(config.validate().is_err());

        config.recipient_profiles.clear();
        config
            .recipient_profiles
            .insert("valid".to_owned(), vec![recipient.clone(), recipient]);
        assert!(config.validate().is_err());
    }

    #[test]
    fn organization_scan_rules_are_validated_and_persisted() {
        let directory = tempdir().unwrap();
        let store = ConfigStore::new(directory.path().join("config.json"));
        let mut config = CryptxtConfig::default();
        config.scanner.custom_rules.push(CustomTokenRule {
            id: "custom.centrion.deploy".to_owned(),
            prefix: "ctrn_deploy_".to_owned(),
            minimum_token_length: 32,
            severity: crate::scanner::SecretSeverity::Critical,
            recommendation: "Rotate the deployment credential.".to_owned(),
        });
        store.save(&config).unwrap();
        assert_eq!(store.load().unwrap(), config);

        config.scanner.custom_rules[0].id = "invalid id".to_owned();
        assert!(config.validate().is_err());
    }

    #[test]
    fn missing_config_returns_defaults_without_creating_it() {
        let directory = tempdir().unwrap();
        let store = ConfigStore::new(directory.path().join("absent.json"));
        assert_eq!(store.load().unwrap(), CryptxtConfig::default());
        assert!(!store.path().exists());
    }

    #[test]
    fn ensure_creates_private_config_and_directory_modes() {
        let directory = tempdir().unwrap();
        let store = ConfigStore::new(directory.path().join("config/config.json"));
        store.ensure().unwrap();
        assert!(store.path().is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(store.path()).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                fs::metadata(store.path().parent().unwrap())
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
        }
    }

    #[test]
    fn invalid_paths_and_limits_are_rejected() {
        let mut config = CryptxtConfig::default();
        config.scanner.max_file_bytes = 0;
        assert!(config.validate().is_err());
        config = CryptxtConfig::default();
        config
            .archive
            .exclude_patterns
            .push("../private/**".to_owned());
        assert!(config.validate().is_err());
    }

    #[cfg(unix)]
    #[test]
    fn config_symlinks_are_rejected() {
        use std::os::unix::fs::symlink;
        let directory = tempdir().unwrap();
        let actual = directory.path().join("actual.json");
        fs::write(&actual, b"{}").unwrap();
        let link = directory.path().join("config.json");
        symlink(&actual, &link).unwrap();
        assert!(ConfigStore::new(link).load().is_err());
    }
}
