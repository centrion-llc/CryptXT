use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use age::x25519::Identity;
use anyhow::{Context, Result};
use serde::Serialize;
use zeroize::Zeroizing;

use crate::config::ConfigStore;
use crate::vault::storage::MAX_ENCRYPTED_VAULT_BYTES;

const MAX_IDENTITY_FILE_BYTES: u64 = 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticStatus {
    Pass,
    Info,
    Warning,
    Failure,
}

impl DiagnosticStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Info => "INFO",
            Self::Warning => "WARN",
            Self::Failure => "FAIL",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DiagnosticCheck {
    pub name: String,
    pub status: DiagnosticStatus,
    pub detail: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DoctorReport {
    pub version: String,
    pub operating_system: String,
    pub architecture: String,
    pub checks: Vec<DiagnosticCheck>,
}

impl DoctorReport {
    pub fn count(&self, status: DiagnosticStatus) -> usize {
        self.checks
            .iter()
            .filter(|check| check.status == status)
            .count()
    }

    pub fn has_failures(&self) -> bool {
        self.count(DiagnosticStatus::Failure) > 0
    }

    pub fn has_warnings(&self) -> bool {
        self.count(DiagnosticStatus::Warning) > 0
    }

    pub fn passes(&self, strict: bool) -> bool {
        !self.has_failures() && (!strict || !self.has_warnings())
    }

    pub fn summary(&self) -> String {
        format!(
            "{} pass, {} info, {} warning, {} failure",
            self.count(DiagnosticStatus::Pass),
            self.count(DiagnosticStatus::Info),
            self.count(DiagnosticStatus::Warning),
            self.count(DiagnosticStatus::Failure)
        )
    }
}

pub fn diagnose(
    config_path: &Path,
    vault_override: Option<&Path>,
    identity_paths: &[PathBuf],
) -> DoctorReport {
    let mut report = DoctorReport {
        version: env!("CARGO_PKG_VERSION").to_owned(),
        operating_system: std::env::consts::OS.to_owned(),
        architecture: std::env::consts::ARCH.to_owned(),
        checks: Vec::new(),
    };
    let runtime_detail = format!(
        "CryptXT {} running on {} ({})",
        report.version, report.operating_system, report.architecture
    );
    push_check(
        &mut report,
        "runtime",
        DiagnosticStatus::Pass,
        runtime_detail,
    );

    let store = ConfigStore::new(config_path.to_owned());
    let config = match store.load() {
        Ok(config) => {
            if config_path.exists() {
                push_check(
                    &mut report,
                    "config",
                    DiagnosticStatus::Pass,
                    "configuration file is readable and valid".to_owned(),
                );
                check_private_file_mode(&mut report, "config permissions", config_path);
                if let Some(parent) = config_path.parent() {
                    check_private_directory_mode(
                        &mut report,
                        "config directory permissions",
                        parent,
                    );
                }
            } else {
                push_check(
                    &mut report,
                    "config",
                    DiagnosticStatus::Info,
                    "no config file; built-in defaults are active".to_owned(),
                );
            }
            config
        }
        Err(error) => {
            push_check(
                &mut report,
                "config",
                DiagnosticStatus::Failure,
                safe_error(&error),
            );
            crate::config::CryptxtConfig::default()
        }
    };

    let selected_vault = vault_override.or(config.default_vault.as_deref());
    match selected_vault {
        Some(path) => inspect_vault(&mut report, path),
        None => push_check(
            &mut report,
            "vault",
            DiagnosticStatus::Info,
            "no vault path was supplied or configured".to_owned(),
        ),
    }

    if identity_paths.is_empty() {
        push_check(
            &mut report,
            "identities",
            DiagnosticStatus::Info,
            "no private identity files were selected for inspection".to_owned(),
        );
    } else {
        for path in identity_paths {
            inspect_identity(&mut report, path);
        }
    }

    push_check(
        &mut report,
        "scope",
        DiagnosticStatus::Info,
        "diagnostics inspect local file structure and permissions; they do not unlock or authenticate encrypted content".to_owned(),
    );
    report
}

fn inspect_vault(report: &mut DoctorReport, path: &Path) {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            push_check(
                report,
                "vault",
                DiagnosticStatus::Warning,
                format!("selected vault does not exist: {}", path.display()),
            );
            return;
        }
        Err(error) => {
            push_check(
                report,
                "vault",
                DiagnosticStatus::Failure,
                format!("cannot inspect selected vault: {error}"),
            );
            return;
        }
    };

    if metadata.file_type().is_symlink() {
        push_check(
            report,
            "vault",
            DiagnosticStatus::Failure,
            "selected vault is a symbolic link".to_owned(),
        );
        return;
    }
    if !metadata.is_file() {
        push_check(
            report,
            "vault",
            DiagnosticStatus::Failure,
            "selected vault is not a regular file".to_owned(),
        );
        return;
    }
    if metadata.len() == 0 || metadata.len() > MAX_ENCRYPTED_VAULT_BYTES {
        push_check(
            report,
            "vault",
            DiagnosticStatus::Failure,
            format!(
                "selected vault size is outside the supported range ({} bytes)",
                metadata.len()
            ),
        );
        return;
    }

    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(error) => {
            push_check(
                report,
                "vault",
                DiagnosticStatus::Failure,
                format!("cannot read selected vault: {error}"),
            );
            return;
        }
    };
    let mut header = [0u8; 64];
    let count = match file.read(&mut header) {
        Ok(count) => count,
        Err(error) => {
            push_check(
                report,
                "vault",
                DiagnosticStatus::Failure,
                format!("cannot read encrypted vault header: {error}"),
            );
            return;
        }
    };
    let header = &header[..count];
    if !header.starts_with(b"age-encryption.org/v1\n")
        && !header.starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----")
    {
        push_check(
            report,
            "vault",
            DiagnosticStatus::Failure,
            "selected file does not have a recognized age encryption header".to_owned(),
        );
        return;
    }
    push_check(
        report,
        "vault",
        DiagnosticStatus::Pass,
        format!(
            "encrypted vault header recognized ({} bytes); passphrase was not requested",
            metadata.len()
        ),
    );
    check_private_file_mode(report, "vault permissions", path);
}

fn inspect_identity(report: &mut DoctorReport, path: &Path) {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) => {
            push_check(
                report,
                "identity",
                DiagnosticStatus::Failure,
                format!("cannot inspect identity file {}: {error}", path.display()),
            );
            return;
        }
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        push_check(
            report,
            "identity",
            DiagnosticStatus::Failure,
            format!("identity path is not a regular file: {}", path.display()),
        );
        return;
    }
    if metadata.len() == 0 || metadata.len() > MAX_IDENTITY_FILE_BYTES {
        push_check(
            report,
            "identity",
            DiagnosticStatus::Failure,
            format!("identity file has an unsupported size: {}", path.display()),
        );
        return;
    }
    let content = match fs::read_to_string(path) {
        Ok(content) => Zeroizing::new(content),
        Err(error) => {
            push_check(
                report,
                "identity",
                DiagnosticStatus::Failure,
                format!("cannot read identity file {}: {error}", path.display()),
            );
            return;
        }
    };
    let is_valid = content
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .any(|line| Identity::from_str(line).is_ok());
    if !is_valid {
        push_check(
            report,
            "identity",
            DiagnosticStatus::Failure,
            format!(
                "no valid age X25519 identity was found in {}",
                path.display()
            ),
        );
        return;
    }
    push_check(
        report,
        "identity",
        DiagnosticStatus::Pass,
        format!("valid age identity found in {}", path.display()),
    );
    check_private_file_mode(report, "identity permissions", path);
}

fn check_private_file_mode(report: &mut DoctorReport, name: &str, path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        match fs::metadata(path) {
            Ok(metadata) if metadata.permissions().mode() & 0o077 == 0 => push_check(
                report,
                name,
                DiagnosticStatus::Pass,
                format!("{} is accessible only to its owner", path.display()),
            ),
            Ok(metadata) => push_check(
                report,
                name,
                DiagnosticStatus::Warning,
                format!(
                    "{} grants group or other users access (mode {:04o})",
                    path.display(),
                    metadata.permissions().mode() & 0o777
                ),
            ),
            Err(error) => push_check(
                report,
                name,
                DiagnosticStatus::Warning,
                format!("cannot inspect permissions for {}: {error}", path.display()),
            ),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        push_check(
            report,
            name,
            DiagnosticStatus::Info,
            "strict POSIX permission checks are not available on this platform".to_owned(),
        );
    }
}

fn check_private_directory_mode(report: &mut DoctorReport, name: &str, path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        match fs::metadata(path) {
            Ok(metadata) if metadata.is_dir() && metadata.permissions().mode() & 0o077 == 0 => {
                push_check(
                    report,
                    name,
                    DiagnosticStatus::Pass,
                    format!("{} is accessible only to its owner", path.display()),
                )
            }
            Ok(metadata) if metadata.is_dir() => push_check(
                report,
                name,
                DiagnosticStatus::Warning,
                format!(
                    "{} grants group or other users access (mode {:04o})",
                    path.display(),
                    metadata.permissions().mode() & 0o777
                ),
            ),
            Ok(_) => push_check(
                report,
                name,
                DiagnosticStatus::Failure,
                format!("{} is not a directory", path.display()),
            ),
            Err(error) => push_check(
                report,
                name,
                DiagnosticStatus::Warning,
                format!("cannot inspect permissions for {}: {error}", path.display()),
            ),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        push_check(
            report,
            name,
            DiagnosticStatus::Info,
            "strict POSIX permission checks are not available on this platform".to_owned(),
        );
    }
}

fn safe_error(error: &anyhow::Error) -> String {
    format!("configuration could not be loaded: {error:#}")
}

fn push_check(report: &mut DoctorReport, name: &str, status: DiagnosticStatus, detail: String) {
    report.checks.push(DiagnosticCheck {
        name: name.to_owned(),
        status,
        detail,
    });
}

pub fn default_config_path() -> Result<PathBuf> {
    ConfigStore::default_path().context("cannot determine the user configuration path")
}

#[cfg(test)]
mod tests {
    use super::*;
    use age::secrecy::ExposeSecret;
    use std::io::Write;
    use tempfile::{tempdir, NamedTempFile};

    fn write_identity() -> (NamedTempFile, Identity) {
        let identity = Identity::generate();
        let mut file = NamedTempFile::new().unwrap();
        writeln!(file, "{}", identity.to_string().expose_secret()).unwrap();
        (file, identity)
    }

    #[test]
    fn missing_config_and_vault_are_reported_without_creating_files() {
        let directory = tempdir().unwrap();
        let config = directory.path().join("config.json");
        let vault = directory.path().join("vault.age");
        let report = diagnose(&config, Some(&vault), &[]);
        assert!(!report.has_failures());
        assert!(report.has_warnings());
        assert!(!config.exists());
        assert!(!vault.exists());
        assert!(report
            .checks
            .iter()
            .any(|check| { check.name == "vault" && check.detail.contains("does not exist") }));
    }

    #[test]
    fn recognized_encrypted_vault_is_not_claimed_to_be_authenticated() {
        let directory = tempdir().unwrap();
        let vault = directory.path().join("vault.age");
        crate::vault::storage::create(
            &vault,
            &crate::vault::model::VaultDocument::new().unwrap(),
            "diagnostics test passphrase".to_owned(),
        )
        .unwrap();
        let report = diagnose(&directory.path().join("absent.json"), Some(&vault), &[]);
        assert!(report.checks.iter().any(|check| {
            check.name == "vault"
                && check.status == DiagnosticStatus::Pass
                && check.detail.contains("passphrase was not requested")
        }));
        assert!(report.checks.iter().any(|check| {
            check.name == "scope" && check.detail.contains("do not unlock or authenticate")
        }));
    }

    #[test]
    fn invalid_identity_is_failure_and_valid_identity_is_never_echoed() {
        let directory = tempdir().unwrap();
        let invalid = directory.path().join("invalid.identity");
        fs::write(&invalid, "not an age identity").unwrap();
        let (valid, identity) = write_identity();
        let report = diagnose(
            &directory.path().join("config.json"),
            None,
            &[invalid, valid.path().to_owned()],
        );
        assert!(report.has_failures());
        let rendered = serde_json::to_string(&report).unwrap();
        assert!(!rendered.contains(identity.to_string().expose_secret()));
        assert!(rendered.contains("no valid age X25519 identity"));
    }

    #[test]
    fn strict_mode_treats_warnings_as_unsuccessful() {
        let report = DoctorReport {
            version: "test".to_owned(),
            operating_system: "test".to_owned(),
            architecture: "test".to_owned(),
            checks: vec![DiagnosticCheck {
                name: "permissions".to_owned(),
                status: DiagnosticStatus::Warning,
                detail: "too broad".to_owned(),
            }],
        };
        assert!(report.passes(false));
        assert!(!report.passes(true));
        assert_eq!(report.summary(), "0 pass, 0 info, 1 warning, 0 failure");
    }

    #[cfg(unix)]
    #[test]
    fn doctor_flags_public_permissions_on_private_files() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempdir().unwrap();
        let vault = directory.path().join("vault.age");
        fs::write(&vault, b"age-encryption.org/v1\nrecipient").unwrap();
        fs::set_permissions(&vault, fs::Permissions::from_mode(0o644)).unwrap();
        let report = diagnose(&directory.path().join("config.json"), Some(&vault), &[]);
        assert!(report.checks.iter().any(|check| {
            check.name == "vault permissions" && check.status == DiagnosticStatus::Warning
        }));
    }
}
