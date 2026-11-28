use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::Path;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;
use uuid::Uuid;

use super::audit::{FindingSeverity, SecretAssessment, StrengthClass};
use super::model::{EntryData, EntryKind, VaultDocument, VaultEntry};

const MAX_POLICY_BYTES: u64 = 64 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyProfile {
    Personal,
    Team,
    HighSecurity,
}

impl PolicyProfile {
    pub fn label(self) -> &'static str {
        match self {
            Self::Personal => "personal",
            Self::Team => "team",
            Self::HighSecurity => "high_security",
        }
    }

    pub fn policy(self) -> SecurityPolicy {
        match self {
            Self::Personal => SecurityPolicy::personal(),
            Self::Team => SecurityPolicy::team(),
            Self::HighSecurity => SecurityPolicy::high_security(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SecurityPolicy {
    pub profile: Option<PolicyProfile>,
    pub require_login_totp: bool,
    pub require_https_urls: bool,
    pub require_expiry_for_api_tokens: bool,
    pub require_expiry_for_software_licenses: bool,
    pub require_expiry_for_ssh_keys: bool,
    pub minimum_password_length: usize,
    pub minimum_password_strength: StrengthClass,
    pub maximum_secret_age_days: Option<u32>,
    pub required_tags_by_kind: BTreeMap<EntryKind, BTreeSet<String>>,
    pub reject_duplicate_titles: bool,
    pub reject_expired_entries: bool,
    pub require_entry_description: bool,
}

impl Default for SecurityPolicy {
    fn default() -> Self {
        Self::personal()
    }
}

impl SecurityPolicy {
    pub fn personal() -> Self {
        Self {
            profile: Some(PolicyProfile::Personal),
            require_login_totp: false,
            require_https_urls: true,
            require_expiry_for_api_tokens: false,
            require_expiry_for_software_licenses: false,
            require_expiry_for_ssh_keys: false,
            minimum_password_length: 12,
            minimum_password_strength: StrengthClass::Fair,
            maximum_secret_age_days: None,
            required_tags_by_kind: BTreeMap::new(),
            reject_duplicate_titles: false,
            reject_expired_entries: false,
            require_entry_description: false,
        }
    }

    pub fn team() -> Self {
        Self {
            profile: Some(PolicyProfile::Team),
            require_login_totp: true,
            require_https_urls: true,
            require_expiry_for_api_tokens: true,
            require_expiry_for_software_licenses: false,
            require_expiry_for_ssh_keys: true,
            minimum_password_length: 14,
            minimum_password_strength: StrengthClass::Strong,
            maximum_secret_age_days: Some(365),
            required_tags_by_kind: BTreeMap::new(),
            reject_duplicate_titles: true,
            reject_expired_entries: false,
            require_entry_description: false,
        }
    }

    pub fn high_security() -> Self {
        Self {
            profile: Some(PolicyProfile::HighSecurity),
            require_login_totp: true,
            require_https_urls: true,
            require_expiry_for_api_tokens: true,
            require_expiry_for_software_licenses: true,
            require_expiry_for_ssh_keys: true,
            minimum_password_length: 20,
            minimum_password_strength: StrengthClass::Excellent,
            maximum_secret_age_days: Some(180),
            required_tags_by_kind: BTreeMap::new(),
            reject_duplicate_titles: true,
            reject_expired_entries: true,
            require_entry_description: true,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if !(8..=1024).contains(&self.minimum_password_length) {
            bail!("policy minimum password length must be between 8 and 1024");
        }
        if self
            .maximum_secret_age_days
            .is_some_and(|days| !(1..=3650).contains(&days))
        {
            bail!("maximum secret age must be between 1 and 3650 days");
        }
        for (kind, tags) in &self.required_tags_by_kind {
            if tags.is_empty() {
                bail!("required tag set for {} cannot be empty", kind.label());
            }
            for tag in tags {
                if tag.trim().is_empty() || tag.trim() != tag || tag.len() > 64 {
                    bail!(
                        "policy contains an invalid required tag for {}",
                        kind.label()
                    );
                }
            }
        }
        Ok(())
    }
}

pub fn load_policy(path: &Path) -> Result<SecurityPolicy> {
    reject_policy_symlink(path)?;
    let metadata = fs::metadata(path)
        .with_context(|| format!("cannot inspect policy file {}", path.display()))?;
    if !metadata.is_file() {
        bail!("policy path must be a regular file");
    }
    if metadata.len() > MAX_POLICY_BYTES {
        bail!("policy file exceeds the 64 KiB safety limit");
    }
    let file =
        File::open(path).with_context(|| format!("cannot open policy file {}", path.display()))?;
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_POLICY_BYTES + 1)
        .read_to_end(&mut bytes)
        .context("cannot read policy file")?;
    if bytes.len() as u64 > MAX_POLICY_BYTES {
        bail!("policy file exceeds the 64 KiB safety limit");
    }
    let policy: SecurityPolicy =
        serde_json::from_slice(&bytes).context("policy file is not valid CryptXT JSON")?;
    policy.validate()?;
    Ok(policy)
}

pub fn write_policy_template(path: &Path, profile: PolicyProfile) -> Result<()> {
    let mut policy = profile.policy();
    policy.profile = None;
    policy.validate()?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if !parent.is_dir() {
        bail!("policy output directory does not exist");
    }
    reject_policy_symlink(path)?;
    if path.exists() {
        bail!("policy output already exists");
    }
    let mut temporary =
        NamedTempFile::new_in(parent).context("cannot create policy template staging file")?;
    set_private_policy_file(temporary.as_file())?;
    serde_json::to_writer_pretty(temporary.as_file_mut(), &policy)
        .context("cannot encode policy template")?;
    temporary
        .as_file()
        .sync_all()
        .context("cannot flush policy template")?;
    temporary
        .persist_noclobber(path)
        .map_err(|error| error.error)
        .with_context(|| format!("cannot publish policy template {}", path.display()))?;
    #[cfg(unix)]
    File::open(parent)
        .and_then(|directory| directory.sync_all())
        .context("cannot sync policy output directory")?;
    Ok(())
}

fn reject_policy_symlink(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            bail!("refusing to follow symbolic link policy file")
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => {
            Err(error).with_context(|| format!("cannot inspect policy {}", path.display()))
        }
    }
}

#[cfg(unix)]
fn set_private_policy_file(file: &File) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .context("cannot restrict policy file permissions")
}

#[cfg(not(unix))]
fn set_private_policy_file(_file: &File) -> Result<()> {
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PolicyViolation {
    pub rule_id: String,
    pub severity: FindingSeverity,
    pub entry_id: Uuid,
    pub entry_title: String,
    pub message: String,
    pub remediation: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct PolicyReport {
    pub profile: Option<PolicyProfile>,
    pub vault_id: Option<Uuid>,
    pub revision: u64,
    pub checked_entries: usize,
    pub violations: Vec<PolicyViolation>,
}

impl PolicyReport {
    pub fn passed(&self) -> bool {
        self.violations.is_empty()
    }

    pub fn count(&self, severity: FindingSeverity) -> usize {
        self.violations
            .iter()
            .filter(|violation| violation.severity == severity)
            .count()
    }

    pub fn sort(&mut self) {
        self.violations.sort_by(|left, right| {
            right
                .severity
                .cmp(&left.severity)
                .then_with(|| left.rule_id.cmp(&right.rule_id))
                .then_with(|| left.entry_title.cmp(&right.entry_title))
        });
    }
}

pub fn evaluate(
    document: &VaultDocument,
    policy: &SecurityPolicy,
    now: i64,
) -> Result<PolicyReport> {
    policy.validate()?;
    let mut report = PolicyReport {
        profile: policy.profile,
        vault_id: Some(document.vault_id),
        revision: document.revision,
        checked_entries: document.entries.len(),
        violations: Vec::new(),
    };
    let mut titles: BTreeMap<String, Vec<&VaultEntry>> = BTreeMap::new();
    for entry in document.entries.values() {
        titles
            .entry(entry.title.to_lowercase())
            .or_default()
            .push(entry);
        evaluate_entry(entry, policy, now, &mut report);
    }
    if policy.reject_duplicate_titles {
        for duplicates in titles.values().filter(|group| group.len() > 1) {
            for entry in duplicates {
                push_violation(
                    &mut report,
                    entry,
                    "entry.title.unique",
                    FindingSeverity::Recommendation,
                    "Entry titles must be unique under the active policy.",
                    "Rename this entry so a user can select it unambiguously.",
                );
            }
        }
    }
    report.sort();
    Ok(report)
}

fn evaluate_entry(
    entry: &VaultEntry,
    policy: &SecurityPolicy,
    now: i64,
    report: &mut PolicyReport,
) {
    if policy.reject_expired_entries && entry.is_expired_at(now) {
        push_violation(
            report,
            entry,
            "entry.expiry.active",
            FindingSeverity::Critical,
            "Expired entries are not permitted by the active policy.",
            "Renew the credential or delete the expired record.",
        );
    }
    if policy.require_entry_description && entry.tags.is_empty() {
        push_violation(
            report,
            entry,
            "entry.tags.required",
            FindingSeverity::Recommendation,
            "At least one classification tag is required.",
            "Add a tag describing the system or environment this entry belongs to.",
        );
    }
    if let Some(required) = policy.required_tags_by_kind.get(&entry.kind) {
        if !required.is_subset(&entry.tags) {
            push_violation(
                report,
                entry,
                "entry.tags.policy",
                FindingSeverity::Warning,
                "One or more required classification tags are missing.",
                "Add each tag listed in the policy for this entry type.",
            );
        }
    }
    if policy
        .maximum_secret_age_days
        .is_some_and(|days| entry.updated_at < now.saturating_sub(i64::from(days) * 86_400))
    {
        push_violation(
            report,
            entry,
            "secret.rotation.age",
            FindingSeverity::Warning,
            "The secret is older than the rotation interval configured by policy.",
            "Rotate the credential at its service, then update this entry.",
        );
    }

    match &entry.data {
        EntryData::Login(data) => {
            if policy.require_login_totp && data.totp_secret.is_none() {
                push_violation(
                    report,
                    entry,
                    "login.totp.required",
                    FindingSeverity::Warning,
                    "A time-based second factor is required by policy.",
                    "Enable multi-factor authentication and save the TOTP secret in the vault.",
                );
            }
            if policy.require_https_urls && data.urls.iter().any(|url| !url.starts_with("https://"))
            {
                push_violation(
                    report,
                    entry,
                    "login.url.https",
                    FindingSeverity::Recommendation,
                    "One or more login URLs do not use HTTPS.",
                    "Replace the URL with an HTTPS address verified with the service owner.",
                );
            }
            let assessment = SecretAssessment::assess(data.password.expose());
            if data.password.len() < policy.minimum_password_length
                || strength_rank(assessment.class) < strength_rank(policy.minimum_password_strength)
            {
                push_violation(
                    report,
                    entry,
                    "login.password.strength",
                    FindingSeverity::Warning,
                    "The password does not meet the active strength policy.",
                    "Generate a longer unique password and replace it at the service.",
                );
            }
        }
        EntryData::ApiToken(data)
            if policy.require_expiry_for_api_tokens && data.expires_at.is_none() =>
        {
            push_violation(
                report,
                entry,
                "api.expiry.required",
                FindingSeverity::Warning,
                "An expiration date is required for API tokens.",
                "Set an expiry in the provider and update this record.",
            );
        }
        EntryData::SoftwareLicense(data)
            if policy.require_expiry_for_software_licenses && data.expires_at.is_none() =>
        {
            push_violation(
                report,
                entry,
                "license.expiry.required",
                FindingSeverity::Recommendation,
                "An expiry date is required for software licenses.",
                "Add the contract or license renewal date.",
            );
        }
        EntryData::SshKey(data)
            if policy.require_expiry_for_ssh_keys && entry.expires_at.is_none() =>
        {
            let _ = data;
            push_violation(
                report,
                entry,
                "ssh.expiry.required",
                FindingSeverity::Recommendation,
                "An expiry or rotation date is required for SSH keys.",
                "Set a review date and rotate the key through its infrastructure owner.",
            );
        }
        _ => {}
    }
}

fn push_violation(
    report: &mut PolicyReport,
    entry: &VaultEntry,
    rule_id: &str,
    severity: FindingSeverity,
    message: &str,
    remediation: &str,
) {
    report.violations.push(PolicyViolation {
        rule_id: rule_id.to_owned(),
        severity,
        entry_id: entry.id,
        entry_title: entry.title.clone(),
        message: message.to_owned(),
        remediation: remediation.to_owned(),
    });
}

fn strength_rank(class: StrengthClass) -> u8 {
    match class {
        StrengthClass::Weak => 0,
        StrengthClass::Fair => 1,
        StrengthClass::Strong => 2,
        StrengthClass::Excellent => 3,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::model::{LoginData, SecretText, VaultEntry};
    use tempfile::tempdir;

    fn login(title: &str, password: &str) -> VaultEntry {
        VaultEntry::new(
            EntryKind::Login,
            title,
            EntryData::Login(LoginData {
                username: None,
                password: SecretText::new(password).unwrap(),
                urls: vec!["http://example.invalid".to_owned()],
                totp_secret: None,
                notes: None,
            }),
        )
        .unwrap()
    }

    #[test]
    fn personal_policy_checks_https_without_requiring_team_controls() {
        let mut document = VaultDocument::new().unwrap();
        document
            .insert_entry(login("service", "my-password"))
            .unwrap();
        let report = evaluate(&document, &PolicyProfile::Personal.policy(), 100).unwrap();
        assert!(report
            .violations
            .iter()
            .any(|finding| finding.rule_id == "login.url.https"));
        assert!(!report
            .violations
            .iter()
            .any(|finding| finding.rule_id == "login.totp.required"));
    }

    #[test]
    fn high_security_profile_rejects_expired_entries_and_missing_totp() {
        let mut document = VaultDocument::new().unwrap();
        let mut entry = login("service", "Short1!");
        entry.expires_at = Some(10);
        document.insert_entry(entry).unwrap();
        let report = evaluate(&document, &PolicyProfile::HighSecurity.policy(), 20).unwrap();
        assert!(report
            .violations
            .iter()
            .any(|finding| finding.rule_id == "entry.expiry.active"));
        assert!(report
            .violations
            .iter()
            .any(|finding| finding.rule_id == "login.totp.required"));
        assert!(report
            .violations
            .iter()
            .any(|finding| finding.rule_id == "login.password.strength"));
    }

    #[test]
    fn policy_report_never_contains_secret_values() {
        let mut document = VaultDocument::new().unwrap();
        document
            .insert_entry(login("service", "never-print-this-password"))
            .unwrap();
        let report = evaluate(&document, &PolicyProfile::Team.policy(), 100).unwrap();
        let output = serde_json::to_string(&report).unwrap();
        assert!(!output.contains("never-print-this-password"));
    }

    #[test]
    fn invalid_policy_ranges_are_rejected() {
        let mut policy = SecurityPolicy::personal();
        policy.minimum_password_length = 0;
        assert!(policy.validate().is_err());
    }

    #[test]
    fn policy_template_round_trips_and_can_be_customized() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("centrion-policy.json");
        write_policy_template(&path, PolicyProfile::Team).unwrap();
        let mut policy = load_policy(&path).unwrap();
        assert_eq!(policy.profile, None);
        policy.require_login_totp = false;
        policy.minimum_password_length = 18;
        fs::write(&path, serde_json::to_vec_pretty(&policy).unwrap()).unwrap();
        let loaded = load_policy(&path).unwrap();
        assert!(!loaded.require_login_totp);
        assert_eq!(loaded.minimum_password_length, 18);
        assert!(write_policy_template(&path, PolicyProfile::Personal).is_err());
    }

    #[test]
    fn policy_loader_rejects_invalid_files_and_symlinks() {
        let directory = tempdir().unwrap();
        let invalid = directory.path().join("invalid.json");
        fs::write(&invalid, b"{not json}").unwrap();
        assert!(load_policy(&invalid).is_err());

        let out_of_range = directory.path().join("out-of-range.json");
        let mut policy = SecurityPolicy::personal();
        policy.minimum_password_length = 2;
        fs::write(&out_of_range, serde_json::to_vec(&policy).unwrap()).unwrap();
        assert!(load_policy(&out_of_range).is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let target = directory.path().join("target.json");
            fs::write(
                &target,
                serde_json::to_vec(&SecurityPolicy::personal()).unwrap(),
            )
            .unwrap();
            let link = directory.path().join("link.json");
            symlink(&target, &link).unwrap();
            assert!(load_policy(&link).is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn policy_templates_use_private_file_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempdir().unwrap();
        let path = directory.path().join("policy.json");
        write_policy_template(&path, PolicyProfile::HighSecurity).unwrap();
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}
