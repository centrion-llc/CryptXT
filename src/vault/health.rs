use std::collections::BTreeMap;

use anyhow::{bail, Result};
use serde::Serialize;
use uuid::Uuid;

use super::model::{EntryData, SecretText, VaultDocument};

const MAX_PASSWORD_LENGTH_THRESHOLD: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HealthOptions {
    /// Passwords shorter than this many Unicode scalar values are flagged.
    pub minimum_password_length: usize,
    pub report_missing_totp: bool,
    pub report_expired_entries: bool,
}

impl Default for HealthOptions {
    fn default() -> Self {
        Self {
            minimum_password_length: 14,
            report_missing_totp: true,
            report_expired_entries: true,
        }
    }
}

impl HealthOptions {
    fn validate(self) -> Result<Self> {
        if self.minimum_password_length == 0
            || self.minimum_password_length > MAX_PASSWORD_LENGTH_THRESHOLD
        {
            bail!("minimum password length must be between 1 and 256 characters");
        }
        Ok(self)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthSeverity {
    Information,
    Warning,
    Critical,
}

impl HealthSeverity {
    pub fn label(self) -> &'static str {
        match self {
            Self::Information => "information",
            Self::Warning => "warning",
            Self::Critical => "critical",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct HealthFinding {
    pub rule_id: String,
    pub severity: HealthSeverity,
    pub entry_id: Uuid,
    pub title: String,
    pub message: String,
    pub recommendation: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct HealthReport {
    pub scanned_entries: usize,
    pub password_fields_checked: usize,
    pub critical_findings: usize,
    pub warning_findings: usize,
    pub information_findings: usize,
    pub findings: Vec<HealthFinding>,
}

impl HealthReport {
    pub fn is_clean(&self) -> bool {
        self.findings.is_empty()
    }

    pub fn has_critical_findings(&self) -> bool {
        self.critical_findings > 0
    }
}

struct Credential<'a> {
    id: Uuid,
    title: &'a str,
    field_name: &'static str,
    value: &'a str,
    username: Option<&'a str>,
}

/// Inspect credential metadata without returning or serializing secret values.
/// Password length counts Unicode characters rather than UTF-8 bytes. Reuse is
/// detected only among password-like fields; notes, card numbers and private
/// keys are deliberately excluded from password-quality heuristics.
pub fn analyze(document: &VaultDocument, options: HealthOptions, now: i64) -> Result<HealthReport> {
    let options = options.validate()?;
    document.validate()?;

    let mut report = HealthReport {
        scanned_entries: document.entries.len(),
        ..HealthReport::default()
    };
    let mut credentials = Vec::new();
    for entry in document.entries.values() {
        if options.report_expired_entries && entry.is_expired_at(now) {
            report.findings.push(HealthFinding {
                rule_id: "entry.expired".to_owned(),
                severity: HealthSeverity::Warning,
                entry_id: entry.id,
                title: entry.title.clone(),
                message: "This record has passed its configured expiration date.".to_owned(),
                recommendation: "Confirm the credential is still valid, rotate it if needed, and update its expiration date.".to_owned(),
            });
        }

        match &entry.data {
            EntryData::Login(login) => {
                credentials.push(Credential {
                    id: entry.id,
                    title: &entry.title,
                    field_name: "password",
                    value: login.password.expose(),
                    username: login.username.as_ref().map(SecretText::expose),
                });
                if options.report_missing_totp
                    && login
                        .totp_secret
                        .as_ref()
                        .is_none_or(|secret| secret.is_empty())
                {
                    report.findings.push(HealthFinding {
                        rule_id: "login.missing_totp".to_owned(),
                        severity: HealthSeverity::Information,
                        entry_id: entry.id,
                        title: entry.title.clone(),
                        message: "This login has no stored authenticator secret.".to_owned(),
                        recommendation: "Enable multi-factor authentication for the service and store its recovery material safely.".to_owned(),
                    });
                }
            }
            EntryData::Database(database) => credentials.push(Credential {
                id: entry.id,
                title: &entry.title,
                field_name: "database password",
                value: database.password.expose(),
                username: database.username.as_ref().map(SecretText::expose),
            }),
            EntryData::ApiToken(token) => credentials.push(Credential {
                id: entry.id,
                title: &entry.title,
                field_name: "API token",
                value: token.token.expose(),
                username: None,
            }),
            _ => {}
        }
    }

    report.password_fields_checked = credentials.len();
    let mut by_value: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (index, credential) in credentials.iter().enumerate() {
        by_value.entry(credential.value).or_default().push(index);
        check_credential_strength(credential, options.minimum_password_length, &mut report);
    }

    for indexes in by_value.values().filter(|indexes| indexes.len() > 1) {
        for index in indexes {
            let credential = &credentials[*index];
            report.findings.push(HealthFinding {
                rule_id: "credential.reused".to_owned(),
                severity: HealthSeverity::Critical,
                entry_id: credential.id,
                title: credential.title.to_owned(),
                message: format!(
                    "The {} value is shared by {} credential records.",
                    credential.field_name,
                    indexes.len()
                ),
                recommendation: "Generate a unique credential for each service and rotate all affected credentials.".to_owned(),
            });
        }
    }

    report.findings.sort_by(|left, right| {
        right
            .severity
            .cmp(&left.severity)
            .then_with(|| left.rule_id.cmp(&right.rule_id))
            .then_with(|| left.title.cmp(&right.title))
            .then_with(|| left.entry_id.cmp(&right.entry_id))
    });
    for finding in &report.findings {
        match finding.severity {
            HealthSeverity::Critical => report.critical_findings += 1,
            HealthSeverity::Warning => report.warning_findings += 1,
            HealthSeverity::Information => report.information_findings += 1,
        }
    }
    Ok(report)
}

fn check_credential_strength(
    credential: &Credential<'_>,
    minimum_length: usize,
    report: &mut HealthReport,
) {
    let characters = credential.value.chars().count();
    if characters == 0 {
        push_finding(
            credential,
            "credential.empty",
            HealthSeverity::Critical,
            "This credential field is empty.",
            "Set a unique credential in the vault and confirm it is active at the service.",
            report,
        );
        return;
    }

    if characters < minimum_length {
        push_finding(
            credential,
            "credential.short",
            HealthSeverity::Warning,
            &format!(
                "This value has {characters} characters; the configured minimum is {minimum_length}."
            ),
            "Replace it with a unique password or token that meets the configured length threshold.",
            report,
        );
    }

    if looks_like_common_credential(credential.value) {
        push_finding(
            credential,
            "credential.common_pattern",
            HealthSeverity::Critical,
            "This value matches a common password or sequential pattern.",
            "Replace it with a randomly generated, service-specific credential.",
            report,
        );
    }

    if credential
        .value
        .eq_ignore_ascii_case(credential.title.trim())
    {
        push_finding(
            credential,
            "credential.matches_title",
            HealthSeverity::Critical,
            "This credential matches the record title.",
            "Replace it with a unique value that does not contain the service or record name.",
            report,
        );
    }

    if credential
        .username
        .is_some_and(|username| credential.value.eq_ignore_ascii_case(username))
    {
        push_finding(
            credential,
            "credential.matches_username",
            HealthSeverity::Critical,
            "This credential matches its record's username.",
            "Replace it with a unique value that cannot be inferred from the account name.",
            report,
        );
    }
}

fn looks_like_common_credential(value: &str) -> bool {
    const COMMON: [&str; 19] = [
        "password",
        "password1",
        "password123",
        "123456",
        "12345678",
        "123456789",
        "1234567890",
        "qwerty",
        "qwerty123",
        "letmein",
        "welcome",
        "admin",
        "admin123",
        "changeme",
        "iloveyou",
        "abc123",
        "monkey",
        "dragon",
        "111111",
    ];
    COMMON
        .iter()
        .any(|candidate| value.eq_ignore_ascii_case(candidate))
}

fn push_finding(
    credential: &Credential<'_>,
    rule_id: &str,
    severity: HealthSeverity,
    message: &str,
    recommendation: &str,
    report: &mut HealthReport,
) {
    report.findings.push(HealthFinding {
        rule_id: rule_id.to_owned(),
        severity,
        entry_id: credential.id,
        title: credential.title.to_owned(),
        message: message.to_owned(),
        recommendation: recommendation.to_owned(),
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::model::{
        ApiTokenData, DatabaseData, EntryData, EntryKind, LoginData, SecretText, SecureNoteData,
        VaultEntry,
    };

    fn login(title: &str, password: &str) -> VaultEntry {
        VaultEntry::new(
            EntryKind::Login,
            title,
            EntryData::Login(LoginData {
                username: None,
                password: SecretText::new(password).unwrap(),
                urls: Vec::new(),
                totp_secret: None,
                notes: None,
            }),
        )
        .unwrap()
    }

    #[test]
    fn reports_reuse_weak_values_and_mfa_without_serializing_credentials() {
        let mut document = VaultDocument::new().unwrap();
        let first = login("mail account", "password123");
        let reused = login("code hosting", "password123");
        let private = "9xR!q4m#K2p$V7n@L6c&";
        document.insert_entry(first).unwrap();
        document.insert_entry(reused).unwrap();
        document
            .insert_entry(login("production database", private))
            .unwrap();

        let report = analyze(&document, HealthOptions::default(), 10).unwrap();
        assert_eq!(report.scanned_entries, 3);
        assert_eq!(report.password_fields_checked, 3);
        assert_eq!(report.critical_findings, 4);
        assert!(report
            .findings
            .iter()
            .any(|finding| finding.rule_id == "credential.common_pattern"));
        assert_eq!(
            report
                .findings
                .iter()
                .filter(|finding| finding.rule_id == "credential.reused")
                .count(),
            2
        );
        assert!(!report.is_clean());
        let serialized = serde_json::to_string(&report).unwrap();
        assert!(!serialized.contains("password123"));
        assert!(!serialized.contains(private));
    }

    #[test]
    fn unicode_password_threshold_counts_characters() {
        let mut document = VaultDocument::new().unwrap();
        document
            .insert_entry(login("unicode", "éééééééééééééé"))
            .unwrap();
        let report = analyze(&document, HealthOptions::default(), 10).unwrap();
        assert!(!report
            .findings
            .iter()
            .any(|finding| finding.rule_id == "credential.short"));
    }

    #[test]
    fn detects_empty_or_title_matching_values_without_echoing_them() {
        let mut document = VaultDocument::new().unwrap();
        document.insert_entry(login("empty password", "")).unwrap();
        document
            .insert_entry(login("Example Service", "example service"))
            .unwrap();
        let report = analyze(&document, HealthOptions::default(), 0).unwrap();
        assert!(report
            .findings
            .iter()
            .any(|finding| finding.rule_id == "credential.empty"));
        assert!(report
            .findings
            .iter()
            .any(|finding| finding.rule_id == "credential.matches_title"));
        assert!(!serde_json::to_string(&report)
            .unwrap()
            .contains("example service"));
    }

    #[test]
    fn expired_entry_findings_are_switchable_and_sorted_by_severity() {
        let mut document = VaultDocument::new().unwrap();
        let mut expired = login("expired service", "short");
        expired.expires_at = Some(50);
        document.insert_entry(expired).unwrap();
        let with_expiration = analyze(&document, HealthOptions::default(), 100).unwrap();
        assert!(with_expiration
            .findings
            .iter()
            .any(|finding| finding.rule_id == "entry.expired"));
        assert!(with_expiration
            .findings
            .windows(2)
            .all(|pair| pair[0].severity >= pair[1].severity));

        let without_expiration = analyze(
            &document,
            HealthOptions {
                report_expired_entries: false,
                report_missing_totp: false,
                ..HealthOptions::default()
            },
            100,
        )
        .unwrap();
        assert!(!without_expiration
            .findings
            .iter()
            .any(|finding| finding.rule_id == "entry.expired"));
        assert!(!without_expiration
            .findings
            .iter()
            .any(|finding| finding.rule_id == "login.missing_totp"));
    }

    #[test]
    fn refuses_invalid_threshold_and_tampered_document() {
        let document = VaultDocument::new().unwrap();
        assert!(analyze(
            &document,
            HealthOptions {
                minimum_password_length: 0,
                ..HealthOptions::default()
            },
            0
        )
        .is_err());
        let mut invalid = document;
        invalid.audit_head = "tampered".to_owned();
        assert!(analyze(&invalid, HealthOptions::default(), 0).is_err());
    }

    #[test]
    fn reuse_checks_cover_api_and_database_credentials_but_skip_notes() {
        let mut document = VaultDocument::new().unwrap();
        document
            .insert_entry(
                VaultEntry::new(
                    EntryKind::Database,
                    "production database",
                    EntryData::Database(DatabaseData {
                        engine: "postgres".to_owned(),
                        host: Some("db.example.invalid".to_owned()),
                        port: Some(5432),
                        database: Some("application".to_owned()),
                        username: None,
                        password: SecretText::new("reused-service-value-9381").unwrap(),
                    }),
                )
                .unwrap(),
            )
            .unwrap();
        document
            .insert_entry(
                VaultEntry::new(
                    EntryKind::ApiToken,
                    "deployment api",
                    EntryData::ApiToken(ApiTokenData {
                        token: SecretText::new("reused-service-value-9381").unwrap(),
                        endpoint: Some("https://api.example.invalid".to_owned()),
                        scopes: Default::default(),
                        expires_at: None,
                    }),
                )
                .unwrap(),
            )
            .unwrap();
        document
            .insert_entry(
                VaultEntry::new(
                    EntryKind::SecureNote,
                    "operator notes",
                    EntryData::SecureNote(SecureNoteData {
                        body: SecretText::new("reused-service-value-9381").unwrap(),
                        category: None,
                    }),
                )
                .unwrap(),
            )
            .unwrap();

        let report = analyze(
            &document,
            HealthOptions {
                report_expired_entries: false,
                report_missing_totp: false,
                ..HealthOptions::default()
            },
            0,
        )
        .unwrap();
        assert_eq!(report.password_fields_checked, 2);
        assert_eq!(report.critical_findings, 2);
        assert!(report
            .findings
            .iter()
            .all(|finding| finding.rule_id == "credential.reused"));
        assert!(!serde_json::to_string(&report)
            .unwrap()
            .contains("reused-service-value-9381"));
    }

    #[test]
    fn reports_passwords_that_match_their_account_username() {
        let mut document = VaultDocument::new().unwrap();
        let mut entry = login("operator account", "temporary-value");
        if let EntryData::Login(data) = &mut entry.data {
            data.username = Some(SecretText::new("weak account identity").unwrap());
            data.password = SecretText::new("weak account identity").unwrap();
        }
        document.insert_entry(entry).unwrap();
        let report = analyze(
            &document,
            HealthOptions {
                report_missing_totp: false,
                report_expired_entries: false,
                ..HealthOptions::default()
            },
            0,
        )
        .unwrap();
        assert!(report
            .findings
            .iter()
            .any(|finding| finding.rule_id == "credential.matches_username"));
        assert!(!serde_json::to_string(&report)
            .unwrap()
            .contains("weak account identity"));
    }

    #[test]
    fn exact_common_password_patterns_are_flagged_but_unique_values_are_not() {
        let common = [
            "password",
            "password1",
            "password123",
            "123456",
            "12345678",
            "123456789",
            "1234567890",
            "qwerty",
            "qwerty123",
            "letmein",
            "welcome",
            "admin",
            "admin123",
            "changeme",
            "iloveyou",
            "abc123",
            "monkey",
            "dragon",
            "111111",
        ];
        let mut document = VaultDocument::new().unwrap();
        for (index, value) in common.iter().enumerate() {
            document
                .insert_entry(login(&format!("common-{index}"), value))
                .unwrap();
        }
        document
            .insert_entry(login("generated password", "U5!qV9#dL3@wK8$zN6^p"))
            .unwrap();
        let report = analyze(
            &document,
            HealthOptions {
                minimum_password_length: 1,
                report_missing_totp: false,
                report_expired_entries: false,
            },
            0,
        )
        .unwrap();
        assert_eq!(
            report
                .findings
                .iter()
                .filter(|finding| finding.rule_id == "credential.common_pattern")
                .count(),
            common.len()
        );
        assert!(!report.findings.iter().any(|finding| {
            finding.title == "generated password" && finding.severity == HealthSeverity::Critical
        }));
    }
}
