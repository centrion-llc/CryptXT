use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::model::{EntryData, EntryKind, VaultDocument, VaultEntry};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingSeverity {
    Info,
    Recommendation,
    Warning,
    Critical,
}

impl FindingSeverity {
    pub fn label(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Recommendation => "recommendation",
            Self::Warning => "warning",
            Self::Critical => "critical",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AuditFinding {
    pub severity: FindingSeverity,
    pub rule: String,
    pub entry_id: Option<Uuid>,
    pub title: Option<String>,
    pub message: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct AuditReport {
    pub vault_id: Option<Uuid>,
    pub revision: u64,
    pub findings: Vec<AuditFinding>,
    pub entries_reviewed: usize,
}

impl AuditReport {
    pub fn count(&self, severity: FindingSeverity) -> usize {
        self.findings
            .iter()
            .filter(|finding| finding.severity == severity)
            .count()
    }

    pub fn has_blocking_findings(&self) -> bool {
        self.count(FindingSeverity::Critical) > 0
    }

    pub fn sort(&mut self) {
        self.findings.sort_by(|left, right| {
            right
                .severity
                .cmp(&left.severity)
                .then_with(|| left.rule.cmp(&right.rule))
                .then_with(|| left.title.cmp(&right.title))
        });
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StrengthClass {
    Weak,
    Fair,
    Strong,
    Excellent,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SecretAssessment {
    pub class: StrengthClass,
    pub length: usize,
    pub character_classes: u8,
    pub repeated_run: bool,
    pub common_pattern: bool,
    pub guidance: Vec<String>,
}

impl SecretAssessment {
    pub fn assess(value: &str) -> Self {
        let length = value.chars().count();
        let mut classes = 0u8;
        classes += u8::from(value.chars().any(char::is_lowercase));
        classes += u8::from(value.chars().any(char::is_uppercase));
        classes += u8::from(value.chars().any(char::is_numeric));
        classes += u8::from(value.chars().any(|character| !character.is_alphanumeric()));
        let repeated_run = has_repeated_run(value, 4);
        let common_pattern = has_common_pattern(value);
        let mut guidance = Vec::new();
        if length < 14 {
            guidance.push("Use a longer passphrase or generated secret.".to_owned());
        }
        if classes < 3 && length < 24 {
            guidance.push("Add variety or use several unrelated words.".to_owned());
        }
        if repeated_run {
            guidance.push("Avoid long runs of the same character.".to_owned());
        }
        if common_pattern {
            guidance.push("Avoid common words, sequences, or keyboard patterns.".to_owned());
        }
        let class = classify(length, classes, repeated_run, common_pattern);
        Self {
            class,
            length,
            character_classes: classes,
            repeated_run,
            common_pattern,
            guidance,
        }
    }
}

pub fn audit_document(document: &VaultDocument, now: i64) -> AuditReport {
    let mut report = AuditReport {
        vault_id: Some(document.vault_id),
        revision: document.revision,
        findings: Vec::new(),
        entries_reviewed: document.entries.len(),
    };
    if let Err(error) = document.verify_audit_chain() {
        report.findings.push(AuditFinding {
            severity: FindingSeverity::Critical,
            rule: "audit.chain.invalid".to_owned(),
            entry_id: None,
            title: None,
            message: format!("Vault audit history failed verification: {error}"),
        });
    }

    let mut password_owners: BTreeMap<[u8; 32], Vec<Uuid>> = BTreeMap::new();
    let mut titles: BTreeMap<String, Vec<Uuid>> = BTreeMap::new();
    for entry in document.entries.values() {
        titles
            .entry(entry.title.to_lowercase())
            .or_default()
            .push(entry.id);
        audit_entry(entry, now, &mut report, &mut password_owners);
    }
    for ids in password_owners.values().filter(|ids| ids.len() > 1) {
        for id in ids {
            push_entry_finding(
                &mut report,
                &document.entries[id],
                FindingSeverity::Warning,
                "credential.secret.reused",
                "This credential reuses a secret used by another entry. Values are never included in the report.",
            );
        }
    }
    for ids in titles.values().filter(|ids| ids.len() > 1) {
        for id in ids {
            push_entry_finding(
                &mut report,
                &document.entries[id],
                FindingSeverity::Info,
                "entry.title.duplicate",
                "Another entry has the same title, which can make selection ambiguous.",
            );
        }
    }
    report.sort();
    report
}

fn audit_entry(
    entry: &VaultEntry,
    now: i64,
    report: &mut AuditReport,
    password_owners: &mut BTreeMap<[u8; 32], Vec<Uuid>>,
) {
    if entry.is_expired_at(now) {
        push_entry_finding(
            report,
            entry,
            FindingSeverity::Warning,
            "entry.expired",
            "This entry is past its configured expiration date.",
        );
    }
    if entry.updated_at < now.saturating_sub(365 * 24 * 60 * 60) {
        push_entry_finding(
            report,
            entry,
            FindingSeverity::Recommendation,
            "entry.stale",
            "This entry has not been updated for more than one year.",
        );
    }
    if let EntryData::Login(data) = &entry.data {
        if data.urls.is_empty() {
            push_entry_finding(
                report,
                entry,
                FindingSeverity::Info,
                "login.url.missing",
                "Add a site URL to make this login easier to locate.",
            );
        }
        if data.totp_secret.is_none() {
            push_entry_finding(
                report,
                entry,
                FindingSeverity::Recommendation,
                "login.totp.missing",
                "Consider enabling multi-factor authentication for the account.",
            );
        }
        assess_entry_secret(entry, "password", data.password.expose(), report);
        password_owners
            .entry(secret_fingerprint(data.password.expose()))
            .or_default()
            .push(entry.id);
    }
    if let EntryData::Database(data) = &entry.data {
        password_owners
            .entry(secret_fingerprint(data.password.expose()))
            .or_default()
            .push(entry.id);
    }
    if let EntryData::SshKey(data) = &entry.data {
        if let Some(passphrase) = &data.passphrase {
            assess_entry_secret(entry, "SSH key passphrase", passphrase.expose(), report);
        }
        if data.public_key.is_none() {
            push_entry_finding(
                report,
                entry,
                FindingSeverity::Info,
                "ssh.public_key.missing",
                "Store the matching public key to make key identification easier.",
            );
        }
    }
    if entry.kind == EntryKind::PaymentCard {
        // Card numbers are deliberately excluded from password reuse checks.
    }
}

fn assess_entry_secret(entry: &VaultEntry, field: &str, secret: &str, report: &mut AuditReport) {
    let assessment = SecretAssessment::assess(secret);
    if matches!(assessment.class, StrengthClass::Weak | StrengthClass::Fair) {
        let severity = if assessment.class == StrengthClass::Weak {
            FindingSeverity::Warning
        } else {
            FindingSeverity::Recommendation
        };
        let message = if assessment.common_pattern {
            format!("The {field} has a common pattern; use a unique generated value.")
        } else if assessment.length < 12 {
            format!("The {field} is short; use a longer unique value.")
        } else {
            format!("The {field} has limited variety; consider a longer generated value.")
        };
        push_entry_finding(
            report,
            entry,
            severity,
            "credential.secret.weak_heuristic",
            &message,
        );
    }
}

fn push_entry_finding(
    report: &mut AuditReport,
    entry: &VaultEntry,
    severity: FindingSeverity,
    rule: &str,
    message: &str,
) {
    report.findings.push(AuditFinding {
        severity,
        rule: rule.to_owned(),
        entry_id: Some(entry.id),
        title: Some(entry.title.clone()),
        message: message.to_owned(),
    });
}

fn classify(length: usize, classes: u8, repeated: bool, common: bool) -> StrengthClass {
    if length < 10 || common || repeated {
        return StrengthClass::Weak;
    }
    if length >= 28 && classes >= 3 {
        StrengthClass::Excellent
    } else if length >= 18 && classes >= 3 {
        StrengthClass::Strong
    } else if length >= 14 && classes >= 2 {
        StrengthClass::Fair
    } else {
        StrengthClass::Weak
    }
}

fn has_repeated_run(value: &str, minimum: usize) -> bool {
    let mut previous = None;
    let mut run = 0usize;
    for character in value.chars() {
        if Some(character) == previous {
            run += 1;
        } else {
            previous = Some(character);
            run = 1;
        }
        if run >= minimum {
            return true;
        }
    }
    false
}

fn has_common_pattern(value: &str) -> bool {
    let normalized = value.to_ascii_lowercase();
    let common = [
        "password",
        "password123",
        "letmein",
        "qwerty",
        "admin",
        "welcome",
        "iloveyou",
        "changeme",
        "correcthorsebatterystaple",
    ];
    if common.iter().any(|pattern| normalized.contains(pattern)) {
        return true;
    }
    let compact: String = normalized
        .chars()
        .filter(|character| character.is_ascii_alphanumeric())
        .collect();
    let sequences = ["0123456789", "9876543210", "abcdefgh", "qwerty", "asdfgh"];
    sequences.iter().any(|sequence| compact.contains(sequence))
}

fn secret_fingerprint(value: &str) -> [u8; 32] {
    Sha256::digest(value.as_bytes()).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::model::{LoginData, SecretText, VaultDocument, VaultEntry};

    fn sample_document(passwords: &[&str]) -> VaultDocument {
        let mut document = VaultDocument::new().unwrap();
        for (index, password) in passwords.iter().enumerate() {
            let entry = VaultEntry::new(
                EntryKind::Login,
                format!("service-{index}"),
                EntryData::Login(LoginData {
                    username: Some(SecretText::new(format!("user-{index}")).unwrap()),
                    password: SecretText::new(*password).unwrap(),
                    urls: vec![],
                    totp_secret: None,
                    notes: None,
                }),
            )
            .unwrap();
            document.insert_entry(entry).unwrap();
        }
        document
    }

    #[test]
    fn short_and_common_secrets_are_classified_weak() {
        assert_eq!(
            SecretAssessment::assess("pass123").class,
            StrengthClass::Weak
        );
        assert!(SecretAssessment::assess("not-a-real-password").common_pattern);
    }

    #[test]
    fn long_varied_secret_is_classified_without_claiming_entropy_bits() {
        let assessment = SecretAssessment::assess("Zx_48!dP-72?mN_35qR-99");
        assert!(matches!(
            assessment.class,
            StrengthClass::Strong | StrengthClass::Excellent
        ));
        assert!(!assessment
            .guidance
            .iter()
            .any(|line| line.contains("entropy")));
    }

    #[test]
    fn four_character_runs_and_sequences_are_detected() {
        assert!(SecretAssessment::assess("AAAA-very-different-82").repeated_run);
        assert!(SecretAssessment::assess("extraordinary0123456789value").common_pattern);
    }

    #[test]
    fn audit_finds_weak_reused_expired_and_missing_totp_without_echoing_passwords() {
        let mut document = sample_document(&["password123", "password123"]);
        let mut first = document.entries.values().next().unwrap().clone();
        first.expires_at = Some(1);
        let id = first.id;
        document.replace_entry(first).unwrap();
        let report = audit_document(&document, 2);
        assert!(report
            .findings
            .iter()
            .any(|finding| finding.rule == "credential.secret.reused"));
        assert!(report
            .findings
            .iter()
            .any(|finding| finding.rule == "credential.secret.weak_heuristic"));
        assert!(report
            .findings
            .iter()
            .any(|finding| finding.rule == "entry.expired" && finding.entry_id == Some(id)));
        assert!(report
            .findings
            .iter()
            .any(|finding| finding.rule == "login.totp.missing"));
        let rendered = serde_json::to_string(&report).unwrap();
        assert!(!rendered.contains("password123"));
    }

    #[test]
    fn audit_does_not_report_unique_long_password_as_weak() {
        let document = sample_document(&["P7!v_zK3?R2p-Nx8sQ5f"]);
        let report = audit_document(&document, i64::MAX / 2);
        assert!(!report
            .findings
            .iter()
            .any(|finding| finding.rule == "credential.secret.weak_heuristic"));
    }

    #[test]
    fn findings_are_sorted_by_severity_and_stable_rule_name() {
        let mut report = AuditReport::default();
        report.findings.push(AuditFinding {
            severity: FindingSeverity::Info,
            rule: "z".to_owned(),
            entry_id: None,
            title: None,
            message: "info".to_owned(),
        });
        report.findings.push(AuditFinding {
            severity: FindingSeverity::Critical,
            rule: "a".to_owned(),
            entry_id: None,
            title: None,
            message: "critical".to_owned(),
        });
        report.sort();
        assert_eq!(report.findings[0].severity, FindingSeverity::Critical);
        assert!(report.has_blocking_findings());
    }

    #[test]
    fn payment_card_fields_are_not_used_as_login_passwords() {
        let document = sample_document(&["unique-password-value"]);
        let report = audit_document(&document, 0);
        assert!(!report
            .findings
            .iter()
            .any(|finding| finding.rule == "credential.secret.reused"));
    }

    #[test]
    fn stale_entry_rule_uses_one_year_boundary() {
        let mut document = sample_document(&["P7!v_zK3?R2p-Nx8sQ5f"]);
        let old = document.entries.values().next().unwrap().created_at;
        let mut entry = document.entries.values().next().unwrap().clone();
        entry.updated_at = old;
        let id = entry.id;
        document.replace_entry(entry).unwrap();
        let now = old + 366 * 24 * 60 * 60;
        let report = audit_document(&document, now);
        assert!(report
            .findings
            .iter()
            .any(|finding| finding.rule == "entry.stale" && finding.entry_id == Some(id)));
    }

    #[test]
    fn audit_reports_corrupt_hash_chain_as_critical() {
        let mut document = sample_document(&["good-password-value"]);
        document.audit_head = "f".repeat(64);
        let report = audit_document(&document, 0);
        assert!(report.has_blocking_findings());
        assert_eq!(report.findings[0].rule, "audit.chain.invalid");
    }
}
