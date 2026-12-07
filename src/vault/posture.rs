//! Redacted vault posture reports for operational dashboards and CI.

use std::collections::BTreeMap;

use anyhow::Result;
use serde::Serialize;
use uuid::Uuid;

use super::health::{self, HealthOptions};
use super::model::VaultDocument;
use super::policy::{self, SecurityPolicy};
use super::summary;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FailThreshold {
    Never,
    Critical,
    Warning,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct FindingCounts {
    pub by_severity: BTreeMap<String, usize>,
    pub by_rule: BTreeMap<String, usize>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct InventorySummary {
    pub total_entries: usize,
    pub favorite_entries: usize,
    pub expired_entries: usize,
    pub expiring_within_30_days: usize,
    pub login_entries_without_totp: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CredentialHealthSummary {
    pub scanned_entries: usize,
    pub credentials_checked: usize,
    pub findings: FindingCounts,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PolicySummary {
    pub profile: String,
    pub checked_entries: usize,
    pub passed: bool,
    pub violations: FindingCounts,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct VaultPostureReport {
    pub report_version: u16,
    pub generated_at: i64,
    pub vault_id: Uuid,
    pub revision: u64,
    /// True only after the document and its hash-chained audit history validate.
    pub audit_chain_valid: bool,
    pub audit_event_count: usize,
    pub inventory: InventorySummary,
    pub credential_health: CredentialHealthSummary,
    pub policy: PolicySummary,
}

impl VaultPostureReport {
    pub fn passes(&self, threshold: FailThreshold) -> bool {
        match threshold {
            FailThreshold::Never => true,
            FailThreshold::Critical => {
                self.credential_health
                    .findings
                    .by_severity
                    .get("critical")
                    .copied()
                    .unwrap_or_default()
                    + self
                        .policy
                        .violations
                        .by_severity
                        .get("critical")
                        .copied()
                        .unwrap_or_default()
                    == 0
            }
            FailThreshold::Warning => !self.has_warning_or_higher_findings(),
        }
    }

    fn has_warning_or_higher_findings(&self) -> bool {
        ["warning", "critical"].iter().any(|severity| {
            self.credential_health
                .findings
                .by_severity
                .get(*severity)
                .copied()
                .unwrap_or_default()
                + self
                    .policy
                    .violations
                    .by_severity
                    .get(*severity)
                    .copied()
                    .unwrap_or_default()
                > 0
        })
    }
}

pub fn evaluate(
    document: &VaultDocument,
    selected_policy: &SecurityPolicy,
    now: i64,
) -> Result<VaultPostureReport> {
    document.validate()?;
    let inventory = summary::summarize(document, now)?;
    let health = health::analyze(document, HealthOptions::default(), now)?;
    let policy = policy::evaluate(document, selected_policy, now)?;

    let credential_findings = FindingCounts {
        by_severity: health_findings_by_severity(&health.findings),
        by_rule: health_findings_by_rule(&health.findings),
    };
    let policy_violations = FindingCounts {
        by_severity: policy
            .violations
            .iter()
            .fold(BTreeMap::new(), |mut counts, violation| {
                *counts
                    .entry(violation.severity.label().to_owned())
                    .or_default() += 1;
                counts
            }),
        by_rule: policy
            .violations
            .iter()
            .fold(BTreeMap::new(), |mut counts, violation| {
                *counts.entry(violation.rule_id.clone()).or_default() += 1;
                counts
            }),
    };

    Ok(VaultPostureReport {
        report_version: 1,
        generated_at: now,
        vault_id: document.vault_id,
        revision: document.revision,
        audit_chain_valid: true,
        audit_event_count: inventory.audit_event_count,
        inventory: InventorySummary {
            total_entries: inventory.total_entries,
            favorite_entries: inventory.favorite_entries,
            expired_entries: inventory.expired_entries,
            expiring_within_30_days: inventory.expiring_within_30_days,
            login_entries_without_totp: inventory.login_entries_without_totp,
        },
        credential_health: CredentialHealthSummary {
            scanned_entries: health.scanned_entries,
            credentials_checked: health.password_fields_checked,
            findings: credential_findings,
        },
        policy: PolicySummary {
            profile: policy
                .profile
                .map(|profile| profile.label().to_owned())
                .unwrap_or_else(|| "custom".to_owned()),
            checked_entries: policy.checked_entries,
            passed: policy.passed(),
            violations: policy_violations,
        },
    })
}

fn health_findings_by_severity(findings: &[health::HealthFinding]) -> BTreeMap<String, usize> {
    findings
        .iter()
        .fold(BTreeMap::new(), |mut counts, finding| {
            *counts
                .entry(finding.severity.label().to_owned())
                .or_default() += 1;
            counts
        })
}

fn health_findings_by_rule(findings: &[health::HealthFinding]) -> BTreeMap<String, usize> {
    findings
        .iter()
        .fold(BTreeMap::new(), |mut counts, finding| {
            *counts.entry(finding.rule_id.clone()).or_default() += 1;
            counts
        })
}
