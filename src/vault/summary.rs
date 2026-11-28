use std::collections::BTreeMap;

use anyhow::Result;
use serde::Serialize;

use super::model::{EntryData, VaultDocument};

const EXPIRING_SOON_SECONDS: i64 = 30 * 24 * 60 * 60;

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct VaultSummary {
    pub vault_id: String,
    pub revision: u64,
    pub total_entries: usize,
    pub favorite_entries: usize,
    pub expired_entries: usize,
    pub expiring_within_30_days: usize,
    pub login_entries_without_totp: usize,
    pub entries_with_custom_fields: usize,
    pub retained_entry_revisions: usize,
    pub audit_event_count: usize,
    pub entry_type_counts: BTreeMap<String, usize>,
    pub audit_action_counts: BTreeMap<String, usize>,
}

pub fn summarize(document: &VaultDocument, now: i64) -> Result<VaultSummary> {
    document.validate()?;
    let mut summary = VaultSummary {
        vault_id: document.vault_id.to_string(),
        revision: document.revision,
        total_entries: document.entries.len(),
        retained_entry_revisions: document.entry_history.values().map(Vec::len).sum(),
        audit_event_count: document.audit_events.len(),
        ..VaultSummary::default()
    };

    let expiring_cutoff = now.saturating_add(EXPIRING_SOON_SECONDS);
    for entry in document.entries.values() {
        *summary
            .entry_type_counts
            .entry(entry.kind.label().to_owned())
            .or_default() += 1;
        summary.favorite_entries += usize::from(entry.favorite);
        summary.entries_with_custom_fields += usize::from(!entry.custom_fields.is_empty());
        if entry.is_expired_at(now) {
            summary.expired_entries += 1;
        } else if entry
            .expires_at
            .is_some_and(|expiry| expiry <= expiring_cutoff)
        {
            summary.expiring_within_30_days += 1;
        }
        if let EntryData::Login(login) = &entry.data {
            summary.login_entries_without_totp += usize::from(
                login
                    .totp_secret
                    .as_ref()
                    .is_none_or(|secret| secret.is_empty()),
            );
        }
    }

    for event in &document.audit_events {
        *summary
            .audit_action_counts
            .entry(event.action.label().to_owned())
            .or_default() += 1;
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::model::{EntryKind, LoginData, SecretText, SecureNoteData, VaultEntry};

    fn login(title: &str, secret: &str) -> VaultEntry {
        VaultEntry::new(
            EntryKind::Login,
            title,
            EntryData::Login(LoginData {
                username: None,
                password: SecretText::new(secret).unwrap(),
                urls: Vec::new(),
                totp_secret: None,
                notes: None,
            }),
        )
        .unwrap()
    }

    #[test]
    fn summary_counts_vault_health_without_returning_secret_values() {
        let mut document = VaultDocument::new().unwrap();
        let mut expired = login("expired-login", "summary-secret-do-not-show");
        expired.favorite = true;
        expired.expires_at = Some(99);
        expired
            .add_custom_field(
                "recovery",
                SecretText::new("another-private-value").unwrap(),
            )
            .unwrap();
        document.insert_entry(expired).unwrap();

        let mut upcoming = VaultEntry::new(
            EntryKind::SecureNote,
            "upcoming-note",
            EntryData::SecureNote(SecureNoteData {
                body: SecretText::new("sensitive note body").unwrap(),
                category: Some("recovery".to_owned()),
            }),
        )
        .unwrap();
        upcoming.expires_at = Some(100 + EXPIRING_SOON_SECONDS);
        document.insert_entry(upcoming).unwrap();
        document
            .record(
                super::super::model::AuditAction::EntryViewed,
                None,
                "entry viewed",
            )
            .unwrap();

        let summary = summarize(&document, 100).unwrap();
        assert_eq!(summary.total_entries, 2);
        assert_eq!(summary.favorite_entries, 1);
        assert_eq!(summary.expired_entries, 1);
        assert_eq!(summary.expiring_within_30_days, 1);
        assert_eq!(summary.login_entries_without_totp, 1);
        assert_eq!(summary.entries_with_custom_fields, 1);
        assert_eq!(summary.entry_type_counts["login"], 1);
        assert_eq!(summary.audit_action_counts["entry viewed"], 1);
        let serialized = serde_json::to_string(&summary).unwrap();
        assert!(!serialized.contains("summary-secret-do-not-show"));
        assert!(!serialized.contains("another-private-value"));
        assert!(!serialized.contains("sensitive note body"));
    }

    #[test]
    fn expiration_window_uses_inclusive_thirty_day_boundary() {
        let mut document = VaultDocument::new().unwrap();
        let mut boundary = login("boundary", "private");
        boundary.expires_at = Some(500 + EXPIRING_SOON_SECONDS);
        document.insert_entry(boundary).unwrap();
        let summary = summarize(&document, 500).unwrap();
        assert_eq!(summary.expiring_within_30_days, 1);
        assert_eq!(summary.expired_entries, 0);
    }

    #[test]
    fn summary_refuses_invalid_documents() {
        let mut document = VaultDocument::new().unwrap();
        document.audit_head = "tampered".to_owned();
        assert!(summarize(&document, 0).is_err());
    }
}
