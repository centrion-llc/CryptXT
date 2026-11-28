use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::audit::{audit_document, AuditReport};
use super::backup::{self, SnapshotInfo};
use super::import_export::{self, DuplicatePolicy, ImportSummary};
use super::migration::{self, CsvTable, MigrationReport};
use super::model::{AuditAction, EntryRevision, VaultDocument, VaultEntry, VaultSettings};
use super::query::{self, ParsedQuery, QueryMatch, QueryOptions};
use super::storage::{self, VaultFileState};

pub struct VaultRepository {
    path: PathBuf,
    document: VaultDocument,
    passphrase: Zeroizing<String>,
    pending_passphrase: Option<Zeroizing<String>>,
    state: VaultFileState,
    dirty: bool,
}

impl VaultRepository {
    pub fn initialize(path: &Path, passphrase: String) -> Result<Self> {
        Self::initialize_with_settings(path, passphrase, VaultSettings::default())
    }

    pub fn initialize_with_settings(
        path: &Path,
        passphrase: String,
        settings: VaultSettings,
    ) -> Result<Self> {
        validate_passphrase(&passphrase)?;
        let mut document = VaultDocument::new()?;
        document.settings = settings;
        document.validate()?;
        let state = storage::create(path, &document, passphrase.clone())?;
        Ok(Self {
            path: path.to_path_buf(),
            document,
            passphrase: Zeroizing::new(passphrase),
            pending_passphrase: None,
            state,
            dirty: false,
        })
    }

    pub fn open(path: &Path, passphrase: String) -> Result<Self> {
        validate_passphrase(&passphrase)?;
        let (document, state) = storage::load(path, passphrase.clone())?;
        Ok(Self {
            path: path.to_path_buf(),
            document,
            passphrase: Zeroizing::new(passphrase),
            pending_passphrase: None,
            state,
            dirty: false,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn document(&self) -> &VaultDocument {
        &self.document
    }

    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    pub fn get(&self, id: Uuid) -> Result<&VaultEntry> {
        self.document
            .entries
            .get(&id)
            .context("entry does not exist")
    }

    pub fn entry_revisions(&self, id: Uuid) -> Result<&[EntryRevision]> {
        if !self.document.entries.contains_key(&id)
            && !self.document.entry_history.contains_key(&id)
        {
            bail!("entry does not exist and has no retained revisions");
        }
        Ok(self.document.entry_revisions(id))
    }

    pub fn restore_entry_revision(&mut self, id: Uuid, revision: u64) -> Result<()> {
        self.document.restore_entry_revision(id, revision)?;
        self.dirty = true;
        Ok(())
    }

    pub fn add(&mut self, entry: VaultEntry) -> Result<Uuid> {
        let id = self.document.insert_entry(entry)?;
        self.dirty = true;
        Ok(id)
    }

    pub fn update(&mut self, entry: VaultEntry) -> Result<()> {
        self.document.replace_entry(entry)?;
        self.dirty = true;
        Ok(())
    }

    pub fn delete(&mut self, id: Uuid) -> Result<()> {
        self.document.delete_entry(id)?;
        self.dirty = true;
        Ok(())
    }

    pub fn bulk_tag(
        &mut self,
        ids: &[Uuid],
        add_tags: &[String],
        remove_tags: &[String],
    ) -> Result<usize> {
        let changed = self
            .document
            .update_entry_tags(ids, add_tags, remove_tags)?;
        self.dirty |= changed > 0;
        Ok(changed)
    }

    pub fn bulk_delete(&mut self, ids: &[Uuid]) -> Result<usize> {
        let deleted = self.document.delete_entries(ids)?;
        self.dirty |= deleted > 0;
        Ok(deleted)
    }

    pub fn bulk_favorite(&mut self, ids: &[Uuid], favorite: bool) -> Result<usize> {
        let changed = self.document.set_favorite_for_entries(ids, favorite)?;
        self.dirty |= changed > 0;
        Ok(changed)
    }

    pub fn purge_expired(&mut self, cutoff: i64) -> Result<usize> {
        let expired: Vec<Uuid> = self
            .document
            .entries
            .values()
            .filter(|entry| entry.is_expired_at(cutoff))
            .map(|entry| entry.id)
            .collect();
        self.bulk_delete(&expired)
    }

    pub fn search(&self, query: &ParsedQuery, now: i64, options: &QueryOptions) -> Vec<QueryMatch> {
        query::search(&self.document, query, now, options)
    }

    pub fn audit(&self, now: i64) -> AuditReport {
        audit_document(&self.document, now)
    }

    pub fn record_view(&mut self, id: Uuid) -> Result<()> {
        self.get(id)?;
        self.document
            .record(AuditAction::EntryViewed, Some(id), "entry viewed")?;
        self.dirty = true;
        Ok(())
    }

    pub fn replace_document(&mut self, incoming: VaultDocument, summary: &str) -> Result<()> {
        incoming
            .validate()
            .context("imported vault document is invalid")?;
        if incoming.vault_id != self.document.vault_id {
            bail!("cannot replace a vault with data from a different vault identifier");
        }
        self.document = incoming;
        self.document
            .record(AuditAction::VaultImported, None, summary)?;
        self.dirty = true;
        Ok(())
    }

    pub fn merge_import(
        &mut self,
        source: &VaultDocument,
        policy: DuplicatePolicy,
    ) -> Result<ImportSummary> {
        let summary = import_export::merge_documents(&mut self.document, source, policy)?;
        self.dirty = true;
        Ok(summary)
    }

    pub fn merge_bitwarden_csv(
        &mut self,
        table: &CsvTable,
        policy: DuplicatePolicy,
    ) -> Result<MigrationReport> {
        let summary = migration::merge_bitwarden_csv(&mut self.document, table, policy)?;
        self.dirty = true;
        Ok(summary)
    }

    pub fn merge_lastpass_csv(
        &mut self,
        table: &CsvTable,
        policy: DuplicatePolicy,
    ) -> Result<MigrationReport> {
        let summary = migration::merge_lastpass_csv(&mut self.document, table, policy)?;
        self.dirty = true;
        Ok(summary)
    }

    pub fn merge_keepass_csv(
        &mut self,
        table: &CsvTable,
        policy: DuplicatePolicy,
    ) -> Result<MigrationReport> {
        let summary = migration::merge_keepass_csv(&mut self.document, table, policy)?;
        self.dirty = true;
        Ok(summary)
    }

    pub fn record_totp_generated(&mut self, id: Uuid) -> Result<()> {
        self.get(id)?;
        self.document
            .record(AuditAction::TotpGenerated, Some(id), "TOTP code generated")?;
        self.dirty = true;
        Ok(())
    }

    pub fn record_totp_attempt(&mut self, id: Uuid, successful: bool) -> Result<()> {
        self.get(id)?;
        let summary = if successful {
            "TOTP verification succeeded"
        } else {
            "TOTP verification failed"
        };
        self.document
            .record(AuditAction::TotpVerificationAttempted, Some(id), summary)?;
        self.dirty = true;
        Ok(())
    }

    pub fn record_export_created(&mut self, summary: &str) -> Result<()> {
        self.document
            .record(AuditAction::ExportCreated, None, summary)?;
        self.dirty = true;
        Ok(())
    }

    pub fn record_restored(&mut self) -> Result<()> {
        self.document.record(
            AuditAction::VaultRestored,
            None,
            "encrypted snapshot restored",
        )?;
        self.dirty = true;
        Ok(())
    }

    pub fn change_passphrase(&mut self, new_passphrase: String) -> Result<()> {
        validate_passphrase(&new_passphrase)?;
        if self.passphrase.as_str() == new_passphrase
            || self
                .pending_passphrase
                .as_ref()
                .is_some_and(|current| current.as_str() == new_passphrase)
        {
            bail!("new passphrase must differ from the current passphrase");
        }
        self.document.record(
            AuditAction::PassphraseChanged,
            None,
            "vault passphrase changed",
        )?;
        self.pending_passphrase = Some(Zeroizing::new(new_passphrase));
        self.dirty = true;
        Ok(())
    }

    pub fn snapshots(&self) -> Result<Vec<SnapshotInfo>> {
        backup::list_snapshots(&self.path)
    }

    pub fn commit(&mut self) -> Result<Option<SnapshotInfo>> {
        if !self.dirty {
            return Ok(None);
        }
        if !self.state.still_matches()? {
            bail!("vault changed on disk since it was opened; refusing to overwrite newer data");
        }
        self.document
            .validate()
            .context("vault changed into an invalid state")?;
        let snapshot = if self.pending_passphrase.is_some() {
            None
        } else {
            backup::create_snapshot(&self.path, self.document.settings.history_limit)?
        };
        let next_passphrase = self
            .pending_passphrase
            .as_ref()
            .unwrap_or(&self.passphrase)
            .to_string();
        let replacement = storage::replace(&self.path, &self.document, next_passphrase)?;
        self.state = replacement;
        if let Some(passphrase) = self.pending_passphrase.take() {
            self.passphrase = passphrase;
        }
        self.dirty = false;
        Ok(snapshot)
    }

    pub fn abandon_changes(&mut self) -> Result<()> {
        if !self.dirty {
            return Ok(());
        }
        let (document, state) = storage::load(&self.path, self.passphrase.to_string())?;
        self.document = document;
        self.state = state;
        self.pending_passphrase = None;
        self.dirty = false;
        Ok(())
    }

    pub fn export_snapshot(&self) -> Result<VaultDocument> {
        self.document.validate()?;
        Ok(self.document.clone())
    }
}

fn validate_passphrase(passphrase: &str) -> Result<()> {
    if passphrase.trim().is_empty() {
        bail!("vault passphrase cannot be empty");
    }
    if passphrase.len() > 4096 {
        bail!("vault passphrase exceeds the 4096-byte limit");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::model::{EntryData, EntryKind, LoginData, SecretText};
    use tempfile::tempdir;

    fn entry(title: &str) -> VaultEntry {
        VaultEntry::new(
            EntryKind::Login,
            title,
            EntryData::Login(LoginData {
                username: None,
                password: SecretText::new("example password").unwrap(),
                urls: Vec::new(),
                totp_secret: None,
                notes: None,
            }),
        )
        .unwrap()
    }

    #[test]
    fn initialize_add_and_commit_produces_a_reopenable_vault() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("vault.age");
        let mut repository =
            VaultRepository::initialize(&path, "a secure passphrase".to_owned()).unwrap();
        let id = repository.add(entry("mail")).unwrap();
        assert!(repository.is_dirty());
        assert!(repository.commit().unwrap().is_some());
        let reopened = VaultRepository::open(&path, "a secure passphrase".to_owned()).unwrap();
        assert_eq!(reopened.get(id).unwrap().title, "mail");
    }

    #[test]
    fn stale_repository_cannot_overwrite_external_changes() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("vault.age");
        let mut first =
            VaultRepository::initialize(&path, "a secure passphrase".to_owned()).unwrap();
        let mut second = VaultRepository::open(&path, "a secure passphrase".to_owned()).unwrap();
        first.add(entry("first")).unwrap();
        first.commit().unwrap();
        second.add(entry("second")).unwrap();
        assert!(second.commit().is_err());
        let current = VaultRepository::open(&path, "a secure passphrase".to_owned()).unwrap();
        assert_eq!(current.document().entries.len(), 1);
    }

    #[test]
    fn passphrase_rotation_is_written_and_old_passphrase_stops_working() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("vault.age");
        let mut repository =
            VaultRepository::initialize(&path, "old passphrase".to_owned()).unwrap();
        repository
            .change_passphrase("new passphrase".to_owned())
            .unwrap();
        repository.commit().unwrap();
        assert!(VaultRepository::open(&path, "old passphrase".to_owned()).is_err());
        assert!(VaultRepository::open(&path, "new passphrase".to_owned()).is_ok());
    }

    #[test]
    fn abandon_reloads_the_last_committed_revision() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("vault.age");
        let mut repository =
            VaultRepository::initialize(&path, "a secure passphrase".to_owned()).unwrap();
        repository.add(entry("uncommitted")).unwrap();
        repository.abandon_changes().unwrap();
        assert!(repository.document().entries.is_empty());
        assert!(!repository.is_dirty());
    }
}
