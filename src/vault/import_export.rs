use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

use super::model::{AuditAction, VaultDocument};
use super::storage::{self, MAX_DECRYPTED_VAULT_BYTES};

const PLAINTEXT_EXPORT_WARNING: &str =
    "This file contains decrypted secrets. Protect it and remove it when it is no longer needed.";

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ImportSummary {
    pub source_vault_id: String,
    pub source_revision: u64,
    pub entries_imported: usize,
    pub entries_skipped: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DuplicatePolicy {
    Skip,
    Replace,
    Fail,
}

pub fn load_plaintext(path: &Path) -> Result<VaultDocument> {
    storage::reject_symlink(path)?;
    let metadata = fs::metadata(path)
        .with_context(|| format!("cannot inspect import file {}", path.display()))?;
    if !metadata.is_file() {
        bail!("import source must be a regular file");
    }
    if metadata.len() > MAX_DECRYPTED_VAULT_BYTES as u64 {
        bail!("import file exceeds the 256 MiB safety limit");
    }
    let mut file =
        File::open(path).with_context(|| format!("cannot open import file {}", path.display()))?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(metadata.len() as usize));
    read_limited(&mut file, &mut bytes)?;
    let document: VaultDocument = serde_json::from_slice(&bytes)
        .with_context(|| format!("{} is not a CryptXT JSON vault export", path.display()))?;
    document
        .validate()
        .context("imported vault failed schema or integrity validation")?;
    Ok(document)
}

pub fn export_plaintext(document: &VaultDocument, path: &Path, confirmed: bool) -> Result<()> {
    if !confirmed {
        bail!("plaintext export requires explicit confirmation with --i-understand-plaintext");
    }
    document
        .validate()
        .context("refusing to export an invalid vault")?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if !parent.is_dir() {
        bail!("export parent directory does not exist");
    }
    storage::reject_symlink(path)?;
    write_private_json(path, |file| {
        serde_json::to_writer(file, document).context("cannot write JSON vault export")
    })?;
    eprintln!("WARNING: {PLAINTEXT_EXPORT_WARNING}");
    Ok(())
}

pub fn merge_documents(
    destination: &mut VaultDocument,
    source: &VaultDocument,
    policy: DuplicatePolicy,
) -> Result<ImportSummary> {
    destination
        .validate()
        .context("destination vault is invalid")?;
    source.validate().context("source vault is invalid")?;
    if policy == DuplicatePolicy::Fail {
        if let Some(id) = source
            .entries
            .keys()
            .find(|id| destination.entries.contains_key(id))
        {
            bail!("entry identifier {id} already exists; no merge was applied");
        }
    }
    let mut candidate = destination.clone();
    let mut imported = 0;
    let mut skipped = 0;
    for (id, entry) in &source.entries {
        match candidate.entries.get(id) {
            Some(_) if policy == DuplicatePolicy::Fail => {
                unreachable!("duplicate IDs are preflighted")
            }
            Some(_) if policy == DuplicatePolicy::Skip => skipped += 1,
            Some(_) => {
                candidate.replace_entry(entry.clone())?;
                imported += 1;
            }
            None => {
                candidate.insert_entry(entry.clone())?;
                imported += 1;
            }
        }
    }
    let summary = ImportSummary {
        source_vault_id: source.vault_id.to_string(),
        source_revision: source.revision,
        entries_imported: imported,
        entries_skipped: skipped,
    };
    candidate.record(
        AuditAction::VaultImported,
        None,
        &format!("imported {imported} entries; skipped {skipped}"),
    )?;
    *destination = candidate;
    Ok(summary)
}

pub fn export_redacted(document: &VaultDocument, path: &Path) -> Result<()> {
    document.validate()?;
    let redacted = RedactedDocument::from_document(document);
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if !parent.is_dir() {
        bail!("export parent directory does not exist");
    }
    storage::reject_symlink(path)?;
    write_private_json(path, |file| {
        serde_json::to_writer_pretty(file, &redacted).context("cannot write redacted JSON export")
    })
}

fn write_private_json(path: &Path, write: impl FnOnce(&mut File) -> Result<()>) -> Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if !parent.is_dir() {
        bail!("export parent directory does not exist");
    }
    storage::reject_symlink(path)?;
    if path.exists() {
        bail!("export destination already exists");
    }
    let mut temporary =
        NamedTempFile::new_in(parent).context("cannot create private export staging file")?;
    set_private_file(temporary.as_file())?;
    write(temporary.as_file_mut())?;
    temporary
        .as_file()
        .sync_all()
        .context("cannot flush export data")?;
    temporary
        .persist_noclobber(path)
        .with_context(|| format!("cannot publish export {}", path.display()))?;
    #[cfg(unix)]
    File::open(parent)
        .and_then(|directory| directory.sync_all())
        .context("cannot sync export output directory")?;
    Ok(())
}

#[cfg(unix)]
fn set_private_file(file: &File) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .context("cannot restrict export file permissions")
}

#[cfg(not(unix))]
fn set_private_file(_file: &File) -> Result<()> {
    Ok(())
}

#[derive(Serialize)]
struct RedactedDocument<'a> {
    schema_version: u16,
    vault_id: String,
    created_at: i64,
    updated_at: i64,
    revision: u64,
    entries: Vec<RedactedEntry<'a>>,
    settings: &'a super::model::VaultSettings,
}

#[derive(Serialize)]
struct RedactedEntry<'a> {
    id: String,
    kind: super::model::EntryKind,
    title: &'a str,
    tags: &'a std::collections::BTreeSet<String>,
    favorite: bool,
    created_at: i64,
    updated_at: i64,
    expires_at: Option<i64>,
    secret_field_names: Vec<&'static str>,
}

impl<'a> RedactedDocument<'a> {
    fn from_document(document: &'a VaultDocument) -> Self {
        Self {
            schema_version: document.schema_version,
            vault_id: document.vault_id.to_string(),
            created_at: document.created_at,
            updated_at: document.updated_at,
            revision: document.revision,
            entries: document
                .entries
                .values()
                .map(|entry| RedactedEntry {
                    id: entry.id.to_string(),
                    kind: entry.kind,
                    title: &entry.title,
                    tags: &entry.tags,
                    favorite: entry.favorite,
                    created_at: entry.created_at,
                    updated_at: entry.updated_at,
                    expires_at: entry.expires_at,
                    secret_field_names: entry
                        .data
                        .secret_values()
                        .into_iter()
                        .map(|(name, _)| name)
                        .collect(),
                })
                .collect(),
            settings: &document.settings,
        }
    }
}

fn read_limited(reader: &mut impl Read, output: &mut Vec<u8>) -> Result<()> {
    let mut buffer = [0u8; 32 * 1024];
    loop {
        let read = reader
            .read(&mut buffer)
            .context("cannot read import file")?;
        if read == 0 {
            return Ok(());
        }
        if output.len().saturating_add(read) > MAX_DECRYPTED_VAULT_BYTES {
            bail!("import file exceeds the 256 MiB safety limit");
        }
        output.extend_from_slice(&buffer[..read]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::model::{EntryData, EntryKind, LoginData, SecretText, VaultEntry};
    use tempfile::tempdir;

    fn document_with_entry(title: &str, secret: &str) -> VaultDocument {
        let mut document = VaultDocument::new().unwrap();
        let entry = VaultEntry::new(
            EntryKind::Login,
            title,
            EntryData::Login(LoginData {
                username: Some(SecretText::new("operator").unwrap()),
                password: SecretText::new(secret).unwrap(),
                urls: vec!["https://example.invalid".to_owned()],
                totp_secret: None,
                notes: None,
            }),
        )
        .unwrap();
        document.insert_entry(entry).unwrap();
        document
    }

    #[test]
    fn plaintext_export_requires_explicit_confirmation_and_is_private() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("plain.json");
        let document = document_with_entry("mail", "top-secret");
        assert!(export_plaintext(&document, &path, false).is_err());
        export_plaintext(&document, &path, true).unwrap();
        let restored = load_plaintext(&path).unwrap();
        assert_eq!(restored.entries.len(), 1);
        assert!(fs::read_to_string(path).unwrap().contains("top-secret"));
    }

    #[test]
    fn merge_skips_conflicts_and_records_only_safe_summary() {
        let mut destination = document_with_entry("mail", "secret-one");
        let source = destination.clone();
        let summary = merge_documents(&mut destination, &source, DuplicatePolicy::Skip).unwrap();
        assert_eq!(summary.entries_imported, 0);
        assert_eq!(summary.entries_skipped, 1);
        let audit = serde_json::to_string(&destination.audit_events).unwrap();
        assert!(!audit.contains("secret-one"));
    }

    #[test]
    fn fail_policy_does_not_mutate_on_duplicate() {
        let mut destination = document_with_entry("mail", "secret-one");
        let source = destination.clone();
        let before = destination.revision;
        assert!(merge_documents(&mut destination, &source, DuplicatePolicy::Fail).is_err());
        assert_eq!(destination.revision, before);
    }

    #[test]
    fn redacted_export_has_no_secret_values() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("redacted.json");
        export_redacted(&document_with_entry("mail", "not-for-export"), &path).unwrap();
        let contents = fs::read_to_string(path).unwrap();
        assert!(contents.contains("password"));
        assert!(!contents.contains("not-for-export"));
    }
}
