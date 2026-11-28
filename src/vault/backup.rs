use std::fs;
#[cfg(unix)]
use std::fs::File;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use super::storage::{self, VaultFileState};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SnapshotMetadata {
    pub format_version: u16,
    pub created_at: i64,
    pub source_name: String,
    pub encrypted_bytes: u64,
    pub sha256: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SnapshotInfo {
    pub ciphertext_path: PathBuf,
    pub metadata_path: PathBuf,
    pub metadata: SnapshotMetadata,
}

pub fn history_directory(vault_path: &Path) -> Result<PathBuf> {
    let file_name = vault_path
        .file_name()
        .context("vault path must have a file name")?
        .to_string_lossy();
    Ok(vault_path.with_file_name(format!("{file_name}.history")))
}

pub fn create_snapshot(vault_path: &Path, retention: usize) -> Result<Option<SnapshotInfo>> {
    if retention == 0 {
        return Ok(None);
    }
    if retention > 1000 {
        bail!("snapshot retention cannot exceed 1000 revisions");
    }
    let source = VaultFileState::inspect(vault_path)?;
    let directory = history_directory(vault_path)?;
    create_private_directory(&directory)?;
    let stamp = current_time()?;
    let prefix = source.fingerprint.chars().take(12).collect::<String>();
    let stem = format!("{stamp}-{prefix}");
    let ciphertext_path = unique_path(&directory, &stem, "age")?;
    storage::copy_ciphertext(vault_path, &ciphertext_path, false)?;
    let metadata = SnapshotMetadata {
        format_version: 1,
        created_at: stamp,
        source_name: vault_path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .chars()
            .take(255)
            .collect(),
        encrypted_bytes: source.byte_len,
        sha256: source.fingerprint,
    };
    let metadata_path = ciphertext_path.with_extension("json");
    if let Err(error) = write_metadata(&metadata_path, &metadata) {
        let _ = fs::remove_file(&ciphertext_path);
        return Err(error);
    }
    prune_history(&directory, retention)?;
    Ok(Some(SnapshotInfo {
        ciphertext_path,
        metadata_path,
        metadata,
    }))
}

pub fn list_snapshots(vault_path: &Path) -> Result<Vec<SnapshotInfo>> {
    let directory = history_directory(vault_path)?;
    if !directory.exists() {
        return Ok(Vec::new());
    }
    reject_history_directory(&directory)?;
    let mut snapshots = Vec::new();
    for item in fs::read_dir(&directory)
        .with_context(|| format!("cannot read history directory {}", directory.display()))?
    {
        let item = item.context("cannot read history directory entry")?;
        let metadata_path = item.path();
        if metadata_path
            .extension()
            .is_none_or(|extension| extension != "json")
        {
            continue;
        }
        storage::reject_symlink(&metadata_path)?;
        let ciphertext_path = metadata_path.with_extension("age");
        if !ciphertext_path.exists() {
            continue;
        }
        let metadata = verify_snapshot(&ciphertext_path, &metadata_path)
            .with_context(|| format!("invalid snapshot {}", ciphertext_path.display()))?;
        snapshots.push(SnapshotInfo {
            ciphertext_path,
            metadata_path,
            metadata,
        });
    }
    snapshots.sort_by_key(|snapshot| snapshot.metadata.created_at);
    Ok(snapshots)
}

pub fn restore_snapshot(
    vault_path: &Path,
    snapshot_path: &Path,
    replace_current: bool,
) -> Result<VaultFileState> {
    let snapshots = list_snapshots(vault_path)?;
    if !snapshots
        .iter()
        .any(|snapshot| snapshot.ciphertext_path == snapshot_path)
    {
        bail!("selected file is not a verified snapshot for this vault");
    }
    storage::copy_ciphertext(snapshot_path, vault_path, replace_current)
}

pub fn verify_snapshot(snapshot_path: &Path, metadata_path: &Path) -> Result<SnapshotMetadata> {
    storage::reject_symlink(snapshot_path)?;
    storage::reject_symlink(metadata_path)?;
    let metadata: SnapshotMetadata =
        serde_json::from_slice(&fs::read(metadata_path).context("cannot read snapshot metadata")?)
            .context("snapshot metadata is invalid")?;
    let state = VaultFileState::inspect(snapshot_path)?;
    if metadata.format_version != 1
        || metadata.encrypted_bytes != state.byte_len
        || metadata.sha256 != state.fingerprint
    {
        bail!("snapshot verification failed");
    }
    Ok(metadata)
}

fn prune_history(directory: &Path, retention: usize) -> Result<()> {
    let snapshots = list_snapshots_for_directory(directory)?;
    let excess = snapshots.len().saturating_sub(retention);
    for snapshot in snapshots.into_iter().take(excess) {
        fs::remove_file(&snapshot.ciphertext_path).with_context(|| {
            format!(
                "cannot remove old snapshot {}",
                snapshot.ciphertext_path.display()
            )
        })?;
        if snapshot.metadata_path.exists() {
            fs::remove_file(&snapshot.metadata_path).with_context(|| {
                format!(
                    "cannot remove old snapshot metadata {}",
                    snapshot.metadata_path.display()
                )
            })?;
        }
    }
    sync_history_directory(directory)?;
    Ok(())
}

#[cfg(unix)]
fn sync_history_directory(directory: &Path) -> Result<()> {
    File::open(directory)
        .and_then(|folder| folder.sync_all())
        .context("cannot sync history directory after pruning")
}

// Match the storage layer's behavior: the standard library cannot open a
// directory as a File on Windows, while Unix supports the explicit flush.
#[cfg(not(unix))]
fn sync_history_directory(_directory: &Path) -> Result<()> {
    Ok(())
}

fn list_snapshots_for_directory(directory: &Path) -> Result<Vec<SnapshotInfo>> {
    let mut snapshots = Vec::new();
    for item in fs::read_dir(directory).context("cannot read history directory")? {
        let path = item.context("cannot inspect history item")?.path();
        if path.extension().is_none_or(|extension| extension != "json") {
            continue;
        }
        let ciphertext_path = path.with_extension("age");
        if !ciphertext_path.exists() {
            continue;
        }
        let metadata: SnapshotMetadata = serde_json::from_slice(&fs::read(&path)?)?;
        snapshots.push(SnapshotInfo {
            ciphertext_path,
            metadata_path: path,
            metadata,
        });
    }
    snapshots.sort_by_key(|snapshot| snapshot.metadata.created_at);
    Ok(snapshots)
}

fn write_metadata(path: &Path, metadata: &SnapshotMetadata) -> Result<()> {
    let file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("cannot create snapshot metadata {}", path.display()))?;
    set_private_file(&file)?;
    serde_json::to_writer(&file, metadata).context("cannot encode snapshot metadata")?;
    file.sync_all().context("cannot flush snapshot metadata")?;
    Ok(())
}

fn create_private_directory(directory: &Path) -> Result<()> {
    if directory.exists() {
        reject_history_directory(directory)?;
        return Ok(());
    }
    fs::create_dir(directory)
        .with_context(|| format!("cannot create history directory {}", directory.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(directory, fs::Permissions::from_mode(0o700))
            .context("cannot restrict history directory permissions")?;
    }
    Ok(())
}

fn reject_history_directory(directory: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(directory)
        .with_context(|| format!("cannot inspect history directory {}", directory.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("history path must be a real directory, not a symlink");
    }
    Ok(())
}

fn unique_path(directory: &Path, stem: &str, extension: &str) -> Result<PathBuf> {
    for suffix in 0..1000u16 {
        let candidate_stem = if suffix == 0 {
            stem.to_owned()
        } else {
            format!("{stem}-{suffix}")
        };
        let candidate = directory.join(format!("{candidate_stem}.{extension}"));
        if !candidate.exists() && !candidate.with_extension("json").exists() {
            return Ok(candidate);
        }
    }
    bail!("cannot allocate a unique snapshot filename")
}

fn current_time() -> Result<i64> {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before the Unix epoch")?
        .as_secs();
    i64::try_from(seconds).context("system time is outside the supported range")
}

#[cfg(unix)]
fn set_private_file(file: &File) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .context("cannot restrict snapshot metadata permissions")
}

#[cfg(not(unix))]
fn set_private_file(_file: &File) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::model::VaultDocument;
    use crate::vault::storage;
    use tempfile::tempdir;

    #[test]
    fn snapshots_keep_only_encrypted_bytes_and_can_be_restored() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("vault.age");
        let document = VaultDocument::new().unwrap();
        storage::create(&path, &document, "test passphrase".to_owned()).unwrap();
        let first_bytes = fs::read(&path).unwrap();
        let snapshot = create_snapshot(&path, 10).unwrap().unwrap();
        assert_eq!(fs::read(&snapshot.ciphertext_path).unwrap(), first_bytes);
        assert_eq!(
            verify_snapshot(&snapshot.ciphertext_path, &snapshot.metadata_path).unwrap(),
            snapshot.metadata
        );

        let changed = VaultDocument::new().unwrap();
        storage::replace(&path, &changed, "test passphrase".to_owned()).unwrap();
        restore_snapshot(&path, &snapshot.ciphertext_path, true).unwrap();
        let (restored, _) = storage::load(&path, "test passphrase".to_owned()).unwrap();
        assert_eq!(restored.vault_id, document.vault_id);
    }

    #[test]
    fn retention_discards_the_oldest_snapshot() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("vault.age");
        storage::create(
            &path,
            &VaultDocument::new().unwrap(),
            "passphrase".to_owned(),
        )
        .unwrap();
        create_snapshot(&path, 1).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(5));
        storage::replace(
            &path,
            &VaultDocument::new().unwrap(),
            "passphrase".to_owned(),
        )
        .unwrap();
        create_snapshot(&path, 1).unwrap();
        assert_eq!(list_snapshots(&path).unwrap().len(), 1);
    }
}
