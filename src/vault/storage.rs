use std::fs::{self, File};
use std::io::{self, Read, Seek, Write};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

use super::model::VaultDocument;

pub const MAX_ENCRYPTED_VAULT_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_DECRYPTED_VAULT_BYTES: usize = 256 * 1024 * 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultFileState {
    pub path: PathBuf,
    pub byte_len: u64,
    pub fingerprint: String,
}

impl VaultFileState {
    pub fn inspect(path: &Path) -> Result<Self> {
        reject_symlink(path)?;
        let metadata = fs::metadata(path)
            .with_context(|| format!("cannot inspect vault {}", path.display()))?;
        if !metadata.is_file() {
            bail!("vault path must refer to a regular file");
        }
        if metadata.len() > MAX_ENCRYPTED_VAULT_BYTES {
            bail!("encrypted vault exceeds the 512 MiB safety limit");
        }
        let mut file =
            File::open(path).with_context(|| format!("cannot open vault {}", path.display()))?;
        let fingerprint = fingerprint_reader(&mut file)?;
        Ok(Self {
            path: path.to_path_buf(),
            byte_len: metadata.len(),
            fingerprint,
        })
    }

    pub fn still_matches(&self) -> Result<bool> {
        let current = Self::inspect(&self.path)?;
        Ok(current.byte_len == self.byte_len && current.fingerprint == self.fingerprint)
    }
}

pub fn load(path: &Path, passphrase: String) -> Result<(VaultDocument, VaultFileState)> {
    reject_symlink(path)?;
    let metadata =
        fs::metadata(path).with_context(|| format!("cannot inspect vault {}", path.display()))?;
    if !metadata.is_file() {
        bail!("vault path must refer to a regular file");
    }
    if metadata.len() > MAX_ENCRYPTED_VAULT_BYTES {
        bail!("encrypted vault exceeds the 512 MiB safety limit");
    }

    let mut file =
        File::open(path).with_context(|| format!("cannot open vault {}", path.display()))?;
    let fingerprint = fingerprint_reader(&mut file)?;
    file.rewind().context("cannot rewind encrypted vault")?;

    let mut plaintext = Zeroizing::new(Vec::new());
    crate::crypto::decrypt_with_passphrase(
        &mut file,
        &mut LimitedWriter::new(&mut plaintext),
        passphrase,
    )
    .context("cannot decrypt vault; check the passphrase and file integrity")?;
    let document: VaultDocument = serde_json::from_slice(&plaintext)
        .context("decrypted data is not a valid CryptXT vault document")?;
    document
        .validate()
        .context("vault integrity validation failed")?;
    let state = VaultFileState {
        path: path.to_path_buf(),
        byte_len: metadata.len(),
        fingerprint,
    };
    Ok((document, state))
}

pub fn create(path: &Path, document: &VaultDocument, passphrase: String) -> Result<VaultFileState> {
    write_atomic(path, document, passphrase, false)
}

pub fn replace(
    path: &Path,
    document: &VaultDocument,
    passphrase: String,
) -> Result<VaultFileState> {
    write_atomic(path, document, passphrase, true)
}

fn write_atomic(
    path: &Path,
    document: &VaultDocument,
    passphrase: String,
    replace_existing: bool,
) -> Result<VaultFileState> {
    document
        .validate()
        .context("refusing to store an invalid vault")?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if !parent.is_dir() {
        bail!("vault parent directory does not exist");
    }
    if path.exists() {
        reject_symlink(path)?;
        if !replace_existing {
            bail!("vault already exists; use the open or replace workflow");
        }
        if !fs::metadata(path)?.is_file() {
            bail!("vault destination must be a regular file");
        }
    } else if replace_existing {
        bail!("vault disappeared before it could be saved");
    }

    let mut temporary =
        NamedTempFile::new_in(parent).context("cannot create private temporary vault file")?;
    set_private_file_mode(temporary.as_file())?;
    {
        let mut writer = &mut temporary;
        crate::crypto::encrypt_with_source(&mut writer, &[], Some(passphrase), false, |output| {
            serde_json::to_writer(output, document).context("cannot encode vault document")?;
            Ok(())
        })
        .context("cannot encrypt vault document")?;
    }
    temporary
        .as_file()
        .sync_all()
        .context("cannot flush encrypted vault to disk")?;
    let persisted = if replace_existing {
        temporary.persist(path)
    } else {
        temporary.persist_noclobber(path)
    }
    .with_context(|| format!("cannot publish vault {}", path.display()))?;
    persisted
        .sync_all()
        .context("cannot verify persisted vault file")?;
    sync_directory(parent)?;
    VaultFileState::inspect(path)
}

pub fn copy_ciphertext(
    source: &Path,
    destination: &Path,
    replace_existing: bool,
) -> Result<VaultFileState> {
    let source_state = VaultFileState::inspect(source)?;
    let source_file = File::open(source)
        .with_context(|| format!("cannot open encrypted source {}", source.display()))?;
    let parent = destination
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if !parent.is_dir() {
        bail!("destination parent directory does not exist");
    }
    if destination.exists() {
        reject_symlink(destination)?;
        if !replace_existing {
            bail!("destination already exists");
        }
    } else if replace_existing {
        bail!("destination disappeared before it could be replaced");
    }
    let mut temporary =
        NamedTempFile::new_in(parent).context("cannot create private ciphertext copy")?;
    set_private_file_mode(temporary.as_file())?;
    let mut source_file = source_file;
    io::copy(&mut source_file, &mut temporary).context("cannot copy encrypted vault bytes")?;
    temporary
        .as_file()
        .sync_all()
        .context("cannot flush ciphertext copy")?;
    if replace_existing {
        temporary.persist(destination)
    } else {
        temporary.persist_noclobber(destination)
    }
    .with_context(|| format!("cannot publish ciphertext copy {}", destination.display()))?;
    sync_directory(parent)?;
    let copied_state = VaultFileState::inspect(destination)?;
    if copied_state.fingerprint != source_state.fingerprint {
        bail!("ciphertext copy verification failed");
    }
    Ok(copied_state)
}

pub fn fingerprint_reader(reader: &mut impl Read) -> Result<String> {
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let count = reader
            .read(&mut buffer)
            .context("cannot read encrypted vault")?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    Ok(hex::encode(hasher.finalize()))
}

pub fn reject_symlink(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            bail!("refusing to follow symbolic link {}", path.display())
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("cannot inspect {}", path.display())),
    }
}

struct LimitedWriter<'a> {
    output: &'a mut Vec<u8>,
}

impl<'a> LimitedWriter<'a> {
    fn new(output: &'a mut Vec<u8>) -> Self {
        Self { output }
    }
}

impl Write for LimitedWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let next_len = self.output.len().saturating_add(bytes.len());
        if next_len > MAX_DECRYPTED_VAULT_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "decrypted vault exceeds the 256 MiB safety limit",
            ));
        }
        self.output.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(unix)]
fn set_private_file_mode(file: &File) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .context("cannot restrict vault file permissions")
}

#[cfg(not(unix))]
fn set_private_file_mode(_file: &File) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
fn sync_directory(path: &Path) -> Result<()> {
    File::open(path)
        .and_then(|directory| directory.sync_all())
        .with_context(|| format!("cannot sync directory {}", path.display()))
}

#[cfg(not(unix))]
fn sync_directory(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn empty_document() -> VaultDocument {
        VaultDocument::new().unwrap()
    }

    #[test]
    fn encrypted_vault_round_trip_and_fingerprint_are_stable() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("vault.cryptxt");
        let document = empty_document();
        let state = create(&path, &document, "long test passphrase".to_owned()).unwrap();
        let (opened, reopened_state) = load(&path, "long test passphrase".to_owned()).unwrap();
        assert_eq!(opened.vault_id, document.vault_id);
        assert_eq!(state.fingerprint, reopened_state.fingerprint);
        assert!(state.still_matches().unwrap());
    }

    #[test]
    fn wrong_passphrase_does_not_replace_the_encrypted_vault() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("vault.cryptxt");
        create(&path, &empty_document(), "correct horse".to_owned()).unwrap();
        let before = VaultFileState::inspect(&path).unwrap();
        assert!(load(&path, "incorrect horse".to_owned()).is_err());
        let after = VaultFileState::inspect(&path).unwrap();
        assert_eq!(before.fingerprint, after.fingerprint);
    }

    #[test]
    fn create_refuses_to_clobber_existing_files() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("vault.cryptxt");
        create(&path, &empty_document(), "passphrase".to_owned()).unwrap();
        assert!(create(&path, &empty_document(), "another passphrase".to_owned()).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn encrypted_vault_has_private_file_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempdir().unwrap();
        let path = directory.path().join("vault.cryptxt");
        create(&path, &empty_document(), "passphrase".to_owned()).unwrap();
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlink_vaults_are_rejected() {
        use std::os::unix::fs::symlink;
        let directory = tempdir().unwrap();
        let real = directory.path().join("real");
        let link = directory.path().join("link");
        create(&real, &empty_document(), "passphrase".to_owned()).unwrap();
        symlink(&real, &link).unwrap();
        assert!(load(&link, "passphrase".to_owned()).is_err());
    }
}
