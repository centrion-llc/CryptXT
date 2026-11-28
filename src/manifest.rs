use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Component, Path};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;
use walkdir::{DirEntry, WalkDir};

const MANIFEST_FORMAT_VERSION: u16 = 1;
const MAX_MANIFEST_BYTES: u64 = 128 * 1024 * 1024;
const MAX_MANIFEST_FILES: usize = 1_000_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManifestAlgorithm {
    Sha256,
    Blake3,
}

impl ManifestAlgorithm {
    pub fn label(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Blake3 => "blake3",
        }
    }
}

#[derive(Clone, Debug)]
pub struct ManifestOptions {
    pub algorithm: ManifestAlgorithm,
    pub include_hidden: bool,
    pub excluded_names: BTreeSet<String>,
    pub max_files: usize,
}

impl Default for ManifestOptions {
    fn default() -> Self {
        Self {
            algorithm: ManifestAlgorithm::Sha256,
            include_hidden: false,
            excluded_names: [".git", "target", "node_modules", ".next", ".venv", "vendor"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            max_files: MAX_MANIFEST_FILES,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ManifestEntry {
    pub path: String,
    pub size_bytes: u64,
    pub digest: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FileManifest {
    pub format_version: u16,
    pub created_at: i64,
    pub algorithm: ManifestAlgorithm,
    pub file_count: usize,
    pub total_bytes: u64,
    pub files: Vec<ManifestEntry>,
}

impl FileManifest {
    pub fn validate(&self) -> Result<()> {
        if self.format_version != MANIFEST_FORMAT_VERSION {
            bail!(
                "unsupported manifest format version {}",
                self.format_version
            );
        }
        if self.files.len() > MAX_MANIFEST_FILES {
            bail!("manifest contains too many file entries");
        }
        if self.file_count != self.files.len() {
            bail!("manifest file count does not match its contents");
        }
        let mut previous: Option<&str> = None;
        let mut total = 0u64;
        for entry in &self.files {
            validate_relative_path(&entry.path)?;
            validate_digest(self.algorithm, &entry.digest)?;
            if previous.is_some_and(|last| last >= entry.path.as_str()) {
                bail!("manifest file paths are duplicated or not sorted");
            }
            previous = Some(&entry.path);
            total = total
                .checked_add(entry.size_bytes)
                .context("manifest total size overflow")?;
        }
        if total != self.total_bytes {
            bail!("manifest total size does not match its file entries");
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FileChange {
    pub path: String,
    pub expected: Option<String>,
    pub actual: Option<String>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct VerificationReport {
    pub checked: usize,
    pub unchanged: usize,
    pub modified: Vec<FileChange>,
    pub missing: Vec<FileChange>,
    pub untracked: Vec<String>,
    pub issues: Vec<String>,
}

impl VerificationReport {
    pub fn passed(&self) -> bool {
        self.modified.is_empty()
            && self.missing.is_empty()
            && self.untracked.is_empty()
            && self.issues.is_empty()
    }

    pub fn has_changes(&self) -> bool {
        !self.modified.is_empty() || !self.missing.is_empty() || !self.untracked.is_empty()
    }
}

pub fn create_manifest(
    root: &Path,
    output: &Path,
    options: &ManifestOptions,
) -> Result<FileManifest> {
    validate_options(options)?;
    let metadata = fs::symlink_metadata(root)
        .with_context(|| format!("cannot inspect manifest root {}", root.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("manifest root must be a real directory, not a symlink");
    }
    let excluded_output = normalize_absolute_path(output);
    let mut files = Vec::new();
    let mut total_bytes = 0u64;
    let walker = WalkDir::new(root)
        .follow_links(false)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|entry| include_entry(entry, root, options, &excluded_output));
    for item in walker {
        let entry = item.context("cannot walk manifest root")?;
        if !entry.file_type().is_file() {
            if entry.file_type().is_symlink() {
                bail!(
                    "manifest creation refuses symbolic links: {}",
                    entry.path().display()
                );
            }
            continue;
        }
        if files.len() >= options.max_files {
            bail!(
                "manifest file limit of {} entries has been reached",
                options.max_files
            );
        }
        let relative = entry
            .path()
            .strip_prefix(root)
            .context("cannot make manifest path relative")?;
        let path_text = normalize_relative_path(relative)?;
        let entry_metadata = fs::symlink_metadata(entry.path())?;
        if entry_metadata.file_type().is_symlink() || !entry_metadata.is_file() {
            bail!("manifest entry changed type during scan: {}", path_text);
        }
        let mut file = File::open(entry.path())
            .with_context(|| format!("cannot read manifest input {}", path_text))?;
        let digest = hash_reader(&mut file, options.algorithm)?;
        total_bytes = total_bytes
            .checked_add(entry_metadata.len())
            .context("manifest total size overflow")?;
        files.push(ManifestEntry {
            path: path_text,
            size_bytes: entry_metadata.len(),
            digest,
        });
    }
    files.sort_by(|left, right| left.path.cmp(&right.path));
    let manifest = FileManifest {
        format_version: MANIFEST_FORMAT_VERSION,
        created_at: current_time()?,
        algorithm: options.algorithm,
        file_count: files.len(),
        total_bytes,
        files,
    };
    manifest.validate()?;
    write_manifest(output, &manifest)?;
    Ok(manifest)
}

pub fn load_manifest(path: &Path) -> Result<FileManifest> {
    reject_symlink(path)?;
    let metadata = fs::metadata(path)
        .with_context(|| format!("cannot inspect manifest {}", path.display()))?;
    if !metadata.is_file() {
        bail!("manifest path must refer to a regular file");
    }
    if metadata.len() > MAX_MANIFEST_BYTES {
        bail!("manifest exceeds the 128 MiB safety limit");
    }
    let manifest: FileManifest = serde_json::from_slice(
        &fs::read(path).with_context(|| format!("cannot read manifest {}", path.display()))?,
    )
    .context("manifest is not valid CryptXT JSON")?;
    manifest.validate()?;
    Ok(manifest)
}

pub fn verify_manifest(
    root: &Path,
    manifest_path: &Path,
    report_untracked: bool,
    options: &ManifestOptions,
) -> Result<VerificationReport> {
    validate_options(options)?;
    let root_metadata = fs::symlink_metadata(root)
        .with_context(|| format!("cannot inspect verification root {}", root.display()))?;
    if root_metadata.file_type().is_symlink() || !root_metadata.is_dir() {
        bail!("verification root must be a real directory, not a symlink");
    }
    let manifest = load_manifest(manifest_path)?;
    let mut report = VerificationReport::default();
    let mut expected_paths = BTreeSet::new();
    for expected in &manifest.files {
        let relative = Path::new(&expected.path);
        validate_relative_path(&expected.path)?;
        expected_paths.insert(expected.path.clone());
        let path = root.join(relative);
        match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                report.missing.push(FileChange {
                    path: expected.path.clone(),
                    expected: Some(expected.digest.clone()),
                    actual: None,
                });
            }
            Err(error) => report
                .issues
                .push(format!("{}: cannot inspect file: {error}", expected.path)),
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
                report.issues.push(format!(
                    "{}: path is no longer a regular file",
                    expected.path
                ));
            }
            Ok(metadata) => {
                report.checked += 1;
                if metadata.len() != expected.size_bytes {
                    report.modified.push(FileChange {
                        path: expected.path.clone(),
                        expected: Some(format!(
                            "{} bytes, {}",
                            expected.size_bytes, expected.digest
                        )),
                        actual: Some(format!("{} bytes", metadata.len())),
                    });
                    continue;
                }
                let mut file = File::open(&path)?;
                let actual = hash_reader(&mut file, manifest.algorithm)?;
                if actual == expected.digest {
                    report.unchanged += 1;
                } else {
                    report.modified.push(FileChange {
                        path: expected.path.clone(),
                        expected: Some(expected.digest.clone()),
                        actual: Some(actual),
                    });
                }
            }
        }
    }
    if report_untracked {
        let excluded_manifest = normalize_absolute_path(manifest_path);
        let walker = WalkDir::new(root)
            .follow_links(false)
            .sort_by_file_name()
            .into_iter()
            .filter_entry(|entry| include_entry(entry, root, options, &excluded_manifest));
        for item in walker {
            let entry = match item {
                Ok(entry) => entry,
                Err(error) => {
                    report
                        .issues
                        .push(format!("cannot traverse verification tree: {error}"));
                    continue;
                }
            };
            if !entry.file_type().is_file() {
                continue;
            }
            let relative = entry.path().strip_prefix(root).unwrap_or(entry.path());
            let path_text = normalize_relative_path(relative)?;
            if !expected_paths.contains(&path_text)
                && normalize_absolute_path(entry.path()) != excluded_manifest
            {
                report.untracked.push(path_text);
            }
        }
        report.untracked.sort();
    }
    report
        .missing
        .sort_by(|left, right| left.path.cmp(&right.path));
    report
        .modified
        .sort_by(|left, right| left.path.cmp(&right.path));
    Ok(report)
}

pub fn write_manifest(path: &Path, manifest: &FileManifest) -> Result<()> {
    manifest.validate()?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if !parent.is_dir() {
        bail!("manifest output parent directory does not exist");
    }
    reject_symlink(path)?;
    let mut temporary =
        NamedTempFile::new_in(parent).context("cannot create temporary manifest")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temporary
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .context("cannot restrict manifest permissions")?;
    }
    serde_json::to_writer_pretty(&mut temporary, manifest)
        .context("cannot encode manifest JSON")?;
    temporary
        .as_file()
        .sync_all()
        .context("cannot flush file manifest")?;
    temporary
        .persist_noclobber(path)
        .with_context(|| format!("cannot publish manifest {}", path.display()))?;
    #[cfg(unix)]
    File::open(parent)
        .and_then(|directory| directory.sync_all())
        .context("cannot sync manifest output directory")?;
    Ok(())
}

fn include_entry(
    entry: &DirEntry,
    root: &Path,
    options: &ManifestOptions,
    excluded_absolute_path: &str,
) -> bool {
    if entry.path() == root {
        return true;
    }
    if normalize_absolute_path(entry.path()) == excluded_absolute_path {
        return false;
    }
    let Some(name) = entry.file_name().to_str() else {
        return false;
    };
    if options.excluded_names.contains(name) {
        return false;
    }
    if !options.include_hidden && name.starts_with('.') {
        return false;
    }
    true
}

fn validate_options(options: &ManifestOptions) -> Result<()> {
    if options.max_files == 0 || options.max_files > MAX_MANIFEST_FILES {
        bail!("manifest file limit must be between 1 and 1,000,000");
    }
    Ok(())
}

fn validate_relative_path(value: &str) -> Result<()> {
    if value.is_empty() || value.contains('\\') || value.contains('\0') {
        bail!("manifest contains an empty or invalid relative path");
    }
    let path = Path::new(value);
    if path
        .components()
        .any(|component| !matches!(component, Component::Normal(_)))
    {
        bail!("manifest contains an unsafe path: {value}");
    }
    Ok(())
}

fn normalize_relative_path(path: &Path) -> Result<String> {
    if path.as_os_str().is_empty()
        || path
            .components()
            .any(|component| !matches!(component, Component::Normal(_)))
    {
        bail!("file path cannot be represented safely in a manifest");
    }
    let value = path.to_string_lossy().replace('\\', "/");
    validate_relative_path(&value)?;
    Ok(value)
}

fn normalize_absolute_path(path: &Path) -> String {
    fs::canonicalize(path)
        .unwrap_or_else(|_| path.to_path_buf())
        .to_string_lossy()
        .into_owned()
}

fn hash_reader(reader: &mut impl Read, algorithm: ManifestAlgorithm) -> Result<String> {
    let mut buffer = [0u8; 64 * 1024];
    match algorithm {
        ManifestAlgorithm::Sha256 => {
            let mut hasher = Sha256::new();
            loop {
                let count = reader
                    .read(&mut buffer)
                    .context("cannot read file for hashing")?;
                if count == 0 {
                    break;
                }
                hasher.update(&buffer[..count]);
            }
            Ok(hex::encode(hasher.finalize()))
        }
        ManifestAlgorithm::Blake3 => {
            let mut hasher = blake3::Hasher::new();
            loop {
                let count = reader
                    .read(&mut buffer)
                    .context("cannot read file for hashing")?;
                if count == 0 {
                    break;
                }
                hasher.update(&buffer[..count]);
            }
            Ok(hasher.finalize().to_hex().to_string())
        }
    }
}

fn validate_digest(algorithm: ManifestAlgorithm, digest: &str) -> Result<()> {
    let expected = match algorithm {
        ManifestAlgorithm::Sha256 | ManifestAlgorithm::Blake3 => 64,
    };
    if digest.len() != expected || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("manifest contains an invalid {} digest", algorithm.label());
    }
    Ok(())
}

fn current_time() -> Result<i64> {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .context("system clock is before the Unix epoch")?
            .as_secs(),
    )
    .context("system time exceeds the supported range")
}

fn reject_symlink(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            bail!("refusing to follow symbolic link {}", path.display())
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("cannot inspect {}", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn manifest_round_trip_detects_modification_missing_and_untracked_files() {
        let workspace = tempdir().unwrap();
        let root = workspace.path().join("project");
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/lib.rs"), b"pub fn run() {}\n").unwrap();
        fs::write(root.join("README.md"), b"CryptXT\n").unwrap();
        let output = workspace.path().join("manifest.json");
        let manifest = create_manifest(&root, &output, &ManifestOptions::default()).unwrap();
        assert_eq!(manifest.file_count, 2);
        assert!(load_manifest(&output).is_ok());

        fs::write(root.join("README.md"), b"changed\n").unwrap();
        fs::remove_file(root.join("src/lib.rs")).unwrap();
        fs::write(root.join("added.txt"), b"new file").unwrap();
        let report = verify_manifest(&root, &output, true, &ManifestOptions::default()).unwrap();
        assert_eq!(report.modified.len(), 1);
        assert_eq!(report.missing.len(), 1);
        assert_eq!(report.untracked, ["added.txt"]);
        assert!(!report.passed());
    }

    #[test]
    fn manifest_paths_reject_parent_traversal_and_absolute_names() {
        assert!(validate_relative_path("../escape").is_err());
        assert!(validate_relative_path("/etc/passwd").is_err());
        assert!(validate_relative_path("safe/path.txt").is_ok());
    }

    #[test]
    fn create_never_overwrites_an_existing_manifest() {
        let workspace = tempdir().unwrap();
        let root = workspace.path().join("project");
        fs::create_dir(&root).unwrap();
        let output = workspace.path().join("manifest.json");
        fs::write(&output, b"preserve me").unwrap();
        assert!(create_manifest(&root, &output, &ManifestOptions::default()).is_err());
        assert_eq!(fs::read(output).unwrap(), b"preserve me");
    }

    #[test]
    fn manifest_excludes_the_output_file_when_stored_inside_the_tree() {
        let workspace = tempdir().unwrap();
        let root = workspace.path().join("project");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("app.txt"), b"application").unwrap();
        let output = root.join("cryptxt-manifest.json");
        let manifest = create_manifest(&root, &output, &ManifestOptions::default()).unwrap();
        assert_eq!(manifest.file_count, 1);
        assert_eq!(manifest.files[0].path, "app.txt");
    }

    #[test]
    fn manifest_validation_rejects_unsorted_and_duplicate_paths() {
        let mut manifest = FileManifest {
            format_version: 1,
            created_at: 1,
            algorithm: ManifestAlgorithm::Sha256,
            file_count: 2,
            total_bytes: 0,
            files: vec![
                ManifestEntry {
                    path: "b".to_owned(),
                    size_bytes: 0,
                    digest: "0".repeat(64),
                },
                ManifestEntry {
                    path: "a".to_owned(),
                    size_bytes: 0,
                    digest: "0".repeat(64),
                },
            ],
        };
        assert!(manifest.validate().is_err());
        manifest
            .files
            .sort_by(|left, right| left.path.cmp(&right.path));
        assert!(manifest.validate().is_ok());
    }
}
