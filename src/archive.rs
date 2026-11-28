use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path};

use anyhow::{bail, Context, Result};
use tar::{Archive, Builder};
use tempfile::tempdir_in;
use walkdir::WalkDir;

const DEFAULT_MAX_FILES: usize = 100_000;
const DEFAULT_MAX_ARCHIVE_BYTES: u64 = 1024 * 1024 * 1024 * 1024;
const DEFAULT_MAX_EXTRACTED_BYTES: u64 = 20 * 1024 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct ArchivePackOptions {
    pub include_patterns: Vec<String>,
    pub exclude_patterns: Vec<String>,
    pub excluded_directory_names: Vec<String>,
    pub max_files: usize,
    pub max_total_bytes: u64,
}

impl Default for ArchivePackOptions {
    fn default() -> Self {
        Self {
            include_patterns: Vec::new(),
            exclude_patterns: Vec::new(),
            excluded_directory_names: vec![
                ".git".to_owned(),
                "target".to_owned(),
                "node_modules".to_owned(),
                ".next".to_owned(),
            ],
            max_files: DEFAULT_MAX_FILES,
            max_total_bytes: DEFAULT_MAX_ARCHIVE_BYTES,
        }
    }
}

impl ArchivePackOptions {
    pub fn validate(&self) -> Result<()> {
        if self.max_files == 0 || self.max_files > 1_000_000 {
            bail!("archive file limit must be between 1 and 1,000,000");
        }
        if self.max_total_bytes == 0 {
            bail!("archive byte limit must be greater than zero");
        }
        for pattern in self.include_patterns.iter().chain(&self.exclude_patterns) {
            validate_glob(pattern)?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ArchiveLimits {
    pub max_entries: usize,
    pub max_file_bytes: u64,
    pub max_total_bytes: u64,
    pub max_path_bytes: usize,
    pub max_path_depth: usize,
}

impl Default for ArchiveLimits {
    fn default() -> Self {
        Self {
            max_entries: 100_000,
            max_file_bytes: 2 * 1024 * 1024 * 1024,
            max_total_bytes: DEFAULT_MAX_EXTRACTED_BYTES,
            max_path_bytes: 4096,
            max_path_depth: 128,
        }
    }
}

/// Streams a directory as tar data, rejecting symlinks and special files.
pub fn write_directory(source: &Path, output: &mut dyn Write) -> Result<()> {
    write_directory_with_options(source, output, &ArchivePackOptions::default())
}

pub fn write_directory_with_options(
    source: &Path,
    output: &mut dyn Write,
    options: &ArchivePackOptions,
) -> Result<()> {
    options.validate()?;
    let metadata = fs::symlink_metadata(source)
        .with_context(|| format!("cannot inspect directory {}", source.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("input must be a real directory, not a symlink");
    }

    let mut archive = Builder::new(output);
    let walker = WalkDir::new(source)
        .follow_links(false)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|entry| should_archive_entry(entry, source, options));
    let mut files = 0usize;
    let mut total_bytes = 0u64;
    for item in walker {
        let entry = item.context("cannot traverse input directory")?;
        let path = entry.path();
        if path == source {
            continue;
        }
        let file_type = entry.file_type();
        if file_type.is_symlink() {
            bail!("directory contains a symbolic link: {}", path.display());
        }
        let relative = path
            .strip_prefix(source)
            .context("cannot make archive path relative")?;
        if !safe_relative_path(relative) {
            bail!("directory contains a path that cannot be archived safely");
        }
        if file_type.is_dir() {
            archive
                .append_dir(relative, path)
                .with_context(|| format!("cannot archive directory {}", path.display()))?;
        } else if file_type.is_file() {
            let file_size = entry
                .metadata()
                .context("cannot inspect input file size")?
                .len();
            let relative_text = relative.to_string_lossy().replace('\\', "/");
            if !options.include_patterns.is_empty()
                && !options
                    .include_patterns
                    .iter()
                    .any(|pattern| glob_matches(pattern, &relative_text))
            {
                continue;
            }
            if options
                .exclude_patterns
                .iter()
                .any(|pattern| glob_matches(pattern, &relative_text))
            {
                continue;
            }
            files += 1;
            if files > options.max_files {
                bail!(
                    "archive file limit of {} entries has been reached",
                    options.max_files
                );
            }
            total_bytes = total_bytes
                .checked_add(file_size)
                .context("archive input size overflow")?;
            if total_bytes > options.max_total_bytes {
                bail!("archive input exceeds the configured total byte limit");
            }
            archive
                .append_path_with_name(path, relative)
                .with_context(|| format!("cannot archive file {}", path.display()))?;
        } else {
            bail!(
                "directory contains an unsupported special file: {}",
                path.display()
            );
        }
    }
    archive
        .finish()
        .context("cannot finish directory archive")?;
    Ok(())
}

/// Extracts regular files and directories into a private staging directory, then publishes it.
pub fn unpack_tar<R: Read>(mut input: R, destination: &Path) -> Result<()> {
    unpack_tar_with_limits(&mut input, destination, &ArchiveLimits::default())
}

pub fn unpack_tar_with_limits<R: Read>(
    mut input: R,
    destination: &Path,
    limits: &ArchiveLimits,
) -> Result<()> {
    validate_archive_limits(limits)?;
    if destination.exists() {
        bail!("destination directory already exists");
    }
    let parent = destination
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if !parent.is_dir() {
        bail!("destination parent directory does not exist");
    }
    let staging = tempdir_in(parent).context("cannot create a private extraction directory")?;
    unpack_tar_into(&mut input, staging.path(), limits)?;
    // Tar readers can stop at the archive end marker before an authenticated encryption stream
    // reaches EOF. Drain the remainder before making extracted files visible.
    io::copy(&mut input, &mut io::sink()).context("cannot verify the end of the archive stream")?;
    fs::rename(staging.path(), destination).with_context(|| {
        format!(
            "cannot publish extracted directory {}",
            destination.display()
        )
    })?;
    Ok(())
}

fn unpack_tar_into<R: Read>(
    input: &mut R,
    destination: &Path,
    limits: &ArchiveLimits,
) -> Result<()> {
    let mut archive = Archive::new(input);
    let mut entry_count = 0usize;
    let mut total_bytes = 0u64;
    for entry in archive
        .entries()
        .context("input is not a valid tar archive")?
    {
        let mut entry = entry.context("cannot read archive entry")?;
        entry_count += 1;
        if entry_count > limits.max_entries {
            bail!("archive contains more than {} entries", limits.max_entries);
        }
        let entry_path = entry
            .path()
            .context("archive entry has an invalid path")?
            .into_owned();
        if !safe_relative_path(&entry_path) {
            bail!("archive contains an unsafe path: {}", entry_path.display());
        }
        if entry_path.as_os_str().len() > limits.max_path_bytes
            || entry_path.components().count() > limits.max_path_depth
        {
            bail!("archive path exceeds configured depth or length limits");
        }
        let output = destination.join(&entry_path);
        let kind = entry.header().entry_type();
        if kind.is_dir() {
            create_private_directories(&output)?;
        } else if kind.is_file() {
            let declared_size = entry
                .header()
                .size()
                .context("archive entry has an invalid size")?;
            if declared_size > limits.max_file_bytes {
                bail!("archive file exceeds the configured per-file size limit");
            }
            total_bytes = total_bytes
                .checked_add(declared_size)
                .context("archive expansion size overflow")?;
            if total_bytes > limits.max_total_bytes {
                bail!("archive exceeds the configured total extracted byte limit");
            }
            let parent = output
                .parent()
                .context("archive file has no parent directory")?;
            create_private_directories(parent)?;
            let mut file = create_private_output_file(&output)?;
            let copied = io::copy(&mut entry, &mut file)
                .with_context(|| format!("cannot extract file {}", output.display()))?;
            if copied != declared_size {
                bail!(
                    "archive entry {} ended before its declared size",
                    entry_path.display()
                );
            }
            file.sync_all()
                .with_context(|| format!("cannot flush extracted file {}", output.display()))?;
        } else {
            bail!(
                "archive contains a link or unsupported entry: {}",
                entry_path.display()
            );
        }
    }
    Ok(())
}

fn safe_relative_path(path: &Path) -> bool {
    if path.as_os_str().is_empty() {
        return false;
    }
    // A backslash is a native path separator on Windows, but an ordinary filename
    // character on Unix. Reject it on Unix so an archive remains safe to extract
    // on Windows; on Windows `components()` already splits and validates it.
    #[cfg(not(windows))]
    if path.to_string_lossy().contains('\\') {
        return false;
    }
    path.components()
        .all(|component| matches!(component, Component::Normal(_)))
}

fn should_archive_entry(
    entry: &walkdir::DirEntry,
    root: &Path,
    options: &ArchivePackOptions,
) -> bool {
    if entry.path() == root {
        return true;
    }
    if entry.file_type().is_symlink() {
        return true;
    }
    if entry.file_type().is_dir()
        && entry.file_name().to_str().is_some_and(|name| {
            options
                .excluded_directory_names
                .iter()
                .any(|skip| skip == name)
        })
    {
        return false;
    }
    if let Ok(relative) = entry.path().strip_prefix(root) {
        let path_text = relative.to_string_lossy().replace('\\', "/");
        if options
            .exclude_patterns
            .iter()
            .any(|pattern| glob_matches(pattern, &path_text))
        {
            return false;
        }
    }
    true
}

fn validate_glob(pattern: &str) -> Result<()> {
    if pattern.is_empty()
        || pattern.len() > 4096
        || pattern.starts_with('/')
        || pattern.contains('\\')
        || pattern.contains('\0')
        || pattern.split('/').any(|component| component == "..")
    {
        bail!("archive include/exclude pattern is empty, absolute, or unsafe");
    }
    Ok(())
}

fn glob_matches(pattern: &str, path: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let path: Vec<char> = path.chars().collect();
    let mut memo = vec![vec![None; path.len() + 1]; pattern.len() + 1];
    glob_match_from(&pattern, &path, 0, 0, &mut memo)
}

fn glob_match_from(
    pattern: &[char],
    path: &[char],
    pattern_index: usize,
    path_index: usize,
    memo: &mut [Vec<Option<bool>>],
) -> bool {
    if let Some(result) = memo[pattern_index][path_index] {
        return result;
    }
    let result = if pattern_index == pattern.len() {
        path_index == path.len()
    } else if pattern[pattern_index] == '*' {
        let double_star = pattern.get(pattern_index + 1) == Some(&'*');
        let next_pattern_index = pattern_index + if double_star { 2 } else { 1 };
        let skip_globstar_directory = double_star
            && pattern.get(next_pattern_index) == Some(&'/')
            && glob_match_from(pattern, path, next_pattern_index + 1, path_index, memo);
        skip_globstar_directory
            || glob_match_from(pattern, path, next_pattern_index, path_index, memo)
            || (path_index < path.len()
                && (double_star || path[path_index] != '/')
                && glob_match_from(pattern, path, pattern_index, path_index + 1, memo))
    } else if pattern[pattern_index] == '?' {
        path_index < path.len()
            && path[path_index] != '/'
            && glob_match_from(pattern, path, pattern_index + 1, path_index + 1, memo)
    } else {
        path.get(path_index) == Some(&pattern[pattern_index])
            && glob_match_from(pattern, path, pattern_index + 1, path_index + 1, memo)
    };
    memo[pattern_index][path_index] = Some(result);
    result
}

fn validate_archive_limits(limits: &ArchiveLimits) -> Result<()> {
    if limits.max_entries == 0 || limits.max_entries > 1_000_000 {
        bail!("archive entry limit must be between 1 and 1,000,000");
    }
    if limits.max_file_bytes == 0 || limits.max_total_bytes == 0 {
        bail!("archive byte limits must be greater than zero");
    }
    if limits.max_path_bytes == 0 || limits.max_path_depth == 0 {
        bail!("archive path limits must be greater than zero");
    }
    Ok(())
}

fn create_private_directories(path: &Path) -> Result<()> {
    fs::create_dir_all(path)
        .with_context(|| format!("cannot create directory {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("cannot restrict directory permissions {}", path.display()))?;
    }
    Ok(())
}

fn create_private_output_file(path: &Path) -> Result<fs::File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(path)
        .with_context(|| format!("cannot create extracted file {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use tar::Header;
    use tempfile::tempdir;

    #[test]
    fn directory_stream_round_trips_files_and_empty_directories() {
        let workspace = tempdir().unwrap();
        let source = workspace.path().join("source");
        fs::create_dir_all(source.join("nested/empty")).unwrap();
        fs::write(source.join("note.txt"), b"plain content").unwrap();
        fs::write(source.join("nested/data.bin"), [0, 1, 2, 255]).unwrap();

        let mut archive = Vec::new();
        write_directory(&source, &mut archive).unwrap();
        let destination = workspace.path().join("restored");
        unpack_tar(Cursor::new(archive), &destination).unwrap();

        assert_eq!(
            fs::read(destination.join("note.txt")).unwrap(),
            b"plain content"
        );
        assert_eq!(
            fs::read(destination.join("nested/data.bin")).unwrap(),
            [0, 1, 2, 255]
        );
        assert!(destination.join("nested/empty").is_dir());
    }

    #[test]
    fn extraction_rejects_parent_traversal_and_publishes_nothing() {
        let workspace = tempdir().unwrap();
        let destination = workspace.path().join("restored");
        let escaped = workspace.path().join("escape.txt");
        let mut builder = Builder::new(Vec::new());
        let mut header = Header::new_gnu();
        let malicious_path = b"../escape.txt";
        header.as_mut_bytes()[..malicious_path.len()].copy_from_slice(malicious_path);
        header.as_mut_bytes()[malicious_path.len()] = 0;
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(4);
        header.set_mode(0o600);
        header.set_cksum();
        builder.append(&header, &b"data"[..]).unwrap();
        builder.finish().unwrap();
        let bytes = builder.into_inner().unwrap();

        assert!(unpack_tar(Cursor::new(bytes), &destination).is_err());
        assert!(!escaped.exists());
        assert!(!destination.exists());
    }

    #[cfg(unix)]
    #[test]
    fn directory_packer_rejects_symbolic_links() {
        use std::os::unix::fs::symlink;

        let workspace = tempdir().unwrap();
        let source = workspace.path().join("source");
        fs::create_dir(&source).unwrap();
        let outside = workspace.path().join("outside.txt");
        fs::write(&outside, b"outside").unwrap();
        symlink(&outside, source.join("linked.txt")).unwrap();

        assert!(write_directory(&source, &mut Vec::new()).is_err());
    }

    #[test]
    fn extraction_rejects_symbolic_link_entries() {
        let workspace = tempdir().unwrap();
        let destination = workspace.path().join("restored");
        let mut builder = Builder::new(Vec::new());
        let mut header = Header::new_gnu();
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_size(0);
        header.set_link_name("target.txt").unwrap();
        header.set_cksum();
        builder
            .append_data(&mut header, "link.txt", &[][..])
            .unwrap();
        builder.finish().unwrap();
        let bytes = builder.into_inner().unwrap();

        assert!(unpack_tar(Cursor::new(bytes), &destination).is_err());
        assert!(!destination.exists());
    }

    #[test]
    fn glob_filtering_supports_recursive_and_single_component_patterns() {
        assert!(glob_matches("**/*.rs", "src/lib.rs"));
        assert!(glob_matches("**/*.rs", "main.rs"));
        assert!(glob_matches("src/*.rs", "src/lib.rs"));
        assert!(!glob_matches("src/*.rs", "src/nested/lib.rs"));
        assert!(glob_matches("src/?.rs", "src/a.rs"));
        assert!(!glob_matches("src/?.rs", "src/ab.rs"));
    }

    #[test]
    fn packer_filters_paths_and_skips_common_build_artifacts() {
        let workspace = tempdir().unwrap();
        let source = workspace.path().join("source");
        fs::create_dir_all(source.join("src")).unwrap();
        fs::create_dir_all(source.join("target")).unwrap();
        fs::write(source.join("src/main.rs"), b"main").unwrap();
        fs::write(source.join("src/readme.txt"), b"docs").unwrap();
        fs::write(source.join("target/binary"), b"build output").unwrap();
        let options = ArchivePackOptions {
            include_patterns: vec!["**/*.rs".to_owned()],
            exclude_patterns: vec!["**/generated.rs".to_owned()],
            ..ArchivePackOptions::default()
        };
        let mut bytes = Vec::new();
        write_directory_with_options(&source, &mut bytes, &options).unwrap();
        let destination = workspace.path().join("restored");
        unpack_tar(Cursor::new(bytes), &destination).unwrap();
        assert_eq!(fs::read(destination.join("src/main.rs")).unwrap(), b"main");
        assert!(!destination.join("src/readme.txt").exists());
        assert!(!destination.join("target/binary").exists());
    }

    #[test]
    fn packer_rejects_file_and_byte_limits_before_writing_a_complete_archive() {
        let workspace = tempdir().unwrap();
        let source = workspace.path().join("source");
        fs::create_dir(&source).unwrap();
        fs::write(source.join("one"), b"12345").unwrap();
        let options = ArchivePackOptions {
            max_files: 1,
            max_total_bytes: 4,
            ..ArchivePackOptions::default()
        };
        assert!(write_directory_with_options(&source, &mut Vec::new(), &options).is_err());
    }

    #[test]
    fn extraction_limits_stop_large_entries_before_publishing_output() {
        let workspace = tempdir().unwrap();
        let destination = workspace.path().join("restored");
        let mut builder = Builder::new(Vec::new());
        let mut header = Header::new_gnu();
        header.set_size(16);
        header.set_mode(0o600);
        header.set_cksum();
        builder
            .append_data(&mut header, "large.bin", &[0u8; 16][..])
            .unwrap();
        builder.finish().unwrap();
        let bytes = builder.into_inner().unwrap();
        let limits = ArchiveLimits {
            max_file_bytes: 8,
            ..ArchiveLimits::default()
        };
        assert!(unpack_tar_with_limits(Cursor::new(bytes), &destination, &limits).is_err());
        assert!(!destination.exists());
    }
}
