use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use walkdir::{DirEntry, WalkDir};

const DEFAULT_MAX_FILE_BYTES: u64 = 5 * 1024 * 1024;
const DEFAULT_MAX_FILES: usize = 100_000;
const DEFAULT_MAX_FINDINGS: usize = 10_000;
const MAX_LINE_BYTES: usize = 1024 * 1024;

#[derive(
    Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize, clap::ValueEnum,
)]
#[serde(rename_all = "snake_case")]
pub enum SecretSeverity {
    Informational,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CustomTokenRule {
    pub id: String,
    pub prefix: String,
    pub minimum_token_length: usize,
    pub severity: SecretSeverity,
    pub recommendation: String,
}

impl CustomTokenRule {
    pub fn validate(&self) -> Result<()> {
        if !self.id.starts_with("custom.")
            || self.id.len() > 128
            || !self.id[7..].bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-".contains(&byte)
            })
            || self.id.len() == 7
        {
            anyhow::bail!(
                "custom scan rule IDs must use the `custom.` prefix and lowercase identifiers"
            );
        }
        if self.prefix.len() < 2
            || self.prefix.len() > 128
            || self.prefix.bytes().any(|byte| byte.is_ascii_whitespace())
            || self.prefix.contains('\0')
        {
            anyhow::bail!("custom token prefixes must contain 2 to 128 non-whitespace bytes");
        }
        if self.minimum_token_length < self.prefix.len() || self.minimum_token_length > 4096 {
            anyhow::bail!("custom token length must be between prefix length and 4096 bytes");
        }
        if self.recommendation.trim().is_empty()
            || self.recommendation.len() > 512
            || self.recommendation.contains('\0')
        {
            anyhow::bail!("custom scan rule recommendation must contain 1 to 512 safe bytes");
        }
        Ok(())
    }
}

impl SecretSeverity {
    pub fn label(self) -> &'static str {
        match self {
            Self::Informational => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

#[derive(Clone, Debug)]
pub struct ScanOptions {
    pub include_hidden: bool,
    pub max_file_bytes: u64,
    pub max_files: usize,
    pub max_findings: usize,
    pub excluded_names: BTreeSet<String>,
    pub scan_binary_files: bool,
    pub custom_rules: Vec<CustomTokenRule>,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            include_hidden: false,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            max_files: DEFAULT_MAX_FILES,
            max_findings: DEFAULT_MAX_FINDINGS,
            excluded_names: [
                ".git",
                ".hg",
                ".svn",
                "target",
                "node_modules",
                ".next",
                ".venv",
                "venv",
                "vendor",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
            scan_binary_files: false,
            custom_rules: Vec::new(),
        }
    }
}

impl ScanOptions {
    pub fn validate(&self) -> Result<()> {
        if self.max_file_bytes == 0 || self.max_file_bytes > 1024 * 1024 * 1024 {
            anyhow::bail!("maximum file size must be between 1 byte and 1 GiB");
        }
        if self.max_files == 0 || self.max_files > 1_000_000 {
            anyhow::bail!("maximum file count must be between 1 and 1,000,000");
        }
        if self.max_findings == 0 || self.max_findings > 100_000 {
            anyhow::bail!("maximum findings must be between 1 and 100,000");
        }
        if self.custom_rules.len() > 256 {
            anyhow::bail!("no more than 256 custom token rules may be configured");
        }
        let mut rule_ids = BTreeSet::new();
        for rule in &self.custom_rules {
            rule.validate()?;
            if !rule_ids.insert(&rule.id) {
                anyhow::bail!("custom scan rules contain a duplicate identifier");
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SecretFinding {
    pub path: PathBuf,
    pub line: usize,
    pub column: usize,
    pub rule_id: String,
    pub severity: SecretSeverity,
    pub confidence: u8,
    pub redacted_excerpt: String,
    pub recommendation: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ScanIssue {
    pub path: PathBuf,
    pub message: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ScanReport {
    pub roots: Vec<PathBuf>,
    pub files_examined: usize,
    pub bytes_examined: u64,
    pub findings: Vec<SecretFinding>,
    pub issues: Vec<ScanIssue>,
    pub truncated: bool,
}

impl ScanReport {
    pub fn findings_at_or_above(&self, minimum: SecretSeverity) -> Vec<&SecretFinding> {
        self.findings
            .iter()
            .filter(|finding| finding.severity >= minimum)
            .collect()
    }

    pub fn count_by_severity(&self, severity: SecretSeverity) -> usize {
        self.findings
            .iter()
            .filter(|finding| finding.severity == severity)
            .count()
    }

    pub fn has_critical_findings(&self) -> bool {
        self.findings
            .iter()
            .any(|finding| finding.severity == SecretSeverity::Critical)
    }
}

#[derive(Clone, Debug)]
struct Detection {
    rule_id: String,
    severity: SecretSeverity,
    confidence: u8,
    start: usize,
    end: usize,
    recommendation: String,
}

pub fn scan_paths(roots: &[PathBuf], options: &ScanOptions) -> Result<ScanReport> {
    options.validate()?;
    if roots.is_empty() {
        anyhow::bail!("provide at least one file or directory to scan");
    }
    let mut report = ScanReport {
        roots: roots.to_vec(),
        ..ScanReport::default()
    };
    for root in roots {
        let metadata = fs::symlink_metadata(root)
            .with_context(|| format!("cannot inspect scan root {}", root.display()))?;
        if metadata.file_type().is_symlink() {
            report.issues.push(ScanIssue {
                path: root.clone(),
                message: "symbolic link scan roots are skipped".to_owned(),
            });
            continue;
        }
        if metadata.is_file() {
            inspect_file(root, root, options, &mut report)?;
        } else if metadata.is_dir() {
            let walker = WalkDir::new(root)
                .follow_links(false)
                .sort_by_file_name()
                .into_iter()
                .filter_entry(|entry| include_entry(entry, root, options));
            for item in walker {
                if report.files_examined >= options.max_files
                    || report.findings.len() >= options.max_findings
                {
                    report.truncated = true;
                    break;
                }
                match item {
                    Ok(entry) if entry.file_type().is_file() => {
                        inspect_file(entry.path(), root, options, &mut report)?;
                    }
                    Ok(entry) if entry.file_type().is_symlink() => report.issues.push(ScanIssue {
                        path: relative_path(root, entry.path()),
                        message: "symbolic link was skipped".to_owned(),
                    }),
                    Ok(_) => {}
                    Err(error) => report.issues.push(ScanIssue {
                        path: error
                            .path()
                            .map(Path::to_path_buf)
                            .unwrap_or_else(|| root.clone()),
                        message: "could not traverse this filesystem entry".to_owned(),
                    }),
                }
            }
        } else {
            report.issues.push(ScanIssue {
                path: root.clone(),
                message: "scan root is neither a regular file nor a directory".to_owned(),
            });
        }
    }
    report.findings.sort_by(|left, right| {
        right
            .severity
            .cmp(&left.severity)
            .then_with(|| left.path.cmp(&right.path))
            .then_with(|| left.line.cmp(&right.line))
            .then_with(|| left.rule_id.cmp(&right.rule_id))
    });
    Ok(report)
}

fn include_entry(entry: &DirEntry, root: &Path, options: &ScanOptions) -> bool {
    if entry.path() == root {
        return true;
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
    !entry.file_type().is_symlink()
}

fn inspect_file(
    path: &Path,
    root: &Path,
    options: &ScanOptions,
    report: &mut ScanReport,
) -> Result<()> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) => {
            report.issues.push(ScanIssue {
                path: relative_path(root, path),
                message: format!("could not inspect file: {error}"),
            });
            return Ok(());
        }
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Ok(());
    }
    if metadata.len() > options.max_file_bytes {
        report.issues.push(ScanIssue {
            path: relative_path(root, path),
            message: format!(
                "file exceeds the {} byte scanning limit",
                options.max_file_bytes
            ),
        });
        return Ok(());
    }
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) => {
            report.issues.push(ScanIssue {
                path: relative_path(root, path),
                message: format!("could not open file: {error}"),
            });
            return Ok(());
        }
    };
    let mut reader = BufReader::new(file);
    let mut line_bytes = Vec::new();
    let mut line_number = 0usize;
    report.files_examined += 1;
    report.bytes_examined = report.bytes_examined.saturating_add(metadata.len());
    loop {
        line_bytes.clear();
        let read = match reader.read_until(b'\n', &mut line_bytes) {
            Ok(read) => read,
            Err(error) => {
                report.issues.push(ScanIssue {
                    path: relative_path(root, path),
                    message: format!("could not read file contents: {error}"),
                });
                break;
            }
        };
        if read == 0 {
            break;
        }
        line_number += 1;
        if line_bytes.len() > MAX_LINE_BYTES {
            report.issues.push(ScanIssue {
                path: relative_path(root, path),
                message: format!("line {line_number} exceeds the 1 MiB scan line limit"),
            });
            continue;
        }
        if !options.scan_binary_files && line_bytes.contains(&0) {
            report.issues.push(ScanIssue {
                path: relative_path(root, path),
                message: "binary-looking file was skipped; use binary scanning to inspect it"
                    .to_owned(),
            });
            break;
        }
        let line = String::from_utf8_lossy(&line_bytes);
        for detection in detect_line_with_rules(&line, &options.custom_rules) {
            if report.findings.len() >= options.max_findings {
                report.truncated = true;
                return Ok(());
            }
            let excerpt = redact_span(&line, detection.start, detection.end);
            report.findings.push(SecretFinding {
                path: relative_path(root, path),
                line: line_number,
                column: detection.start + 1,
                rule_id: detection.rule_id,
                severity: detection.severity,
                confidence: detection.confidence,
                redacted_excerpt: excerpt,
                recommendation: detection.recommendation.to_owned(),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
fn detect_line(line: &str) -> Vec<Detection> {
    detect_line_with_rules(line, &[])
}

fn detect_line_with_rules(line: &str, custom_rules: &[CustomTokenRule]) -> Vec<Detection> {
    let mut findings = Vec::new();
    let trimmed = line.trim();
    if let Some(start) = line.find("-----BEGIN ") {
        if line[start..].contains("PRIVATE KEY-----") {
            findings.push(detection(
                "private_key.pem",
                SecretSeverity::Critical,
                100,
                start,
                line.len(),
                "Remove the key from source history, rotate it, and store the replacement in a secure vault.",
            ));
        }
    }

    detect_prefixed_token(line, &mut findings, "github_pat_", "token.github.pat", 68);
    for prefix in ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"] {
        detect_prefixed_token(line, &mut findings, prefix, "token.github", 40);
    }
    for prefix in ["xoxb-", "xoxp-", "xoxa-", "xoxr-"] {
        detect_prefixed_token(line, &mut findings, prefix, "token.slack", 30);
    }
    for prefix in ["sk_live_", "rk_live_"] {
        detect_prefixed_token(line, &mut findings, prefix, "token.stripe.live", 32);
    }
    detect_google_api_key(line, &mut findings);
    detect_aws_access_key(line, &mut findings);
    detect_jwt(line, &mut findings);
    detect_url_credentials(line, &mut findings);
    detect_sensitive_assignment(line, trimmed, &mut findings);
    detect_high_entropy_literal(line, &mut findings);
    for rule in custom_rules {
        detect_custom_token(line, rule, &mut findings);
    }

    findings.sort_by(|left, right| {
        left.start
            .cmp(&right.start)
            .then_with(|| right.severity.cmp(&left.severity))
            .then_with(|| {
                right
                    .rule_id
                    .starts_with("custom.")
                    .cmp(&left.rule_id.starts_with("custom."))
            })
            .then_with(|| left.end.cmp(&right.end))
    });
    let custom_ranges: Vec<(usize, usize)> = findings
        .iter()
        .filter(|finding| finding.rule_id.starts_with("custom."))
        .map(|finding| (finding.start, finding.end))
        .collect();
    findings.retain(|finding| {
        finding.rule_id.starts_with("custom.")
            || !custom_ranges
                .iter()
                .any(|(start, end)| finding.start < *end && *start < finding.end)
    });
    findings.dedup_by(|left, right| left.start < right.end && right.start < left.end);
    findings
}

fn detect_custom_token(line: &str, rule: &CustomTokenRule, output: &mut Vec<Detection>) {
    let Some(start) = line.find(&rule.prefix) else {
        return;
    };
    let end = token_end(line, start);
    if end.saturating_sub(start) < rule.minimum_token_length {
        return;
    }
    output.push(detection(
        &rule.id,
        rule.severity,
        90,
        start,
        end,
        &rule.recommendation,
    ));
}

fn detect_prefixed_token(
    line: &str,
    output: &mut Vec<Detection>,
    prefix: &str,
    rule_id: &'static str,
    min_len: usize,
) {
    let lower = line.to_ascii_lowercase();
    let Some(start) = lower.find(&prefix.to_ascii_lowercase()) else {
        return;
    };
    let end = token_end(line, start + prefix.len());
    if end.saturating_sub(start) < min_len {
        return;
    }
    output.push(detection(
        rule_id,
        SecretSeverity::Critical,
        96,
        start,
        end,
        "Revoke this token at its provider, remove it from repository history, and replace it with a scoped credential.",
    ));
}

fn detect_google_api_key(line: &str, output: &mut Vec<Detection>) {
    let Some(start) = line.find("AIza") else {
        return;
    };
    let end = token_end(line, start);
    if end.saturating_sub(start) >= 30
        && line[start..end]
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
    {
        output.push(detection(
            "token.google.api_key",
            SecretSeverity::High,
            84,
            start,
            end,
            "Restrict the key by API and origin, rotate it, and keep it out of tracked files.",
        ));
    }
}

fn detect_aws_access_key(line: &str, output: &mut Vec<Detection>) {
    for prefix in ["AKIA", "ASIA"] {
        let Some(start) = line.find(prefix) else {
            continue;
        };
        let end = start + 20;
        if line.get(start..end).is_some_and(|candidate| {
            candidate.len() == 20
                && candidate
                    .bytes()
                    .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
        }) {
            output.push(detection(
                "token.aws.access_key_id",
                SecretSeverity::Critical,
                91,
                start,
                end,
                "Deactivate the access key, review its usage, and issue a least-privilege replacement.",
            ));
        }
    }
}

fn detect_jwt(line: &str, output: &mut Vec<Detection>) {
    for (start, _) in line.match_indices("eyJ") {
        let end = token_end(line, start);
        let candidate = &line[start..end];
        if candidate.len() >= 40 && candidate.matches('.').count() == 2 {
            output.push(detection(
                "token.jwt",
                SecretSeverity::High,
                75,
                start,
                end,
                "Treat the token as compromised, revoke or expire it, and avoid committing bearer credentials.",
            ));
        }
    }
}

fn detect_url_credentials(line: &str, output: &mut Vec<Detection>) {
    let Some(protocol_end) = line.find("://") else {
        return;
    };
    let authority_start = protocol_end + 3;
    let authority_end = line[authority_start..]
        .find(['/', '?', '#', ' ', '\t', '"', '\''])
        .map(|index| authority_start + index)
        .unwrap_or(line.len());
    let authority = &line[authority_start..authority_end];
    if let Some(at) = authority.rfind('@') {
        let userinfo = &authority[..at];
        if userinfo.contains(':') && !userinfo.ends_with(':') {
            output.push(detection(
                "credential.url.userinfo",
                SecretSeverity::High,
                90,
                authority_start,
                authority_start + at,
                "Remove embedded credentials from the URL and rotate any exposed password or token.",
            ));
        }
    }
}

fn detect_sensitive_assignment(line: &str, trimmed: &str, output: &mut Vec<Detection>) {
    let lower = trimmed.to_ascii_lowercase();
    let names = [
        "password",
        "passwd",
        "secret",
        "token",
        "api_key",
        "apikey",
        "access_key",
        "private_key",
        "client_secret",
        "authorization",
    ];
    if !names.iter().any(|name| lower.contains(name)) {
        return;
    }
    let Some(delimiter) = line.find(['=', ':']) else {
        return;
    };
    let value_start = delimiter + 1;
    let value = line[value_start..]
        .trim()
        .trim_matches(['"', '\'', ' ', '\t', ';', ',']);
    if value.is_empty() || is_placeholder(value) || value.len() < 8 {
        return;
    }
    let value_offset = line[value_start..]
        .find(value)
        .map(|index| value_start + index)
        .unwrap_or(value_start);
    let severity = if lower.contains("private_key")
        || lower.contains("password")
        || lower.contains("secret")
    {
        SecretSeverity::High
    } else {
        SecretSeverity::Medium
    };
    output.push(detection(
        "credential.sensitive_assignment",
        severity,
        72,
        value_offset,
        value_offset + value.len(),
        "Move this value to a secret manager or local environment file excluded from version control.",
    ));
}

fn detect_high_entropy_literal(line: &str, output: &mut Vec<Detection>) {
    let mut start = None;
    for (index, character) in line
        .char_indices()
        .chain(std::iter::once((line.len(), ' ')))
    {
        let is_token =
            character.is_ascii_alphanumeric() || matches!(character, '_' | '-' | '+' | '/' | '=');
        if is_token {
            start.get_or_insert(index);
            continue;
        }
        if let Some(token_start) = start.take() {
            let token = &line[token_start..index];
            if token.len() >= 40
                && token.bytes().any(|byte| byte.is_ascii_lowercase())
                && token.bytes().any(|byte| byte.is_ascii_uppercase())
                && token.bytes().any(|byte| byte.is_ascii_digit())
                && estimate_entropy_bits_per_char(token) >= 3.5
                && !token.starts_with("eyJ")
            {
                output.push(detection(
                    "credential.high_entropy_string",
                    SecretSeverity::Medium,
                    52,
                    token_start,
                    index,
                    "Confirm whether this value is a credential; if so, rotate it and move it to a secret store.",
                ));
            }
        }
    }
}

fn estimate_entropy_bits_per_char(value: &str) -> f64 {
    let mut counts = [0usize; 128];
    for byte in value.bytes() {
        counts[usize::from(byte.min(127))] += 1;
    }
    let length = value.len() as f64;
    counts
        .into_iter()
        .filter(|count| *count > 0)
        .map(|count| {
            let probability = count as f64 / length;
            -probability * probability.log2()
        })
        .sum()
}

fn is_placeholder(value: &str) -> bool {
    let normalized = value
        .trim_matches(['"', '\'', '`', ';', ',', ')', ']', ' '])
        .to_ascii_lowercase();
    [
        "changeme",
        "change_me",
        "example",
        "placeholder",
        "your_token",
        "your-secret",
        "todo",
        "redacted",
        "<secret>",
        "${",
        "process.env.",
        "os.environ",
    ]
    .iter()
    .any(|marker| normalized.contains(marker))
}

fn token_end(line: &str, start: usize) -> usize {
    line[start..]
        .char_indices()
        .find(|(_, character)| {
            !(character.is_ascii_alphanumeric()
                || matches!(character, '_' | '-' | '+' | '/' | '=' | '.'))
        })
        .map(|(offset, _)| start + offset)
        .unwrap_or(line.len())
}

fn detection(
    rule_id: &str,
    severity: SecretSeverity,
    confidence: u8,
    start: usize,
    end: usize,
    recommendation: &str,
) -> Detection {
    Detection {
        rule_id: rule_id.to_owned(),
        severity,
        confidence,
        start,
        end,
        recommendation: recommendation.to_owned(),
    }
}

fn redact_span(line: &str, start: usize, end: usize) -> String {
    let safe_start = start.min(line.len());
    let safe_end = end.max(safe_start).min(line.len());
    let mut output = String::with_capacity(line.len());
    output.push_str(&line[..safe_start]);
    output.push_str("[REDACTED]");
    output.push_str(&line[safe_end..]);
    output
        .trim_end_matches(['\r', '\n'])
        .chars()
        .take(512)
        .collect()
}

fn relative_path(root: &Path, path: &Path) -> PathBuf {
    if path == root {
        return path
            .file_name()
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
    }
    path.strip_prefix(root).unwrap_or(path).to_path_buf()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn known_provider_tokens_are_detected_but_never_returned() {
        let secret = format!("ghp_{}", "a".repeat(36));
        let report = scan_line_fixture(&format!("TOKEN={secret}"));
        assert!(report
            .findings
            .iter()
            .any(|finding| finding.rule_id == "token.github"));
        let serialized = serde_json::to_string(&report).unwrap();
        assert!(!serialized.contains(&secret));
        assert!(serialized.contains("[REDACTED]"));
    }

    #[test]
    fn placeholders_are_not_reported_as_real_credentials() {
        let report = scan_line_fixture("API_TOKEN=replace-with-a-placeholder");
        assert!(report.findings.is_empty());
    }

    #[test]
    fn private_key_header_is_critical() {
        let findings = detect_line("-----BEGIN OPENSSH PRIVATE KEY-----");
        assert!(findings
            .iter()
            .any(|finding| finding.severity == SecretSeverity::Critical));
    }

    #[test]
    fn configured_custom_token_rules_find_and_redact_organization_credentials() {
        let directory = tempdir().unwrap();
        let file = directory.path().join("deployment.env");
        let secret = format!("ctrn_live_{}", "Ab3d".repeat(8));
        fs::write(&file, format!("CENTRION_TOKEN={secret}\n")).unwrap();
        let options = ScanOptions {
            custom_rules: vec![CustomTokenRule {
                id: "custom.centrion.token".to_owned(),
                prefix: "ctrn_live_".to_owned(),
                minimum_token_length: 32,
                severity: SecretSeverity::Critical,
                recommendation: "Rotate this Centrion credential.".to_owned(),
            }],
            ..ScanOptions::default()
        };
        let report = scan_paths(&[file], &options).unwrap();
        assert!(report
            .findings
            .iter()
            .any(|finding| finding.rule_id == "custom.centrion.token"));
        let rendered = serde_json::to_string(&report).unwrap();
        assert!(!rendered.contains(&secret));
        assert!(rendered.contains("[REDACTED]"));
    }

    #[test]
    fn custom_token_rules_require_bounded_ids_prefixes_and_thresholds() {
        let valid = CustomTokenRule {
            id: "custom.service.api".to_owned(),
            prefix: "svc_".to_owned(),
            minimum_token_length: 20,
            severity: SecretSeverity::High,
            recommendation: "Rotate the service token.".to_owned(),
        };
        assert!(valid.validate().is_ok());
        assert!(ScanOptions {
            custom_rules: vec![valid.clone(), valid.clone()],
            ..ScanOptions::default()
        }
        .validate()
        .is_err());

        let mut invalid = valid;
        invalid.id = "bad id".to_owned();
        assert!(invalid.validate().is_err());
        invalid.id = "custom.service.api".to_owned();
        invalid.minimum_token_length = 3;
        assert!(invalid.validate().is_err());
    }

    #[test]
    fn walker_skips_build_artifacts_and_symlinks() {
        let directory = tempdir().unwrap();
        fs::create_dir_all(directory.path().join("target")).unwrap();
        fs::write(
            directory.path().join("target/secret.env"),
            "PASSWORD=sensitive-value-claimed-authentic",
        )
        .unwrap();
        fs::write(
            directory.path().join("app.rs"),
            "let password = \"sensitive-value-claimed-authentic\";",
        )
        .unwrap();
        let report =
            scan_paths(&[directory.path().to_path_buf()], &ScanOptions::default()).unwrap();
        assert_eq!(report.files_examined, 1);
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].path, PathBuf::from("app.rs"));
    }

    #[test]
    fn redacted_excerpt_masks_only_the_detected_secret() {
        let source = "token = \"secret-value\";";
        let findings = detect_line(source);
        let excerpt = redact_span(source, findings[0].start, findings[0].end);
        assert!(excerpt.contains("token = \"[REDACTED]\";"));
        assert!(!excerpt.contains("secret-value"));
    }

    fn scan_line_fixture(value: &str) -> ScanReport {
        let directory = tempdir().unwrap();
        let file = directory.path().join("fixture.env");
        fs::write(&file, value).unwrap();
        scan_paths(&[file], &ScanOptions::default()).unwrap()
    }
}
