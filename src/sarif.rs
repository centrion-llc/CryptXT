use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::scanner::{ScanReport, SecretFinding, SecretSeverity};

const SARIF_VERSION: &str = "2.1.0";
const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";

#[derive(Serialize)]
struct SarifLog {
    #[serde(rename = "$schema")]
    schema: &'static str,
    version: &'static str,
    runs: Vec<SarifRun>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRun {
    tool: SarifTool,
    results: Vec<SarifResult>,
    invocations: Vec<SarifInvocation>,
    properties: SarifScanProperties,
}

#[derive(Serialize)]
struct SarifTool {
    driver: SarifDriver,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifDriver {
    name: &'static str,
    semantic_version: &'static str,
    rules: Vec<SarifRule>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRule {
    id: String,
    short_description: SarifMessage,
    full_description: SarifMessage,
    default_configuration: SarifConfiguration,
    help: SarifMessage,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifConfiguration {
    level: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifResult {
    rule_id: String,
    rule_index: usize,
    level: &'static str,
    message: SarifMessage,
    locations: Vec<SarifLocation>,
    properties: SarifResultProperties,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifLocation {
    physical_location: SarifPhysicalLocation,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifPhysicalLocation {
    artifact_location: SarifArtifactLocation,
    region: SarifRegion,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifArtifactLocation {
    uri: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRegion {
    start_line: usize,
    start_column: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifMessage {
    text: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifInvocation {
    execution_successful: bool,
    tool_execution_notifications: Vec<SarifNotification>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifNotification {
    level: &'static str,
    message: SarifMessage,
    locations: Vec<SarifLocation>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifScanProperties {
    files_examined: usize,
    bytes_examined: u64,
    findings_truncated: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifResultProperties {
    confidence: u8,
}

pub fn to_sarif(report: &ScanReport) -> Result<String, serde_json::Error> {
    let rules: BTreeSet<String> = report
        .findings
        .iter()
        .map(|finding| finding.rule_id.clone())
        .collect();
    let rule_indexes: BTreeMap<String, usize> = rules
        .iter()
        .enumerate()
        .map(|(index, rule)| (rule.clone(), index))
        .collect();
    let driver_rules = rules
        .iter()
        .map(|rule_id| rule_definition(rule_id, &report.findings))
        .collect();
    let results = report
        .findings
        .iter()
        .map(|finding| {
            let rule_index = *rule_indexes
                .get(&finding.rule_id)
                .expect("every finding rule is included in the rule list");
            finding_result(finding, rule_index)
        })
        .collect();
    let notifications = report
        .issues
        .iter()
        .map(|issue| SarifNotification {
            level: "warning",
            message: SarifMessage {
                text: issue.message.clone(),
            },
            locations: vec![SarifLocation {
                physical_location: SarifPhysicalLocation {
                    artifact_location: SarifArtifactLocation {
                        uri: path_uri(&issue.path),
                    },
                    region: SarifRegion {
                        start_line: 1,
                        start_column: 1,
                    },
                },
            }],
        })
        .collect();
    serde_json::to_string_pretty(&SarifLog {
        schema: SARIF_SCHEMA,
        version: SARIF_VERSION,
        runs: vec![SarifRun {
            tool: SarifTool {
                driver: SarifDriver {
                    name: "CryptXT",
                    semantic_version: env!("CARGO_PKG_VERSION"),
                    rules: driver_rules,
                },
            },
            results,
            invocations: vec![SarifInvocation {
                execution_successful: !report.truncated && report.issues.is_empty(),
                tool_execution_notifications: notifications,
            }],
            properties: SarifScanProperties {
                files_examined: report.files_examined,
                bytes_examined: report.bytes_examined,
                findings_truncated: report.truncated,
            },
        }],
    })
}

fn rule_definition(rule_id: &str, findings: &[SecretFinding]) -> SarifRule {
    let example = findings.iter().find(|finding| finding.rule_id == rule_id);
    let severity = example
        .map(|finding| finding.severity)
        .unwrap_or(SecretSeverity::Low);
    let recommendation = example
        .map(|finding| finding.recommendation.clone())
        .unwrap_or_else(|| "Review this finding and remove exposed credentials.".to_owned());
    SarifRule {
        id: rule_id.to_owned(),
        short_description: SarifMessage {
            text: rule_title(rule_id).to_owned(),
        },
        full_description: SarifMessage {
            text: format!("CryptXT detected a possible credential matching rule `{rule_id}`."),
        },
        default_configuration: SarifConfiguration {
            level: severity_level(severity),
        },
        help: SarifMessage {
            text: recommendation,
        },
    }
}

fn finding_result(finding: &SecretFinding, rule_index: usize) -> SarifResult {
    let message = format!(
        "{} Recommendation: {}",
        finding.redacted_excerpt, finding.recommendation
    );
    SarifResult {
        rule_id: finding.rule_id.clone(),
        rule_index,
        level: severity_level(finding.severity),
        message: SarifMessage { text: message },
        locations: vec![SarifLocation {
            physical_location: SarifPhysicalLocation {
                artifact_location: SarifArtifactLocation {
                    uri: path_uri(&finding.path),
                },
                region: SarifRegion {
                    start_line: finding.line.max(1),
                    start_column: finding.column.max(1),
                },
            },
        }],
        properties: SarifResultProperties {
            confidence: finding.confidence,
        },
    }
}

fn severity_level(severity: SecretSeverity) -> &'static str {
    match severity {
        SecretSeverity::Critical | SecretSeverity::High => "error",
        SecretSeverity::Medium => "warning",
        SecretSeverity::Low | SecretSeverity::Informational => "note",
    }
}

fn rule_title(rule_id: &str) -> &'static str {
    match rule_id {
        "private_key.pem" => "Private key material",
        "token.github.pat" => "GitHub personal access token",
        "token.github" => "GitHub credential",
        "token.slack" => "Slack credential",
        "token.stripe.live" => "Live Stripe credential",
        "token.google.api_key" => "Google API key",
        "token.aws.access_key_id" => "AWS access key ID",
        "token.jwt" => "JSON Web Token",
        "credential.url.userinfo" => "Credential in URL user information",
        "credential.sensitive_assignment" => "Sensitive configuration value",
        "credential.high_entropy_string" => "High entropy string",
        _ => "Possible exposed credential",
    }
}

fn path_uri(path: &Path) -> String {
    // Rooted paths include `/workspace/...` on Unix and `\workspace\...` on
    // Windows. Redact either form to the filename so machine-specific roots
    // never leak into a SARIF report.
    let normalized = if path.is_absolute() || path.has_root() {
        path.file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default()
    } else {
        path.components()
            .filter_map(|component| match component {
                std::path::Component::Normal(value) => Some(value.to_string_lossy()),
                std::path::Component::CurDir => None,
                std::path::Component::ParentDir => Some("_parent_".into()),
                std::path::Component::RootDir | std::path::Component::Prefix(_) => None,
            })
            .collect::<Vec<_>>()
            .join("/")
    };
    let mut escaped = String::with_capacity(normalized.len());
    for byte in normalized.bytes() {
        match byte {
            b' ' => escaped.push_str("%20"),
            b'#' => escaped.push_str("%23"),
            b'%' => escaped.push_str("%25"),
            _ => escaped.push(byte as char),
        }
    }
    if escaped.is_empty() {
        PathBuf::from(path.file_name().unwrap_or_default())
            .to_string_lossy()
            .into_owned()
    } else {
        escaped
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report_with_finding(path: PathBuf) -> ScanReport {
        ScanReport {
            roots: vec![path.clone()],
            files_examined: 2,
            bytes_examined: 4096,
            findings: vec![SecretFinding {
                path,
                line: 8,
                column: 12,
                rule_id: "token.github".to_owned(),
                severity: SecretSeverity::Critical,
                confidence: 96,
                redacted_excerpt: "TOKEN=[REDACTED]".to_owned(),
                recommendation: "Revoke and rotate the token.".to_owned(),
            }],
            issues: Vec::new(),
            truncated: false,
        }
    }

    #[test]
    fn sarif_output_has_a_rule_and_precise_source_location() {
        let encoded = to_sarif(&report_with_finding(PathBuf::from("src/file name.rs"))).unwrap();
        let value: serde_json::Value = serde_json::from_str(&encoded).unwrap();
        assert_eq!(value["version"], "2.1.0");
        assert_eq!(value["runs"][0]["tool"]["driver"]["name"], "CryptXT");
        assert_eq!(value["runs"][0]["results"][0]["ruleId"], "token.github");
        assert_eq!(value["runs"][0]["results"][0]["level"], "error");
        assert_eq!(
            value["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]
                ["uri"],
            "src/file%20name.rs"
        );
        assert_eq!(
            value["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]
                ["startLine"],
            8
        );
    }

    #[test]
    fn sarif_uses_only_redacted_excerpt_and_never_copies_the_detected_secret() {
        let mut report = report_with_finding(PathBuf::from("credentials.env"));
        report.findings[0].redacted_excerpt = "TOKEN=[REDACTED]".to_owned();
        let encoded = to_sarif(&report).unwrap();
        assert!(!encoded.contains("ghp_very_private_token"));
        assert!(encoded.contains("[REDACTED]"));
        assert!(encoded.contains("Revoke and rotate the token."));
    }

    #[test]
    fn sarif_paths_are_relative_and_reserved_uri_characters_are_escaped() {
        let value = path_uri(Path::new("/workspace/project/a#b%20.rs"));
        assert_eq!(value, "a%23b%2520.rs");
        assert_eq!(
            path_uri(Path::new("./src/../secrets.env")),
            "src/_parent_/secrets.env"
        );
    }

    #[test]
    fn sarif_serializes_scan_warnings_and_truncation_metadata() {
        let mut report = report_with_finding(PathBuf::from("app.rs"));
        report.truncated = true;
        report.issues.push(crate::scanner::ScanIssue {
            path: PathBuf::from("unreadable.txt"),
            message: "permission denied".to_owned(),
        });
        let value: serde_json::Value = serde_json::from_str(&to_sarif(&report).unwrap()).unwrap();
        assert_eq!(
            value["runs"][0]["invocations"][0]["executionSuccessful"],
            false
        );
        assert_eq!(
            value["runs"][0]["invocations"][0]["toolExecutionNotifications"][0]["message"]["text"],
            "permission denied"
        );
        assert_eq!(value["runs"][0]["properties"]["findingsTruncated"], true);
        assert_eq!(value["runs"][0]["properties"]["filesExamined"], 2);
    }
}
