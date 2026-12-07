# Changelog

User-visible changes are recorded here.

## Unreleased

### Added

- A consolidated `vault posture` report for inventory, credential health, audit-chain validity, and policy results, with redacted JSON output and configurable CI failure thresholds.
- Scanner severity thresholds through `--fail-on`, plus `--fail-on-issues` to reject incomplete scans in automation.
- JSON output for verified encrypted snapshot history.
- Shell completion generation for Bash, Elvish, Fish, PowerShell, and Zsh.

## 2.0.0-beta.2 — expanded beta

### Added

- Encrypted vault credential health reporting for weak patterns, reused values, expired records, username matches, and missing TOTP, with optional CI failure on critical findings.
- KeePass CSV migration alongside Bitwarden and LastPass, with dry-run previews and atomic duplicate handling.
- Bulk favorite and unfavorite operations with query-based preview, recoverable entry history, and audit events.
- SARIF 2.1.0 secret scan output, custom organization token rules, recipient profiles, release manifests, and local diagnostics.
- End-to-end coverage for key rotation, authenticated ciphertext, migration, snapshots, policy reports, redacted exports, and release workflows.

### Security and release status

- Private credential values remain excluded from health, policy, summary, and redacted export reports.
- The package remains a beta. It has not received an independent security audit, and the Rust `age` library is pre-1.0 software.

## 2.0.0-beta.1 — release candidate

### Changed

- Replaced the Python and Node.js launchers with a native Rust command-line application.
- Switched new encryption to the interoperable age v1 format with streaming file support.

### Added

- Multi-recipient and passphrase encryption, ASCII armor, key management, directory archive workflows, hashing, checksum verification, password generation, and ciphertext inspection.
- Migration-only decryption for legacy CryptXT v1 files and Base64 messages.
- Automated coverage for age recipient, passphrase, and armor flows; ciphertext tampering; legacy KDF migration; and guarded directory archives.
- Cross-platform CI for Linux, macOS, and Windows.

### Removed

- Python package metadata, dependencies, and npm-based installation wrappers.
