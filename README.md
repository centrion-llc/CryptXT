# CryptXT

CryptXT is a command-line tool for encrypting files, directories, and messages. It is written in Rust and maintained by [Centrion](https://centrion.org).

New encrypted data uses the interoperable [age](https://age-encryption.org/) format through the Rust `age` library. CryptXT also reads files and Base64 messages produced by the previous Python implementation so they can be migrated.

> **Release status: Beta (`2.0.0-beta.2`).** CryptXT has broad automated coverage but has not undergone an independent security audit. Review the security notes before using it with critical data.

## Features

- Stream encryption and decryption for large files without loading them into memory.
- Passphrase encryption with hidden terminal input, or public-key encryption with age X25519 identities.
- Encrypt to several recipients in one operation.
- ASCII-armored output for sharing encrypted text through text-based channels.
- Directory encryption as a tar archive; extraction rejects symbolic links, special files, and unsafe paths.
- Automatic decryption of legacy CryptXT v1 files and Base64 messages.
- SHA-256, SHA-512, and BLAKE3 hashing with checksum verification.
- Cryptographically random password generation.
- Encrypted-file inspection, recipient-key derivation, and atomic output writes that avoid accidental overwrites.
- A typed encrypted vault for logins, API tokens, database credentials, notes, payment cards, SSH keys, identities, and software licenses.
- Vault search, TOTP, credential health reviews, configurable security policies, a hash-chained audit history, recoverable entry revisions, and encrypted snapshots.
- CSV migration from Bitwarden, LastPass, and KeePass; import can be previewed before it is committed.
- Local secret scanning with configurable organization token rules and GitHub Code Scanning SARIF output.
- SHA-256 or BLAKE3 release manifests, configuration and permission diagnostics, and safe bulk tag, favorite, and expiration operations.
- Configurable scan failure thresholds for CI, including strict handling of inaccessible files and truncated results.
- Combined, redacted vault posture reports for inventory, credential health, audit integrity, and policy results.
- Machine-readable encrypted snapshot history and generated Bash, Elvish, Fish, PowerShell, and Zsh completions.

## Install

Install the Rust toolchain, then install CryptXT from a local checkout:

```sh
git clone https://github.com/centrion-llc/CryptXT.git
cd CryptXT
cargo install --path .
cryptxt --help
```

For development, use `cargo run -- --help`. Cargo downloads and builds the Rust dependencies on the first invocation.

## Quick start

### Encrypt and decrypt a file with a passphrase

```sh
cryptxt encrypt report.pdf
cryptxt decrypt report.pdf.age
```

CryptXT asks for the new passphrase twice when encrypting and once when decrypting. It writes `report.pdf.age` and then `report.pdf`; existing outputs are left alone unless `--force` is supplied.

### Use age public keys

```sh
cryptxt keygen --output private-identity.txt
# Save the printed public recipient key for encryption.
cryptxt encrypt report.pdf --recipient age1...
cryptxt decrypt report.pdf.age --identity private-identity.txt
```

Keep the private identity file private and backed up. It cannot be recovered if lost. Encryption can accept multiple `--recipient` arguments; every listed identity will be able to decrypt the result.

### Encrypt text or standard input

```sh
printf 'Confidential note' | cryptxt encrypt --armor --output note.age.txt
cryptxt decrypt note.age.txt --output -
```

Standard input and output use `-` or can be selected by omitting an input/output path. Use `--armor` when ciphertext needs to be represented as text.

### Encrypt a directory

```sh
cryptxt encrypt ./project-folder
cryptxt decrypt project-folder.tar.age --unpack
```

The encrypted archive contains relative paths. Symlinks and special files are refused both when creating and extracting archives. Extraction always targets a new directory.

### Hash and verify files

```sh
cryptxt hash release.zip --algorithm sha256
cryptxt verify release.zip sha256:EXPECTED_HEX_DIGEST
```

Supported algorithms are `sha256`, `sha512`, and `blake3`. `hash` also reads standard input.

### Generate a password or inspect ciphertext

```sh
cryptxt password --length 40 --no-ambiguous
cryptxt inspect report.pdf.age
cryptxt keyinfo private-identity.txt
```

### Scan source and write a release manifest

```sh
cryptxt scan ./src --sarif > cryptxt-scan.sarif
cryptxt scan ./src --fail-on high --fail-on-issues
cryptxt manifest create ./dist --algorithm blake3 --output ./dist-manifest.json
cryptxt manifest verify ./dist --manifest ./dist-manifest.json
cryptxt doctor --strict
```

The SARIF report redacts detected values and uses repository-relative paths. `--fail-on high` fails for high or critical findings; `--fail-on-issues` also fails when the scan could not inspect some files or hit a result limit. A manifest detects file changes; it is not a signature and does not authenticate the manifest itself.

Generate shell completions with `cryptxt completions zsh` (also supports `bash`, `elvish`, `fish`, and `powershell`) and install the output using your shell's completion setup.

### Use the encrypted vault

```sh
cryptxt vault init ./team-vault.age
cryptxt vault health --vault ./team-vault.age --json --fail-on-critical
cryptxt vault posture --vault ./team-vault.age --profile team --json --fail-on warning
cryptxt vault audit --vault ./team-vault.age
cryptxt vault history --vault ./team-vault.age --json
cryptxt vault import --vault ./team-vault.age ./keepass-export.csv --format keepass-csv --dry-run
cryptxt vault import --vault ./team-vault.age ./keepass-export.csv --format keepass-csv
cryptxt vault bulk-favorite --vault ./team-vault.age 'tag:engineering' --state favorite
cryptxt vault bulk-favorite --vault ./team-vault.age 'tag:engineering' --state favorite --apply
```

Vault commands prompt for the passphrase without echoing it. `health` reports credential metadata and recommendations, never the stored secret values. Bulk changes show a preview first; `--apply` is required to save them. Plaintext exports require an additional explicit confirmation and should be treated as sensitive files.

`posture` combines inventory, credential health, audit-chain validation, and a selected policy profile in one report. Its JSON output contains aggregate counts and rule identifiers only; it omits entry titles, IDs, and secret values. The default `--fail-on critical` threshold is suitable for CI, while `--fail-on warning` also fails on warnings and `--fail-on never` always returns success after generating the report.

## Legacy compatibility

`decrypt` recognizes the previous CryptXT v1 format, including `.cryptxt` files and Base64-encoded message ciphertext. Legacy decryption tries the original Argon2id parameters and the original PBKDF2 fallback. New encryption uses age; it does not create the retired custom format. The legacy format has no version header and its decryption requires the full ciphertext in memory.

## Security notes

- Use a long, unique passphrase or protect your private identity file with appropriate operating-system controls.
- CryptXT never accepts a passphrase as a command-line argument. Passphrases are read from the terminal without echo.
- File encryption streams data. As with other encryption tools, keep a backup of both source files and decryption credentials until you have confirmed recovery.
- Directory archive paths and entry types are validated during extraction; file permissions and ownership are not restored.
- Directory contents stream directly into encryption and extract through a private staging directory; failed authentication does not publish the extracted directory.
- `--force` replaces an output file. It is not supported for directory extraction.
- The age format protects file contents and integrity. It does not hide ciphertext size or prove who created a file.
- Decrypting to standard output can emit valid plaintext chunks before a later truncation or final integrity error is detected. Use a named output file when you need all-or-nothing output; named files are published only after successful decryption.
- CryptXT has not had an independent security audit. The Rust age crate currently documents its pre-1.0 releases as beta software; review this limitation before using CryptXT for critical data.

For vulnerability reports, follow [SECURITY.md](SECURITY.md). For general help, see [SUPPORT.md](SUPPORT.md).

## Development

```sh
cargo fmt --check
cargo test --locked
cargo check --locked
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution guidance and [docs/architecture.md](docs/architecture.md) for implementation details.

## License

CryptXT is distributed under the Mozilla Public License 2.0. See [LICENSE](LICENSE).
