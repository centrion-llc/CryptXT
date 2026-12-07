# Architecture

CryptXT is a Rust command-line application. The CLI is in `src/main.rs`; cryptographic stream operations are isolated in `src/crypto.rs`; directory archive creation and extraction live in `src/archive.rs`.

The reusable library also exposes the encrypted vault, credential migration, local diagnostics, integrity manifests, and source scanner. These modules are exercised through unit tests and end-to-end release workflow tests.

## Encryption

New data uses the age v1 file format through the Rust `age` crate. Inputs and outputs are streamed, so normal age file operations do not require the complete plaintext or ciphertext in memory. Users can encrypt to one or more classic age X25519 recipient keys, or use an interactive human passphrase. Age ASCII armor is available for text channels.

Output files are written to a private temporary file in the destination directory and moved into place after successful completion. Existing files are refused by default. Decryption uses the age parser and authenticated stream reader.

## Legacy decryption

The former Python implementation used a custom, headerless layout: 32-byte salt, 12-byte nonce, 32-byte HMAC-SHA256, followed by AES-256-GCM ciphertext and tag. Its password KDF was Argon2id where available, with PBKDF2-HMAC-SHA256 as a fallback. The Rust CLI retains a migration-only reader for both variants and for Base64-wrapped message output. It does not write this retired format. As in the Python version, legacy decryption loads the encrypted data into memory.

## Directory workflow

When encrypting a directory, CryptXT streams tar data directly into age encryption and rejects symlinks and special files. Extraction validates relative paths, accepts regular files and directories only, and writes into a private staging directory. It drains the authenticated stream before publishing the directory, so a failed authentication check does not leave extracted content visible. It does not restore ownership or archived permission bits.

## Secrets and metadata

Passphrases are read from the terminal without echo and passed to age's passphrase API. Private identity files are generated with user-only permissions on Unix systems and are never overwritten. The CLI does not take passphrases as command-line arguments. Encrypted file sizes remain visible; recipient inspection reports only whether a file uses passphrase or public-key mode.

CryptXT has not undergone an independent security audit. The Rust age crate is pre-1.0 and documents those releases as beta software, so the project does not claim certification or suitability for every high-assurance environment.

## Encrypted vault

The vault stores typed credential records in an age-encrypted document. Secret text uses zeroizing containers and redacted debug formatting. Each mutation validates the complete candidate document before replacing the previous in-memory state; persistence uses a temporary file and an atomic replacement guarded against stale concurrent writers.

Entry revisions and deleted-entry tombstones are stored inside the encrypted vault. The separate snapshot directory contains only copies of encrypted vault bytes and integrity metadata. The audit history is hash chained, which detects edits to the recorded history but does not prevent a person who can replace the entire vault from replacing that history as well.

CSV migration supports Bitwarden, LastPass, and KeePass exports. Parsing is bounded by input, record, column, and field limits. Duplicate handling is explicit and transactional. Dry runs report counts and warnings without committing the candidate document. Plaintext JSON export requires an explicit confirmation flag; redacted export contains entry metadata and secret field names, not secret contents.

Credential health, policy, audit, and summary outputs omit secret values. Health findings include entry identifiers and titles to make remediation possible. `--fail-on-critical` can turn critical health findings into a non-zero command result for automation.

`vault posture` provides a single aggregate report for inventory, credential health, policy violations, and validated audit history. Its JSON report deliberately excludes entry titles, identifiers, and secret values while retaining severity and rule counts for dashboards. The default CI threshold fails on critical findings; warning-level failure is opt-in. Snapshot history also supports JSON output and includes only encrypted file names and integrity metadata.

## Scanning and release integrity

The source scanner recognizes common provider token formats and configurable organization token prefixes. It reports redacted excerpts and can serialize findings as GitHub SARIF 2.1.0 with relative source paths. CI can choose a minimum finding severity and fail when traversal issues or result truncation leave the scan incomplete. Shell completions are generated directly from the CLI definition. A release manifest hashes regular files with SHA-256 or BLAKE3 and reports modified, missing, or untracked paths; it is an integrity comparison, not a signed provenance statement.

`cryptxt doctor` inspects configuration, vault headers, identity file formats, and local permissions without unlocking the vault. It verifies basic format and permission properties, not the authenticity of encrypted vault contents.
