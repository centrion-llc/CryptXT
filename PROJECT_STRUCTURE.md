# Project structure

- `src/main.rs` — command-line interface, safe output handling, key, hash, and password commands.
- `src/crypto.rs` — streaming age encryption/decryption and legacy CryptXT v1 decryption.
- `src/archive.rs` — direct directory-to-tar streaming and staged, guarded extraction.
- `src/config.rs` — private local settings, public recipient profiles, and scanner/archive defaults.
- `src/scanner.rs` / `src/sarif.rs` — local token detection, redaction, and GitHub SARIF output.
- `src/manifest.rs` — SHA-256/BLAKE3 file manifests and change verification.
- `src/diagnostics.rs` — non-unlocking configuration, key-file, vault-header, and permission checks.
- `src/vault/` — encrypted typed-secret vault, history, snapshots, TOTP, policy, migration, and CLI commands.
- `src/release_tests.rs` — end-to-end tests for multi-module user workflows and release invariants.
- `Cargo.toml` / `Cargo.lock` — Rust package metadata and locked dependency versions.
- `docs/architecture.md` — architecture and data-flow notes.
- `.github/` — issue templates and continuous integration.
- `LICENSE` — Mozilla Public License 2.0.

Build output is kept in Cargo's ignored `target/` directory.
