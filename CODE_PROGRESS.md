# Rust code growth

CryptXT is being expanded toward a minimum of 15,000 Rust code lines.

## Counting rule

Use `./scripts/count-rust-code.sh`. The target is the Tokei `code` count for `src/`: blank lines and comments do not count; test code does count. Documentation, generated build output, vendored dependencies, and other languages do not count.

## Progress

| Checkpoint | Rust code lines | Target | Status |
| --- | ---: | ---: | --- |
| Baseline | 1,287 | 15,000 | 8.58% |
| Feature expansion: vault, migration, scanning, manifests, diagnostics | 14,442 | 15,000 | 96.28% |
| Beta.2 release candidate | 15,044 | 15,000 | Complete |

The final count was produced with `./scripts/count-rust-code.sh` after formatting. The script counts Rust implementation and test code under `src/`; it excludes blank lines and comments. The result is checked again with the final release verification.
