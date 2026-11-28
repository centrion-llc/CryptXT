# Release process

This repository is the source of truth for CryptXT. A release should be prepared only after the maintainers have reviewed the code and confirmed the compatibility and security notes.

The current package version is `2.0.0-beta.2`. Keep it as a pre-release until cross-platform CI is green and an independent security review has been completed. The age Rust library is itself pre-1.0, as documented by its maintainers.

## Before a release

1. Review the change list and update `CHANGELOG.md`.
2. Confirm `Cargo.toml` and `Cargo.lock` are committed together.
3. Run formatting and compilation checks:

   ```sh
   cargo fmt --check
   cargo test --locked
   cargo check --locked
   cargo build --release --locked
   ```

4. Review the release notes for legacy decryption compatibility, format changes, and any security-relevant behavior.
5. Confirm no identity files, ciphertext samples, local configuration, or build output are included.

## Tag a GitHub release

After the reviewed changes are merged to the default branch:

```sh
git tag v2.0.0-beta.2
git push origin v2.0.0-beta.2
```

Create a GitHub release for the tag and attach platform-specific binaries built from that exact revision. Publish checksums for each binary. Do not upload private keys or real user data.

## Cargo registry publication

Publishing to crates.io is optional. Before the first publication, confirm that the package name is available, review the contents with `cargo package --list`, and verify the crate builds from the packaged source. Use a scoped registry token stored outside the repository. Do not commit registry credentials.

Do not publish to PyPI or npm: CryptXT is now a native Rust application.
