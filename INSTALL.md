# Installation

## Install from source

1. Install Rust and Cargo using the instructions at [rustup.rs](https://rustup.rs/).
2. Clone this repository and install the `cryptxt` executable:

```sh
git clone https://github.com/centrion-llc/CryptXT.git
cd CryptXT
cargo install --path .
```

Cargo installs the binary in its configured user bin directory. Restart the terminal or add that directory to `PATH` if `cryptxt` is not found.

## Run without installing

```sh
git clone https://github.com/centrion-llc/CryptXT.git
cd CryptXT
cargo run -- --help
```

The first build requires an internet connection so Cargo can fetch dependencies. Later builds use the local Cargo cache.

## Build a release binary

```sh
cargo build --release
```

The executable is written to `target/release/cryptxt` (`cryptxt.exe` on Windows).

## Verify the installation

```sh
cryptxt --version
cryptxt --help
```

## Troubleshooting

- **`cargo` is not found:** Install Rust with [rustup](https://rustup.rs/) and open a new terminal.
- **A passphrase prompt cannot open:** Encryption and passphrase decryption need an interactive terminal. Public-key operations can run without a passphrase prompt.
- **The output already exists:** Choose a different output with `--output`, or explicitly replace an output file with `--force`.
- **An old `.cryptxt` file fails to decrypt:** Check that the correct passphrase is used. The old format is not compatible with age tools; CryptXT retains a migration-only reader for the old Python format.

For help, see [SUPPORT.md](SUPPORT.md). For vulnerabilities, follow [SECURITY.md](SECURITY.md).
