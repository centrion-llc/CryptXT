//! CryptXT core library.
//!
//! The `cryptxt` binary uses the same modules exposed here so downstream Rust applications can
//! reuse its streaming cryptography, vault model, integrity tools and scanning primitives.

pub mod archive;
pub mod config;
pub mod crypto;
pub mod diagnostics;
pub mod generator;
pub mod manifest;
pub mod sarif;
pub mod scanner;
pub mod vault;

pub use vault::{EntryData, EntryKind, SecretText, VaultDocument, VaultEntry, VaultRepository};

#[cfg(test)]
mod release_tests;
