//! Piry core: vault format, crypto, local vault, optional sync protocol, import/export.
//!
//! Every platform links this crate. It never logs, and its errors never carry secret values.
#![forbid(unsafe_code)]

pub mod account;
pub mod client;
pub mod crypto;
pub mod flow;
pub mod generator;
pub mod item;
pub mod local;
pub mod schema;
pub mod strength;
pub mod sync;
pub mod totp;
pub mod transfer;

/// Errors are deliberately coarse: no variant carries user data.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("malformed input")]
    Format,
    #[error("unsupported format version")]
    UnsupportedVersion,
    #[error("decryption failed (wrong key or tampered data)")]
    Decrypt,
    #[error("key derivation failed")]
    Kdf,
    #[error("server offered KDF parameters below the minimum")]
    WeakKdf,
    #[error("crypto operation failed")]
    Crypto,
    #[error("invalid recovery key")]
    RecoveryKey,
    #[error("invalid TOTP secret or URI")]
    Totp,
    #[error("password too short")]
    WeakPassword,
    #[error("unknown item")]
    NotFound,
    #[error("server sent an older revision than it sent before")]
    Rollback,
}
