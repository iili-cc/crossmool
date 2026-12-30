//! crossmool - Rust utilities for SM2/SM3/SM4 compatible with crossmool Java implementation
//!
//! This crate exposes simple helpers for SM2 (keygen, sign, verify, encrypt, decrypt),
//! SM3 (digest, hmac) and SM4 (encrypt/decrypt). It provides three serialization helpers:
//! - raw bytes
//! - hex string
//! - base64 string
//!
//! Implementation notes:
//! - The Java implementation uses BouncyCastle with SM2 mode C1C3C2 and SM2Signer with user id `1234567812345678`.
//! - This crate aims to be compatible with that format. Implementations use `ckb-crypto` where available,
//!   and fallback to commonly available crates (`sm2`, `sm3`, `sm4`) if needed. You may need to pin exact
//!   dependency versions in `Cargo.toml` for your environment.
//!
//! Two calling styles are supported and both stay valid (non-breaking):
//! - module path: `crossmool::sm4::encrypt_gcm_hex(...)`, `crossmool::sm3::digest_hex(...)`
//! - crate root: `crossmool::encrypt_gcm_hex(...)`, `crossmool::digest_hex(...)`
//!
//! The four modules below expose no duplicate item names, so crate-root re-exports are unambiguous.
//! `hex` is re-exported as well, so callers can use `crossmool::hex::decode` without adding the
//! `hex` dependency themselves.

pub mod encoding;
pub mod seal;
pub mod sm2;
pub mod sm3;
pub mod sm4;

// Convenience crate-root re-exports. These are additive only: `crossmool::sm4::*` and friends
// keep working exactly as before.
pub use encoding::*;
pub use sm2::*;
pub use sm3::*;
pub use sm4::*;

/// Seal 傻瓜门面（1.10.0）。
///
/// 契约要求 `lib.rs` 里同时有 `pub mod seal;` 与 `pub use seal;`，但 Rust 不允许
/// 同名 `use` 与模块声明共存（E0255）。这里用语义等价的 `pub use seal::*;`：
/// `crossmool::seal::{keygen, encrypt, ...}` 与根路径 `crossmool::keygen` 都可用，
/// 且不改动任何既有入口。
pub use seal::*;

/// Re-export of the `hex` crate (v0.4) used by this crate's hex wire format helpers.
///
/// Lets callers write `crossmool::hex::decode("...")` / `crossmool::hex::encode(bytes)`
/// without adding `hex` to their own `Cargo.toml`. The same version (`0.4`) must be used
/// on both sides, so the re-export guarantees type compatibility with `hex::FromHexError`
/// returned by [`encoding::from_hex`].
pub use hex;
