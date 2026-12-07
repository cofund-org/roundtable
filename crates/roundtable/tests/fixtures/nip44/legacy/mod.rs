//! Frozen pre-migration implementation, used only by compatibility tests.
#![allow(dead_code)]
// Preserve the archived implementation byte-for-byte under both test crates.
#![allow(clippy::all, clippy::pedantic)]
pub mod hkdf;
pub mod nip44;
