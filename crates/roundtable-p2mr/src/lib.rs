//! The SHRINCS-only P2MR multisig of RoundTable's Post-quantum wallet type.
//!
//! Implements `docs/p2mr-multisig-spec.md` (draft 0.6): key derivation, key validation, leaves,
//! salts and addresses, the P2MR signature hash, signing and verification, witnesses and
//! weights, and the device-record, checkpoint and recovery-file formats.
//!
//! The crate does no I/O and draws no randomness: callers pass device ids and nonces in.
//! Signing state is the caller's: [`signing::sign`] signs statefully at the position it is given,
//! which the caller must have reserved in all its state records first. Unaudited; test coins only.

#![forbid(unsafe_code)]

pub mod address;
pub mod hashes;
pub mod keys;
pub mod records;
pub mod signing;
pub mod weight;

pub use address::{AddressSecret, Coordinates, Keychain, MultisigLeaf, P2mrAddress};
pub use keys::{AccountKey, DeviceId, IdentityKey, P2mrKey, SetupId, StaticKey, StaticKeyBuilder};
pub use records::{Checkpoint, Counter, DeviceRecord, LaneStarts, RecoveryFile};
pub use signing::SigningPath;

/// Rules version 1: the Shrincsnet node at `d8b78453`.
pub const RULES_VERSION: u8 = 1;
/// The invitation context code of Shrincsnet.
pub const NETWORK_SHRINCSNET: u8 = 6;
/// The invitation context code of regtest.
pub const NETWORK_REGTEST: u8 = 3;

/// Errors of this crate.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    /// A key is malformed or has the wrong role.
    InvalidKey,
    /// A key repeats where keys must differ.
    DuplicateKey,
    /// A leaf script is not exactly this wallet's encoding.
    InvalidLeaf,
    /// The signature hash could not be computed (missing prevouts or a bad index).
    Sighash,
    /// Signing failed, or the signature did not verify before release.
    Signing,
    /// A static key's stateful positions are used up.
    Exhausted,
    /// A tree cache does not belong to the key.
    CacheMismatch,
    /// Fewer than `k` signatures were given.
    NotEnoughSignatures,
    /// A device record is malformed, badly signed, or not acceptable after the previous one.
    InvalidRecord,
    /// A checkpoint is malformed, fails authentication, or holds an impossible counter.
    InvalidCheckpoint,
    /// A recovery file or watch-only export is malformed or too large.
    InvalidFile,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Debug::fmt(self, f)
    }
}

impl std::error::Error for Error {}
