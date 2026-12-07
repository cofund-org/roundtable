//! Authentication of the existing seal-encrypted public recovery capsule.
//!
//! Successful decryption authenticates only the encrypted bytes under the
//! supplied key. It does not validate a negotiation agreement, its network,
//! scheme, participant or current wallet, and never grants installation or
//! signing authority. Hosts retain those checks and derive the existing
//! recovery-export key from custody. FROST public archives use their separate
//! framing and signature/transcript validation.

use super::files::{self, FileError};
use crate::crypto::nip44::{self, Nip44Error};

/// Closed export errors; no input bytes, key material or platform details.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SealError {
    Cipher(Nip44Error),
    Framing(FileError),
}

/// Encrypt public agreement bytes with the existing format and size bounds.
/// The caller must obtain a fresh 32-byte nonce from its secure entropy adapter.
/// This operation does not generate keys, obtain entropy or save a backup.
pub fn seal(key: &[u8; 32], archive: &[u8], nonce: &[u8; 32]) -> Result<Vec<u8>, SealError> {
    let ciphertext = nip44::encrypt(key, archive, nonce).map_err(SealError::Cipher)?;
    files::frame_sealed(&ciphertext).map_err(SealError::Framing)
}

/// Borrowed encrypted bytes. Prefix recognition is not authentication.
/// Parsing allocates nothing; opening applies the existing cipher bounds before
/// the cryptographic library can allocate plaintext.
pub struct Sealed<'a>(&'a [u8]);

impl<'a> Sealed<'a> {
    /// Recognize the original magic before a host accesses its custody material.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, FileError> {
        files::sealed_payload(bytes).map(Self)
    }

    /// Authenticate, decrypt and enforce canonical padding. Returned bytes still
    /// require the complete agreement, custody and current-wallet validation.
    pub fn open(self, key: &[u8; 32]) -> Result<Vec<u8>, Nip44Error> {
        nip44::decrypt(key, self.0)
    }
}

impl core::fmt::Debug for Sealed<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Sealed")
            .field("payload_len", &self.0.len())
            .finish()
    }
}

#[cfg(test)]
mod tests;
