//! Seal-encrypted public recovery capsule.
//!
//! The archive is the public Agreement; encryption only binds the file to the
//! seat's seal so a copied capsule cannot be opened with a different phrase.

use super::{app_files, invalid, Custody};
use crate::wallet::BrowserError;
use roundtable::{app::recovery, crypto::nip44};
use zeroize::Zeroizing;

pub(super) fn is_sealed_recovery(bytes: &[u8]) -> bool {
    app_files::is_sealed_recovery(bytes)
}
const DOMAIN: &[u8] = b"recovery-export";

pub(super) fn wrap(custody: &Custody, archive: &[u8]) -> Result<Vec<u8>, BrowserError> {
    wrap_from(custody, archive, roundtable::entropy::fill)
}

fn wrap_from(
    custody: &Custody,
    archive: &[u8],
    source: impl FnOnce(&mut [u8]) -> Result<(), roundtable::entropy::EntropyUnavailable>,
) -> Result<Vec<u8>, BrowserError> {
    if archive.is_empty() {
        return Err(invalid("recovery archive is empty"));
    }
    let mut nonce = [0_u8; 32];
    source(&mut nonce).map_err(|_| invalid("system entropy is unavailable"))?;
    let key = Zeroizing::new(custody.derive(DOMAIN));
    recovery::seal(&key, archive, &nonce).map_err(|_| invalid("recovery archive exceeds its bound"))
}

pub(super) fn unwrap(custody: &Custody, bytes: &[u8]) -> Result<Vec<u8>, BrowserError> {
    let sealed = recovery::Sealed::parse(bytes)
        .map_err(|_| invalid("recovery file is unreadable or does not match this phrase"))?;
    let key = Zeroizing::new(custody.derive(DOMAIN));
    sealed.open(&key).map_err(|error| match error {
        nip44::Nip44Error::Authentication => BrowserError::RecoveryCustodyMismatch {
            details: "recovery file is unreadable or does not match this phrase".to_owned(),
        },
        _ => invalid("recovery file is unreadable"),
    })
}
