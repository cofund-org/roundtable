//! The extension admits a file. These bytes decide which RoundTable file it is.
use super::app_files;
use crate::wallet::BrowserError;

pub(super) use app_files::UserFileKind as RoundtableUserFileKind;

/// Keep the exact authenticated decoder, including its build/profile refusals.
/// The shared dispatch bounds the callback and preserves wrong-file precedence.
pub(super) fn classify_for_restore(bytes: &[u8]) -> RoundtableUserFileKind {
    app_files::classify_for_restore(bytes, |bytes| {
        roundtable::table::negotiation::PrivateInvitation::decode(bytes).is_ok()
    })
}

pub(super) fn wrong_file(found_table: bool) -> BrowserError {
    BrowserError::WrongRoundtableFile { found_table }
}
