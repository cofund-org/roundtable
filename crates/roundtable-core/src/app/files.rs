//! Bounded application file contents and the existing recovery framing.
//!
//! These are bytes and format observations, never authenticated agreements,
//! backup receipts, custody, live nonce state or permission to install a wallet.
//! Hosts retain their exact cryptographic decoding, network/policy checks and
//! durable import/export workflow. Native private descriptor checks and complete
//! writes/fsync stay in the native adapter. Borrowed contents keep bearer bytes
//! in the caller's protected buffer without creating another owned copy.

/// Existing outer limit for a user-selected invitation or recovery attachment.
pub const MAX_ATTACHMENT_BYTES: usize = 128 * 1024;
/// Existing invitation-import dispatch limit, before its exact decoder runs.
pub const MAX_INVITATION_BYTES: usize = 16_384;
/// Existing bound before trying the authenticated negotiated invitation decoder.
pub const MAX_NEGOTIATED_INVITATION_BYTES: usize = 8_448;
/// Existing complete FROST recovery-file limit, including magic and version.
pub const MAX_FROST_RECOVERY_BYTES: usize = 65_535;

/// The Post-quantum type's own file limit (`docs/p2mr-multisig-spec.md` §6): a 1 MiB recovery
/// file, plus the magic and address secret a watch-only export adds. Every other file keeps
/// [`MAX_ATTACHMENT_BYTES`].
pub const MAX_P2MR_FILE_BYTES: usize = (1 << 20) + 8 + 32;

const SEALED_MAGIC: &[u8; 8] = b"RTBLRCV1";
const FROST_MAGIC: &[u8; 8] = b"RTBLF445";
const FROST_VERSION: u8 = 1;
const P2MR_RECOVERY_MAGIC: &[u8; 8] = b"RTBLPQ03";
const P2MR_WATCH_ONLY_MAGIC: &[u8; 8] = b"RTBLPQW1";

/// A Post-quantum recovery file (`RTBLPQ03`) by its magic. Not authenticated.
#[must_use]
pub fn is_p2mr_recovery(bytes: &[u8]) -> bool {
    bytes.starts_with(P2MR_RECOVERY_MAGIC)
}

/// A Post-quantum watch-only export (`RTBLPQW1`) by its magic. Not authenticated.
#[must_use]
pub fn is_p2mr_watch_only(bytes: &[u8]) -> bool {
    bytes.starts_with(P2MR_WATCH_ONLY_MAGIC)
}

/// The size bound of a file that starts with `prefix`: the Post-quantum type's own limit for
/// its recovery file and watch-only export, [`MAX_ATTACHMENT_BYTES`] for everything else.
#[must_use]
pub fn bound_for(prefix: &[u8]) -> usize {
    if is_p2mr_recovery(prefix) || is_p2mr_watch_only(prefix) {
        MAX_P2MR_FILE_BYTES
    } else {
        MAX_ATTACHMENT_BYTES
    }
}

/// Like [`content_len`], with the bound [`bound_for`] gives the file's first bytes.
pub fn content_len_for(prefix: &[u8], len: u64) -> Result<usize, FileError> {
    if len == 0 {
        return Err(FileError::Empty);
    }
    if len > bound_for(prefix) as u64 {
        return Err(FileError::TooLarge);
    }
    usize::try_from(len).map_err(|_| FileError::TooLarge)
}

/// Closed structural errors. No input bytes or platform details are retained.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FileError {
    Empty,
    TooLarge,
    WrongKind,
    Malformed,
}

/// Bound a host-reported byte count before allocating or reading file contents.
pub fn content_len(len: u64) -> Result<usize, FileError> {
    if len == 0 {
        return Err(FileError::Empty);
    }
    if len > MAX_ATTACHMENT_BYTES as u64 {
        return Err(FileError::TooLarge);
    }
    usize::try_from(len).map_err(|_| FileError::TooLarge)
}

/// Borrowed, nonempty and size-bounded contents. Still completely unauthenticated.
#[derive(Clone, Copy)]
pub struct Contents<'a>(&'a [u8]);

impl<'a> Contents<'a> {
    pub fn new(bytes: &'a [u8]) -> Result<Self, FileError> {
        content_len(bytes.len() as u64)?;
        Ok(Self(bytes))
    }

    #[must_use]
    pub fn as_bytes(self) -> &'a [u8] {
        self.0
    }
}

impl core::fmt::Debug for Contents<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Contents")
            .field("len", &self.0.len())
            .finish()
    }
}

/// File-picker routing only; a recognized prefix is not a valid archive.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UserFileKind {
    Table,
    Invitation,
    Unknown,
}

#[must_use]
pub fn is_sealed_recovery(bytes: &[u8]) -> bool {
    bytes.starts_with(SEALED_MAGIC)
}

#[must_use]
pub fn is_frost_recovery(bytes: &[u8]) -> bool {
    bytes.starts_with(FROST_MAGIC)
}

#[must_use]
pub fn table_prefix(bytes: &[u8]) -> bool {
    is_sealed_recovery(bytes) || is_frost_recovery(bytes) || is_p2mr_recovery(bytes)
}

/// Preserve wrong-file precedence and call the supplied exact invitation
/// decoder at most once, only inside its existing byte bound. The host decoder
/// must authenticate the invitation; this function never interprets its secrets.
pub fn classify_for_restore(
    bytes: &[u8],
    valid_negotiated_invitation: impl FnOnce(&[u8]) -> bool,
) -> UserFileKind {
    if table_prefix(bytes) {
        return UserFileKind::Table;
    }
    if bytes.starts_with(b"RTI") {
        return UserFileKind::Invitation;
    }
    if bytes.len() <= MAX_NEGOTIATED_INVITATION_BYTES && valid_negotiated_invitation(bytes) {
        return UserFileKind::Invitation;
    }
    UserFileKind::Unknown
}

/// Decoder selection, not acceptance. Production hosts still reject the retired
/// legacy formation protocol after decoding, exactly as before this extraction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InvitationEncoding {
    Legacy,
    Negotiated,
}

pub fn invitation_encoding(bytes: &[u8]) -> Result<InvitationEncoding, FileError> {
    // The wrong-picker diagnostic takes precedence even above the invitation cap.
    if table_prefix(bytes) {
        return Err(FileError::WrongKind);
    }
    if bytes.len() > MAX_INVITATION_BYTES {
        return Err(FileError::TooLarge);
    }
    Ok(if bytes.starts_with(b"RTI") {
        InvitationEncoding::Legacy
    } else {
        InvitationEncoding::Negotiated
    })
}

/// Frame an already encrypted payload. Authentication and NIP-44 canonical
/// length/padding rules belong to the existing cryptographic codec, not framing.
pub fn frame_sealed(ciphertext: &[u8]) -> Result<Vec<u8>, FileError> {
    let len = ciphertext
        .len()
        .checked_add(SEALED_MAGIC.len())
        .ok_or(FileError::TooLarge)?;
    content_len(len as u64)?;
    let mut wrapped = Vec::with_capacity(len);
    wrapped.extend_from_slice(SEALED_MAGIC);
    wrapped.extend_from_slice(ciphertext);
    Ok(wrapped)
}

/// Strip only the existing magic. An empty or malformed payload must still be
/// rejected by the cryptographic codec; this is not a decryption result.
pub fn sealed_payload(bytes: &[u8]) -> Result<&[u8], FileError> {
    bytes.strip_prefix(SEALED_MAGIC).ok_or(FileError::WrongKind)
}

/// Preserve the original FROST magic/version and complete-file byte limit.
/// The caller must supply the exact retained public agreement, not private state.
pub fn frame_frost(archive: &[u8]) -> Result<Vec<u8>, FileError> {
    if archive.is_empty() {
        return Err(FileError::Empty);
    }
    let len = archive.len().checked_add(9).ok_or(FileError::TooLarge)?;
    if len > MAX_FROST_RECOVERY_BYTES {
        return Err(FileError::TooLarge);
    }
    let mut bytes = Vec::with_capacity(len);
    bytes.extend_from_slice(FROST_MAGIC);
    bytes.push(FROST_VERSION);
    bytes.extend_from_slice(archive);
    Ok(bytes)
}

/// Unframe the existing FROST version without allocating or authenticating it.
/// Signature, network, scheme, seat and current-agreement checks remain mandatory.
pub fn frost_payload(bytes: &[u8]) -> Result<&[u8], FileError> {
    if bytes.len() <= 9
        || bytes.len() > MAX_FROST_RECOVERY_BYTES
        || !is_frost_recovery(bytes)
        || bytes[8] != FROST_VERSION
    {
        return Err(FileError::Malformed);
    }
    Ok(&bytes[9..])
}

#[cfg(test)]
mod tests;
