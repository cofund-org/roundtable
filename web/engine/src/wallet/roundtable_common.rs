//! Bounded attachment I/O shared by the V3 and explicit legacy profiles: native
//! descriptors, or in a browser the page's deposited files (`crate::wallet::host_handles`).

use crate::wallet::BrowserError;

use std::time::Duration;
use zeroize::Zeroizing;

const ROUNDTABLE_INVITATION_CONTAINER_MAX_BYTES: usize = 16_384;
const ROUNDTABLE_INVITATION_MIME_TYPE: &str = "application/vnd.roundtable-invitation";
const ROUNDTABLE_INVITATION_FILE_EXTENSION: &str = "seat";
const INVITATION_SPOOL_TIMEOUT: Duration = Duration::from_secs(5);

/// Copy one provider-backed invitation attachment into an empty app-private
/// regular file without returning bearer bytes through UniFFI.
///
/// Both descriptors remain caller-owned. A source pipe is atomically duplicated,
/// read with temporarily nonblocking status flags, and restored before return,
/// with a native five-second monotonic deadline. On
/// Android a regular source is accepted only on an explicit local
/// ext4/f2fs/tmpfs allowlist, with a kernel-reported length already inside the
/// strict bound; FUSE/appfuse, unknown filesystems, and other descriptor kinds
/// are rejected before content I/O. The destination must be an owned,
/// single-link, mode-0600 empty regular file and remains empty on every source
/// read/validation failure. Android should call this before entering its
/// session command mutex, then pass the destination to
/// `BrowserRoundtableInvitation::read_from_file_descriptor`.
/// The synchronous call requires exclusive use of the source open-file
/// description: the caller must keep it open, and no alias may read from it or
/// mutate its status flags until this function returns. The fixed FIFO deadline
/// is conditional on that exclusivity because duplicated descriptors share
/// status flags. Android serializes provider spooling process-wide.
///
/// # Errors
///
/// Returns an error when either descriptor is unsafe, the source stalls,
/// closes empty, exceeds the strict invitation bound, or the durable write
/// does not complete exactly.

pub fn browser_roundtable_spool_invitation_attachment(
    source_file_descriptor: i32,
    destination_file_descriptor: i32,
) -> Result<u64, BrowserError> {
    spool_invitation_attachment(
        source_file_descriptor,
        destination_file_descriptor,
        INVITATION_SPOOL_TIMEOUT,
    )
}

/// The browser's spool: the page deposited the opened file and an empty
/// destination (`crate::wallet::host_handles`), so nothing can stall and no filesystem
/// needs classifying. The same rules apply: the invitation is nonempty and
/// within its bound, and the destination starts empty and stays empty on
/// failure.

fn spool_invitation_attachment(
    source_file_descriptor: i32,
    destination_file_descriptor: i32,
    timeout: Duration,
) -> Result<u64, BrowserError> {
    if timeout.is_zero() {
        return Err(BrowserError::invalid(
            "invitation attachment deadline must be nonzero",
        ));
    }
    let deadline = roundtable::elapsed::Deadline::after(timeout)
        .map_err(|_| BrowserError::invalid("invitation attachment deadline unavailable"))?;
    let encoded =
        CapturedInvitationSpool::new(source_file_descriptor, destination_file_descriptor)?
            .run(deadline)?;
    u64::try_from(encoded.len())
        .map_err(|_| BrowserError::internal("invitation length does not fit u64"))
}

/// The browser's captured spool, with the native one's interface: both files
/// are deposited handles.

pub(crate) struct CapturedInvitationSpool {
    source: crate::wallet::host_handles::FileHandle,
    destination: crate::wallet::host_handles::FileHandle,
    length: usize,
}

impl CapturedInvitationSpool {
    pub(crate) fn new(source_fd: i32, destination_fd: i32) -> Result<Self, BrowserError> {
        use crate::wallet::host_handles::FileHandle;
        let destination = FileHandle::capture(destination_fd, true).map_err(|()| {
            BrowserError::invalid("invitation destination must be an empty private file")
        })?;
        let source = FileHandle::capture(source_fd, false).map_err(|()| {
            BrowserError::invalid("could not inspect invitation source descriptor")
        })?;
        let length = source.len().map_err(|()| {
            BrowserError::invalid("could not inspect invitation source descriptor")
        })?;
        let length = bounded_regular_invitation_length(i64::try_from(length).unwrap_or(i64::MAX))?;
        Ok(Self {
            source,
            destination,
            length,
        })
    }
    pub(crate) fn run(
        self,
        deadline: roundtable::elapsed::Deadline,
    ) -> Result<Zeroizing<Vec<u8>>, BrowserError> {
        if deadline.remaining().is_err() {
            return Err(BrowserError::invalid(
                "invitation attachment source did not close before deadline",
            ));
        }
        let encoded = self
            .source
            .read()
            .map_err(|()| BrowserError::invalid("invitation attachment is unreadable"))?;
        if encoded.len() != self.length {
            return Err(BrowserError::invalid(
                "invitation attachment changed while it was read",
            ));
        }
        self.destination.write_once(&encoded).map_err(|()| {
            BrowserError::internal("could not durably spool invitation attachment")
        })?;
        Ok(encoded)
    }
}

fn bounded_regular_invitation_length(length: i64) -> Result<usize, BrowserError> {
    let length = usize::try_from(length)
        .map_err(|_| BrowserError::invalid("invitation source has an invalid length"))?;
    if length == 0 || length > ROUNDTABLE_INVITATION_CONTAINER_MAX_BYTES {
        return Err(BrowserError::invalid(
            "invitation attachment is empty or oversized",
        ));
    }
    Ok(length)
}
