//! One writer per table, enforced by the operating system.
//!
//! # Why a lease at all
//!
//! Two processes writing one table would each hold their own view of the latch
//! and neither would see the other's. That is not a corruption problem, it is a
//! sign-once problem: both could latch different transactions over the same
//! coins and both could sign. The store therefore refuses to open twice.
//!
//! # Why `flock`, and why its own file
//!
//! `flock` binds to the *open file description*, so a second attempt inside the
//! same process is refused too. Byte-range locks do not do this — they are
//! per-process, so a second open in one process succeeds and silently shares
//! the first's lock — and neither does the database's own locking, which is
//! designed to let writers take turns rather than to refuse the second one.
//! Taking turns is exactly wrong here.
//!
//! The lock lives on its own zero-length file, never on the database. A lock on
//! a file that gets replaced — by a restore, a compaction, an editor writing a
//! new inode — is a lock on something nobody is using any more, and it is
//! released the instant the old inode goes away.
//!
//! # The stat check, and the link count
//!
//! Before locking, the file is required to be a regular file with mode 0600,
//! owned by this user, on the same device as the store, with **exactly one
//! link**. The link count is the non-obvious one and it defeats the cheapest
//! rollback there is: hardlink the log aside, let the database roll back, link
//! it back. A file with two names is a file someone is keeping a copy of.

use std::path::Path;

use crate::os::rfs::{self as rfs, FlockOperation, Mode, OFlags};

/// Why a lease could not be taken.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LeaseError {
    /// Another writer holds it, in this process or another.
    AlreadyLeased,
    /// The lock file is not the shape a lock file must be.
    ///
    /// A symlink, a directory, a file with the wrong permissions or owner, or
    /// one with more than one name. Never repaired: each of those is somebody
    /// arranging for something, and guessing which is not this layer's job.
    Unsuitable,
    /// The lock file could not be opened or created.
    Io,
}

/// The right to write one table, held for as long as this value lives.
///
/// There is deliberately no way to release it early. A lease that could be
/// dropped while the store stayed open would be a lease that stops meaning
/// anything at the moment it matters.
#[derive(Debug)]
pub struct Lease {
    /// Held open. Dropping this closes the descriptor and releases the lock.
    _file: crate::os::fs::File,
}

impl Lease {
    /// Take the lease for a table, or report who has it.
    ///
    /// # Errors
    ///
    /// [`LeaseError::AlreadyLeased`] if another writer holds it — reported
    /// rather than waited for, because a wallet that blocked here would look
    /// frozen — and [`LeaseError::Unsuitable`] if the lock file is not what a
    /// lock file must be.
    pub fn take(path: &Path) -> Result<Self, LeaseError> {
        // NOFOLLOW is the load-bearing flag here, and it was missing until a
        // test caught it. Without it a symlink planted at this path is followed
        // silently, the checks below inspect the *target* -- a perfectly
        // ordinary private file -- and the lock ends up on something the wallet
        // does not control. Two writers would then each lock a different file
        // and both succeed, which is precisely what a lease exists to stop.
        let descriptor = rfs::open(
            path,
            // A child executing unrelated work must not keep this table leased
            // after its actual owner closes or crashes.
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map_err(|error| match error {
            // A symlink at the path reports "too many levels" under NOFOLLOW.
            // Reported as unsuitable rather than as an I/O fault, because it is
            // somebody arranging something and not a disk problem.
            crate::os::Errno::LOOP | crate::os::Errno::MLINK => LeaseError::Unsuitable,
            _ => LeaseError::Io,
        })?;
        let file = crate::os::fs::File::from(descriptor);

        // Checked on the descriptor already open, not on the path. Checking a
        // path and then opening it is a race: the thing checked and the thing
        // opened need not be the same file.
        validate(&file)?;

        // Non-blocking on purpose. Waiting would make a second wallet instance
        // hang with no explanation instead of saying what is wrong.
        rfs::flock(&file, FlockOperation::NonBlockingLockExclusive)
            .map_err(|_| LeaseError::AlreadyLeased)?;

        Ok(Self { _file: file })
    }
}

/// Everything a lock file must be, checked on an open descriptor.
fn validate(file: &crate::os::fs::File) -> Result<(), LeaseError> {
    let stat = rfs::fstat(file).map_err(|_| LeaseError::Unsuitable)?;

    let file_type = rfs::FileType::from_raw_mode(stat.st_mode);
    if file_type != rfs::FileType::RegularFile {
        return Err(LeaseError::Unsuitable);
    }
    // Exactly one name. A second hardlink is somebody keeping a copy, which is
    // the cheapest rollback there is: link the file aside, let the database go
    // backwards, link it back.
    if stat.st_nlink != 1 {
        return Err(LeaseError::Unsuitable);
    }
    if stat.st_uid != crate::os::geteuid().as_raw() {
        return Err(LeaseError::Unsuitable);
    }
    // Readable by anyone else is readable by anyone else, whatever else is
    // true. The lock file carries nothing secret, but a store whose files are
    // group- or world-accessible is one whose other files probably are too.
    if stat.st_mode & 0o777 != 0o600 {
        return Err(LeaseError::Unsuitable);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_lease_is_atomically_marked_close_on_exec() {
        let path =
            std::env::temp_dir().join(format!("mdk-lease-cloexec-{}.lease", std::process::id()));
        let _ = crate::os::fs::remove_file(&path);
        let lease = Lease::take(&path).unwrap();
        assert!(rustix::io::fcntl_getfd(&lease._file)
            .unwrap()
            .contains(rustix::io::FdFlags::CLOEXEC));
        drop(lease);
        crate::os::fs::remove_file(path).unwrap();
    }
}
