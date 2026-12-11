//! The browser's stand-in for the file descriptors the native app hands over.
//!
//! Natively the app passes a descriptor: a pipe carrying the custody key from
//! its secret vault, or a file the user opened or will save. A browser has no
//! descriptors, so the page deposits the bytes here and passes the returned
//! handle wherever the native app passes a descriptor. The exported functions,
//! and the checks behind them, are the same on every platform; only how the
//! bytes arrive differs.
//!
//! A custody handle is read once, as a pipe is. A file handle is a small
//! in-memory file: a file the user opened is deposited with its bytes, and an
//! export writes once into an empty one, which the page then takes to save.
//! A call that captures a file keeps it for as long as the call needs, as a
//! duplicated descriptor would: the page releasing its handle does not take
//! the file away from work already started on it. Bytes are zeroed when the
//! last holder lets go.

use crate::wallet::BrowserError;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};
use zeroize::Zeroizing;

/// Entries the page may hold at once.
pub const MAX_HANDLES: usize = 16;
/// The largest file: every attachment the binding reads or writes is bounded
/// by `app_files::MAX_ATTACHMENT_BYTES`, 128 KiB.
pub const MAX_FILE_BYTES: usize = 128 * 1024;

/// A file's bound by its first bytes: a Post-quantum recovery file or watch-only export has
/// its type's own 1 MiB limit; every other file keeps [`MAX_FILE_BYTES`].
fn file_bound(bytes: &[u8]) -> usize {
    roundtable::app::files::bound_for(bytes).max(MAX_FILE_BYTES)
}
/// The largest custody deposit; the reader checks the exact length.
const MAX_CUSTODY_BYTES: usize = 1024;

/// One in-memory file, shared by the table and any call that captured it.
type Shared = Arc<Mutex<Zeroizing<Vec<u8>>>>;

enum Entry {
    Custody(Zeroizing<Vec<u8>>),
    File(Shared),
}

fn shared(bytes: Zeroizing<Vec<u8>>) -> Entry {
    Entry::File(Arc::new(Mutex::new(bytes)))
}

struct Table {
    next: i32,
    entries: BTreeMap<i32, Entry>,
}

static TABLE: Mutex<Table> = Mutex::new(Table {
    next: 1,
    entries: BTreeMap::new(),
});

fn table() -> Result<MutexGuard<'static, Table>, BrowserError> {
    TABLE
        .lock()
        .map_err(|_| BrowserError::internal("host handle table is unavailable"))
}

fn insert(entry: Entry) -> Result<i32, BrowserError> {
    let mut table = table()?;
    if table.entries.len() >= MAX_HANDLES {
        return Err(BrowserError::invalid("too many host handles are open"));
    }
    let handle = table.next;
    // Handles are never reused, so a stale one cannot name a newer entry.
    table.next = handle
        .checked_add(1)
        .ok_or_else(|| BrowserError::internal("host handles are exhausted"))?;
    table.entries.insert(handle, entry);
    Ok(handle)
}

/// Hand over the custody key from the page's secret vault, for one call that
/// takes a custody descriptor natively. It is consumed by that call.
///
/// # Errors
/// Refuses an oversized deposit or a full table.
pub fn deposit_custody(bytes: Vec<u8>) -> Result<i32, BrowserError> {
    let bytes = Zeroizing::new(bytes);
    if bytes.is_empty() || bytes.len() > MAX_CUSTODY_BYTES {
        return Err(BrowserError::invalid(
            "custody deposit has an invalid length",
        ));
    }
    insert(Entry::Custody(bytes))
}

/// Hand over a file the user opened.
///
/// # Errors
/// Refuses an empty or oversized file, or a full table.
pub fn deposit_file(bytes: Vec<u8>) -> Result<i32, BrowserError> {
    let bytes = Zeroizing::new(bytes);
    if bytes.is_empty() || bytes.len() > file_bound(&bytes) {
        return Err(BrowserError::invalid(
            "file is empty or exceeds the attachment bound",
        ));
    }
    insert(shared(bytes))
}

/// An empty file for an export to write into.
///
/// # Errors
/// Refuses when the table is full.
pub fn create_file() -> Result<i32, BrowserError> {
    insert(shared(Zeroizing::new(Vec::new())))
}

/// Take a file's bytes and close its handle, to save what an export wrote.
/// A call still holding the file keeps its own hold; the page gets what has
/// been written so far.
///
/// # Errors
/// Refuses an unknown handle or one that is not a file.
pub fn take_file(handle: i32) -> Result<Zeroizing<Vec<u8>>, BrowserError> {
    let mut table = table()?;
    match table.entries.remove(&handle) {
        Some(Entry::File(file)) => {
            let bytes = file
                .lock()
                .map_err(|_| BrowserError::internal("host file is unavailable"))?;
            Ok(Zeroizing::new(bytes.to_vec()))
        }
        Some(other) => {
            table.entries.insert(handle, other);
            Err(BrowserError::invalid("host handle is not a file"))
        }
        None => Err(BrowserError::invalid("host handle is unknown")),
    }
}

/// Close a handle the page no longer needs. Unknown handles are ignored.
pub fn release(handle: i32) {
    if let Ok(mut table) = table() {
        table.entries.remove(&handle);
    }
}

/// Read and consume a custody deposit.
pub(crate) fn take_custody(handle: i32) -> Result<Zeroizing<Vec<u8>>, ()> {
    let mut table = TABLE.lock().map_err(|_| ())?;
    match table.entries.remove(&handle) {
        Some(Entry::Custody(bytes)) => Ok(bytes),
        Some(other) => {
            table.entries.insert(handle, other);
            Err(())
        }
        None => Err(()),
    }
}

/// A file captured by a call, as natively a duplicated descriptor: it stays
/// usable after the page releases its handle.
pub(crate) struct FileHandle(Shared);

impl std::fmt::Debug for FileHandle {
    // Never the file's bytes.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("FileHandle")
    }
}

impl FileHandle {
    /// Capture `handle` if it names a file; for writing it must be empty.
    pub(crate) fn capture(handle: i32, writing: bool) -> Result<Self, ()> {
        let file = {
            let table = TABLE.lock().map_err(|_| ())?;
            match table.entries.get(&handle) {
                Some(Entry::File(file)) => Self(file.clone()),
                _ => return Err(()),
            }
        };
        if writing && file.len()? != 0 {
            return Err(());
        }
        Ok(file)
    }

    /// The file's current length.
    pub(crate) fn len(&self) -> Result<usize, ()> {
        Ok(self.0.lock().map_err(|_| ())?.len())
    }

    /// A copy of the file's bytes.
    pub(crate) fn read(&self) -> Result<Zeroizing<Vec<u8>>, ()> {
        Ok(Zeroizing::new(self.0.lock().map_err(|_| ())?.to_vec()))
    }

    /// Write `bytes` into the file, which must still be empty.
    pub(crate) fn write_once(&self, bytes: &[u8]) -> Result<(), ()> {
        if bytes.len() > file_bound(bytes) {
            return Err(());
        }
        let mut contents = self.0.lock().map_err(|_| ())?;
        if !contents.is_empty() {
            return Err(());
        }
        contents.extend_from_slice(bytes);
        Ok(())
    }
}
