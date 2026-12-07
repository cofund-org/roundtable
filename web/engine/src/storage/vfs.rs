use std::cell::RefCell;
use std::collections::HashMap;
use std::marker::PhantomData;
use std::time::Duration;

use roundtable::browser_files as bfs;
use rsqlite_vfs::ffi::{sqlite3_file, sqlite3_io_methods, sqlite3_vfs, SQLITE_BUSY, SQLITE_OK};
use rsqlite_vfs::ffi::{
    SQLITE_IOERR, SQLITE_IOERR_DELETE, SQLITE_IOERR_FSYNC, SQLITE_IOERR_SHMMAP,
};
use rsqlite_vfs::ffi::{SQLITE_IOERR_READ, SQLITE_IOERR_TRUNCATE, SQLITE_IOERR_WRITE};
use rsqlite_vfs::ffi::{
    SQLITE_SHM_EXCLUSIVE, SQLITE_SHM_LOCK, SQLITE_SHM_NLOCK, SQLITE_SHM_UNLOCK,
};
use rsqlite_vfs::{
    register_vfs, registered_vfs, OsCallback, RegisterVfsError, SQLiteIoMethods, SQLiteVfs,
    SQLiteVfsFile, VfsError, VfsFile, VfsResult, VfsStore,
};
use sqlite_wasm_rs::WasmOsCallback;

fn error(code: i32, what: &str, path: &str, cause: bfs::Error) -> VfsError {
    VfsError::new(code, format!("{what} {path}: {cause:?}"))
}

/// One open database, WAL or journal file.
struct File {
    path: String,
    handle: u32,
}

impl Drop for File {
    fn drop(&mut self) {
        bfs::close(self.handle);
    }
}

impl VfsFile for File {
    fn read(&self, buffer: &mut [u8], offset: usize) -> VfsResult<bool> {
        let n = bfs::read_at(self.handle, buffer, offset as u64)
            .map_err(|cause| error(SQLITE_IOERR_READ, "read", &self.path, cause))?;
        // SQLite requires the unread tail of a short read to be zero.
        buffer[n..].fill(0);
        Ok(n == buffer.len())
    }
    fn write(&mut self, bytes: &[u8], offset: usize) -> VfsResult<()> {
        let n = bfs::write_at(self.handle, bytes, offset as u64)
            .map_err(|cause| error(SQLITE_IOERR_WRITE, "write", &self.path, cause))?;
        if n != bytes.len() {
            return Err(VfsError::new(
                SQLITE_IOERR_WRITE,
                format!("short write {}", self.path),
            ));
        }
        Ok(())
    }
    fn truncate(&mut self, size: usize) -> VfsResult<()> {
        bfs::truncate(self.handle, size as u64)
            .map_err(|cause| error(SQLITE_IOERR_TRUNCATE, "truncate", &self.path, cause))
    }
    fn flush(&mut self) -> VfsResult<()> {
        bfs::flush(self.handle)
            .map_err(|cause| error(SQLITE_IOERR_FSYNC, "flush", &self.path, cause))
    }
    fn size(&self) -> VfsResult<usize> {
        let stat = bfs::fstat(self.handle)
            .map_err(|cause| error(SQLITE_IOERR, "size", &self.path, cause))?;
        usize::try_from(stat.size)
            .map_err(|_| VfsError::new(SQLITE_IOERR, format!("too large {}", self.path)))
    }
}

/// Files SQLite has opened, by path. Open until SQLite deletes them.
type Files = RefCell<HashMap<String, File>>;

fn open(path: &str, create: bool) -> VfsResult<File> {
    let handle = bfs::open(
        path,
        bfs::OpenOptions {
            create,
            ..bfs::OpenOptions::default()
        },
    )
    .map_err(|cause| error(SQLITE_IOERR, "open", path, cause))?;
    Ok(File {
        path: path.to_owned(),
        handle,
    })
}

struct Store;

impl Store {
    fn files(vfs: *mut sqlite3_vfs) -> &'static Files {
        // SAFETY: rsqlite-vfs sets the VFS's app data to this type at
        // registration (`register_vfs` below) and never frees it.
        unsafe { Self::app_data(vfs) }
    }
    fn with<R>(
        vfs_file: &SQLiteVfsFile,
        f: impl FnOnce(&mut File) -> VfsResult<R>,
    ) -> VfsResult<R> {
        // SAFETY: the name was set by rsqlite-vfs from a UTF-8 string and stays
        // valid until SQLite closes this file.
        let name: &str = unsafe { vfs_file.name() };
        let mut files = Self::files(vfs_file.vfs).borrow_mut();
        if !files.contains_key(name) {
            // Opened by an earlier connection of this page, or found on disk.
            files.insert(name.to_owned(), open(name, false)?);
        }
        match files.get_mut(name) {
            Some(file) => f(file),
            None => Err(VfsError::new(SQLITE_IOERR, format!("lost {name}"))),
        }
    }
}

impl VfsStore<File, Files> for Store {
    fn add_file(vfs: *mut sqlite3_vfs, path: &str, _flags: i32) -> VfsResult<()> {
        let file = open(path, true)?;
        Self::files(vfs).borrow_mut().insert(path.to_owned(), file);
        Ok(())
    }
    fn contains_file(vfs: *mut sqlite3_vfs, path: &str) -> VfsResult<bool> {
        if Self::files(vfs).borrow().contains_key(path) {
            return Ok(true);
        }
        match bfs::stat(path) {
            Ok(stat) => Ok(stat.kind == bfs::Kind::File),
            Err(bfs::Error::NotFound) => Ok(false),
            Err(cause) => Err(error(SQLITE_IOERR, "stat", path, cause)),
        }
    }
    fn delete_file(vfs: *mut sqlite3_vfs, path: &str) -> VfsResult<()> {
        // Release this layer's handle first: the bridge refuses to remove a
        // file it still has open.
        drop(Self::files(vfs).borrow_mut().remove(path));
        bfs::remove(path).map_err(|cause| error(SQLITE_IOERR_DELETE, "delete", path, cause))
    }
    fn with_file<F: Fn(&File) -> VfsResult<i32>>(vfs_file: &SQLiteVfsFile, f: F) -> VfsResult<i32> {
        Self::with(vfs_file, |file| f(file))
    }
    fn with_file_mut<F: Fn(&mut File) -> VfsResult<i32>>(
        vfs_file: &SQLiteVfsFile,
        f: F,
    ) -> VfsResult<i32> {
        Self::with(vfs_file, f)
    }
}

struct Io;

impl SQLiteIoMethods for Io {
    type File = File;
    type AppData = Files;
    type Store = Store;
    // Version 2 adds shared memory (below).
    const VERSION: ::core::ffi::c_int = 2;
    const METHODS: sqlite3_io_methods = sqlite3_io_methods {
        iVersion: 2,
        xClose: Some(Self::xClose),
        xRead: Some(Self::xRead),
        xWrite: Some(Self::xWrite),
        xTruncate: Some(Self::xTruncate),
        xSync: Some(Self::xSync),
        xFileSize: Some(Self::xFileSize),
        xLock: Some(Self::xLock),
        xUnlock: Some(Self::xUnlock),
        xCheckReservedLock: Some(Self::xCheckReservedLock),
        xFileControl: Some(Self::xFileControl),
        xSectorSize: Some(Self::xSectorSize),
        xDeviceCharacteristics: Some(Self::xDeviceCharacteristics),
        xShmMap: Some(shm::map),
        xShmLock: Some(shm::lock),
        xShmBarrier: Some(shm::barrier),
        xShmUnmap: Some(shm::unmap),
        xFetch: None,
        xUnfetch: None,
    };
}

/// SQLite's WAL index ("shared memory"), kept in this worker's memory.
///
/// Natively the index is a file every connection maps. A browser gives SQLite
/// no shared memory, and here every connection to a database lives in this one
/// worker, so the regions are ordinary allocations shared by name. The store's
/// lease keeps every other worker and tab away from the files, so nothing
/// outside this worker needs to see the index. With it, SQLite's WAL works the
/// same as natively, including the store's read-only inspection before it
/// opens its writer.
mod shm {
    use super::*;
    use std::collections::HashSet;

    #[derive(Default)]
    struct Index {
        regions: Vec<Box<[u8]>>,
        mapped: HashSet<usize>,
        shared: [Vec<usize>; SQLITE_SHM_NLOCK as usize],
        exclusive: [Option<usize>; SQLITE_SHM_NLOCK as usize],
    }

    thread_local! {
        static INDEXES: RefCell<HashMap<String, Index>> = RefCell::new(HashMap::new());
    }

    /// The database file this connection's file belongs to, and the
    /// connection's identity (its file structure's address).
    ///
    /// # Safety
    ///
    /// `file` is a `SQLiteVfsFile` SQLite opened through this VFS.
    unsafe fn owner(file: *mut sqlite3_file) -> (String, usize) {
        let vfs_file = SQLiteVfsFile::from_file(file);
        (vfs_file.name().to_owned(), file as usize)
    }

    pub(super) unsafe extern "C" fn map(
        file: *mut sqlite3_file,
        region: ::core::ffi::c_int,
        size: ::core::ffi::c_int,
        extend: ::core::ffi::c_int,
        out: *mut *mut ::core::ffi::c_void,
    ) -> ::core::ffi::c_int {
        let (name, connection) = owner(file);
        let (Ok(region), Ok(size)) = (usize::try_from(region), usize::try_from(size)) else {
            return SQLITE_IOERR_SHMMAP;
        };
        INDEXES.with(|indexes| {
            let mut indexes = indexes.borrow_mut();
            let index = indexes.entry(name).or_default();
            index.mapped.insert(connection);
            while index.regions.len() <= region {
                if extend == 0 {
                    *out = std::ptr::null_mut();
                    return SQLITE_OK;
                }
                index.regions.push(vec![0u8; size].into_boxed_slice());
            }
            // A boxed slice never moves, so the address stays valid until unmap.
            *out = index.regions[region].as_mut_ptr().cast();
            SQLITE_OK
        })
    }

    pub(super) unsafe extern "C" fn lock(
        file: *mut sqlite3_file,
        offset: ::core::ffi::c_int,
        count: ::core::ffi::c_int,
        flags: ::core::ffi::c_int,
    ) -> ::core::ffi::c_int {
        let (name, connection) = owner(file);
        let (Ok(offset), Ok(count)) = (usize::try_from(offset), usize::try_from(count)) else {
            return SQLITE_IOERR_SHMMAP;
        };
        let slots = offset..offset.saturating_add(count).min(SQLITE_SHM_NLOCK as usize);
        INDEXES.with(|indexes| {
            let mut indexes = indexes.borrow_mut();
            let index = indexes.entry(name).or_default();
            if flags & SQLITE_SHM_UNLOCK != 0 {
                for slot in slots {
                    index.shared[slot].retain(|holder| *holder != connection);
                    if index.exclusive[slot] == Some(connection) {
                        index.exclusive[slot] = None;
                    }
                }
                return SQLITE_OK;
            }
            if flags & SQLITE_SHM_LOCK == 0 {
                return SQLITE_IOERR_SHMMAP;
            }
            let exclusive = flags & SQLITE_SHM_EXCLUSIVE != 0;
            for slot in slots.clone() {
                let other_exclusive = index.exclusive[slot].is_some_and(|h| h != connection);
                let other_shared = index.shared[slot].iter().any(|h| *h != connection);
                if other_exclusive || (exclusive && other_shared) {
                    return SQLITE_BUSY;
                }
            }
            for slot in slots {
                if exclusive {
                    index.exclusive[slot] = Some(connection);
                } else if !index.shared[slot].contains(&connection) {
                    index.shared[slot].push(connection);
                }
            }
            SQLITE_OK
        })
    }

    pub(super) unsafe extern "C" fn barrier(_file: *mut sqlite3_file) {
        std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
    }

    pub(super) unsafe extern "C" fn unmap(
        file: *mut sqlite3_file,
        _delete: ::core::ffi::c_int,
    ) -> ::core::ffi::c_int {
        let (name, connection) = owner(file);
        INDEXES.with(|indexes| {
            let mut indexes = indexes.borrow_mut();
            if let Some(index) = indexes.get_mut(&name) {
                index.mapped.remove(&connection);
                for slot in 0..SQLITE_SHM_NLOCK as usize {
                    index.shared[slot].retain(|holder| *holder != connection);
                    if index.exclusive[slot] == Some(connection) {
                        index.exclusive[slot] = None;
                    }
                }
                // The last connection to unmap frees the index, as SQLite
                // rebuilds it from the WAL when the database is next opened.
                if index.mapped.is_empty() {
                    indexes.remove(&name);
                }
            }
            SQLITE_OK
        })
    }
}

struct Vfs<C>(PhantomData<C>);

impl<C: OsCallback> SQLiteVfs<Io> for Vfs<C> {
    const VERSION: ::core::ffi::c_int = 1;
    fn sleep(duration: Duration) {
        C::sleep(duration);
    }
    fn random(buffer: &mut [u8]) {
        C::random(buffer);
    }
    fn epoch_timestamp_in_ms() -> i64 {
        C::epoch_timestamp_in_ms()
    }
}

/// Register this VFS as SQLite's default. Call once in the worker, after the
/// file bridge is installed and before the first connection opens.
///
/// # Errors
///
/// If SQLite refuses the registration.
pub fn install() -> Result<(), RegisterVfsError> {
    if registered_vfs(crate::storage::NAME)?.is_some() {
        return Ok(());
    }
    register_vfs::<Io, Vfs<WasmOsCallback>>(crate::storage::NAME, Files::default(), true)
        .map(|_| ())
}
