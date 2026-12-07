//! The store's operating-system calls in a browser worker, over the file bridge
//! (`bitcoin-mdk-browser-fs`).
//!
//! These are the names the store uses from `std::fs`, `std::os::unix::fs`,
//! `rustix::fs`, `rustix::io::Errno` and `rustix::process::geteuid`, with the
//! same signatures where the store relies on them. Files live in the browser's
//! private file storage under their real paths.
//!
//! The native checks on owner, mode, link count, device and symlinks describe
//! threats a site's private storage does not have: nothing else can reach it
//! and it has no links. Every entry therefore reports what those checks
//! require — a regular file or directory, mode 0600 or 0700, this user, one
//! link, one device — so the store's own code runs unchanged.

use std::ffi::{CStr, CString, OsStr, OsString};
use std::io;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use crate::browser_files as bfs;

/// The one user a browser site has.
const UID: u32 = 1000;
/// The one device a browser site has.
const DEVICE: u64 = 1;
const FILE_MODE: u32 = 0o100_600;
const DIRECTORY_MODE: u32 = 0o040_700;
/// Native accounting counts 512-byte blocks of 4 KiB allocations.
const ALLOCATION: u64 = 4096;

/// An operating-system error number, as `rustix::io::Errno`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct Errno(i32);

#[allow(dead_code)]
impl Errno {
    /// File or directory does not exist.
    pub const NOENT: Self = Self(2);
    /// Input/output failure.
    pub const IO: Self = Self(5);
    /// The operation can be retried.
    pub const AGAIN: Self = Self(11);
    /// Access denied.
    pub const ACCESS: Self = Self(13);
    /// Resource is in use.
    pub const BUSY: Self = Self(16);
    /// File already exists.
    pub const EXIST: Self = Self(17);
    /// Expected a directory.
    pub const NOTDIR: Self = Self(20);
    /// Expected a regular file.
    pub const ISDIR: Self = Self(21);
    /// Invalid argument.
    pub const INVAL: Self = Self(22);
    /// Insufficient storage.
    pub const NOSPC: Self = Self(28);
    /// POSIX MLINK error code.
    pub const MLINK: Self = Self(31);
    /// Directory contains entries.
    pub const NOTEMPTY: Self = Self(39);
    /// Too many symbolic link resolutions.
    pub const LOOP: Self = Self(40);
    /// POSIX NOSYS error code.
    pub const NOSYS: Self = Self(38);

    fn kind(self) -> io::ErrorKind {
        match self {
            Self::NOENT => io::ErrorKind::NotFound,
            Self::EXIST => io::ErrorKind::AlreadyExists,
            Self::ACCESS => io::ErrorKind::PermissionDenied,
            Self::INVAL => io::ErrorKind::InvalidInput,
            Self::NOSPC => io::ErrorKind::StorageFull,
            Self::NOTDIR => io::ErrorKind::NotADirectory,
            Self::ISDIR => io::ErrorKind::IsADirectory,
            Self::NOTEMPTY => io::ErrorKind::DirectoryNotEmpty,
            Self::BUSY | Self::AGAIN => io::ErrorKind::WouldBlock,
            Self::NOSYS => io::ErrorKind::Unsupported,
            _ => io::ErrorKind::Other,
        }
    }
}

impl std::fmt::Display for Errno {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "browser file error {}", self.0)
    }
}
impl std::error::Error for Errno {}

impl From<Errno> for io::Error {
    // A browser has no OS error table, so the kind is set here; the store's
    // `ErrorKind::NotFound` checks depend on it.
    fn from(errno: Errno) -> Self {
        io::Error::new(errno.kind(), errno)
    }
}

impl From<bfs::Error> for Errno {
    fn from(error: bfs::Error) -> Self {
        match error {
            bfs::Error::NotFound => Self::NOENT,
            bfs::Error::Exists => Self::EXIST,
            bfs::Error::NotDirectory => Self::NOTDIR,
            bfs::Error::IsDirectory => Self::ISDIR,
            bfs::Error::NotEmpty => Self::NOTEMPTY,
            bfs::Error::Busy => Self::BUSY,
            bfs::Error::NoSpace => Self::NOSPC,
            bfs::Error::Invalid => Self::INVAL,
            bfs::Error::Unsupported => Self::NOSYS,
            bfs::Error::Io => Self::IO,
        }
    }
}

fn io_error(error: bfs::Error) -> io::Error {
    Errno::from(error).into()
}

/// The effective user, as `rustix::process::geteuid`.
pub fn geteuid() -> Uid {
    Uid(UID)
}

/// A user id, as `rustix::process::Uid`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Uid(u32);
impl Uid {
    /// The raw number.
    pub const fn as_raw(self) -> u32 {
        self.0
    }
}

/// A path argument, as `rustix::path::Arg`: strings, paths and C strings.
pub trait Arg {
    /// The path as text; OPFS names are text.
    fn text(&self) -> Result<String, Errno>;
}
impl Arg for str {
    fn text(&self) -> Result<String, Errno> {
        Ok(self.to_owned())
    }
}
impl Arg for String {
    fn text(&self) -> Result<String, Errno> {
        Ok(self.clone())
    }
}
impl Arg for OsStr {
    fn text(&self) -> Result<String, Errno> {
        self.to_str().map(str::to_owned).ok_or(Errno::INVAL)
    }
}
impl Arg for OsString {
    fn text(&self) -> Result<String, Errno> {
        self.as_os_str().text()
    }
}
impl Arg for Path {
    fn text(&self) -> Result<String, Errno> {
        self.as_os_str().text()
    }
}
impl Arg for PathBuf {
    fn text(&self) -> Result<String, Errno> {
        self.as_os_str().text()
    }
}
impl Arg for CStr {
    fn text(&self) -> Result<String, Errno> {
        self.to_str().map(str::to_owned).map_err(|_| Errno::INVAL)
    }
}
impl Arg for CString {
    fn text(&self) -> Result<String, Errno> {
        self.as_c_str().text()
    }
}
impl<T: Arg + ?Sized> Arg for &T {
    fn text(&self) -> Result<String, Errno> {
        (**self).text()
    }
}

/// An absolute, normalised path; `..` is refused, `.` dropped.
fn absolute(path: &Path) -> Result<String, Errno> {
    let mut out = String::new();
    for component in path.components() {
        match component {
            Component::RootDir => {}
            Component::CurDir => {}
            Component::Normal(name) => {
                out.push('/');
                out.push_str(name.to_str().ok_or(Errno::INVAL)?);
            }
            Component::ParentDir | Component::Prefix(_) => return Err(Errno::INVAL),
        }
    }
    if !path.has_root() {
        return Err(Errno::INVAL);
    }
    Ok(if out.is_empty() { "/".to_owned() } else { out })
}

fn join(directory: &str, name: &str) -> Result<String, Errno> {
    if name.is_empty() || name.contains('/') || name == "." || name == ".." {
        return Err(Errno::INVAL);
    }
    Ok(if directory == "/" {
        format!("/{name}")
    } else {
        format!("{directory}/{name}")
    })
}

/// What an open descriptor names. Internal to this module and its `AsFd`.
#[derive(Debug)]
pub enum Node {
    /// Browser file bridge operation.
    File {
        /// Browser file bridge operation.
        path: String,
        /// Browser file bridge operation.
        handle: u32,
        /// Browser file bridge operation.
        lock: std::sync::Mutex<Option<u32>>,
    },
    /// Browser file bridge operation.
    Directory {
        /// Browser file bridge operation.
        path: String,
    },
    /// [`rfs::CWD`]: names resolve as absolute paths.
    Cwd,
}

impl Node {
    fn handle(&self) -> Result<u32, Errno> {
        match self {
            Self::File { handle, .. } => Ok(*handle),
            Self::Directory { .. } => Err(Errno::ISDIR),
            Self::Cwd => Err(Errno::INVAL),
        }
    }
    fn directory(&self) -> Result<&str, Errno> {
        match self {
            Self::Directory { path } => Ok(path),
            Self::File { .. } => Err(Errno::NOTDIR),
            Self::Cwd => Err(Errno::INVAL),
        }
    }
    /// The path `name` names relative to this descriptor: one entry of an open
    /// directory, or for [`rfs::CWD`] an absolute path. The browser has no
    /// working directory, so a relative name there is refused.
    fn at(&self, name: &str) -> Result<String, Errno> {
        match self {
            Self::Cwd => absolute(Path::new(name)),
            _ => join(self.directory()?, name),
        }
    }
    fn stat(&self) -> Result<bfs::Stat, Errno> {
        match self {
            Self::File { handle, .. } => Ok(bfs::fstat(*handle)?),
            Self::Directory { path } => Ok(bfs::stat(path)?),
            Self::Cwd => Err(Errno::INVAL),
        }
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        if let Self::File { handle, lock, .. } = self {
            if let Some(lock) = lock.get_mut().ok().and_then(Option::take) {
                bfs::unlock(lock);
            }
            bfs::close(*handle);
        }
    }
}

/// Something with a descriptor, as `std::os::fd::AsFd` for `rustix` calls.
pub trait AsFd {
    #[doc(hidden)]
    fn node(&self) -> &Node;
}
impl<T: AsFd + ?Sized> AsFd for &T {
    fn node(&self) -> &Node {
        (**self).node()
    }
}

/// An open file or directory, as `std::os::fd::OwnedFd`.
#[derive(Debug)]
pub struct OwnedFd(Node);
impl AsFd for OwnedFd {
    fn node(&self) -> &Node {
        &self.0
    }
}

struct OpenRequest {
    create: bool,
    create_new: bool,
    truncate: bool,
    directory: bool,
    write: bool,
}

/// Open `path`: a directory, or a file with these options.
fn open_node(path: String, request: &OpenRequest) -> Result<Node, Errno> {
    match bfs::stat(&path) {
        Ok(stat) if stat.kind == bfs::Kind::Directory => {
            if request.create_new {
                return Err(Errno::EXIST);
            }
            if request.write {
                return Err(Errno::ISDIR);
            }
            return Ok(Node::Directory { path });
        }
        Ok(_) if request.directory => return Err(Errno::NOTDIR),
        Ok(_) | Err(bfs::Error::NotFound) => {}
        Err(error) => return Err(error.into()),
    }
    if request.directory {
        return Err(Errno::NOENT);
    }
    let handle = bfs::open(
        &path,
        bfs::OpenOptions {
            create: request.create,
            create_new: request.create_new,
            truncate: request.truncate,
        },
    )?;
    Ok(Node::File {
        path,
        handle,
        lock: std::sync::Mutex::new(None),
    })
}

/// `std::fs`, as far as the store uses it.
pub mod fs {
    use super::*;
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::sync::atomic::Ordering;

    /// An open file or directory, as `std::fs::File`.
    #[derive(Debug)]
    pub struct File {
        node: Node,
        position: std::sync::atomic::AtomicU64,
        /// Opened for appending: every write goes to the current end.
        append: bool,
    }

    impl super::AsFd for File {
        fn node(&self) -> &Node {
            &self.node
        }
    }

    impl From<OwnedFd> for File {
        fn from(fd: OwnedFd) -> Self {
            Self {
                node: fd.0,
                position: std::sync::atomic::AtomicU64::new(0),
                append: false,
            }
        }
    }

    impl File {
        /// Open read-only; a directory opens too, as on Linux.
        pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
            OpenOptions::new().read(true).open(path)
        }
        /// Create or truncate for writing.
        #[allow(dead_code)]
        pub fn create(path: impl AsRef<Path>) -> io::Result<Self> {
            OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(path)
        }
        /// Flush written bytes to storage. A directory has nothing to flush:
        /// OPFS makes an entry durable as part of creating, moving or removing it.
        pub fn sync_all(&self) -> io::Result<()> {
            match &self.node {
                Node::File { handle, .. } => bfs::flush(*handle).map_err(io_error),
                Node::Directory { .. } | Node::Cwd => Ok(()),
            }
        }
        /// As [`File::sync_all`].
        pub fn sync_data(&self) -> io::Result<()> {
            self.sync_all()
        }
        /// Cut or extend to `length`.
        pub fn set_len(&self, length: u64) -> io::Result<()> {
            bfs::truncate(self.node.handle()?, length).map_err(io_error)
        }
        /// The open entry's metadata.
        pub fn metadata(&self) -> io::Result<Metadata> {
            Ok(Metadata(self.node.stat()?))
        }
        fn read_from(&self, buffer: &mut [u8]) -> io::Result<usize> {
            let at = self.position.load(Ordering::Acquire);
            let n = bfs::read_at(self.node.handle()?, buffer, at).map_err(io_error)?;
            self.position.store(at + n as u64, Ordering::Release);
            Ok(n)
        }
        fn write_to(&self, bytes: &[u8]) -> io::Result<usize> {
            let at = if self.append {
                bfs::fstat(self.node.handle()?).map_err(io_error)?.size
            } else {
                self.position.load(Ordering::Acquire)
            };
            let n = bfs::write_at(self.node.handle()?, bytes, at).map_err(io_error)?;
            self.position.store(at + n as u64, Ordering::Release);
            Ok(n)
        }
        fn seek_to(&self, from: SeekFrom) -> io::Result<u64> {
            let base = match from {
                SeekFrom::Start(offset) => {
                    self.position.store(offset, Ordering::Release);
                    return Ok(offset);
                }
                SeekFrom::Current(delta) => (self.position.load(Ordering::Acquire), delta),
                SeekFrom::End(delta) => (self.metadata()?.len(), delta),
            };
            let position = base
                .0
                .checked_add_signed(base.1)
                .ok_or_else(|| io::Error::from(Errno::INVAL))?;
            self.position.store(position, Ordering::Release);
            Ok(position)
        }
    }

    impl Read for File {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            self.read_from(buffer)
        }
    }
    impl Read for &File {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            self.read_from(buffer)
        }
    }
    impl Write for File {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.write_to(bytes)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl Write for &File {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.write_to(bytes)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl Seek for File {
        fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
            self.seek_to(from)
        }
    }
    impl Seek for &File {
        fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
            self.seek_to(from)
        }
    }

    /// How to open a file, as `std::fs::OpenOptions`.
    #[derive(Clone, Debug, Default)]
    #[allow(clippy::struct_excessive_bools)]
    pub struct OpenOptions {
        write: bool,
        append: bool,
        create: bool,
        create_new: bool,
        truncate: bool,
        flags: i32,
    }

    #[allow(dead_code)]
    impl OpenOptions {
        /// Nothing set.
        pub fn new() -> Self {
            Self::default()
        }
        /// Every OPFS file is readable once open.
        pub fn read(&mut self, _read: bool) -> &mut Self {
            self
        }
        /// Open for writing.
        pub fn write(&mut self, write: bool) -> &mut Self {
            self.write = write;
            self
        }
        /// Every write goes to the current end, as with `O_APPEND`.
        pub fn append(&mut self, append: bool) -> &mut Self {
            self.append = append;
            self
        }
        /// Create if missing.
        pub fn create(&mut self, create: bool) -> &mut Self {
            self.create = create;
            self
        }
        /// Create, failing if present.
        pub fn create_new(&mut self, create_new: bool) -> &mut Self {
            self.create_new = create_new;
            self
        }
        /// Cut to zero on open.
        pub fn truncate(&mut self, truncate: bool) -> &mut Self {
            self.truncate = truncate;
            self
        }
        /// Open the path.
        pub fn open(&self, path: impl AsRef<Path>) -> io::Result<File> {
            let directory = self.flags & super::rfs::OFlags::DIRECTORY.bits() as i32 != 0;
            let node = open_node(
                absolute(path.as_ref())?,
                &OpenRequest {
                    create: self.create,
                    create_new: self.create_new,
                    truncate: self.truncate,
                    directory,
                    write: self.write,
                },
            )?;
            Ok(File {
                node,
                position: std::sync::atomic::AtomicU64::new(0),
                append: self.append,
            })
        }
    }

    impl super::unix::OpenOptionsExt for OpenOptions {
        fn mode(&mut self, _mode: u32) -> &mut Self {
            self
        }
        fn custom_flags(&mut self, flags: i32) -> &mut Self {
            self.flags = flags;
            self
        }
    }

    /// An entry's metadata, as `std::fs::Metadata`.
    #[derive(Clone, Copy, Debug)]
    pub struct Metadata(pub(super) bfs::Stat);

    #[allow(dead_code)]
    impl Metadata {
        /// Size in bytes.
        pub fn len(&self) -> u64 {
            self.0.size
        }
        /// A regular file.
        pub fn is_file(&self) -> bool {
            self.0.kind == bfs::Kind::File
        }
        /// A directory.
        pub fn is_dir(&self) -> bool {
            self.0.kind == bfs::Kind::Directory
        }
        /// Never a link: OPFS has none.
        pub fn is_symlink(&self) -> bool {
            false
        }
        /// The entry's type.
        pub fn file_type(&self) -> FileType {
            FileType(self.0.kind)
        }
        /// Last modification, as the browser keeps it.
        pub fn modified(&self) -> io::Result<crate::clock::SystemTime> {
            Ok(crate::clock::UNIX_EPOCH + Duration::from_millis(self.0.modified_ms))
        }
        /// Owner-only permissions.
        pub fn permissions(&self) -> Permissions {
            Permissions(if self.is_dir() {
                DIRECTORY_MODE
            } else {
                FILE_MODE
            })
        }
    }

    impl super::unix::MetadataExt for Metadata {
        fn dev(&self) -> u64 {
            DEVICE
        }
        fn ino(&self) -> u64 {
            self.0.id
        }
        fn mode(&self) -> u32 {
            self.permissions().0
        }
        fn nlink(&self) -> u64 {
            1
        }
        fn uid(&self) -> u32 {
            UID
        }
        fn gid(&self) -> u32 {
            UID
        }
        fn size(&self) -> u64 {
            self.0.size
        }
        fn blocks(&self) -> u64 {
            self.0.size.div_ceil(ALLOCATION) * (ALLOCATION / 512)
        }
        fn mtime(&self) -> i64 {
            i64::try_from(self.0.modified_ms / 1000).unwrap_or(i64::MAX)
        }
        fn mtime_nsec(&self) -> i64 {
            i64::try_from(self.0.modified_ms % 1000 * 1_000_000).unwrap_or(0)
        }
        // OPFS keeps no separate change time; a change moves the modified time.
        fn ctime(&self) -> i64 {
            self.mtime()
        }
        fn ctime_nsec(&self) -> i64 {
            self.mtime_nsec()
        }
    }

    /// An entry's type, as `std::fs::FileType`.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct FileType(bfs::Kind);
    #[allow(dead_code)]
    impl FileType {
        /// A regular file.
        pub fn is_file(&self) -> bool {
            self.0 == bfs::Kind::File
        }
        /// A directory.
        pub fn is_dir(&self) -> bool {
            self.0 == bfs::Kind::Directory
        }
        /// Never a link.
        pub fn is_symlink(&self) -> bool {
            false
        }
    }

    /// Permission bits, as `std::fs::Permissions`.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct Permissions(u32);
    impl super::unix::PermissionsExt for Permissions {
        fn from_mode(mode: u32) -> Self {
            Self(mode)
        }
        fn mode(&self) -> u32 {
            self.0
        }
        fn set_mode(&mut self, mode: u32) {
            self.0 = mode;
        }
    }

    /// The entry at `path`.
    pub fn metadata(path: impl AsRef<Path>) -> io::Result<Metadata> {
        let path = absolute(path.as_ref())?;
        Ok(Metadata(bfs::stat(&path).map_err(io_error)?))
    }
    /// Whether something is at `path`: `Ok(false)` only when nothing is.
    pub fn exists(path: impl AsRef<Path>) -> io::Result<bool> {
        let path = absolute(path.as_ref())?;
        match bfs::stat(&path) {
            Ok(_) => Ok(true),
            Err(bfs::Error::NotFound) => Ok(false),
            Err(error) => Err(io_error(error)),
        }
    }
    /// As [`metadata`]: OPFS has no links to not follow.
    pub fn symlink_metadata(path: impl AsRef<Path>) -> io::Result<Metadata> {
        metadata(path)
    }
    /// The whole file.
    pub fn read(path: impl AsRef<Path>) -> io::Result<Vec<u8>> {
        let mut file = File::open(path)?;
        let mut out = Vec::new();
        file.read_to_end(&mut out)?;
        Ok(out)
    }
    /// Remove a file.
    pub fn remove_file(path: impl AsRef<Path>) -> io::Result<()> {
        let path = absolute(path.as_ref())?;
        match bfs::stat(&path).map_err(io_error)?.kind {
            bfs::Kind::File => bfs::remove(&path).map_err(io_error),
            bfs::Kind::Directory => Err(Errno::ISDIR.into()),
        }
    }
    /// Remove an empty directory.
    pub fn remove_dir(path: impl AsRef<Path>) -> io::Result<()> {
        let path = absolute(path.as_ref())?;
        match bfs::stat(&path).map_err(io_error)?.kind {
            bfs::Kind::Directory => bfs::remove(&path).map_err(io_error),
            bfs::Kind::File => Err(Errno::NOTDIR.into()),
        }
    }
    #[cfg(test)]
    /// Create a directory and any missing parents. Test fixtures use it.
    #[allow(dead_code)]
    pub fn create_dir_all(path: impl AsRef<Path>) -> io::Result<()> {
        DirBuilder::new().recursive(true).create(path)
    }
    /// Remove a directory and everything in it. Test fixtures use it.
    #[allow(dead_code)]
    pub fn remove_dir_all(path: impl AsRef<Path>) -> io::Result<()> {
        let path = absolute(path.as_ref())?;
        for (name, kind) in bfs::list(&path).map_err(io_error)? {
            let child = format!("{path}/{name}");
            match kind {
                bfs::Kind::File => bfs::remove(&child).map_err(io_error)?,
                bfs::Kind::Directory => remove_dir_all(&child)?,
            }
        }
        bfs::remove(&path).map_err(io_error)
    }
    /// Move a file, replacing what is at `to`.
    pub fn rename(from: impl AsRef<Path>, to: impl AsRef<Path>) -> io::Result<()> {
        let from = absolute(from.as_ref())?;
        let to = absolute(to.as_ref())?;
        bfs::rename(&from, &to, false).map_err(io_error)
    }
    /// Permissions are fixed in a browser; succeeds if the entry exists.
    pub fn set_permissions(path: impl AsRef<Path>, _permissions: Permissions) -> io::Result<()> {
        metadata(path).map(|_| ())
    }
    /// The normalised absolute path of an existing entry.
    pub fn canonicalize(path: impl AsRef<Path>) -> io::Result<PathBuf> {
        let path = absolute(path.as_ref())?;
        bfs::stat(&path).map_err(io_error)?;
        Ok(PathBuf::from(path))
    }

    /// A directory's entries, as `std::fs::ReadDir`.
    pub struct ReadDir {
        directory: PathBuf,
        entries: std::vec::IntoIter<(String, bfs::Kind)>,
    }
    impl Iterator for ReadDir {
        type Item = io::Result<DirEntry>;
        fn next(&mut self) -> Option<Self::Item> {
            let (name, kind) = self.entries.next()?;
            Some(Ok(DirEntry {
                path: self.directory.join(&name),
                name,
                kind,
            }))
        }
    }
    /// One entry, as `std::fs::DirEntry`.
    #[allow(dead_code)]
    pub struct DirEntry {
        path: PathBuf,
        name: String,
        kind: bfs::Kind,
    }
    #[allow(dead_code)]
    impl DirEntry {
        /// The full path.
        pub fn path(&self) -> PathBuf {
            self.path.clone()
        }
        /// The name within its directory.
        pub fn file_name(&self) -> OsString {
            OsString::from(&self.name)
        }
        /// File or directory.
        pub fn file_type(&self) -> io::Result<FileType> {
            Ok(FileType(self.kind))
        }
        /// The entry's metadata.
        pub fn metadata(&self) -> io::Result<Metadata> {
            metadata(&self.path)
        }
    }
    /// The entries of a directory, sorted by name.
    pub fn read_dir(path: impl AsRef<Path>) -> io::Result<ReadDir> {
        let directory = absolute(path.as_ref())?;
        let entries = bfs::list(&directory).map_err(io_error)?;
        Ok(ReadDir {
            directory: PathBuf::from(directory),
            entries: entries.into_iter(),
        })
    }

    /// Directory creation, as `std::fs::DirBuilder`.
    #[derive(Debug, Default)]
    pub struct DirBuilder {
        recursive: bool,
    }
    #[allow(dead_code)]
    impl DirBuilder {
        /// Non-recursive by default.
        pub fn new() -> Self {
            Self::default()
        }
        /// Create missing parents too.
        pub fn recursive(&mut self, recursive: bool) -> &mut Self {
            self.recursive = recursive;
            self
        }
        /// Create the directory.
        pub fn create(&self, path: impl AsRef<Path>) -> io::Result<()> {
            let path = absolute(path.as_ref())?;
            if !self.recursive {
                return bfs::mkdir(&path).map_err(io_error);
            }
            let mut prefix = String::new();
            for part in path.split('/').filter(|part| !part.is_empty()) {
                prefix.push('/');
                prefix.push_str(part);
                match bfs::mkdir(&prefix) {
                    Ok(()) | Err(bfs::Error::Exists) => {}
                    Err(error) => return Err(io_error(error)),
                }
            }
            Ok(())
        }
    }
    impl super::unix::DirBuilderExt for DirBuilder {
        fn mode(&mut self, _mode: u32) -> &mut Self {
            self
        }
    }
}

/// `std::os::unix::fs`, as far as the store uses it.
pub mod unix {
    /// As `std::os::unix::fs::MetadataExt`.
    #[allow(dead_code)]
    pub trait MetadataExt {
        /// Device.
        fn dev(&self) -> u64;
        /// Identity.
        fn ino(&self) -> u64;
        /// Type and permission bits.
        fn mode(&self) -> u32;
        /// Link count.
        fn nlink(&self) -> u64;
        /// Owner.
        fn uid(&self) -> u32;
        /// Group.
        fn gid(&self) -> u32;
        /// Size.
        fn size(&self) -> u64;
        /// Allocated 512-byte blocks.
        fn blocks(&self) -> u64;
        /// Modified, seconds.
        fn mtime(&self) -> i64;
        /// Modified, nanoseconds within the second.
        fn mtime_nsec(&self) -> i64;
        /// Changed, seconds.
        fn ctime(&self) -> i64;
        /// Changed, nanoseconds within the second.
        fn ctime_nsec(&self) -> i64;
    }
    /// As `std::os::unix::fs::OpenOptionsExt`.
    pub trait OpenOptionsExt {
        /// Creation mode; fixed in a browser.
        fn mode(&mut self, mode: u32) -> &mut Self;
        /// `O_` flags; only `O_DIRECTORY` changes anything in a browser.
        fn custom_flags(&mut self, flags: i32) -> &mut Self;
    }
    /// As `std::os::unix::fs::PermissionsExt`.
    #[allow(dead_code)]
    pub trait PermissionsExt {
        /// From mode bits.
        fn from_mode(mode: u32) -> Self;
        /// The mode bits.
        fn mode(&self) -> u32;
        /// Set the mode bits.
        fn set_mode(&mut self, mode: u32);
    }
    /// As `std::os::unix::fs::DirBuilderExt`.
    pub trait DirBuilderExt {
        /// Creation mode; fixed in a browser.
        fn mode(&mut self, mode: u32) -> &mut Self;
    }
}

/// `rustix::fs`, as far as the store uses it.
pub mod rfs {
    use super::*;

    // Written out rather than generated: the entropy check reviews every
    // `impl` header, and cannot resolve one a macro writes.
    /// As `rustix::fs::OFlags`.
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    pub struct OFlags(u32);
    #[allow(dead_code)]
    impl OFlags {
        /// `RDONLY`.
        pub const RDONLY: Self = Self(0);
        /// `WRONLY`.
        pub const WRONLY: Self = Self(1);
        /// `RDWR`.
        pub const RDWR: Self = Self(2);
        /// `CREATE`.
        pub const CREATE: Self = Self(0x40);
        /// `EXCL`.
        pub const EXCL: Self = Self(0x80);
        /// `TRUNC`.
        pub const TRUNC: Self = Self(0x200);
        /// `NONBLOCK`.
        pub const NONBLOCK: Self = Self(0x800);
        /// `DIRECTORY`.
        pub const DIRECTORY: Self = Self(0x10000);
        /// `NOFOLLOW`.
        pub const NOFOLLOW: Self = Self(0x20000);
        /// `CLOEXEC`.
        pub const CLOEXEC: Self = Self(0x80000);
        /// No flags.
        pub const fn empty() -> Self {
            Self(0)
        }
        /// The raw bits.
        pub const fn bits(self) -> u32 {
            self.0
        }
        /// Whether every flag in `other` is set.
        pub const fn contains(self, other: Self) -> bool {
            self.0 & other.0 == other.0
        }
    }
    impl std::ops::BitOr for OFlags {
        type Output = Self;
        fn bitor(self, other: Self) -> Self {
            Self(self.0 | other.0)
        }
    }

    /// As `rustix::fs::AtFlags`.
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    pub struct AtFlags(u32);
    #[allow(dead_code)]
    impl AtFlags {
        /// `SYMLINK_NOFOLLOW`.
        pub const SYMLINK_NOFOLLOW: Self = Self(0x100);
        /// `REMOVEDIR`.
        pub const REMOVEDIR: Self = Self(0x200);
        /// No flags.
        pub const fn empty() -> Self {
            Self(0)
        }
        /// The raw bits.
        pub const fn bits(self) -> u32 {
            self.0
        }
        /// Whether every flag in `other` is set.
        pub const fn contains(self, other: Self) -> bool {
            self.0 & other.0 == other.0
        }
    }
    impl std::ops::BitOr for AtFlags {
        type Output = Self;
        fn bitor(self, other: Self) -> Self {
            Self(self.0 | other.0)
        }
    }

    /// As `rustix::fs::RenameFlags`.
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    pub struct RenameFlags(u32);
    #[allow(dead_code)]
    impl RenameFlags {
        /// `NOREPLACE`.
        pub const NOREPLACE: Self = Self(1);
        /// No flags.
        pub const fn empty() -> Self {
            Self(0)
        }
        /// The raw bits.
        pub const fn bits(self) -> u32 {
            self.0
        }
        /// Whether every flag in `other` is set.
        pub const fn contains(self, other: Self) -> bool {
            self.0 & other.0 == other.0
        }
    }
    impl std::ops::BitOr for RenameFlags {
        type Output = Self;
        fn bitor(self, other: Self) -> Self {
            Self(self.0 | other.0)
        }
    }

    /// As `rustix::fs::CWD`: with it the `*at` calls take absolute paths.
    pub const CWD: Cwd = Cwd;
    /// The type of [`CWD`].
    #[derive(Clone, Copy, Debug)]
    pub struct Cwd;
    impl AsFd for Cwd {
        fn node(&self) -> &Node {
            static CWD_NODE: Node = Node::Cwd;
            &CWD_NODE
        }
    }

    /// As `rustix::fs::Mode`.
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    pub struct Mode(u32);
    impl Mode {
        /// No bits.
        pub const fn empty() -> Self {
            Self(0)
        }
        /// From raw bits; creation modes are fixed in a browser.
        pub const fn from_raw_mode(mode: u32) -> Self {
            Self(mode)
        }
    }

    /// As `rustix::fs::FlockOperation`.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    #[allow(dead_code)]
    pub enum FlockOperation {
        /// Take it exclusively, or fail now.
        NonBlockingLockExclusive,
        /// Release it.
        Unlock,
    }

    /// As `rustix::fs::FileType`.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum FileType {
        /// A regular file.
        RegularFile,
        /// A directory.
        Directory,
        /// Anything else.
        Unknown,
    }
    impl FileType {
        /// From `st_mode` bits.
        pub const fn from_raw_mode(mode: u32) -> Self {
            match mode & 0o170_000 {
                0o100_000 => Self::RegularFile,
                0o040_000 => Self::Directory,
                _ => Self::Unknown,
            }
        }
    }

    /// As `rustix::fs::Stat`, the fields the store reads.
    #[derive(Clone, Copy, Debug)]
    #[allow(dead_code)]
    pub struct Stat {
        /// Device.
        pub st_dev: u64,
        /// Identity.
        pub st_ino: u64,
        /// Type and permission bits.
        pub st_mode: u32,
        /// Link count.
        pub st_nlink: u64,
        /// Owner.
        pub st_uid: u32,
        /// Size.
        pub st_size: u64,
        /// Allocated 512-byte blocks.
        pub st_blocks: u64,
    }
    fn stat_of(stat: bfs::Stat) -> Stat {
        let metadata = super::fs::Metadata(stat);
        use super::unix::MetadataExt as _;
        Stat {
            st_dev: metadata.dev(),
            st_ino: metadata.ino(),
            st_mode: metadata.mode(),
            st_nlink: metadata.nlink(),
            st_uid: metadata.uid(),
            st_size: metadata.size(),
            st_blocks: metadata.blocks(),
        }
    }

    /// As `rustix::fs::StatVfs`, the fields the store reads.
    #[derive(Clone, Copy, Debug)]
    #[allow(dead_code)]
    pub struct StatVfs {
        /// Blocks available.
        pub f_bavail: u64,
        /// Total blocks; the browser reports only what is available.
        pub f_blocks: u64,
        /// Block size.
        pub f_frsize: u64,
    }

    fn request(flags: OFlags) -> OpenRequest {
        OpenRequest {
            create: flags.contains(OFlags::CREATE),
            create_new: flags.contains(OFlags::CREATE) && flags.contains(OFlags::EXCL),
            truncate: flags.contains(OFlags::TRUNC),
            directory: flags.contains(OFlags::DIRECTORY),
            write: flags.contains(OFlags::WRONLY) || flags.contains(OFlags::RDWR),
        }
    }

    /// Open `path`.
    pub fn open<P: Arg>(path: P, flags: OFlags, _mode: Mode) -> Result<OwnedFd, Errno> {
        let path = absolute(Path::new(&path.text()?))?;
        Ok(OwnedFd(open_node(path, &request(flags))?))
    }
    /// Open `name` within the directory `directory`.
    pub fn openat<D: AsFd, P: Arg>(
        directory: D,
        name: P,
        flags: OFlags,
        _mode: Mode,
    ) -> Result<OwnedFd, Errno> {
        let path = directory.node().at(&name.text()?)?;
        Ok(OwnedFd(open_node(path, &request(flags))?))
    }
    /// The entry `name` within `directory`.
    pub fn statat<D: AsFd, P: Arg>(directory: D, name: P, _flags: AtFlags) -> Result<Stat, Errno> {
        let path = directory.node().at(&name.text()?)?;
        Ok(stat_of(bfs::stat(&path)?))
    }
    /// The open entry.
    pub fn fstat<D: AsFd>(fd: D) -> Result<Stat, Errno> {
        Ok(stat_of(fd.node().stat()?))
    }
    /// Remove the file `name` from `directory`, or an empty directory with
    /// [`AtFlags::REMOVEDIR`].
    pub fn unlinkat<D: AsFd, P: Arg>(directory: D, name: P, flags: AtFlags) -> Result<(), Errno> {
        let path = directory.node().at(&name.text()?)?;
        let kind = bfs::stat(&path)?.kind;
        match (kind, flags.contains(AtFlags::REMOVEDIR)) {
            (bfs::Kind::File, false) | (bfs::Kind::Directory, true) => Ok(bfs::remove(&path)?),
            (bfs::Kind::Directory, false) => Err(Errno::ISDIR),
            (bfs::Kind::File, true) => Err(Errno::NOTDIR),
        }
    }
    /// Create the directory `name` within `directory`.
    pub fn mkdirat<D: AsFd, P: Arg>(directory: D, name: P, _mode: Mode) -> Result<(), Errno> {
        let path = directory.node().at(&name.text()?)?;
        Ok(bfs::mkdir(&path)?)
    }
    /// Move `old` in `old_directory` to `new` in `new_directory`.
    pub fn renameat_with<D: AsFd, P: Arg, E: AsFd, Q: Arg>(
        old_directory: D,
        old: P,
        new_directory: E,
        new: Q,
        flags: RenameFlags,
    ) -> Result<(), Errno> {
        let from = old_directory.node().at(&old.text()?)?;
        let to = new_directory.node().at(&new.text()?)?;
        Ok(bfs::rename(
            &from,
            &to,
            flags.contains(RenameFlags::NOREPLACE),
        )?)
    }
    /// Take or release the exclusive lock on an open file. It is held until
    /// released or the file is dropped; another holder, in this page or another,
    /// gets [`Errno::AGAIN`].
    pub fn flock<D: AsFd>(fd: D, operation: FlockOperation) -> Result<(), Errno> {
        let Node::File { path, lock, .. } = fd.node() else {
            return Err(Errno::ISDIR);
        };
        match operation {
            FlockOperation::NonBlockingLockExclusive => {
                let mut held = lock.lock().map_err(|_| Errno::IO)?;
                if held.is_some() {
                    return Ok(());
                }
                let taken = bfs::lock(path).map_err(|error| match error {
                    bfs::Error::Busy => Errno::AGAIN,
                    other => other.into(),
                })?;
                *held = Some(taken);
                Ok(())
            }
            FlockOperation::Unlock => {
                if let Some(taken) = lock.lock().map_err(|_| Errno::IO)?.take() {
                    bfs::unlock(taken);
                }
                Ok(())
            }
        }
    }
    /// Space the browser will still let this site use.
    pub fn statvfs<P: Arg>(_path: P) -> Result<StatVfs, Errno> {
        let available = bfs::available()?;
        let block = ALLOCATION;
        Ok(StatVfs {
            f_bavail: available / block,
            f_blocks: available / block,
            f_frsize: block,
        })
    }

    /// A directory's entries, as `rustix::fs::Dir`.
    pub struct Dir {
        entries: std::vec::IntoIter<(String, bfs::Kind)>,
    }
    impl Dir {
        /// Read the entries of an open directory.
        pub fn read_from<D: AsFd>(directory: D) -> Result<Self, Errno> {
            let entries = bfs::list(directory.node().directory()?)?;
            Ok(Self {
                entries: entries.into_iter(),
            })
        }
    }
    impl Iterator for Dir {
        type Item = Result<DirEntry, Errno>;
        fn next(&mut self) -> Option<Self::Item> {
            let (name, kind) = self.entries.next()?;
            Some(
                CString::new(name)
                    .map(|name| DirEntry { name, kind })
                    .map_err(|_| Errno::INVAL),
            )
        }
    }
    /// One entry, as `rustix::fs::DirEntry`.
    #[allow(dead_code)]
    pub struct DirEntry {
        name: CString,
        kind: bfs::Kind,
    }
    #[allow(dead_code)]
    impl DirEntry {
        /// The entry's name.
        pub fn file_name(&self) -> &CStr {
            &self.name
        }
        /// File or directory.
        pub fn file_type(&self) -> FileType {
            match self.kind {
                bfs::Kind::File => FileType::RegularFile,
                bfs::Kind::Directory => FileType::Directory,
            }
        }
    }
}
