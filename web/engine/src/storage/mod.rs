//! A SQLite storage layer (VFS) whose files go through the browser file bridge
//! (`bitcoin-mdk-browser-fs`).
//!
//! With it registered as the default VFS, `rusqlite::Connection::open(path)` in
//! a browser worker reads and writes the database and its WAL as ordinary files
//! in the browser's private file storage, under their real paths, beside the
//! store's other files. SQLite's file locks and its WAL index ("shared
//! memory") live in this worker's memory: every connection to a database is
//! here, and the store's lease keeps every other worker and tab out.
//!
//! Registering a VFS hands SQLite raw pointers, so this crate keeps the little
//! `unsafe` code that needs out of the member crate.

mod vfs;

pub use vfs::install;

/// The VFS name.
pub const NAME: &str = "mdk-opfs";
