//! Synchronous file calls for code running in a browser worker.
//!
//! The browser's private file storage (OPFS) reads, writes and flushes an open
//! file synchronously, but opening, creating, listing, renaming and deleting
//! return promises, which synchronous WebAssembly cannot wait for on its own
//! thread. Each call here is therefore sent to a helper worker
//! (`js/helper.js`), which runs it with the asynchronous API while this worker
//! waits on a shared buffer (`js/bridge.js`). The page must be cross-origin
//! isolated for that buffer to exist.
//!
//! Paths are absolute, `/`-separated and name OPFS entries under its root.
//! Nothing here follows links: OPFS has none.
#![deny(missing_docs)]

mod wire;

pub use wire::{Error, Kind, OpenOptions, Stat};

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
mod bridge {
    use wasm_bindgen::prelude::*;

    #[wasm_bindgen(module = "/js/bridge.js")]
    extern "C" {
        /// One request, answered synchronously by the helper worker.
        #[wasm_bindgen(js_name = roundtableFsCall)]
        pub fn call(request: &[u8]) -> Vec<u8>;
        /// Connect this worker to the helper: the shared buffer and the port
        /// the helper serves (`roundtableFsServe` in `js/helper.js`).
        #[wasm_bindgen(js_name = roundtableFsInstall)]
        pub fn install(shared: &JsValue, port: &JsValue);
        /// Calls and milliseconds per operation since the last call, as JSON.
        #[wasm_bindgen(js_name = roundtableFsStats)]
        pub fn stats() -> String;
    }
}

/// Connect this worker to its helper worker. Call once, before any file call:
/// `shared` is a `SharedArrayBuffer` and `port` the `MessagePort` whose other
/// end the helper serves with `roundtableFsServe`.
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
pub fn install(shared: &wasm_bindgen::JsValue, port: &wasm_bindgen::JsValue) {
    bridge::install(shared, port);
}

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
mod bridge {
    /// Only a browser worker has the bridge.
    pub fn call(_request: &[u8]) -> Vec<u8> {
        vec![super::wire::STATUS_UNSUPPORTED]
    }
    /// Nothing is counted outside a browser.
    pub fn stats() -> String {
        "{}".to_owned()
    }
}

fn call(request: wire::Request<'_>) -> Result<wire::Response, Error> {
    wire::Response::decode(&bridge::call(&request.encode()))
}

/// The entry at `path`.
///
/// # Errors
///
/// [`Error::NotFound`] if nothing is there.
pub fn stat(path: &str) -> Result<Stat, Error> {
    call(wire::Request::Stat { path })?.stat()
}

/// Open the file at `path` and return a handle. Several handles may name one
/// file; the helper shares one underlying access handle among them.
///
/// # Errors
///
/// As the options require: [`Error::NotFound`], [`Error::Exists`] for
/// `create_new`, [`Error::IsDirectory`].
pub fn open(path: &str, options: OpenOptions) -> Result<u32, Error> {
    call(wire::Request::Open { path, options })?.handle()
}

/// Release a handle.
pub fn close(handle: u32) {
    let _ = call(wire::Request::Close { handle });
}

/// Read into `buffer` from `offset`; returns the bytes read, short at the end.
///
/// # Errors
///
/// [`Error::Io`] or an invalid handle.
pub fn read_at(handle: u32, buffer: &mut [u8], offset: u64) -> Result<usize, Error> {
    let length = u32::try_from(buffer.len()).map_err(|_| Error::Invalid)?;
    let bytes = call(wire::Request::Read {
        handle,
        offset,
        length,
    })?
    .bytes();
    let n = bytes.len().min(buffer.len());
    buffer[..n].copy_from_slice(&bytes[..n]);
    Ok(n)
}

/// Write `bytes` at `offset`; returns the bytes written.
///
/// # Errors
///
/// [`Error::NoSpace`] when the browser's quota refuses, [`Error::Io`].
pub fn write_at(handle: u32, bytes: &[u8], offset: u64) -> Result<usize, Error> {
    call(wire::Request::Write {
        handle,
        offset,
        bytes,
    })?
    .count()
}

/// The file's current size and modified time.
///
/// # Errors
///
/// [`Error::Io`] or an invalid handle.
pub fn fstat(handle: u32) -> Result<Stat, Error> {
    call(wire::Request::Fstat { handle })?.stat()
}

/// Cut or extend the file to `length`.
///
/// # Errors
///
/// [`Error::NoSpace`], [`Error::Io`].
pub fn truncate(handle: u32, length: u64) -> Result<(), Error> {
    call(wire::Request::Truncate { handle, length })?.unit()
}

/// Flush the file's written bytes to storage.
///
/// # Errors
///
/// [`Error::Io`].
pub fn flush(handle: u32) -> Result<(), Error> {
    call(wire::Request::Flush { handle })?.unit()
}

/// Create one directory; its parent must exist.
///
/// # Errors
///
/// [`Error::Exists`], [`Error::NotFound`] for a missing parent.
pub fn mkdir(path: &str) -> Result<(), Error> {
    call(wire::Request::Mkdir { path })?.unit()
}

/// Remove a file, or an empty directory.
///
/// As on Unix, a file still open here loses its name at once and keeps its
/// contents for its open handles until they close.
///
/// # Errors
///
/// [`Error::NotFound`], [`Error::NotEmpty`], [`Error::Busy`] while another tab
/// has the file open.
pub fn remove(path: &str) -> Result<(), Error> {
    call(wire::Request::Remove { path })?.unit()
}

/// Move a file to `to`, replacing an existing file there unless `no_replace`.
///
/// The replacement is one step: after a crash `to` names either the old file or
/// the new one. As on Unix, handles still open on a replaced file keep its old
/// contents.
///
/// # Errors
///
/// [`Error::Exists`] with `no_replace`, [`Error::NotFound`], [`Error::Busy`]
/// for a directory with open files below it.
pub fn rename(from: &str, to: &str, no_replace: bool) -> Result<(), Error> {
    call(wire::Request::Rename {
        from,
        to,
        no_replace,
    })?
    .unit()
}

/// The names in a directory, sorted.
///
/// # Errors
///
/// [`Error::NotFound`], [`Error::NotDirectory`].
pub fn list(path: &str) -> Result<Vec<(String, Kind)>, Error> {
    call(wire::Request::List { path })?.entries()
}

/// Take the exclusive lock on `path`, creating the file if missing.
///
/// Held until [`unlock`]. A second holder, in this page or another, gets
/// [`Error::Busy`].
///
/// # Errors
///
/// [`Error::Busy`], [`Error::Io`].
pub fn lock(path: &str) -> Result<u32, Error> {
    call(wire::Request::Lock { path })?.handle()
}

/// Release a lock taken with [`lock`].
pub fn unlock(lock: u32) {
    let _ = call(wire::Request::Unlock { lock });
}

/// Bytes the browser will still let this site store.
///
/// # Errors
///
/// [`Error::Io`] if the browser gives no estimate.
pub fn available() -> Result<u64, Error> {
    call(wire::Request::Available)?.count64()
}
