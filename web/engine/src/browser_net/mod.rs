//! Blocking WebSocket calls for code running in a browser worker.
//!
//! Synchronous code (here, the app binding's Electrum client) cannot wait for a
//! browser event on its own thread: the event would only arrive after it
//! returned. Each call is therefore sent to a helper worker (`js/helper.js`),
//! which owns the WebSockets and answers through a shared buffer while this
//! worker waits on it (`js/bridge.js`), as the file bridge does. The page must
//! be cross-origin isolated for that buffer to exist.
//!
//! While this worker waits, its own event loop does not run; whatever arrives
//! for it meanwhile is queued by the browser until the call returns.
//!
//! The browser does the TLS of `wss://` URLs, and sends and receives whole
//! text messages. A message larger than the shared buffer arrives in parts,
//! which [`Socket::recv`] joins.
#![deny(missing_docs)]
#![forbid(unsafe_code)]

use std::time::Duration;

/// Why a call failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Nothing arrived before the timeout, or the socket did not open in time.
    Timeout,
    /// The socket is closed: by the server, by a network failure, or by
    /// [`Socket::close`].
    Closed,
    /// The browser refused to open the socket: a malformed or forbidden URL,
    /// or a server that refused the connection.
    Refused,
    /// A message exceeded the caller's limit; the socket is closed.
    TooLarge,
    /// A malformed request, an unknown socket or a message that is not text.
    Invalid,
    /// Not running in a browser worker with the bridge installed.
    Unsupported,
}

const OP_OPEN: u8 = 1;
const OP_SEND: u8 = 2;
const OP_RECV: u8 = 3;
const OP_CLOSE: u8 = 4;

const STATUS_OK: u8 = 0;
const STATUS_TIMEOUT: u8 = 1;
const STATUS_CLOSED: u8 = 2;
const STATUS_REFUSED: u8 = 3;
const STATUS_TOO_LARGE: u8 = 4;
const STATUS_INVALID: u8 = 5;
const STATUS_UNSUPPORTED: u8 = 10;

/// In a received part, set when it ends its message.
const LAST_PART: u8 = 1;

fn status(byte: u8) -> Error {
    match byte {
        STATUS_TIMEOUT => Error::Timeout,
        STATUS_CLOSED => Error::Closed,
        STATUS_REFUSED => Error::Refused,
        STATUS_TOO_LARGE => Error::TooLarge,
        STATUS_UNSUPPORTED => Error::Unsupported,
        STATUS_INVALID => Error::Invalid,
        _ => Error::Invalid,
    }
}

fn millis(timeout: Duration) -> u32 {
    u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX)
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), Error> {
    let length = u32::try_from(bytes.len()).map_err(|_| Error::TooLarge)?;
    out.extend_from_slice(&length.to_le_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

/// Send one request and return the answer's payload after a success status.
fn call(request: &[u8]) -> Result<Vec<u8>, Error> {
    let mut answer = bridge::call(request);
    match answer.first() {
        Some(&STATUS_OK) => {
            answer.remove(0);
            Ok(answer)
        }
        Some(&byte) => Err(status(byte)),
        None => Err(Error::Invalid),
    }
}

/// An open WebSocket, owned by the helper worker. Dropping it closes it.
#[derive(Debug)]
pub struct Socket {
    id: u32,
}

/// Something that can close a [`Socket`] from elsewhere, as natively a cloned
/// TCP stream can shut it down: closing makes the socket's next call fail
/// with [`Error::Closed`].
#[derive(Clone, Copy, Debug)]
pub struct Closer {
    id: u32,
}

impl Closer {
    /// Close the socket. Closing a closed socket does nothing.
    pub fn close(&self) {
        close(self.id);
    }
}

fn close(id: u32) {
    let mut request = vec![OP_CLOSE];
    request.extend_from_slice(&id.to_le_bytes());
    let _ = call(&request);
}

/// Open a WebSocket to `url` (`ws://` or `wss://`) and wait until it is open.
///
/// # Errors
/// [`Error::Timeout`] if it does not open within `timeout`, [`Error::Refused`]
/// if the browser or the server refuses it.
pub fn open(url: &str, timeout: Duration) -> Result<Socket, Error> {
    let mut request = vec![OP_OPEN];
    request.extend_from_slice(&millis(timeout).to_le_bytes());
    put_bytes(&mut request, url.as_bytes())?;
    let answer = call(&request)?;
    let id = answer
        .get(..4)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u32::from_le_bytes)
        .ok_or(Error::Invalid)?;
    Ok(Socket { id })
}

impl Socket {
    /// A handle that can close this socket while something else holds it.
    #[must_use]
    pub fn closer(&self) -> Closer {
        Closer { id: self.id }
    }

    /// Send one text message.
    ///
    /// # Errors
    /// [`Error::Closed`] if the socket has closed.
    pub fn send(&self, text: &str) -> Result<(), Error> {
        let mut request = vec![OP_SEND];
        request.extend_from_slice(&self.id.to_le_bytes());
        put_bytes(&mut request, text.as_bytes())?;
        call(&request).map(|_| ())
    }

    /// Wait up to `timeout` for the next text message, at most `limit` bytes.
    /// The timeout applies to each part of a large message.
    ///
    /// # Errors
    /// [`Error::Timeout`] if nothing arrives in time, [`Error::Closed`] if the
    /// socket closes first, [`Error::TooLarge`] (closing the socket) if the
    /// message exceeds `limit`.
    pub fn recv(&self, timeout: Duration, limit: usize) -> Result<String, Error> {
        let mut message = Vec::new();
        loop {
            let mut request = vec![OP_RECV];
            request.extend_from_slice(&self.id.to_le_bytes());
            request.extend_from_slice(&millis(timeout).to_le_bytes());
            let answer = call(&request)?;
            let (&flags, part) = answer.split_first().ok_or(Error::Invalid)?;
            if message.len().saturating_add(part.len()) > limit {
                close(self.id);
                return Err(Error::TooLarge);
            }
            message.extend_from_slice(part);
            if flags & LAST_PART != 0 {
                return String::from_utf8(message).map_err(|_| Error::Invalid);
            }
        }
    }

    /// Close the socket.
    pub fn close(&self) {
        close(self.id);
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        close(self.id);
    }
}

mod bridge {
    use wasm_bindgen::prelude::*;

    #[wasm_bindgen(module = "/js/bridge.js")]
    extern "C" {
        /// One request, answered synchronously by the helper worker.
        #[wasm_bindgen(js_name = roundtableNetCall)]
        pub fn call(request: &[u8]) -> Vec<u8>;
        /// Connect this worker to the helper: the shared buffer and the port
        /// the helper serves (`roundtableNetServe` in `js/helper.js`).
        #[wasm_bindgen(js_name = roundtableNetInstall)]
        pub fn install(shared: &JsValue, port: &JsValue);
    }
}

/// Connect this worker to its helper worker. Call once, before any socket
/// call: `shared` is a `SharedArrayBuffer` of at least 64 KiB, and `port` the
/// `MessagePort` whose other end the helper serves with `roundtableNetServe`.

pub fn install(shared: &wasm_bindgen::JsValue, port: &wasm_bindgen::JsValue) {
    bridge::install(shared, port);
}
