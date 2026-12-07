/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
//! The browser app's nonce marker: one small file per nonce stream, in a folder of the
//! site's own storage.
//!
//! A MuSig2 or FROST member signs with secret numbers that must never be used twice. The
//! engine keeps how far it has got in the table's saved state, and asks the host to keep the
//! same number somewhere a restore of that state does not reach: the marker. If the two
//! disagree the engine refuses to sign.
//!
//! This is a stand-in, as the desktop's is (`DevFileNonceMarker`). A browser gives a page one
//! storage, and whatever puts a whole browser profile back to an older copy puts this folder
//! back with it. So this marker does not notice that; for that case a browser member rests on
//! the relays' checkpoints alone (gate item B6, undecided). What it does give: the marker
//! outlives the page, so a table is still usable after a reload; and it is not inside a table's
//! own folder, so a table restored or copied on its own does not carry it.
//!
//! The rules are the marker contract's (`BrowserNonceMarker`), and the same as the
//! desktop's. The few file operations they need are behind [`Files`], so the rules are tested
//! without a browser (`tests/stored_marker.rs`).

use bitcoin::hashes::{hmac, sha256, Hash as _, HashEngine as _};

/// Why the marker did not answer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    /// The store could not be read or written, or holds something that is not a marker. A
    /// write that failed may still have happened.
    Unavailable,
    /// The call would lower a marker, or change what is bound.
    Refused,
}

/// A failed file operation. What failed is not kept: the answer is [`Refusal::Unavailable`].
#[derive(Clone, Copy, Debug)]
pub struct Failed;

/// The file operations the marker needs, on names inside its folder.
pub trait Files {
    /// The whole of a file of at most `limit` bytes, or `None` if nothing is there. A longer
    /// file, or something that is not a file, is a failure.
    fn read(&self, name: &str, limit: usize) -> Result<Option<Vec<u8>>, Failed>;
    /// Put `bytes` at `name`, on the device before returning. Afterwards the file holds what
    /// it held or `bytes`, never part of each. With `only_new`, a file already there is left
    /// as it is and the answer is `false`.
    fn put(&self, name: &str, bytes: &[u8], only_new: bool) -> Result<bool, Failed>;
    /// Remove a file. A missing one is not a failure.
    fn remove(&self, name: &str) -> Result<(), Failed>;
    /// Take the folder's lock, against any other holder in this page or another.
    fn lock(&self) -> Result<u32, Failed>;
    /// Give the lock back.
    fn unlock(&self, lock: u32);
    /// Fill with numbers from the browser's random source.
    fn random(&self, bytes: &mut [u8; 32]) -> Result<(), Failed>;
}

/// The marker's rules over a folder of files.
pub struct Stored<F: Files> {
    files: F,
}

const ROOT: &str = ".nonce-host-binding-key";
const BINDING: &[u8] = b"Roundtable/NonceHostBinding/v1";

struct Locked<'a, F: Files>(&'a F, u32);
impl<F: Files> Drop for Locked<'_, F> {
    fn drop(&mut self) {
        self.0.unlock(self.1);
    }
}

fn lower_hex(text: &str, length: usize) -> bool {
    text.len() == length && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// A 32-byte value in lowercase hex that is not all zeros.
fn manifest(text: &str) -> bool {
    lower_hex(text, 64) && text.bytes().any(|b| b != b'0')
}

fn name(history: &str, stream: &str) -> Result<String, Refusal> {
    if lower_hex(history, 64) && lower_hex(stream, 32) {
        Ok(format!("{history}-{stream}"))
    } else {
        Err(Refusal::Unavailable)
    }
}

impl<F: Files> Stored<F> {
    pub fn new(files: F) -> Self {
        Self { files }
    }

    fn locked(&self) -> Result<Locked<'_, F>, Refusal> {
        let lock = self.files.lock().map_err(|Failed| Refusal::Unavailable)?;
        Ok(Locked(&self.files, lock))
    }

    fn file(&self, name: &str, limit: usize) -> Result<Option<Vec<u8>>, Refusal> {
        self.files
            .read(name, limit)
            .map_err(|Failed| Refusal::Unavailable)
    }

    /// The number a stream's file holds: decimal digits and nothing else.
    fn current(&self, name: &str) -> Result<Option<u64>, Refusal> {
        let Some(bytes) = self.file(name, 20)? else {
            return Ok(None);
        };
        if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
            return Err(Refusal::Unavailable);
        }
        std::str::from_utf8(&bytes)
            .ok()
            .and_then(|digits| digits.parse().ok())
            .map(Some)
            .ok_or(Refusal::Unavailable)
    }

    fn write(&self, name: &str, value: u64) -> Result<(), Refusal> {
        self.files
            .put(name, value.to_string().as_bytes(), false)
            .map(|_| ())
            .map_err(|Failed| Refusal::Unavailable)
    }

    /// The receipt for a write: what the store holds now, read back.
    fn stored(&self, name: &str) -> Result<String, Refusal> {
        self.current(name)?
            .map(|value| value.to_string())
            .ok_or(Refusal::Unavailable)
    }

    fn bound(&self, name: &str) -> Result<Option<String>, Refusal> {
        let Some(bytes) = self.file(name, 64)? else {
            return Ok(None);
        };
        match String::from_utf8(bytes) {
            Ok(held) if manifest(&held) => Ok(Some(held)),
            _ => Err(Refusal::Unavailable),
        }
    }

    /// Keep exactly one manifest for a stream. The same one again is accepted; another is
    /// refused. It stays when the stream's counter is removed.
    pub fn bind_proposal(
        &self,
        history: &str,
        stream: &str,
        wanted: &str,
    ) -> Result<String, Refusal> {
        if !manifest(wanted) {
            return Err(Refusal::Unavailable);
        }
        let target = format!("{}.proposal", name(history, stream)?);
        let _lock = self.locked()?;
        if self.bound(&target)?.is_none() {
            self.files
                .put(&target, wanted.as_bytes(), true)
                .map_err(|Failed| Refusal::Unavailable)?;
        }
        match self.bound(&target)? {
            Some(held) if held == wanted => Ok(held),
            Some(_) => Err(Refusal::Refused),
            None => Err(Refusal::Unavailable),
        }
    }

    /// This browser's binding for a history: a keyed digest under a root made here once, from
    /// the browser's random source, and kept only in this folder.
    pub fn installation_binding(&self, history: &str) -> Result<String, Refusal> {
        if !lower_hex(history, 64) {
            return Err(Refusal::Unavailable);
        }
        let _lock = self.locked()?;
        if self.file(ROOT, 32)?.is_none() {
            let mut fresh = [0u8; 32];
            self.files
                .random(&mut fresh)
                .map_err(|Failed| Refusal::Unavailable)?;
            let put = self.files.put(ROOT, &fresh, true);
            fresh.fill(0);
            put.map_err(|Failed| Refusal::Unavailable)?;
        }
        let mut root = self.file(ROOT, 32)?.ok_or(Refusal::Unavailable)?;
        if root.len() != 32 || root.iter().all(|byte| *byte == 0) {
            return Err(Refusal::Unavailable);
        }
        let mut engine = hmac::HmacEngine::<sha256::Hash>::new(&root);
        root.fill(0);
        engine.input(BINDING);
        for pair in history.as_bytes().chunks(2) {
            let digit = |b: u8| {
                if b.is_ascii_digit() {
                    b - b'0'
                } else {
                    b - b'a' + 10
                }
            };
            engine.input(&[digit(pair[0]) << 4 | digit(pair[1])]);
        }
        let digest = hmac::Hmac::from_engine(engine).to_byte_array();
        Ok(digest.iter().map(|byte| format!("{byte:02x}")).collect())
    }

    /// The stored value, if any.
    pub fn read(&self, history: &str, stream: &str) -> Result<Option<u64>, Refusal> {
        let name = name(history, stream)?;
        let _lock = self.locked()?;
        self.current(&name)
    }

    /// Store `value`. A marker is never lowered; the same value again is accepted.
    pub fn advance(&self, history: &str, stream: &str, value: u64) -> Result<String, Refusal> {
        let name = name(history, stream)?;
        let _lock = self.locked()?;
        let current = self.current(&name)?;
        if current.is_some_and(|held| held > value) {
            return Err(Refusal::Refused);
        }
        if current != Some(value) {
            self.write(&name, value)?;
        }
        self.stored(&name)
    }

    /// Move the marker from exactly `expected` up to `value`, or refuse.
    pub fn consume(
        &self,
        history: &str,
        stream: &str,
        expected: u64,
        value: u64,
    ) -> Result<String, Refusal> {
        let name = name(history, stream)?;
        let _lock = self.locked()?;
        if value <= expected || self.current(&name)? != Some(expected) {
            return Err(Refusal::Refused);
        }
        self.write(&name, value)?;
        self.stored(&name)
    }

    /// Forget a stream's counter. Its bound manifest stays.
    pub fn remove(&self, history: &str, stream: &str) -> Result<String, Refusal> {
        let name = name(history, stream)?;
        let _lock = self.locked()?;
        self.files
            .remove(&name)
            .map_err(|Failed| Refusal::Unavailable)?;
        match self.file(&name, 20)? {
            None => Ok(stream.to_owned()),
            Some(_) => Err(Refusal::Unavailable),
        }
    }
}
