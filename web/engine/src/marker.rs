//! Persistent browser nonce marker.
use crate::stored_marker::{Failed, Files, Refusal, Stored};
use crate::wallet::{BrowserNonceMarker, BrowserNonceMarkerError};
use roundtable::browser_files as fs;

/// The marker's folder in the site's storage, through the engine's file bridge.
pub(crate) struct BrowserFiles {
    directory: String,
}

impl BrowserFiles {
    fn path(&self, name: &str) -> String {
        format!("{}/{name}", self.directory)
    }
}

/// The lock's file, and the ending of a file still being written.
const LOCK: &str = ".nonce-marker.lock";
const PART: &str = ".part";

impl Files for BrowserFiles {
    fn read(&self, name: &str, limit: usize) -> Result<Option<Vec<u8>>, Failed> {
        let path = self.path(name);
        let stat = match fs::stat(&path) {
            Ok(stat) => stat,
            Err(fs::Error::NotFound) => return Ok(None),
            Err(_) => return Err(Failed),
        };
        let size = usize::try_from(stat.size).map_err(|_| Failed)?;
        if stat.kind != fs::Kind::File || size > limit {
            return Err(Failed);
        }
        let handle = fs::open(&path, fs::OpenOptions::default()).map_err(|_| Failed)?;
        let mut bytes = vec![0; size];
        let read = fs::read_at(handle, &mut bytes, 0);
        fs::close(handle);
        match read {
            Ok(count) if count == size => Ok(Some(bytes)),
            _ => Err(Failed),
        }
    }

    /// Written beside its place under a name of its own, flushed, then moved into place in
    /// one step: after a crash the place holds the old file or the new one.
    fn put(&self, name: &str, bytes: &[u8], only_new: bool) -> Result<bool, Failed> {
        let mut tag = [0u8; 8];
        roundtable::entropy::fill(&mut tag).map_err(|_| Failed)?;
        let temporary = self.path(&format!(".{name}.{}{PART}", hex(&tag)));
        let options = fs::OpenOptions {
            create_new: true,
            ..Default::default()
        };
        let handle = fs::open(&temporary, options).map_err(|_| Failed)?;
        let written = fs::write_at(handle, bytes, 0).and_then(|count| {
            if count == bytes.len() {
                fs::flush(handle)
            } else {
                Err(fs::Error::Io)
            }
        });
        fs::close(handle);
        let moved = written.and_then(|()| fs::rename(&temporary, &self.path(name), only_new));
        match moved {
            Ok(()) => Ok(true),
            Err(error) => {
                let _ = fs::remove(&temporary);
                if only_new && error == fs::Error::Exists {
                    Ok(false)
                } else {
                    Err(Failed)
                }
            }
        }
    }

    fn remove(&self, name: &str) -> Result<(), Failed> {
        match fs::remove(&self.path(name)) {
            Ok(()) | Err(fs::Error::NotFound) => Ok(()),
            Err(_) => Err(Failed),
        }
    }

    fn lock(&self) -> Result<u32, Failed> {
        fs::lock(&self.path(LOCK)).map_err(|_| Failed)
    }

    fn unlock(&self, lock: u32) {
        fs::unlock(lock);
    }

    fn random(&self, bytes: &mut [u8; 32]) -> Result<(), Failed> {
        roundtable::entropy::fill(bytes).map_err(|_| Failed)
    }
}

/// The browser app's marker, kept in `directory`.
pub(crate) struct StoredMarker(Stored<BrowserFiles>);

impl StoredMarker {
    /// The folder must exist. Files a page left half written when it was closed are removed:
    /// they were never moved into place, so they are no marker's.
    pub(crate) fn new(directory: String) -> Self {
        let files = BrowserFiles { directory };
        if let Ok(lock) = files.lock() {
            for (name, kind) in fs::list(&files.directory).unwrap_or_default() {
                if kind == fs::Kind::File && name.ends_with(PART) {
                    let _ = fs::remove(&files.path(&name));
                }
            }
            files.unlock(lock);
        }
        Self(Stored::new(files))
    }
}

fn refusal(refusal: Refusal) -> BrowserNonceMarkerError {
    match refusal {
        Refusal::Unavailable => BrowserNonceMarkerError::Unavailable,
        Refusal::Refused => BrowserNonceMarkerError::Refused,
    }
}

impl BrowserNonceMarker for StoredMarker {
    fn bind_proposal(
        &self,
        history: String,
        stream: String,
        manifest: String,
    ) -> Result<String, BrowserNonceMarkerError> {
        self.0
            .bind_proposal(&history, &stream, &manifest)
            .map_err(refusal)
    }
    fn installation_binding(&self, history: String) -> Result<String, BrowserNonceMarkerError> {
        self.0.installation_binding(&history).map_err(refusal)
    }
    fn read(
        &self,
        history: String,
        stream: String,
    ) -> Result<Option<u64>, BrowserNonceMarkerError> {
        self.0.read(&history, &stream).map_err(refusal)
    }
    fn advance(
        &self,
        history: String,
        stream: String,
        value: u64,
    ) -> Result<String, BrowserNonceMarkerError> {
        self.0.advance(&history, &stream, value).map_err(refusal)
    }
    fn consume(
        &self,
        history: String,
        stream: String,
        expected: u64,
        value: u64,
    ) -> Result<String, BrowserNonceMarkerError> {
        self.0
            .consume(&history, &stream, expected, value)
            .map_err(refusal)
    }
    fn remove(&self, history: String, stream: String) -> Result<String, BrowserNonceMarkerError> {
        self.0.remove(&history, &stream).map_err(refusal)
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
