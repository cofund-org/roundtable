//! Host-protected nonce counters and immutable proposer publication digests.
//!
//! The journal says how far a stream has used its nonces; so does the marker.
//! The host must establish that its supported restore/copy paths cannot roll
//! this marker back together with the journal. Being outside the app directory
//! alone does not establish that guarantee for a full-system snapshot. An
//! app-only rollback, missing marker or inconsistent marker is detected before
//! signing (`table::nonce_windows`).
use std::sync::{Arc, RwLock};

pub use roundtable_core::runtime::nonce_allocation::MarkerKey;

/// Persistent host stand-in used only by subprocess crash tests. Unlike an
/// in-memory mock, its marker survives termination of the signer process.
#[cfg(test)]
pub(crate) struct TestFileMarker {
    directory: std::path::PathBuf,
}

#[cfg(test)]
impl TestFileMarker {
    pub(crate) fn new(directory: std::path::PathBuf) -> Self {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self { directory }
    }
    fn locked<T>(&self, f: impl FnOnce() -> Result<T, MarkerError>) -> Result<T, MarkerError> {
        let _lease = crate::store::lease::Lease::take(&self.directory.join("marker.lock"))
            .map_err(|_| MarkerError::Unavailable)?;
        f()
    }
    fn path(&self, key: MarkerKey) -> std::path::PathBuf {
        let hex = crate::socket::event::lower_hex;
        self.directory
            .join(format!("{}-{}", hex(&key.history), hex(&key.stream)))
    }
    fn get(&self, key: MarkerKey) -> Result<Option<u64>, MarkerError> {
        match std::fs::read_to_string(self.path(key)) {
            Ok(s) => s.parse().map(Some).map_err(|_| MarkerError::Unavailable),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err(MarkerError::Unavailable),
        }
    }
    fn put(&self, key: MarkerKey, value: u64) -> Result<(), MarkerError> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let path = self.path(key);
        let temp = path.with_extension("part");
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&temp)
            .map_err(|_| MarkerError::Unavailable)?;
        write!(file, "{value}").map_err(|_| MarkerError::Unavailable)?;
        file.sync_all().map_err(|_| MarkerError::Unavailable)?;
        std::fs::rename(temp, path).map_err(|_| MarkerError::Unavailable)?;
        std::fs::File::open(&self.directory)
            .and_then(|f| f.sync_all())
            .map_err(|_| MarkerError::Unavailable)
    }
}

#[cfg(test)]
impl NonceMarker for TestFileMarker {
    fn bind_proposal(&self, key: MarkerKey, manifest: [u8; 32]) -> Result<(), MarkerError> {
        self.locked(|| {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            if manifest == [0; 32] {
                return Err(MarkerError::Refused);
            }
            let path = self.path(key).with_extension("proposal");
            match std::fs::read(&path) {
                Ok(old) if old.len() != 32 || old.iter().all(|b| *b == 0) => {
                    Err(MarkerError::Unavailable)
                }
                Ok(old) if old.as_slice() == manifest => Ok(()),
                Ok(_) => Err(MarkerError::Refused),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    let temporary = path.with_extension("proposal-part");
                    let mut f = std::fs::OpenOptions::new()
                        .write(true)
                        .create(true)
                        .truncate(true)
                        .mode(0o600)
                        .open(&temporary)
                        .map_err(|_| MarkerError::Unavailable)?;
                    f.write_all(&manifest)
                        .and_then(|()| f.sync_all())
                        .map_err(|_| MarkerError::Unavailable)?;
                    std::fs::rename(temporary, path).map_err(|_| MarkerError::Unavailable)?;
                    std::fs::File::open(&self.directory)
                        .and_then(|f| f.sync_all())
                        .map_err(|_| MarkerError::Unavailable)
                }
                Err(_) => Err(MarkerError::Unavailable),
            }
        })
    }
    fn installation_binding(&self, history: [u8; 32]) -> Result<[u8; 32], MarkerError> {
        self.locked(|| {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let path = self.directory.join("host-binding-key");
            let root = match std::fs::read(&path) {
                Ok(bytes) => bytes.try_into().map_err(|_| MarkerError::Unavailable)?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    let mut root = [0; 32];
                    crate::socket::seams::Entropy::fill(
                        &mut crate::table::member::OsEntropy,
                        &mut root,
                    )
                    .ok_or(MarkerError::Unavailable)?;
                    let temporary = self.directory.join("host-binding-key.part");
                    let mut file = std::fs::OpenOptions::new()
                        .write(true)
                        .create(true)
                        .truncate(true)
                        .mode(0o600)
                        .open(&temporary)
                        .map_err(|_| MarkerError::Unavailable)?;
                    file.write_all(&root)
                        .and_then(|()| file.sync_all())
                        .map_err(|_| MarkerError::Unavailable)?;
                    std::fs::rename(temporary, path).map_err(|_| MarkerError::Unavailable)?;
                    std::fs::File::open(&self.directory)
                        .and_then(|f| f.sync_all())
                        .map_err(|_| MarkerError::Unavailable)?;
                    root
                }
                Err(_) => return Err(MarkerError::Unavailable),
            };
            Ok(binding(&root, history))
        })
    }
    fn read(&self, key: MarkerKey) -> Result<Option<u64>, MarkerError> {
        self.locked(|| self.get(key))
    }
    fn advance(&self, key: MarkerKey, value: u64) -> Result<(), MarkerError> {
        self.locked(|| {
            if self.get(key)?.is_some_and(|old| old > value) {
                return Err(MarkerError::Refused);
            }
            self.put(key, value)
        })
    }
    fn consume(&self, key: MarkerKey, expected: u64, value: u64) -> Result<(), MarkerError> {
        self.locked(|| {
            if value <= expected || self.get(key)? != Some(expected) {
                return Err(MarkerError::Refused);
            }
            self.put(key, value)
        })
    }
    fn remove(&self, key: MarkerKey) -> Result<(), MarkerError> {
        self.locked(|| match std::fs::remove_file(self.path(key)) {
            Ok(()) => std::fs::File::open(&self.directory)
                .and_then(|f| f.sync_all())
                .map_err(|_| MarkerError::Unavailable),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(MarkerError::Unavailable),
        })
    }
}

pub use roundtable_core::runtime::nonce_evidence::MarkerError;

/// Implemented once per platform: Android Keystore aliases, the Apple
/// Keychain, and a development stand-in on desktop.
pub trait NonceMarker: Send + Sync {
    /// Atomically bind this host/history scope to one nonzero 32-byte public
    /// manifest digest. The same digest is idempotent; another is Refused.
    /// Keep this binding outside wallet backups and never remove it with a
    /// nonce counter. Success means the exact digest is durably retained.
    fn bind_proposal(&self, key: MarkerKey, manifest: [u8; 32]) -> Result<(), MarkerError>;
    /// Stable, nonzero binding of this history to this host's marker store.
    /// Create/read it under the marker lock, independently of wallet-folder
    /// data and caller-supplied nonce entropy. Never copy its root with a table.
    /// Unavailable or corrupt host state must fail, not return a fallback ID.
    fn installation_binding(&self, history: [u8; 32]) -> Result<[u8; 32], MarkerError>;
    /// The stored value, if any.
    fn read(&self, key: MarkerKey) -> Result<Option<u64>, MarkerError>;
    /// Store `value` durably before returning. Refuses to lower a marker; the
    /// same value again succeeds.
    fn advance(&self, key: MarkerKey, value: u64) -> Result<(), MarkerError>;
    /// Atomically replace exactly `expected` with the larger `value`. This
    /// operation is not idempotent: another claimant, including one holding a
    /// copy of the history, must fail. Hosts serialize the comparison and write
    /// across every process that can access this marker namespace.
    fn consume(&self, key: MarkerKey, expected: u64, value: u64) -> Result<(), MarkerError>;
    /// Forget the marker. Forgetting a missing one succeeds.
    fn remove(&self, key: MarkerKey) -> Result<(), MarkerError>;
}

static PROCESS: RwLock<Option<Arc<dyn NonceMarker>>> = RwLock::new(None);

/// Install this process's marker. Hosts call it once, at startup, on every
/// platform; nonce streams refuse to open or spend without one.
pub fn install(marker: Arc<dyn NonceMarker>) {
    if let Ok(mut slot) = PROCESS.write() {
        *slot = Some(marker);
    }
}

pub(crate) fn installed() -> Option<Arc<dyn NonceMarker>> {
    #[cfg(test)]
    if let Some(marker) = TEST.with(|t| t.borrow().clone()) {
        return Some(marker);
    }
    PROCESS.read().ok()?.clone()
}

#[cfg(test)]
thread_local! {
    static TEST: std::cell::RefCell<Option<Arc<dyn NonceMarker>>> =
        const { std::cell::RefCell::new(None) };
}

/// A marker private to the calling test thread, so parallel tests never share
/// one.
#[cfg(test)]
pub(crate) fn install_for_this_thread(marker: Arc<dyn NonceMarker>) {
    TEST.with(|t| *t.borrow_mut() = Some(marker));
}

/// Give the calling test thread a fresh in-memory marker, unless it has one:
/// the fixtures every signing test builds on.
#[cfg(test)]
pub(crate) fn ensure_for_this_thread() {
    TEST.with(|t| {
        t.borrow_mut()
            .get_or_insert_with(|| Arc::new(MemoryMarker::default()) as Arc<dyn NonceMarker>);
    });
}

/// Take the calling test thread's marker away.
#[cfg(test)]
pub(crate) fn clear_for_this_thread() {
    TEST.with(|t| *t.borrow_mut() = None);
}

/// An in-memory marker that tests can inspect and change directly.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone)]
pub struct MemoryMarker {
    binding_key: [u8; 32],
    values: Arc<std::sync::Mutex<std::collections::BTreeMap<MarkerKey, u64>>>,
    proposals: Arc<std::sync::Mutex<std::collections::BTreeMap<MarkerKey, [u8; 32]>>>,
    unavailable: Arc<std::sync::atomic::AtomicBool>,
    fail_after_consume: Arc<std::sync::atomic::AtomicBool>,
}

#[cfg(any(test, feature = "test-support"))]
impl Default for MemoryMarker {
    fn default() -> Self {
        let mut binding_key = [0; 32];
        crate::socket::seams::Entropy::fill(&mut crate::table::member::OsEntropy, &mut binding_key)
            .expect("test host binding entropy");
        Self {
            binding_key,
            values: Default::default(),
            proposals: Default::default(),
            unavailable: Default::default(),
            fail_after_consume: Default::default(),
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
fn binding(root: &[u8; 32], history: [u8; 32]) -> [u8; 32] {
    use bitcoin::hashes::{hmac, sha256, Hash, HashEngine};
    let mut engine = hmac::HmacEngine::<sha256::Hash>::new(root);
    engine.input(b"Roundtable/NonceHostBinding/v1");
    engine.input(&history);
    hmac::Hmac::from_engine(engine).to_byte_array()
}

#[cfg(any(test, feature = "test-support"))]
impl MemoryMarker {
    /// The value held for `key`, if any.
    pub fn get(&self, key: MarkerKey) -> Option<u64> {
        self.values.lock().ok()?.get(&key).copied()
    }
    /// Put a value in place directly, as a restored key store might.
    pub fn set(&self, key: MarkerKey, value: Option<u64>) {
        if let Ok(mut values) = self.values.lock() {
            match value {
                Some(value) => values.insert(key, value),
                None => values.remove(&key),
            };
        }
    }
    /// Every key held.
    pub fn keys(&self) -> Vec<MarkerKey> {
        self.values
            .lock()
            .map(|v| v.keys().copied().collect())
            .unwrap_or_default()
    }
    /// Make every call fail as an unreachable key store does.
    pub fn set_unavailable(&self, unavailable: bool) {
        self.unavailable
            .store(unavailable, std::sync::atomic::Ordering::SeqCst);
    }
    /// Simulate an ambiguous storage error after the next claim takes effect.
    pub fn fail_after_next_consume(&self) {
        self.fail_after_consume
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
    fn check(&self) -> Result<(), MarkerError> {
        if self.unavailable.load(std::sync::atomic::Ordering::SeqCst) {
            Err(MarkerError::Unavailable)
        } else {
            Ok(())
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl NonceMarker for MemoryMarker {
    fn bind_proposal(&self, key: MarkerKey, manifest: [u8; 32]) -> Result<(), MarkerError> {
        self.check()?;
        if manifest == [0; 32] {
            return Err(MarkerError::Refused);
        }
        let mut proposals = self
            .proposals
            .lock()
            .map_err(|_| MarkerError::Unavailable)?;
        match proposals.get(&key) {
            Some(old) if *old != manifest => Err(MarkerError::Refused),
            Some(_) => Ok(()),
            None => {
                proposals.insert(key, manifest);
                Ok(())
            }
        }
    }
    fn installation_binding(&self, history: [u8; 32]) -> Result<[u8; 32], MarkerError> {
        self.check()?;
        Ok(binding(&self.binding_key, history))
    }
    fn read(&self, key: MarkerKey) -> Result<Option<u64>, MarkerError> {
        self.check()?;
        Ok(self.get(key))
    }
    fn advance(&self, key: MarkerKey, value: u64) -> Result<(), MarkerError> {
        self.check()?;
        let mut values = self.values.lock().map_err(|_| MarkerError::Unavailable)?;
        if values.get(&key).is_some_and(|old| *old > value) {
            return Err(MarkerError::Refused);
        }
        values.insert(key, value);
        Ok(())
    }
    fn remove(&self, key: MarkerKey) -> Result<(), MarkerError> {
        self.check()?;
        self.values
            .lock()
            .map_err(|_| MarkerError::Unavailable)?
            .remove(&key);
        Ok(())
    }
    fn consume(&self, key: MarkerKey, expected: u64, value: u64) -> Result<(), MarkerError> {
        self.check()?;
        let mut values = self.values.lock().map_err(|_| MarkerError::Unavailable)?;
        if value <= expected || values.get(&key) != Some(&expected) {
            return Err(MarkerError::Refused);
        }
        values.insert(key, value);
        if self
            .fail_after_consume
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Err(MarkerError::Unavailable);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_proposal_binding_wins_and_counter_removal_cannot_erase_it() {
        let marker = Arc::new(MemoryMarker::default());
        let gate = Arc::new(std::sync::Barrier::new(8));
        let key = MarkerKey {
            history: [31; 32],
            stream: [32; 16],
        };
        let threads = (1..=8u8)
            .map(|value| {
                let marker = marker.clone();
                let gate = gate.clone();
                std::thread::spawn(move || {
                    gate.wait();
                    (value, marker.bind_proposal(key, [value; 32]))
                })
            })
            .collect::<Vec<_>>();
        let results = threads
            .into_iter()
            .map(|t| t.join().unwrap())
            .collect::<Vec<_>>();
        let winners = results
            .iter()
            .filter(|(_, r)| r.is_ok())
            .collect::<Vec<_>>();
        assert_eq!(winners.len(), 1);
        let chosen = winners[0].0;
        marker.advance(key, 0).unwrap();
        marker.remove(key).unwrap();
        marker.bind_proposal(key, [chosen; 32]).unwrap();
        assert_eq!(
            marker.bind_proposal(key, [19; 32]),
            Err(MarkerError::Refused)
        );
        marker.set_unavailable(true);
        assert_eq!(
            marker.bind_proposal(key, [chosen; 32]),
            Err(MarkerError::Unavailable)
        );
        marker.set_unavailable(false);
        marker.bind_proposal(key, [chosen; 32]).unwrap();
    }

    #[test]
    fn file_proposal_binding_survives_reopen_and_counter_removal() {
        let root = std::env::temp_dir().join(format!("proposal-binding-{}", std::process::id()));
        let key = MarkerKey {
            history: [71; 32],
            stream: [72; 16],
        };
        let marker = TestFileMarker::new(root.clone());
        marker.bind_proposal(key, [73; 32]).unwrap();
        marker.advance(key, 0).unwrap();
        marker.remove(key).unwrap();
        let reopened = TestFileMarker::new(root);
        reopened.bind_proposal(key, [73; 32]).unwrap();
        assert_eq!(
            reopened.bind_proposal(key, [74; 32]),
            Err(MarkerError::Refused)
        );
    }

    #[test]
    fn host_binding_is_stable_scoped_and_separate_from_the_counter_values() {
        let a = MemoryMarker::default();
        let b = MemoryMarker::default();
        let first = a.installation_binding([1; 32]).unwrap();
        assert_eq!(a.installation_binding([1; 32]).unwrap(), first);
        assert_ne!(a.installation_binding([2; 32]).unwrap(), first);
        assert_ne!(b.installation_binding([1; 32]).unwrap(), first);
        let key = MarkerKey {
            history: [1; 32],
            stream: [2; 16],
        };
        a.advance(key, 0).unwrap();
        a.consume(key, 0, 1).unwrap();
        a.remove(key).unwrap();
        assert_eq!(a.installation_binding([1; 32]).unwrap(), first);
        a.set_unavailable(true);
        assert_eq!(
            a.installation_binding([1; 32]),
            Err(MarkerError::Unavailable)
        );
    }

    #[test]
    fn file_host_binding_survives_reopen_and_is_not_in_a_table_copy() {
        let root = std::env::temp_dir().join(format!("nonce-binding-{}", std::process::id()));
        let a = TestFileMarker::new(root.join("first"));
        let first = a.installation_binding([1; 32]).unwrap();
        assert_eq!(
            TestFileMarker::new(root.join("first"))
                .installation_binding([1; 32])
                .unwrap(),
            first
        );
        assert_ne!(
            TestFileMarker::new(root.join("other"))
                .installation_binding([1; 32])
                .unwrap(),
            first
        );
    }

    #[test]
    fn overlapping_claims_from_the_same_snapshot_cannot_both_succeed() {
        let marker = Arc::new(MemoryMarker::default());
        let key = MarkerKey {
            history: [1; 32],
            stream: [2; 16],
        };
        marker.advance(key, 0).unwrap();
        let ready = Arc::new(std::sync::Barrier::new(2));
        let threads = [2, 3].map(|end| {
            let marker = marker.clone();
            let ready = ready.clone();
            std::thread::spawn(move || {
                let expected = marker.read(key).unwrap().unwrap();
                ready.wait();
                marker.consume(key, expected, end)
            })
        });
        let outcomes = threads.map(|thread| thread.join().unwrap());
        assert_eq!(outcomes.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(
            outcomes
                .iter()
                .filter(|result| **result == Err(MarkerError::Refused))
                .count(),
            1
        );
        let next = marker.read(key).unwrap().unwrap();
        assert_eq!(marker.consume(key, 0, next), Err(MarkerError::Refused));
        marker.consume(key, next, next + 1).unwrap();
    }
}
