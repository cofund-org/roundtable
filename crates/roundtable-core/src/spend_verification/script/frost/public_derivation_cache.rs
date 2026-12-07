//! Successful public calculations scoped by the owning immutable RangedFrost.
//! Every separately constructed policy starts with its own bounded cache. Only
//! clones of that same policy share it; no global keys, clock, coins or authority.
use super::{FrostError, Keychain, Tweak, XOnlyPublicKey, Xpub, MAX_TRANSACTION_ITEMS};
use std::{collections::VecDeque, sync::Mutex};

type Children = (Xpub, Vec<Tweak>);
type Signing = (Vec<Tweak>, [u8; 33]);
type Path = (Keychain, u32);
// Room for two maximum input/output working sets. Unrelated addresses only
// evict public calculations; eviction never changes acceptance or permission.
const MAX_ENTRIES: usize = 4 * MAX_TRANSACTION_ITEMS;

#[derive(Default)]
pub(super) struct PublicDerivations(Mutex<VecDeque<Entry>>);
struct Entry {
    path: Path,
    children: Children,
    output: Option<XOnlyPublicKey>,
    signing: Option<Signing>,
}
impl PublicDerivations {
    fn read<T>(
        &self,
        path: Path,
        read: impl FnOnce(&Entry) -> Option<T>,
    ) -> Result<Option<T>, FrostError> {
        let entries = self.0.lock().map_err(|_| FrostError::Derivation)?;
        Ok(entries.iter().find(|e| e.path == path).and_then(read))
    }
    fn update(&self, path: Path, update: impl FnOnce(&mut Entry)) -> Result<(), FrostError> {
        let mut entries = self.0.lock().map_err(|_| FrostError::Derivation)?;
        if let Some(entry) = entries.iter_mut().find(|e| e.path == path) {
            update(entry);
        }
        // Another clone can evict the child while the caller calculates its
        // output/signing key. A lost memo is harmless: return the checked value
        // to that caller and let the next miss repeat the same calculation.
        Ok(())
    }
    pub(super) fn children(
        &self,
        keychain: Keychain,
        index: u32,
    ) -> Result<Option<Children>, FrostError> {
        self.read((keychain, index), |e| Some(e.children.clone()))
    }
    pub(super) fn output(
        &self,
        keychain: Keychain,
        index: u32,
    ) -> Result<Option<XOnlyPublicKey>, FrostError> {
        self.read((keychain, index), |e| e.output)
    }
    pub(super) fn signing(
        &self,
        keychain: Keychain,
        index: u32,
    ) -> Result<Option<Signing>, FrostError> {
        self.read((keychain, index), |e| e.signing.clone())
    }
    pub(super) fn record_children(
        &self,
        keychain: Keychain,
        index: u32,
        children: Children,
    ) -> Result<(), FrostError> {
        let mut entries = self.0.lock().map_err(|_| FrostError::Derivation)?;
        let path = (keychain, index);
        if entries.iter().any(|e| e.path == path) {
            return Ok(());
        }
        if entries.len() == MAX_ENTRIES {
            entries.pop_front();
        }
        entries.push_back(Entry {
            path,
            children,
            output: None,
            signing: None,
        });
        Ok(())
    }
    pub(super) fn record_output(
        &self,
        keychain: Keychain,
        index: u32,
        key: XOnlyPublicKey,
    ) -> Result<(), FrostError> {
        self.update((keychain, index), |e| e.output = Some(key))
    }
    pub(super) fn record_signing(
        &self,
        keychain: Keychain,
        index: u32,
        signing: Signing,
    ) -> Result<(), FrostError> {
        self.update((keychain, index), |e| e.signing = Some(signing))
    }
}

#[cfg(test)]
#[path = "public_derivation_cache_tests.rs"]
mod tests;
