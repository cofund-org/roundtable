//! Pure public calculations owned by one immutable policy. Clones may share
//! them; independently constructed policies never share a cache or authority.
use super::{KeyAggContext, Keychain, Musig2Error};
use std::{collections::VecDeque, sync::Mutex};

type Path = (Keychain, u32);
// Two complete 32-input / 32-output working sets. Eviction changes cost only.
const MAX_ENTRIES: usize = 128;
#[derive(Default)]
pub(super) struct PublicDerivations(Mutex<VecDeque<Entry>>);
struct Entry {
    path: Path,
    bip32: KeyAggContext,
    signing: Option<KeyAggContext>,
}
impl PublicDerivations {
    pub(super) fn bip32(
        &self,
        branch: Keychain,
        index: u32,
    ) -> Result<Option<KeyAggContext>, Musig2Error> {
        let entries = self.0.lock().map_err(|_| Musig2Error::Invalid)?;
        Ok(entries
            .iter()
            .find(|e| e.path == (branch, index))
            .map(|e| e.bip32.clone()))
    }
    pub(super) fn signing(
        &self,
        branch: Keychain,
        index: u32,
    ) -> Result<Option<KeyAggContext>, Musig2Error> {
        let entries = self.0.lock().map_err(|_| Musig2Error::Invalid)?;
        Ok(entries
            .iter()
            .find(|e| e.path == (branch, index))
            .and_then(|e| e.signing.clone()))
    }
    pub(super) fn record_bip32(
        &self,
        branch: Keychain,
        index: u32,
        context: KeyAggContext,
    ) -> Result<(), Musig2Error> {
        let mut entries = self.0.lock().map_err(|_| Musig2Error::Invalid)?;
        let path = (branch, index);
        if entries.iter().any(|e| e.path == path) {
            return Ok(());
        }
        if entries.len() == MAX_ENTRIES {
            entries.pop_front();
        }
        entries.push_back(Entry {
            path,
            bip32: context,
            signing: None,
        });
        Ok(())
    }
    pub(super) fn record_signing(
        &self,
        branch: Keychain,
        index: u32,
        context: KeyAggContext,
    ) -> Result<(), Musig2Error> {
        let mut entries = self.0.lock().map_err(|_| Musig2Error::Invalid)?;
        if let Some(entry) = entries.iter_mut().find(|e| e.path == (branch, index)) {
            entry.signing = Some(context);
        }
        // A clone may have evicted this entry during calculation. Return the
        // verified result to its caller; a future miss simply calculates again.
        Ok(())
    }
}

#[cfg(test)]
#[path = "public_derivation_cache_tests.rs"]
mod tests;
