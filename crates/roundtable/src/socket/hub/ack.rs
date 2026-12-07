//! Bounded physical-generation ACK attribution. NIP-01 OK has no attempt ID.
//! Once exact bytes are retried, a negative cannot identify the current attempt.

use super::policy;
use bitcoin::hashes::{sha256, Hash};
use crate::clock::Instant;
use std::collections::BTreeMap;

struct Seen {
    digest: [u8; 32],
    at: Instant,
}
#[derive(Default)]
pub(crate) struct AckHistory {
    seen: BTreeMap<[u8; 32], Seen>,
    incomplete: bool,
}
impl AckHistory {
    pub fn admit(&mut self, id: [u8; 32], bytes: &[u8], now: Instant) -> Result<bool, ()> {
        self.expire(now);
        let digest = sha256::Hash::hash(bytes).to_byte_array();
        if let Some(seen) = self.seen.get_mut(&id) {
            if seen.digest != digest {
                return Err(());
            }
            seen.at = now;
            return Ok(false);
        }
        if self.seen.len() >= policy::TOMBSTONES {
            if let Some(oldest) = self
                .seen
                .iter()
                .min_by_key(|(_, entry)| entry.at)
                .map(|(id, _)| *id)
            {
                self.seen.remove(&oldest);
            }
            self.incomplete = true;
        }
        self.seen.insert(id, Seen { digest, at: now });
        Ok(!self.incomplete)
    }
    fn expire(&mut self, now: Instant) {
        let old = self.seen.len();
        self.seen.retain(|_, entry| {
            now.saturating_duration_since(entry.at) < policy::TOMBSTONE_RETENTION
        });
        self.incomplete |= self.seen.len() != old;
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn negative_ack_after_retry_is_ambiguous_even_when_delayed() {
        let now = Instant::now();
        let mut history = AckHistory::default();
        assert!(history.admit([1; 32], b"one", now).unwrap());
        assert!(!history.admit([1; 32], b"one", now).unwrap());
        assert!(history.admit([1; 32], b"different bytes", now).is_err());
        assert!(!history
            .admit([2; 32], b"new", now + policy::TOMBSTONE_RETENTION)
            .unwrap());
    }
    #[test]
    fn eviction_never_restores_negative_attribution_in_a_generation() {
        let now = Instant::now();
        let mut history = AckHistory::default();
        for i in 0..policy::TOMBSTONES {
            let mut id = [0; 32];
            id[..8].copy_from_slice(&(i as u64).to_be_bytes());
            assert!(history.admit(id, b"same", now).unwrap());
        }
        assert!(!history.admit([255; 32], b"new", now).unwrap());
        assert!(!history.admit([254; 32], b"another", now).unwrap());
    }
}
