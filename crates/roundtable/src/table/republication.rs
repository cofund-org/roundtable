//! Local, durable availability policy. This never creates a Bitcoin approval.

use bitcoin::hashes::{sha256, Hash as _};
use bitcoin::secp256k1::XOnlyPublicKey;
use bitcoin::Txid;

/// Default builds and acceptance builds identify their policy in evidence.
pub const POLICY_ID: &str = if cfg!(feature = "acceptance-fast-refresh") {
    "acceptance-fast-refresh-v1"
} else {
    "native-refresh-v1"
};
/// Replaceable envelopes retained concurrently.
pub const MAX_PENDING: usize = 8;
/// Seconds an automatic generation may retry.
pub const LIFETIME: u64 = 15 * 60;
/// Encoded EVENT bytes per hour, with the same burst capacity.
pub const BYTE_CAPACITY: u64 = 1024 * 1024;
pub(crate) const BYTE_SCALE: u64 = 3600;
pub(crate) const GENERATION_COST: u64 = 60;
pub(crate) const GENERATION_CAPACITY: u64 = 4 * GENERATION_COST;

/// Receipt status; expiry never stands for relay acknowledgement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MaintenanceOutcome {
    /// At least one configured relay has not acknowledged.
    Pending,
    /// Every configured relay acknowledged the exact envelope.
    Acknowledged,
    /// The bounded retry window elapsed.
    Expired,
}

/// Bounded diagnostic proof of automatic work and original attribution.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MaintenanceReceipt {
    /// Monotonic local generation number, shared across artifacts.
    pub generation: u64,
    /// Original seal identity.
    pub logical_id: [u8; 32],
    /// Original seal signer, independently of this forwarding member.
    pub author: XOnlyPublicKey,
    /// Canonical proposal transaction.
    pub txid: Txid,
    /// Fresh outer envelope identity.
    pub event_id: [u8; 32],
    /// Local enqueue time.
    pub enqueued_at: u64,
    /// Number of configured targets.
    pub relay_count: u8,
    /// Positional real ACKs over those targets.
    pub acknowledged_mask: u8,
    /// Current or terminal outcome.
    pub outcome: MaintenanceOutcome,
    /// Local terminal time, if complete.
    pub completed_at: Option<u64>,
}

/// Availability diagnostics; none of these counts owns Android execution.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MaintenanceSnapshot {
    /// Compiled policy identity.
    pub policy_id: &'static str,
    /// Useful original seals retained locally.
    pub retained: usize,
    /// Replaceable envelopes currently pending.
    pub pending_generations: usize,
    /// Earliest actionable maintenance time, accounting for credit and capacity.
    pub next_action_at: Option<u64>,
    /// Lifetime local automatic generation count.
    pub generated: u64,
    /// Generations completed by real ACKs.
    pub acknowledged: u64,
    /// Generations retired without all ACKs.
    pub expired: u64,
    /// Latest sixteen receipts. This is not an unbounded history log.
    pub receipts: Vec<MaintenanceReceipt>,
}

impl Default for MaintenanceSnapshot {
    fn default() -> Self {
        Self {
            policy_id: POLICY_ID,
            retained: 0,
            pending_generations: 0,
            next_action_at: None,
            generated: 0,
            acknowledged: 0,
            expired: 0,
            receipts: Vec::new(),
        }
    }
}

/// Stable participant/artifact jitter, independent of sender-controlled time.
pub(crate) fn delay(publisher: &[u8; 32], logical_id: &[u8; 32], recurring: bool) -> u64 {
    let mut material = [0_u8; 65];
    material[..32].copy_from_slice(publisher);
    material[32..64].copy_from_slice(logical_id);
    material[64] = u8::from(recurring);
    let hash = sha256::Hash::hash(&material).to_byte_array();
    let jitter = u64::from_be_bytes(hash[..8].try_into().expect("eight bytes"));
    if recurring {
        if cfg!(feature = "acceptance-fast-refresh") {
            120 + jitter % 13
        } else {
            6 * 3600 + jitter % 2161
        }
    } else {
        60 + jitter % 61
    }
}

/// Integer token state: generation-seconds and byte-seconds avoid floats.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Credits {
    pub at: u64,
    pub generations: u64,
    pub bytes: u64,
}

impl Credits {
    pub fn refill(self, now: u64) -> Self {
        let elapsed = now.saturating_sub(self.at);
        Self {
            at: now.max(self.at),
            generations: self
                .generations
                .saturating_add(elapsed)
                .min(GENERATION_CAPACITY),
            bytes: self
                .bytes
                .saturating_add(elapsed.saturating_mul(BYTE_CAPACITY))
                .min(BYTE_CAPACITY * BYTE_SCALE),
        }
    }
    pub fn byte_ready_at(&self, bytes: u64, now: u64) -> u64 {
        let deficit = bytes.saturating_mul(BYTE_SCALE).saturating_sub(self.bytes);
        if deficit == 0 {
            now
        } else {
            self.at
                .max(now)
                .saturating_add(deficit.div_ceil(BYTE_CAPACITY))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn compiled_cadence_changes_only_the_recurring_window() {
        let mut first = std::collections::BTreeSet::new();
        let mut later = std::collections::BTreeSet::new();
        for seed in 0..=255 {
            let initial = delay(&[seed; 32], &[42; 32], false);
            let recurring = delay(&[seed; 32], &[42; 32], true);
            assert!((60..=120).contains(&initial));
            if cfg!(feature = "acceptance-fast-refresh") {
                assert!((120..=132).contains(&recurring));
            } else {
                assert!((21600..=23760).contains(&recurring));
            }
            first.insert(initial);
            later.insert(recurring);
        }
        assert!(first.len() > 20 && later.len() > 10);
        assert_eq!(
            (
                GENERATION_COST,
                GENERATION_CAPACITY,
                BYTE_CAPACITY,
                LIFETIME
            ),
            (60, 240, 1048576, 900)
        );
    }
    #[test]
    fn credits_do_not_refill_backwards_or_accumulate_missed_interval_bursts() {
        let empty = Credits {
            at: 1000,
            generations: 0,
            bytes: 0,
        };
        assert_eq!(empty.refill(999).generations, 0);
        assert_eq!(empty.refill(999).bytes, 0);
        assert_eq!(empty.byte_ready_at(1024 * 1024, 999), 4600);
        let future = empty.refill(u64::MAX);
        assert_eq!(future.generations, GENERATION_CAPACITY);
        assert_eq!(future.bytes, BYTE_CAPACITY * BYTE_SCALE);
        assert_eq!(empty.refill(1060).generations, 60);
        assert_eq!(empty.refill(1060).bytes, 60 * BYTE_CAPACITY);
    }
}
