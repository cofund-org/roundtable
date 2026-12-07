//! Settled payments: one small permanent history record each, plus the set
//! whose physical cleanup has not finished (S17).
//!
//! A payment settles once a fresh chain observation shows a spend of any of
//! its inputs, by this payment or by a conflicting one, at
//! `latch::RELEASE_DEPTH`. The `Settled` record is folded across every
//! per-payment reducer in one journal step (`JournalIndex::settle_payment`),
//! so every member's charges for the payment return together. The history
//! record is presentation and refusal state only; it grants nothing.
//!
//! Nonce-window state, fixed-act bindings, consumed txids and proposer
//! publication bindings are not owned here and are never removed by
//! settlement.
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use super::signing_blobs::{BlobRef, Kind};

type Id = [u8; 32];

/// Bound on the retained memo. Payload decoding already enforces this for
/// every memo the store can hold; the history checks it again.
pub(crate) const MAX_MEMO_BYTES: usize = crate::envelope::payload::MAX_MEMO_BYTES;
/// Bound on the retained display recipient. A longer one is left out of the
/// history, never truncated.
pub(crate) const MAX_RECIPIENT_BYTES: usize = 128;

/// Why the payment stopped mattering, from the settling device's own fresh
/// chain observation and its own protected lifecycle.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) enum Outcome {
    /// This exact payment is the spend at release depth.
    Completed,
    /// Another transaction spent at least one of its inputs at release depth.
    Conflicted,
    /// Declines closed it, and later one of its inputs was spent at depth.
    ClosedThenSpent,
}

/// What a settled payment leaves behind. Read by history views; never
/// consulted by signing or intake decisions other than "is this settled".
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct History {
    pub outcome: Outcome,
    /// The confirmed spender when it is not this payment.
    pub spender: Option<Id>,
    /// The display proposer seat, when this device knew one.
    pub proposer: Option<u8>,
    /// Seats this device verified as committing to the payment: accepted
    /// approvals and manifests, the display proposer, and this seat when it
    /// approved. Not a claim about which group produced the final witness.
    pub approvers: u32,
    /// Seats whose verified final declines this device held.
    pub decliners: u32,
    /// This device gave real (not recovered) consent.
    pub approved_here: bool,
    pub memo: String,
    pub amount_sat: Option<u64>,
    pub recipient: Option<String>,
    /// Stable ordering key the payment had while it was live.
    pub first_seen_sequence: u64,
    /// Earliest retained original's local retention time, if any.
    pub first_seen_at: Option<u64>,
    /// Latest durable broadcast attempt, if any.
    pub broadcast_at: Option<u64>,
    /// Local clock when the settlement record was written.
    pub settled_at: u64,
}

impl History {
    pub(crate) fn valid(&self, txid: &Id) -> bool {
        (match self.outcome {
            Outcome::Completed => self.spender.is_none(),
            Outcome::Conflicted | Outcome::ClosedThenSpent => self
                .spender
                .is_some_and(|spender| spender != *txid && spender != [0; 32]),
        }) && self.proposer.is_none_or(|seat| seat < 20)
            && self.approvers >> 20 == 0
            && self.decliners >> 20 == 0
            && self.memo.len() <= MAX_MEMO_BYTES
            && self
                .recipient
                .as_ref()
                .is_none_or(|r| !r.is_empty() && r.len() <= MAX_RECIPIENT_BYTES)
            && self.settled_at > 0
    }
}

/// Journal payloads (tag 28/1, `proposal_journal::Record::Settlement`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) enum Record {
    /// Every per-payment reducer drops the payment and every charge returns,
    /// in this one fold.
    Settled { txid: Id, history: History },
    /// The payment's SQL rows and files are gone; nothing is left to redo.
    Cleaned { txid: Id },
}

impl Record {
    pub(crate) fn txid(&self) -> Id {
        match self {
            Self::Settled { txid, .. } | Self::Cleaned { txid } => *txid,
        }
    }
}

/// Permanent refusal and history state. `settled` sits behind an `Arc` so the
/// many whole-index clones in `JournalIndex` stay cheap as history grows; only
/// a settlement copies the map.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct Index {
    settled: Arc<BTreeMap<Id, History>>,
    /// Settled payments whose SQL rows or files may still exist. Bounded by
    /// the payments settled since the last finished cleanup turn.
    pub pending_cleanup: BTreeSet<Id>,
}

/// Sorted checkpoint form: binary ids are never JSON object keys.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Snapshot {
    settled: Vec<(Id, History)>,
    pending_cleanup: Vec<Id>,
}

impl Index {
    pub(crate) fn is_settled(&self, txid: &Id) -> bool {
        self.settled.contains_key(txid)
    }
    pub(crate) fn history(&self, txid: &Id) -> Option<&History> {
        self.settled.get(txid)
    }
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.settled.len()
    }
    /// Shared view for readers that must not hold the index borrow.
    pub(crate) fn settled(&self) -> Arc<BTreeMap<Id, History>> {
        Arc::clone(&self.settled)
    }
    pub(crate) fn settle(&mut self, txid: Id, history: History) -> Option<()> {
        if txid == [0; 32] || self.settled.contains_key(&txid) || !history.valid(&txid) {
            return None;
        }
        Arc::make_mut(&mut self.settled).insert(txid, history);
        self.pending_cleanup.insert(txid);
        Some(())
    }
    /// Recorded once, only while the payment's cleanup is pending.
    pub(crate) fn cleaned(&mut self, txid: Id) -> Option<()> {
        self.pending_cleanup.remove(&txid).then_some(())
    }
    pub(crate) fn valid(&self) -> bool {
        self.pending_cleanup
            .iter()
            .all(|txid| self.settled.contains_key(txid))
            && self
                .settled
                .iter()
                .all(|(txid, history)| *txid != [0; 32] && history.valid(txid))
    }
    pub(crate) fn snapshot(&self) -> Snapshot {
        Snapshot {
            settled: self
                .settled
                .iter()
                .map(|(txid, history)| (*txid, history.clone()))
                .collect(),
            pending_cleanup: self.pending_cleanup.iter().copied().collect(),
        }
    }
    pub(crate) fn from_snapshot(snapshot: Snapshot) -> Option<Self> {
        if snapshot
            .settled
            .windows(2)
            .any(|pair| pair[0].0 >= pair[1].0)
            || snapshot
                .pending_cleanup
                .windows(2)
                .any(|pair| pair[0] >= pair[1])
        {
            return None;
        }
        let value = Self {
            settled: Arc::new(snapshot.settled.into_iter().collect()),
            pending_cleanup: snapshot.pending_cleanup.into_iter().collect(),
        };
        value.valid().then_some(value)
    }
}

/// Files a payment held, captured from the index before its `Settled` record
/// removed the references. In memory only: after a restart, `Ledger::open`
/// already unlinks every object and slot the journal no longer names.
#[derive(Clone, Debug, Default)]
pub(crate) struct Files {
    pub refs: Vec<BlobRef>,
    pub owners: BTreeSet<Id>,
}

impl Files {
    /// `Blobs::unlink_retired` accepts `Request` and kinds 4 and above; other
    /// kinds are left to the open-time sweep of unnamed files.
    pub(crate) fn add(&mut self, reference: &BlobRef) {
        let unlinkable = reference.kind == Kind::Request || (reference.kind as u8) >= 4;
        if unlinkable && !self.refs.iter().any(|old| old.digest == reference.digest) {
            self.refs.push(reference.clone());
        }
    }
    pub(crate) fn is_empty(&self) -> bool {
        self.refs.is_empty() && self.owners.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn history(outcome: Outcome, spender: Option<Id>) -> History {
        History {
            outcome,
            spender,
            proposer: Some(0),
            approvers: 0b11,
            decliners: 0,
            approved_here: true,
            memo: "rent".into(),
            amount_sat: Some(98_000),
            recipient: Some("bcrt1qexample".into()),
            first_seen_sequence: 7,
            first_seen_at: Some(1_788_750_000),
            broadcast_at: None,
            settled_at: 1_788_760_000,
        }
    }

    #[test]
    fn settle_is_once_and_cleanup_needs_a_pending_payment() {
        let mut index = Index::default();
        assert!(index
            .settle([1; 32], history(Outcome::Completed, None))
            .is_some());
        assert!(index
            .settle([1; 32], history(Outcome::Completed, None))
            .is_none());
        assert!(index.pending_cleanup.contains(&[1; 32]));
        assert!(index.cleaned([1; 32]).is_some());
        assert!(
            index.cleaned([1; 32]).is_none(),
            "cleanup cannot be recorded twice"
        );
        assert!(
            index.is_settled(&[1; 32]),
            "cleanup never forgets the settlement"
        );
        assert!(index.valid());
    }

    #[test]
    fn history_bounds_and_outcome_shape_are_enforced() {
        let mut index = Index::default();
        assert!(index
            .settle([2; 32], history(Outcome::Completed, Some([3; 32])))
            .is_none());
        assert!(index
            .settle([2; 32], history(Outcome::Conflicted, None))
            .is_none());
        assert!(index
            .settle([2; 32], history(Outcome::Conflicted, Some([2; 32])))
            .is_none());
        let mut long = history(Outcome::Completed, None);
        long.memo = "x".repeat(MAX_MEMO_BYTES + 1);
        assert!(index.settle([2; 32], long).is_none());
        let mut seat = history(Outcome::Completed, None);
        seat.approvers = 1 << 20;
        assert!(index.settle([2; 32], seat).is_none());
        assert_eq!(index, Index::default());
    }

    #[test]
    fn snapshot_round_trips_and_rejects_unsorted_or_dangling_cleanup() {
        let mut index = Index::default();
        for n in [5u8, 3, 9] {
            index
                .settle([n; 32], history(Outcome::Completed, None))
                .unwrap();
        }
        index.cleaned([3; 32]).unwrap();
        let restored = Index::from_snapshot(index.snapshot()).unwrap();
        assert_eq!(restored, index);
        let mut unsorted = index.snapshot();
        unsorted.settled.reverse();
        assert!(Index::from_snapshot(unsorted).is_none());
        let mut dangling = index.snapshot();
        dangling.pending_cleanup = vec![[4; 32]];
        assert!(Index::from_snapshot(dangling).is_none());
    }

    #[test]
    fn clones_share_history_until_a_settlement() {
        let mut index = Index::default();
        index
            .settle([1; 32], history(Outcome::Completed, None))
            .unwrap();
        let copy = index.clone();
        assert!(Arc::ptr_eq(&copy.settled, &index.settled));
        index
            .settle([2; 32], history(Outcome::Completed, None))
            .unwrap();
        assert!(!copy.is_settled(&[2; 32]));
        assert_eq!(copy.len(), 1);
    }
}
