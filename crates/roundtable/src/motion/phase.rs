//! What a spend looks like, derived rather than stored.
//!
//! # The chain decides first
//!
//! Every phase below follows the signatures this device holds and what the
//! chain says. Nothing is a stored status that
//! some earlier code set, because a stored status is a claim about the past
//! that stops being true without anyone updating it.
//!
//! The chain is consulted before the signatures, and that ordering is the
//! substance of this module. A transaction with every signature it needs is not
//! ready to broadcast if its coins were spent by something else an hour ago,
//! and a transaction nobody finished signing is finished if it confirmed
//! anyway — because another member completed and broadcast it.
//!
//! # Pure, and why that matters here
//!
//! No store handle, no clock, no I/O. A test writes the chain state it wants as
//! a literal, including the states that are hard to reach on a real chain: a
//! reorg that takes a confirmation away, a stale view whose tip is behind the
//! transaction it is reporting on, a competing transaction that won.

use bitcoin::{OutPoint, Txid};

use crate::table::seams::ChainSnapshot;

/// Confirmations at which a spend stops being provisional.
pub const SETTLED_DEPTH: u32 = 6;

/// What a spend looks like now.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    /// Seen for the first time and not yet reviewed by this device.
    ReviewRequired,
    /// Signed by some, not enough.
    WaitingForOthers {
        /// Signatures held.
        have: usize,
        /// Signatures needed.
        need: usize,
    },
    /// Enough signatures, not yet on the chain.
    ReadyToBroadcast,
    /// Sent, and the chain has not confirmed it yet.
    Broadcast,
    /// On the chain.
    Confirmed {
        /// How deep, capped at the settled depth.
        confirmations: u32,
    },
    /// A different transaction has a confirmed spend of the coins.
    ///
    /// Applies while that confirmed spender remains observed. A reorg
    /// can restore inputs; local dispatch resumption is separately protected.
    InputAlreadySpent {
        /// What spent them.
        spender: Txid,
    },
    /// This device cannot take it further.
    ///
    /// Reserved for unsupported or contradictory exact payment evidence. A
    /// different approved transaction sharing inputs does not cause this phase.
    CannotComplete,
    /// The chain view is too stale to say anything.
    ///
    /// Its own answer rather than a guess. A wallet showing "confirmed" from a
    /// view that has not synced is worse than one showing "unknown".
    Unknown,
}

/// What this device holds about one proposed spend.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MotionView {
    /// The unsigned transaction's identifier: the motion's identity.
    pub txid: Txid,
    /// Signatures held on the *least* signed input.
    ///
    /// The minimum, not the total: a transaction is only as complete as its
    /// weakest input, and a sum would report a transaction ready that cannot
    /// be finalised.
    pub signatures: usize,
    /// Signatures each input needs.
    pub threshold: usize,
    /// Every coin it spends.
    pub outpoints: Vec<OutPoint>,
    /// Whether this device has looked at it.
    pub reviewed: bool,
    /// Whether a broadcast was attempted, durably recorded before the attempt.
    ///
    /// True after F4, which is written *before* the call — so an unanswered
    /// broadcast reads as "possibly sent" rather than "not sent".
    pub broadcast_attempted: bool,
}

/// Derive the phase.
///
/// Takes everything it needs and reads nothing, so the answer depends only on
/// its arguments and a test can construct any of them.
#[must_use]
pub fn project(motion: &MotionView, chain: &ChainSnapshot) -> Phase {
    // A view that has not synced says nothing. Guessing here is how a wallet
    // shows "confirmed" for a transaction that was reorged out.
    if !chain.is_fresh {
        return Phase::Unknown;
    }

    // The chain first, before any question about signatures.
    if chain.confirmations > 0 {
        return Phase::Confirmed {
            confirmations: chain.confirmations.min(SETTLED_DEPTH),
        };
    }
    if let Some(spender) = chain.spender {
        if spender != motion.txid {
            match chain.spender_confirmations {
                Some(0) => {} // A mempool competitor has not won a confirmed spend.
                Some(_) => return Phase::InputAlreadySpent { spender },
                None => return Phase::Unknown,
            }
        } else {
            // Another member may have broadcast before this device obtained its
            // signatures or approved locally. The backend's exact spender is
            // already evidence of broadcast, independent of a local F4 record.
            return Phase::Broadcast;
        }
    }

    if motion.signatures < motion.threshold {
        if !motion.reviewed {
            return Phase::ReviewRequired;
        }
        return Phase::WaitingForOthers {
            have: motion.signatures,
            need: motion.threshold,
        };
    }
    // F4 proves an attempt, not mempool acceptance. Only observed execution
    // above hands the proposal off to Bitcoin Activity.
    Phase::ReadyToBroadcast
}

impl Phase {
    /// Whether the chain has settled this beyond reversal.
    #[must_use]
    pub fn is_settled(&self) -> bool {
        matches!(
            self,
            Self::Confirmed {
                confirmations: SETTLED_DEPTH
            }
        )
    }

    #[cfg(test)]
    /// Whether nothing further will happen to this motion.
    #[must_use]
    pub fn is_terminal(&self) -> bool {
        matches!(self, Self::InputAlreadySpent { .. } | Self::CannotComplete) || self.is_settled()
    }
}
