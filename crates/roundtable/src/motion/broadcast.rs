//! Sending a finished transaction, and who sends it.
//!
//! This module provides a standalone staggered, single-attempt planner and a
//! broadcast-result adapter. `Member` uses the result adapter with its own
//! retry policy, documented on `Member::advance_spends`; it does not use `plan`.
//!
//! # The record comes before the call
//!
//! F4 writes "a broadcast was attempted" and commits it *before* the network
//! call is made. That ordering looks backwards and is the only safe one: a
//! broadcast that times out may well have reached the mempool, and a device
//! that recorded nothing would come back believing the transaction was never
//! sent. Believing that is how a wallet builds a replacement for something
//! already in flight.
//!
//! So an unanswered call reads as *possibly sent*, and everything downstream
//! treats it that way.
//!
//! # The standalone planner's staggered attempts
//!
//! The member who completes the signatures broadcasts. But it may be offline a
//! second later, or its node may be unreachable, and a table whose spend
//! depends on one device having a working connection is a table that stalls for
//! reasons nobody can see. So every member that holds a complete transaction
//! is assigned an attempt by this planner after a delay that depends on its seat.
//!
//! The delay is what stops three devices sending the same transaction to three
//! nodes in the same second. That is harmless to Bitcoin, which will accept one
//! and reject two as duplicates, but it is not harmless to the table: two
//! members would each see a rejection and have to work out that it means
//! success. Staggering means the usual case is one send and one acceptance.

use bitcoin::Txid;

use crate::table::seams::{BroadcastOutcome, BroadcastRejectReason, ChainView};

/// Seconds a non-completing member waits per seat before its backup attempt.
///
/// Sized so the completing member's broadcast has time to reach a node and be
/// seen, rather than to be fair.
pub const BACKUP_STAGGER_SECONDS: u64 = 30;

/// What a member should do about a finished transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    /// Send it now.
    BroadcastNow,
    /// Wait until this time, then send if the chain still has not got it.
    BroadcastAt {
        /// Seconds since the epoch.
        at: u64,
    },
    /// Do nothing: the chain has it, or this member has no authority yet.
    Hold,
}

/// A standalone policy for a transaction this member holds complete.
///
/// `completed_here` is whether this device is the one whose signature finished
/// it. `slot` is this member's seat, which only decides the order of the backup
/// attempts.
#[must_use]
pub fn plan(
    completed_here: bool,
    slot: u8,
    already_attempted: bool,
    finished_at: u64,
    now: u64,
) -> Action {
    if already_attempted {
        // Attempted once is enough from this device. Re-sending on a timer
        // would turn one unreachable node into a loop, and the other members'
        // staggered attempts are the redundancy.
        return Action::Hold;
    }
    if completed_here {
        return Action::BroadcastNow;
    }
    // Everyone else waits their turn, so the usual case is one send and one
    // acceptance rather than three sends and two confusing rejections.
    let at = finished_at.saturating_add(BACKUP_STAGGER_SECONDS * u64::from(slot).max(1));
    if now >= at {
        Action::BroadcastNow
    } else {
        Action::BroadcastAt { at }
    }
}

/// What a broadcast attempt means for the wallet's own state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Sent {
    /// A node took it.
    Accepted,
    /// A node refused this attempt; a later chain or policy view may differ.
    ///
    /// This result does not itself impose a retry policy. The standalone
    /// planner permits only one attempt; `Member` may retry after fresh checks.
    Rejected(BroadcastRejectReason),
    /// No answer.
    ///
    /// Treated as sent, not as unsent. This is the whole reason F4 records
    /// before it calls.
    PossiblySent,
}

/// Send it, having already recorded the attempt.
///
/// # Panics
///
/// Never. The name says `must_record_first` because the ordering is the
/// contract: a caller that has not committed F4 is asking this function to make
/// a call it cannot account for afterwards.
#[must_use]
pub fn send_after_recording(chain: &impl ChainView, transaction: &bitcoin::Transaction) -> Sent {
    match chain.broadcast(transaction) {
        BroadcastOutcome::Accepted => Sent::Accepted,
        BroadcastOutcome::Rejected(reason) => Sent::Rejected(reason),
        // The important arm. A timeout is not a failure to send; it is a
        // failure to learn whether it was sent, and those need opposite
        // responses.
        BroadcastOutcome::Unknown => Sent::PossiblySent,
    }
}
