//! What a spend says it is for, and who is allowed to say it.
//!
//! A proposal carries a memo and the seat that proposed it. A device first
//! holds a payment only from a header its proposer's stamp authenticates, and
//! that header is then fixed: later relay order cannot overwrite it.
//!
//! Without that rule, any member could rewrite what everyone else sees a spend
//! as being *for*, at any point before it confirms, by forwarding the same
//! transaction with different words attached. Nothing cryptographic would
//! notice: the transaction is identical, every signature still verifies, and
//! the only thing that changed is the sentence a person reads before approving
//! it. That is the whole attack — a member who cannot alter a payment can still
//! alter what their co-signers believe they are approving.
//!
//! The transaction itself is not protected by this rule and does not need to
//! be. Its identifier *is* its identity, so altering it produces a different
//! motion rather than a changed one.
//!
//! # Where the rule is enforced
//!
//! Here is what the rule *is*. Where it *holds* is the `motions` primary key,
//! applied by `Ledger::sight` inside the transactions F2 and F3 already commit.
//!
//! It was once a map in this module, which meant "first sight" was first since
//! this process started. A restart replays the same history out of backfill, so
//! the window this rule exists to close re-opened at every launch — and the
//! count of attempts to close it was thrown away at the same moment.

use bitcoin::Txid;

/// What a device shows for one spend, fixed at first sight.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Header {
    /// The transaction this describes.
    pub txid: Txid,
    /// The proposer's note, as first received.
    pub memo: String,
    /// The seat that proposed it, as first received.
    pub proposer_slot: u8,
    /// The transaction this replaces, if the proposal named one.
    pub replaces: Option<Txid>,
}

/// What happened to an arriving header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Adopted {
    /// First sight of this transaction.
    First,
    /// The same header again. Ordinary: every relay serves the same history.
    Same,
    /// A different header for a transaction already seen. Ignored.
    ///
    /// Counted rather than raised, because a forwarder that rewrites a memo is
    /// not an error to recover from — it is a member misbehaving, and the
    /// answer is to keep showing what was said first.
    Altered,
}

/// Which of the two ways a motion first reached this device.
///
/// This device's own record of where it looked, never anything a sender said.
/// It is written from which ordering created the row — F2 is the local path, F3
/// is the wire — so a peer can neither forge it nor change it.
///
/// Fixed at first sight, and never part of the header comparison: a device that
/// composed a motion and later sees it echoed back off the stream still reads
/// `Mine`, because that is where it first saw it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FirstSeenFrom {
    /// Composed here. The memo is this device's own words.
    Mine,
    /// Arrived in a wrap on the table stream. The memo is a peer's claim.
    Peer,
}

impl FirstSeenFrom {
    /// How it is stored.
    #[must_use]
    pub const fn as_text(self) -> &'static str {
        match self {
            Self::Mine => "mine",
            Self::Peer => "peer",
        }
    }

    /// Read one back, or nothing if the stored value is not one of the two.
    #[must_use]
    pub fn from_text(text: &str) -> Option<Self> {
        match text {
            "mine" => Some(Self::Mine),
            "peer" => Some(Self::Peer),
            _ => None,
        }
    }
}
