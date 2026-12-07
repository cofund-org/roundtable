//! Portable exact-input chain facts. Values alone confer no signing authority.
use bitcoin::{BlockHash, OutPoint, Txid};

/// Where a transaction has got to, as of one observation.
///
/// A value rather than a set of methods, so a test can write the state it wants
/// as a literal instead of scripting a fake chain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChainSnapshot {
    /// The height this observation was taken at.
    pub tip_height: u32,
    /// Confirmations of the transaction in question, zero if unconfirmed.
    pub confirmations: u32,
    /// Whether the chain shows this transaction's inputs spent by something.
    pub spender: Option<Txid>,
    /// Depth of the observed spender: zero means independently verified mempool
    /// presence. `None` with a spender means its confirmation state is unknown.
    pub spender_confirmations: Option<u32>,
    /// Whether the observation is fresh enough to act on.
    ///
    /// A stale tip must not release a latch: the whole point of the depth count
    /// is that it was recounted, and a cached answer counts nothing.
    pub is_fresh: bool,
}

impl ChainSnapshot {
    /// Whether fresh transaction facts permit submitting an already signed
    /// transaction. This never authorizes new signatures; callers must also
    /// establish every input through `ChainView::inputs_submittable`.
    #[must_use]
    pub fn permits_signed_submission(&self, txid: &Txid) -> bool {
        self.is_fresh
            && self.confirmations == 0
            && match self.spender {
                None => self.spender_confirmations.is_none(),
                Some(spender) => spender != *txid && self.spender_confirmations == Some(0),
            }
    }
}

/// Independently observed spender of one exact input. Unknown input evidence
/// must not erase a positively observed conflict on a different input.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InputChainState {
    /// The backend cannot currently establish this input's state.
    Unknown,
    /// The backend verifies that the original coin remains unspent.
    Unspent,
    /// An actual transaction consumes the original coin.
    Spent {
        /// Exact consuming transaction.
        txid: Txid,
        /// Zero for a mempool transaction, otherwise its current depth.
        confirmations: u32,
        /// Confirming block, absent for a mempool transaction.
        block: Option<BlockHash>,
    },
}

/// Per-input chain facts, separate from signature quorum and local dispatch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InputChainObservation {
    /// The original input being observed.
    pub outpoint: OutPoint,
    /// Its observed spender or availability.
    pub state: InputChainState,
}

/// Check a complete, nonduplicated set of per-input spender facts for signed
/// submission. Adapters must additionally establish freshness and coinbase
/// maturity; this helper by itself grants no signing or broadcast authority.
#[must_use]
pub fn input_facts_allow_signed_submission(
    txid: &Txid,
    outpoints: &[OutPoint],
    facts: &[InputChainObservation],
) -> bool {
    let expected = outpoints
        .iter()
        .copied()
        .collect::<std::collections::BTreeSet<_>>();
    if expected.is_empty() || expected.len() != outpoints.len() || facts.len() != expected.len() {
        return false;
    }
    let mut seen = std::collections::BTreeSet::new();
    facts.iter().all(|fact| {
        expected.contains(&fact.outpoint)
            && seen.insert(fact.outpoint)
            && match fact.state {
                InputChainState::Unspent => true,
                InputChainState::Spent {
                    txid: spender,
                    confirmations: 0,
                    block: None,
                } => spender != *txid,
                _ => false,
            }
    })
}
