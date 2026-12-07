//! Exact signing history indexed by transaction and original input.
//!
//! Competing proposals may receive separate explicit authorizations. The durable
//! history records which exact transactions were authorized; it does not grant
//! permission to another transaction or replace current chain/lifecycle checks.
//! The protected journal retains live input evidence until settlement records
//! the payment in terminal history.

use std::collections::BTreeMap;

use bitcoin::{OutPoint, Txid};

/// Confirmations before a latch may be released.
pub const RELEASE_DEPTH: u32 = 6;

pub use roundtable_core::store::proposals::LatchState;

/// What holds one coin.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Held {
    /// The transaction this coin is committed to.
    pub txid: Txid,
    /// How far that commitment has got.
    pub state: LatchState,
}

/// Evidence from the chain that a coin is settled.
///
/// Named a proof because that is the standard it has to meet: this is the only
/// thing that lets a latch go, and a latch released wrongly is a coin that can
/// be signed twice.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChainProof {
    /// The transaction the chain shows spending this coin.
    ///
    /// Not necessarily the one the latch holds. A device can lose a race — it
    /// latched and signed one transaction while a different one confirmed — and
    /// the coin is just as spent either way. Requiring the latched txid here
    /// would mean that latch is never released and the table's rows grow
    /// without bound.
    pub spender: Txid,
    /// Confirmations of that spender.
    pub confirmations: u32,
    /// Whether the observation was recounted rather than remembered.
    ///
    /// A stale answer counts nothing, and the depth is the entire content of
    /// this proof.
    pub is_fresh: bool,
}

impl ChainProof {
    /// Whether this is enough to let a coin go.
    #[must_use]
    pub fn releases(&self) -> bool {
        self.is_fresh && self.confirmations >= RELEASE_DEPTH
    }
}

/// The latch, as of the moment it was built.
#[derive(Clone, Debug, Default)]
pub struct LatchView {
    held: BTreeMap<OutPoint, BTreeMap<Txid, LatchState>>,
}

impl LatchView {
    /// Build the per-input view from live journal records.
    ///
    /// Order does not matter: the join is a maximum, so the same inputs in any
    /// order give the same view.
    #[must_use]
    pub fn from_sources(rows: impl IntoIterator<Item = (OutPoint, Held)>) -> Self {
        let mut view = Self::default();
        for (outpoint, incoming) in rows {
            view.absorb(outpoint, incoming);
        }
        view
    }

    fn absorb(&mut self, outpoint: OutPoint, incoming: Held) {
        self.held
            .entry(outpoint)
            .or_default()
            .entry(incoming.txid)
            .and_modify(|state| *state = (*state).max(incoming.state))
            .or_insert(incoming.state);
    }

    /// Single historical owner, or none if no owner or several owners exist.
    #[must_use]
    pub fn holder(&self, outpoint: &OutPoint) -> Option<Held> {
        let records = self.held.get(outpoint)?;
        if records.len() != 1 {
            return None;
        }
        records.iter().next().map(|(txid, state)| Held {
            txid: *txid,
            state: *state,
        })
    }

    /// Exact authorization evidence; overlapping transactions are independent.
    #[must_use]
    pub fn authorization(&self, txid: &Txid, outpoint: &OutPoint) -> Option<Held> {
        self.held.get(outpoint)?.get(txid).map(|state| Held {
            txid: *txid,
            state: *state,
        })
    }

    #[cfg(test)]
    /// Every retained authorization involving this input, including historical ones.
    pub fn authorizations_for(&self, outpoint: &OutPoint) -> impl Iterator<Item = Held> + '_ {
        self.held
            .get(outpoint)
            .into_iter()
            .flat_map(|records| records.iter())
            .map(|(txid, state)| Held {
                txid: *txid,
                state: *state,
            })
    }

    /// How many coins are held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.held.len()
    }

    /// Whether nothing is held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.held.is_empty()
    }

    /// Original inputs retained by any exact signing authorization.
    pub fn outpoints(&self) -> impl Iterator<Item = &OutPoint> {
        self.held.keys()
    }
}

/// What one log entry says about a latch.
///
/// Encoded here rather than beside the log, because the log carries opaque
/// payloads on purpose: it is a durability mechanism and knows nothing about
/// what it protects.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LatchRecord {
    /// The transaction being committed to.
    pub txid: Txid,
    /// Every coin it spends, sorted.
    ///
    /// Sorted so the encoding is canonical: the same commitment written twice
    /// produces the same bytes, which is what lets a replayed entry be compared
    /// against a committed row.
    pub outpoints: Vec<OutPoint>,
    /// How far the commitment has got.
    pub state: LatchState,
}

impl From<&super::proposals::ExactAuthorization> for LatchRecord {
    fn from(exact: &super::proposals::ExactAuthorization) -> Self {
        Self {
            txid: exact.txid,
            outpoints: exact.outpoints.clone(),
            state: exact.state,
        }
    }
}

impl LatchRecord {
    #[cfg(test)]
    pub(crate) fn fixture_authorization(&self) -> super::proposals::ExactAuthorization {
        super::proposals::ExactAuthorization {
            txid: self.txid,
            outpoints: self.outpoints.clone(),
            baseline_commitment: [41; 32],
            review_commitment: [42; 32],
            terms_id: None,
            incarnation: 1,
            recovered: false,
            state: self.state,
        }
    }

    #[cfg(test)]
    pub(crate) fn fixture_payload(&self) -> Vec<u8> {
        super::proposal_journal::Record::Authorization(self.fixture_authorization())
            .encode()
            .unwrap()
    }

    /// Encode for the log.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        use bitcoin::hashes::Hash as _;
        let mut sorted = self.outpoints.clone();
        sorted.sort_unstable();
        sorted.dedup();

        let mut out = Vec::with_capacity(1 + 32 + 2 + sorted.len() * 36);
        out.push(match self.state {
            LatchState::Signing => 1,
            LatchState::Signed => 2,
            LatchState::Released => 3,
        });
        out.extend_from_slice(&self.txid.to_raw_hash().to_byte_array());
        out.extend_from_slice(
            &u16::try_from(sorted.len())
                .unwrap_or(u16::MAX)
                .to_be_bytes(),
        );
        for outpoint in &sorted {
            out.extend_from_slice(&outpoint.txid.to_raw_hash().to_byte_array());
            out.extend_from_slice(&outpoint.vout.to_be_bytes());
        }
        out
    }

    /// Decode one back.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        use bitcoin::hashes::Hash as _;
        let state = match bytes.first()? {
            1 => LatchState::Signing,
            2 => LatchState::Signed,
            3 => LatchState::Released,
            _ => return None,
        };
        let txid = Txid::from_raw_hash(bitcoin::hashes::sha256d::Hash::from_byte_array(
            bytes.get(1..33)?.try_into().ok()?,
        ));
        let count = usize::from(u16::from_be_bytes(bytes.get(33..35)?.try_into().ok()?));
        let mut outpoints = Vec::with_capacity(count.min(1_024));
        for index in 0..count {
            let at = 35 + index * 36;
            let txid = Txid::from_raw_hash(bitcoin::hashes::sha256d::Hash::from_byte_array(
                bytes.get(at..at + 32)?.try_into().ok()?,
            ));
            let vout = u32::from_be_bytes(bytes.get(at + 32..at + 36)?.try_into().ok()?);
            outpoints.push(OutPoint { txid, vout });
        }
        // Nothing may trail: two encodings meaning one thing would break the
        // comparison a replay depends on.
        if bytes.len() != 35 + count * 36 {
            return None;
        }
        Some(Self {
            txid,
            outpoints,
            state,
        })
    }
}
