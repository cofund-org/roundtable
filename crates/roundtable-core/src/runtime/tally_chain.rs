//! Resumable Tally chain acquisition and eligibility over host-supplied replies.
//! No socket, clock read, sleep, storage or private signing occurs here. The
//! host must enforce current source/owner and transport-response attribution.
use super::time::{Deadline, Moment};
use crate::{
    motion::{
        tally_codec::tagged,
        tally_nonce::Header,
        tally_policy::{Policy, Timing},
    },
    Chain, Network,
};
use bitcoin::{hashes::Hash, BlockHash};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};

/// Maximum age of a chain sample at an authority decision, matching native input checks.
pub const MAX_AGE: Duration = Duration::from_secs(3);
/// Scheduling reserve before local private preparation, matching the maximum
/// bounded-turn target. This is not a runtime guarantee or signing authority;
/// the original freshness and source must still be checked at private entry.
pub const PRIVATE_PREPARATION_RESERVE: Duration = Duration::from_millis(100);
/// Maximum distinct creation heights per coherent read, including local supply,
/// peer inventory and active admitted proposals. Overflow must be explicit;
/// partial coverage is not signing permission. Freshness/work bounds still apply.
pub const MAX_CREATIONS: usize = 152;
/// Fits the selected Electrum dispatcher's 64-pending-request bound.
pub const MAX_HEADERS_PER_REQUEST: usize = 64;
/// Two tips plus the bounded header batches, including genesis and tip height.
pub const MAX_REQUESTS: usize = 2 + (MAX_CREATIONS + 2).div_ceil(MAX_HEADERS_PER_REQUEST);

/// Failure to establish current chain eligibility. No variant grants fallback authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// The configured backend did not return the requested evidence.
    Unavailable,
    /// The sample or acquisition deadline expired.
    Stale,
    /// The tip changed during acquisition.
    Changed,
    /// The backend and authenticated formation name different networks.
    WrongNetwork,
    /// The exact chain configuration is unsupported.
    UnsupportedNetwork,
    /// A byte/work/integer bound was exceeded.
    Bounds,
    /// A policy/header binding does not match the chain sample.
    Binding,
    /// The creation block is absent from the observed canonical chain.
    CreationBlock,
    /// Private entry has reached the immutable nonce expiry.
    Expired,
    /// A new plan would name a nonce inside its closing margin.
    NamingMargin,
}

/// One current tip supplied by the selected backend.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Tip {
    /// Current best-chain height.
    pub height: u32,
    /// Hash of the block at that height.
    pub hash: BlockHash,
}

/// Commit to the exact authenticated network/genesis/challenge tuple.
/// The version byte and fixed lengths make the encoding unambiguous.
pub fn network_identity(chain: &Chain) -> Result<[u8; 32], Error> {
    Network::from_negotiation_chain(chain).ok_or(Error::UnsupportedNetwork)?;
    let length = u16::try_from(chain.signet_challenge.len()).map_err(|_| Error::Bounds)?;
    let mut bytes = vec![1, chain.network];
    bytes.extend(chain.genesis);
    bytes.extend(length.to_be_bytes());
    bytes.extend(&chain.signet_challenge);
    Ok(tagged(b"Roundtable/Tally/network", &bytes))
}

/// Live observation; cloning retains its original clock epoch and freshness.
/// It is not serializable and is never sufficient private-entry authority.
#[derive(Clone, Debug)]
pub struct View {
    network: Network,
    tip: Tip,
    blocks: BTreeMap<u32, BlockHash>,
    freshness: Deadline,
}
impl View {
    pub fn network(&self) -> Network {
        self.network
    }
    pub fn fresh(&self, now: Moment) -> Result<(), Error> {
        self.freshness.check(now).map_err(|_| Error::Stale)
    }
    /// Conservative scheduling hint, not a replacement for checks at use.
    /// Clones keep the same original deadline; no observation is renewed here.
    pub fn has_freshness_budget(&self, now: Moment, reserve: Duration) -> bool {
        self.freshness
            .remaining(now)
            .is_ok_and(|remaining| remaining > reserve)
    }
    pub fn tip(&self, now: Moment) -> Result<Tip, Error> {
        self.fresh(now)?;
        Ok(self.tip)
    }
    pub fn covers(&self, heights: &[u32], now: Moment) -> bool {
        self.fresh(now).is_ok() && heights.iter().all(|h| self.blocks.contains_key(h))
    }
    fn binding(&self, policy: &Policy, now: Moment) -> Result<(), Error> {
        self.fresh(now)?;
        policy.validate().map_err(|_| Error::Binding)?;
        if policy.network != network_identity(&self.network.negotiation_chain())? {
            return Err(Error::WrongNetwork);
        }
        Ok(())
    }
    pub fn creation(&self, policy: &Policy, now: Moment) -> Result<Tip, Error> {
        self.binding(policy, now)?;
        let regtest = (self.network == Network::Regtest).then_some(policy.timing);
        let timing = Timing::for_chain(&self.network.negotiation_chain(), regtest)
            .map_err(|_| Error::Binding)?;
        if timing != policy.timing {
            return Err(Error::Binding);
        }
        policy
            .timing
            .expiry(self.tip.height)
            .map_err(|_| Error::Bounds)?;
        Ok(self.tip)
    }
    /// Validate the original bound policy; a later cadence revision cannot extend this header.
    pub fn private_eligible(
        &self,
        header: &Header,
        policy: &Policy,
        now: Moment,
    ) -> Result<(), Error> {
        self.binding(policy, now)?;
        header.validate_for(policy).map_err(|_| Error::Binding)?;
        if header.created_height > self.tip.height {
            return Err(Error::CreationBlock);
        }
        if self.tip.height >= header.expires_height {
            return Err(Error::Expired);
        }
        let creation = self
            .blocks
            .get(&header.created_height)
            .ok_or(Error::Unavailable)?;
        if creation.to_byte_array() != header.created_block {
            return Err(Error::CreationBlock);
        }
        Ok(())
    }
    pub fn naming_eligible(
        &self,
        header: &Header,
        policy: &Policy,
        now: Moment,
    ) -> Result<(), Error> {
        self.private_eligible(header, policy, now)?;
        let closes = self
            .tip
            .height
            .checked_add(policy.timing.naming)
            .ok_or(Error::Bounds)?;
        if closes >= header.expires_height {
            return Err(Error::NamingMargin);
        }
        Ok(())
    }
    pub fn refill_due(&self, header: &Header, policy: &Policy, now: Moment) -> Result<bool, Error> {
        self.binding(policy, now)?;
        header.validate_for(policy).map_err(|_| Error::Binding)?;
        // Being expired, noncanonical or beyond the current tip never makes old material usable.
        if header.created_height > self.tip.height || self.tip.height >= header.expires_height {
            return Ok(true);
        }
        let creation = self
            .blocks
            .get(&header.created_height)
            .ok_or(Error::Unavailable)?;
        if creation.to_byte_array() != header.created_block {
            return Ok(true);
        }
        Ok(header.expires_height - self.tip.height <= policy.timing.refill)
    }
}

/// Exactly one bounded request. Tip-before and tip-after have different IDs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Query {
    Tip,
    Headers(Vec<u32>),
}
#[derive(Debug)]
pub enum Reply {
    Tip(Tip),
    Headers(Vec<BlockHash>),
}

/// Nonserializable identity minted by one live acquisition. Numeric phase
/// equality across two acquisitions cannot make their replies interchangeable.
#[derive(Clone)]
pub struct RequestId {
    owner: Arc<()>,
    phase: u8,
}
impl PartialEq for RequestId {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.owner, &other.owner) && self.phase == other.phase
    }
}
impl Eq for RequestId {}
impl core::fmt::Debug for RequestId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RequestId")
            .field("phase", &self.phase)
            .finish_non_exhaustive()
    }
}
#[derive(Debug)]
pub struct Request {
    id: RequestId,
    query: Query,
}
impl Request {
    pub fn id(&self) -> &RequestId {
        &self.id
    }
    pub fn query(&self) -> &Query {
        &self.query
    }
}

enum Stage {
    Before,
    Headers {
        tip: Tip,
        heights: Vec<u32>,
        offset: usize,
        blocks: BTreeMap<u32, BlockHash>,
    },
    After(Tip, BTreeMap<u32, BlockHash>),
    Ready(View),
    Stopped(Error),
}
/// One live operation with one outstanding read. No retry or deadline renewal
/// is implicit. The adapter binds each token to a once-admitted actual request;
/// issuing a token alone is not transport admission or evidence of a reply.
pub struct Acquisition {
    expected: Chain,
    network: Network,
    creations: Vec<u32>,
    freshness: Deadline,
    until: Deadline,
    owner: Arc<()>,
    pending: Option<RequestId>,
    issued: u8,
    stage: Stage,
}
impl Acquisition {
    pub fn new(
        expected: &Chain,
        source: Network,
        creations: &[u32],
        started: Moment,
        until: Deadline,
    ) -> Result<Self, Error> {
        let network = Network::from_negotiation_chain(expected).ok_or(Error::UnsupportedNetwork)?;
        if network != source {
            return Err(Error::WrongNetwork);
        }
        if creations.len() > MAX_CREATIONS {
            return Err(Error::Bounds);
        }
        until.check(started).map_err(|_| Error::Stale)?;
        let freshness = Deadline::after(started, MAX_AGE).map_err(|_| Error::Bounds)?;
        Ok(Self {
            expected: expected.clone(),
            network,
            creations: creations.to_vec(),
            freshness,
            until,
            owner: Arc::new(()),
            pending: None,
            issued: 0,
            stage: Stage::Before,
        })
    }
    fn check(&self, now: Moment, source: Network) -> Result<(), Error> {
        if let Stage::Stopped(error) = self.stage {
            return Err(error);
        }
        if source != self.network {
            return Err(Error::WrongNetwork);
        }
        self.until.check(now).map_err(|_| Error::Stale)?;
        self.freshness.check(now).map_err(|_| Error::Stale)
    }
    fn stop(&mut self, error: Error) -> Error {
        self.pending = None;
        self.stage = Stage::Stopped(error);
        error
    }
    /// Returns None while awaiting the one already-issued read, or when ready.
    /// A host returns to its event loop instead of polling/sleeping here.
    pub fn take_request(&mut self, now: Moment, source: Network) -> Result<Option<Request>, Error> {
        self.check(now, source).map_err(|e| self.stop(e))?;
        if self.pending.is_some() {
            return Ok(None);
        }
        let query = match &self.stage {
            Stage::Before => Query::Tip,
            Stage::Headers {
                heights, offset, ..
            } => {
                let end = (*offset + MAX_HEADERS_PER_REQUEST).min(heights.len());
                Query::Headers(heights[*offset..end].to_vec())
            }
            Stage::After(..) => Query::Tip,
            Stage::Ready(_) => return Ok(None),
            Stage::Stopped(error) => return Err(*error),
        };
        if usize::from(self.issued) >= MAX_REQUESTS {
            return Err(self.stop(Error::Bounds));
        }
        let phase = self.issued;
        self.issued = self
            .issued
            .checked_add(1)
            .ok_or_else(|| self.stop(Error::Bounds))?;
        let id = RequestId {
            owner: Arc::clone(&self.owner),
            phase,
        };
        self.pending = Some(id.clone());
        Ok(Some(Request { id, query }))
    }
    pub fn accept(
        &mut self,
        id: &RequestId,
        reply: Reply,
        now: Moment,
        source: Network,
    ) -> Result<(), Error> {
        self.check(now, source).map_err(|e| self.stop(e))?;
        if self.pending.as_ref() != Some(id) {
            return Err(self.stop(Error::Binding));
        }
        self.pending = None;
        let stage = core::mem::replace(&mut self.stage, Stage::Stopped(Error::Binding));
        let next = match (stage, reply) {
            (Stage::Before, Reply::Tip(before)) => {
                if before.hash == BlockHash::all_zeros() {
                    return Err(self.stop(Error::Binding));
                }
                let mut heights = self
                    .creations
                    .iter()
                    .copied()
                    .filter(|h| *h <= before.height)
                    .collect::<BTreeSet<_>>();
                heights.insert(0);
                heights.insert(before.height);
                Stage::Headers {
                    tip: before,
                    heights: heights.into_iter().collect(),
                    offset: 0,
                    blocks: BTreeMap::new(),
                }
            }
            (
                Stage::Headers {
                    tip,
                    heights,
                    offset,
                    mut blocks,
                },
                Reply::Headers(hashes),
            ) => {
                let end = (offset + MAX_HEADERS_PER_REQUEST).min(heights.len());
                if hashes.len() != end - offset
                    || hashes.iter().any(|h| *h == BlockHash::all_zeros())
                {
                    return Err(self.stop(Error::Binding));
                }
                blocks.extend(heights[offset..end].iter().copied().zip(hashes));
                if end == heights.len() {
                    Stage::After(tip, blocks)
                } else {
                    Stage::Headers {
                        tip,
                        heights,
                        offset: end,
                        blocks,
                    }
                }
            }
            (Stage::After(before, blocks), Reply::Tip(after)) => {
                if before != after {
                    return Err(self.stop(Error::Changed));
                }
                let mut genesis = self.expected.genesis;
                genesis.reverse();
                if blocks.get(&0).map(|h| h.to_byte_array()) != Some(genesis) {
                    return Err(self.stop(Error::WrongNetwork));
                }
                if blocks.get(&before.height) != Some(&before.hash) {
                    return Err(self.stop(Error::Changed));
                }
                Stage::Ready(View {
                    network: self.network,
                    tip: before,
                    blocks,
                    freshness: self.freshness,
                })
            }
            _ => return Err(self.stop(Error::Binding)),
        };
        self.stage = next;
        Ok(())
    }
    /// No reset/retry exists for a failed or canceled episode.
    pub fn cancel(&mut self) {
        self.stop(Error::Stale);
    }
    /// Consume a complete acquisition; freshness still dates from its beginning.
    pub fn finish(self, now: Moment, source: Network) -> Result<View, Error> {
        self.check(now, source)?;
        match self.stage {
            Stage::Ready(view) => Ok(view),
            _ => Err(Error::Unavailable),
        }
    }
}

#[cfg(test)]
#[path = "tally_chain_tests.rs"]
mod tests;
