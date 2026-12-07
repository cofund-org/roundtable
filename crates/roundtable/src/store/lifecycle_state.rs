//! Pure reduction of protected payment lifecycle records.
//!
//! The reducer holds only facts a protected journal can prove. Chain freshness,
//! current wallet ownership, relay acknowledgements and UI review handles are
//! deliberately absent. SQLite presentation is a projection of this state.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::proposals::{
    ClosureCause, DeclineProof, LifecycleJournal, OriginTerms, PreparationAssociation,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LifecycleError {
    InvalidRecord,
    ConflictingRecord,
    Overflow,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct ReducedDecline {
    pub proof: Vec<u8>,
    pub local: bool,
    pub operation_id: Option<[u8; 32]>,
    /// Whether this proof first arrived as a peer decline and was later
    /// promoted to a local receipt. That transition advances generation.
    pub peer_first: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct ReducedProposal {
    pub incarnation: u64,
    pub generation: u64,
    pub revision: u64,
    pub origin: Option<OriginTerms>,
    #[serde(with = "crate::store::checkpoint_codec::map")]
    pub declines: BTreeMap<u8, ReducedDecline>,
    pub closed_declines: bool,
    pub discarded: bool,
    pub pause_generation: u64,
    pub dispatch_paused: bool,
    pub pause_anchor: Option<[u8; 32]>,
    pub quorum_complete: bool,
    pub observed_broadcast: bool,
    pub broadcast_attempted_at: Option<u64>,
    /// D9: this device stopped working on the payment.
    pub local_stopped: bool,
}

impl ReducedProposal {
    /// No longer worked on by this device: closed by declines or stopped here.
    pub(crate) fn work_closed(&self) -> bool {
        self.closed_declines || self.local_stopped
    }
}

impl Default for ReducedProposal {
    fn default() -> Self {
        Self {
            incarnation: 1,
            generation: 1,
            revision: 1,
            origin: None,
            declines: BTreeMap::new(),
            closed_declines: false,
            discarded: false,
            pause_generation: 0,
            dispatch_paused: false,
            pause_anchor: None,
            quorum_complete: false,
            observed_broadcast: false,
            broadcast_attempted_at: None,
            local_stopped: false,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct ReducedResume {
    pub txid: [u8; 32],
    pub pause_generation: u64,
    pub review_commitment: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct ReducedNotice {
    pub txid: [u8; 32],
    pub cause: ClosureCause,
}

/// Canonical, versioned reduced state. The map serializer writes sorted pairs
/// rather than JSON object keys for binary IDs and rejects duplicate keys.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct LifecycleSnapshot {
    pub version: u8,
    #[serde(with = "crate::store::checkpoint_codec::map")]
    pub proposals: BTreeMap<[u8; 32], ReducedProposal>,
    #[serde(with = "crate::store::checkpoint_codec::map")]
    pub preparations: BTreeMap<[u8; 32], PreparationAssociation>,
    #[serde(with = "crate::store::checkpoint_codec::map")]
    pub resumes: BTreeMap<[u8; 32], ReducedResume>,
    #[serde(with = "crate::store::checkpoint_codec::map")]
    pub notices: BTreeMap<u64, ReducedNotice>,
    pub notices_ack: u64,
    pub notice_allocator_floor: u64,
}

impl Default for LifecycleSnapshot {
    fn default() -> Self {
        Self {
            version: 1,
            proposals: BTreeMap::new(),
            preparations: BTreeMap::new(),
            resumes: BTreeMap::new(),
            notices: BTreeMap::new(),
            notices_ack: 0,
            notice_allocator_floor: 0,
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct LifecycleState {
    snapshot: LifecycleSnapshot,
}

impl LifecycleState {
    #[cfg(test)]
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn snapshot(&self) -> LifecycleSnapshot {
        self.snapshot.clone()
    }

    pub(crate) fn proposal(&self, txid: &[u8; 32]) -> Option<&ReducedProposal> {
        self.snapshot.proposals.get(txid)
    }

    pub(crate) fn preparation(&self, intent: &[u8; 32]) -> Option<&PreparationAssociation> {
        self.snapshot.preparations.get(intent)
    }

    pub(crate) fn resume(&self, operation: &[u8; 32]) -> Option<ReducedResume> {
        self.snapshot.resumes.get(operation).copied()
    }

    pub(crate) fn notice_for(&self, txid: &[u8; 32], cause: ClosureCause) -> Option<u64> {
        self.snapshot.notices.iter().find_map(|(sequence, notice)| {
            (notice.txid == *txid && notice.cause == cause).then_some(*sequence)
        })
    }

    pub(crate) fn notice_high_water(&self) -> u64 {
        self.snapshot
            .notice_allocator_floor
            .max(self.snapshot.notices_ack)
    }

    /// An exact authorization can recreate a later private incarnation after
    /// an earlier never-published draft was discarded. It cannot clear decline
    /// or closure, and it does not mint a new approval.
    pub(crate) fn authorized(
        &mut self,
        txid: [u8; 32],
        incarnation: u64,
    ) -> Result<(), LifecycleError> {
        if incarnation == 0 {
            // Historical external executions used a zero sentinel. Their
            // exact approval is retained separately; no incarnation advances.
            return Ok(());
        }
        let state = self.snapshot.proposals.entry(txid).or_default();
        if state.incarnation < incarnation {
            state.discarded = false;
            state.incarnation = incarnation;
        }
        Ok(())
    }

    /// Canonical semantic records for materializing proof rows. These are not
    /// the original chronology, and SQLite's durable generation/revision must
    /// be projected from `snapshot()` rather than inferred from this sequence.
    #[allow(clippy::single_element_loop)]
    pub(crate) fn records(&self) -> Vec<LifecycleJournal> {
        let mut records = Vec::new();
        records.extend(
            self.snapshot
                .preparations
                .values()
                .cloned()
                .map(LifecycleJournal::PreparationIntent),
        );
        for (txid, proposal) in &self.snapshot.proposals {
            if let Some(terms) = &proposal.origin {
                records.push(LifecycleJournal::Origin {
                    txid: *txid,
                    terms: terms.clone(),
                });
            }
            for (slot, decline) in &proposal.declines {
                if decline.peer_first && decline.local {
                    records.push(LifecycleJournal::Decline {
                        txid: *txid,
                        decline: DeclineProof {
                            slot: *slot,
                            proof: decline.proof.clone(),
                        },
                        local: false,
                        operation_id: None,
                    });
                }
                records.push(LifecycleJournal::Decline {
                    txid: *txid,
                    decline: DeclineProof {
                        slot: *slot,
                        proof: decline.proof.clone(),
                    },
                    local: decline.local,
                    operation_id: decline.operation_id,
                });
            }
            for cause in [ClosureCause::Declines] {
                let closed = match cause {
                    ClosureCause::Declines => proposal.closed_declines,
                };
                if closed {
                    let notice = self.notice_for(txid, cause);
                    records.push(LifecycleJournal::ClosureRecorded {
                        txid: *txid,
                        cause,
                        notice,
                    });
                }
            }
            if proposal.pause_generation > 0 {
                records.push(LifecycleJournal::DispatchPause {
                    txid: *txid,
                    generation: proposal.pause_generation,
                    paused: proposal.dispatch_paused,
                    anchor: proposal.pause_anchor.unwrap_or([0; 32]),
                });
            }
            if proposal.quorum_complete {
                records.push(LifecycleJournal::Quorum { txid: *txid });
            }
            if proposal.observed_broadcast {
                records.push(LifecycleJournal::Observed { txid: *txid });
            }
            if let Some(at) = proposal.broadcast_attempted_at {
                records.push(LifecycleJournal::BroadcastAttempt { txid: *txid, at });
            }
            if proposal.discarded {
                records.push(LifecycleJournal::Discard {
                    txid: *txid,
                    incarnation: proposal.incarnation,
                });
            }
            if proposal.local_stopped {
                records.push(LifecycleJournal::LocalStop { txid: *txid });
            }
        }
        records.extend(self.snapshot.resumes.iter().map(|(operation_id, receipt)| {
            LifecycleJournal::ResumeOperation {
                operation_id: *operation_id,
                txid: receipt.txid,
                pause_generation: receipt.pause_generation,
                review_commitment: receipt.review_commitment,
            }
        }));
        if self.snapshot.notices_ack > 0 {
            records.push(LifecycleJournal::NoticeAcknowledged {
                high_water: self.snapshot.notices_ack,
            });
        }
        records
    }

    pub(crate) fn from_snapshot(snapshot: LifecycleSnapshot) -> Result<Self, LifecycleError> {
        if snapshot.version != 1 || snapshot.notices_ack > snapshot.notice_allocator_floor {
            return Err(LifecycleError::InvalidRecord);
        }
        if snapshot
            .notices
            .keys()
            .any(|sequence| *sequence == 0 || *sequence > snapshot.notice_allocator_floor)
        {
            return Err(LifecycleError::InvalidRecord);
        }
        let mut notice_txids = BTreeSet::new();
        for notice in snapshot.notices.values() {
            if !notice_txids.insert(notice.txid) {
                return Err(LifecycleError::ConflictingRecord);
            }
            let Some(proposal) = snapshot.proposals.get(&notice.txid) else {
                return Err(LifecycleError::InvalidRecord);
            };
            if !matches!(notice.cause, ClosureCause::Declines if proposal.closed_declines) {
                return Err(LifecycleError::InvalidRecord);
            }
        }
        for (intent, association) in &snapshot.preparations {
            if *intent != association.intent_id || association.incarnation == 0 {
                return Err(LifecycleError::InvalidRecord);
            }
        }
        let mut decline_operations = BTreeMap::new();
        for (txid, proposal) in &snapshot.proposals {
            if proposal.incarnation == 0
                || proposal.generation == 0
                || proposal.revision == 0
                || proposal.declines.len() > 20
                || proposal
                    .origin
                    .as_ref()
                    .is_some_and(|origin| origin.proof.is_empty() || origin.proof.len() > 512)
                || (proposal.pause_generation > 0 && proposal.pause_anchor.is_none())
            {
                return Err(LifecycleError::InvalidRecord);
            }
            for (slot, decline) in &proposal.declines {
                if *slot >= 20
                    || decline.proof.is_empty()
                    || decline.proof.len() > 512
                    || (!decline.local && !decline.peer_first)
                {
                    return Err(LifecycleError::InvalidRecord);
                }
                if let Some(id) = decline.operation_id {
                    if decline_operations.insert(id, (*txid, *slot)).is_some() {
                        return Err(LifecycleError::ConflictingRecord);
                    }
                }
            }
        }
        Ok(Self { snapshot })
    }

    #[cfg(test)]
    pub(crate) fn apply_all<'a>(
        &mut self,
        records: impl IntoIterator<Item = &'a LifecycleJournal>,
    ) -> Result<(), LifecycleError> {
        for record in records {
            self.apply(record)?;
        }
        Ok(())
    }

    pub(crate) fn apply(&mut self, record: &LifecycleJournal) -> Result<(), LifecycleError> {
        match record {
            LifecycleJournal::PreparationIntent(association) => {
                if association.incarnation == 0 {
                    return Err(LifecycleError::InvalidRecord);
                }
                match self.snapshot.preparations.get(&association.intent_id) {
                    Some(existing) if existing != association => {
                        Err(LifecycleError::ConflictingRecord)
                    }
                    Some(_) => Ok(()),
                    None => {
                        self.snapshot
                            .preparations
                            .insert(association.intent_id, association.clone());
                        Ok(())
                    }
                }
            }
            LifecycleJournal::Origin { txid, terms } => {
                if terms.proof.is_empty() || terms.proof.len() > 512 {
                    return Err(LifecycleError::InvalidRecord);
                }
                let state = self.snapshot.proposals.entry(*txid).or_default();
                match &state.origin {
                    Some(existing) if existing != terms => Err(LifecycleError::ConflictingRecord),
                    Some(_) => Ok(()),
                    None => {
                        state.generation = state
                            .generation
                            .checked_add(1)
                            .ok_or(LifecycleError::Overflow)?;
                        state.revision = state
                            .revision
                            .checked_add(1)
                            .ok_or(LifecycleError::Overflow)?;
                        state.origin = Some(terms.clone());
                        Ok(())
                    }
                }
            }
            LifecycleJournal::Decline {
                txid,
                decline,
                local,
                operation_id,
            } => {
                if decline.slot >= 20 || decline.proof.is_empty() || decline.proof.len() > 512 {
                    return Err(LifecycleError::InvalidRecord);
                }
                if let Some(id) = operation_id {
                    for (existing_txid, proposal) in &self.snapshot.proposals {
                        for (slot, existing) in &proposal.declines {
                            if existing.operation_id == Some(*id)
                                && (*existing_txid != *txid || *slot != decline.slot)
                            {
                                return Err(LifecycleError::ConflictingRecord);
                            }
                        }
                    }
                }
                let state = self.snapshot.proposals.entry(*txid).or_default();
                let prior = state.declines.get(&decline.slot);
                if prior.is_some_and(|prior| {
                    prior.proof != decline.proof
                        || prior.operation_id.is_some()
                            && operation_id.is_some()
                            && prior.operation_id != *operation_id
                }) {
                    return Err(LifecycleError::ConflictingRecord);
                }
                let added = prior.is_none();
                let newly_local = *local && prior.is_none_or(|prior| !prior.local);
                if added || newly_local {
                    state.generation = state
                        .generation
                        .checked_add(1)
                        .ok_or(LifecycleError::Overflow)?;
                    state.revision = state
                        .revision
                        .checked_add(1)
                        .ok_or(LifecycleError::Overflow)?;
                }
                let next = ReducedDecline {
                    proof: decline.proof.clone(),
                    local: *local || prior.is_some_and(|prior| prior.local),
                    operation_id: prior.and_then(|prior| prior.operation_id).or(*operation_id),
                    peer_first: prior.map_or(!*local, |prior| prior.peer_first),
                };
                state.declines.insert(decline.slot, next);
                Ok(())
            }
            LifecycleJournal::Closure { txid, cause }
            | LifecycleJournal::ClosureRecorded {
                txid,
                cause,
                notice: _,
            } => {
                if let Some(state) = self.snapshot.proposals.get(txid) {
                    let already_closed = match cause {
                        ClosureCause::Declines => state.closed_declines,
                    };
                    if !already_closed
                        && (state.generation == u64::MAX || state.revision == u64::MAX)
                    {
                        return Err(LifecycleError::Overflow);
                    }
                }
                if let LifecycleJournal::ClosureRecorded {
                    notice: Some(sequence),
                    ..
                } = record
                {
                    self.issue_notice(*sequence, *txid, *cause)?;
                }
                let state = self.snapshot.proposals.entry(*txid).or_default();
                let closed = match cause {
                    ClosureCause::Declines => &mut state.closed_declines,
                };
                if !*closed {
                    state.generation = state
                        .generation
                        .checked_add(1)
                        .ok_or(LifecycleError::Overflow)?;
                    state.revision = state
                        .revision
                        .checked_add(1)
                        .ok_or(LifecycleError::Overflow)?;
                    *closed = true;
                }
                Ok(())
            }
            LifecycleJournal::DispatchPause {
                txid,
                generation,
                paused,
                anchor,
            } => {
                let state = self.snapshot.proposals.entry(*txid).or_default();
                if *generation > state.pause_generation {
                    state.revision = state
                        .revision
                        .checked_add(1)
                        .ok_or(LifecycleError::Overflow)?;
                    state.pause_generation = *generation;
                    state.dispatch_paused = *paused;
                    state.pause_anchor = Some(*anchor);
                } else if *generation == state.pause_generation
                    && (state.dispatch_paused != *paused || state.pause_anchor != Some(*anchor))
                {
                    return Err(LifecycleError::ConflictingRecord);
                }
                Ok(())
            }
            LifecycleJournal::Discard { txid, incarnation } => {
                if *incarnation == 0 {
                    return Err(LifecycleError::InvalidRecord);
                }
                let state = self.snapshot.proposals.entry(*txid).or_default();
                if *incarnation > state.incarnation {
                    state.incarnation = *incarnation;
                }
                if *incarnation == state.incarnation && !state.discarded {
                    state.generation = state
                        .generation
                        .checked_add(1)
                        .ok_or(LifecycleError::Overflow)?;
                    state.revision = state
                        .revision
                        .checked_add(1)
                        .ok_or(LifecycleError::Overflow)?;
                    state.discarded = true;
                }
                Ok(())
            }
            LifecycleJournal::Quorum { txid } => {
                let state = self.snapshot.proposals.entry(*txid).or_default();
                if !state.quorum_complete {
                    state.revision = state
                        .revision
                        .checked_add(1)
                        .ok_or(LifecycleError::Overflow)?;
                    state.quorum_complete = true;
                }
                Ok(())
            }
            LifecycleJournal::Observed { txid } => {
                self.snapshot
                    .proposals
                    .entry(*txid)
                    .or_default()
                    .observed_broadcast = true;
                Ok(())
            }
            LifecycleJournal::BroadcastAttempt { txid, at } => {
                let state = self.snapshot.proposals.entry(*txid).or_default();
                state.broadcast_attempted_at =
                    Some(state.broadcast_attempted_at.unwrap_or(0).max(*at));
                Ok(())
            }
            LifecycleJournal::ResumeOperation {
                operation_id,
                txid,
                pause_generation,
                review_commitment,
            } => {
                let receipt = ReducedResume {
                    txid: *txid,
                    pause_generation: *pause_generation,
                    review_commitment: *review_commitment,
                };
                match self.snapshot.resumes.get(operation_id) {
                    Some(existing) if existing != &receipt => {
                        Err(LifecycleError::ConflictingRecord)
                    }
                    Some(_) => Ok(()),
                    None => {
                        self.snapshot.resumes.insert(*operation_id, receipt);
                        Ok(())
                    }
                }
            }
            LifecycleJournal::NoticeAcknowledged { high_water } => {
                self.snapshot.notices_ack = self.snapshot.notices_ack.max(*high_water);
                self.snapshot.notice_allocator_floor =
                    self.snapshot.notice_allocator_floor.max(*high_water);
                Ok(())
            }
            LifecycleJournal::LocalStop { txid } => {
                let state = self.snapshot.proposals.entry(*txid).or_default();
                if !state.local_stopped {
                    state.generation = state
                        .generation
                        .checked_add(1)
                        .ok_or(LifecycleError::Overflow)?;
                    state.revision = state
                        .revision
                        .checked_add(1)
                        .ok_or(LifecycleError::Overflow)?;
                    state.local_stopped = true;
                }
                Ok(())
            }
        }
    }

    /// S17: the payment and every receipt naming it leave the reduced state.
    /// Its useful facts were copied into the settlement history first. The
    /// notice allocator floor stays, so a notice number is never reused.
    pub(crate) fn settle(&mut self, txid: [u8; 32]) -> Result<(), LifecycleError> {
        self.snapshot.proposals.remove(&txid);
        self.snapshot
            .notices
            .retain(|_, notice| notice.txid != txid);
        self.snapshot
            .resumes
            .retain(|_, resume| resume.txid != txid);
        self.snapshot
            .preparations
            .retain(|_, preparation| preparation.txid != txid);
        Ok(())
    }

    fn issue_notice(
        &mut self,
        sequence: u64,
        txid: [u8; 32],
        cause: ClosureCause,
    ) -> Result<(), LifecycleError> {
        if sequence == 0 {
            return Err(LifecycleError::InvalidRecord);
        }
        let notice = ReducedNotice { txid, cause };
        if self
            .snapshot
            .notices
            .iter()
            .any(|(existing_sequence, existing)| {
                existing.txid == txid && (*existing_sequence != sequence || *existing != notice)
            })
        {
            return Err(LifecycleError::ConflictingRecord);
        }
        match self.snapshot.notices.get(&sequence) {
            Some(existing) if *existing != notice => Err(LifecycleError::ConflictingRecord),
            Some(_) => Ok(()),
            None => {
                self.snapshot.notices.insert(sequence, notice);
                self.snapshot.notice_allocator_floor =
                    self.snapshot.notice_allocator_floor.max(sequence);
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_notice_identity_and_ack_survive_snapshot() {
        let mut state = LifecycleState::new();
        let txid = [7; 32];
        state
            .apply(&LifecycleJournal::ClosureRecorded {
                txid,
                cause: ClosureCause::Declines,
                notice: Some(9),
            })
            .unwrap();
        state
            .apply(&LifecycleJournal::NoticeAcknowledged { high_water: 9 })
            .unwrap();
        let restored = LifecycleState::from_snapshot(state.snapshot()).unwrap();
        assert_eq!(restored, state);
        assert_eq!(restored.snapshot.notice_allocator_floor, 9);
        assert_eq!(restored.snapshot.notices_ack, 9);
    }

    #[test]
    fn conflicting_notice_number_or_transaction_is_refused() {
        let mut state = LifecycleState::new();
        state
            .apply(&LifecycleJournal::ClosureRecorded {
                txid: [1; 32],
                cause: ClosureCause::Declines,
                notice: Some(1),
            })
            .unwrap();
        assert_eq!(
            state.apply(&LifecycleJournal::ClosureRecorded {
                txid: [2; 32],
                cause: ClosureCause::Declines,
                notice: Some(1),
            }),
            Err(LifecycleError::ConflictingRecord)
        );
        assert_eq!(state.snapshot.notices.len(), 1);
    }

    #[test]
    fn decline_and_preparation_receipts_are_exact() {
        let mut state = LifecycleState::new();
        let first = LifecycleJournal::Decline {
            txid: [1; 32],
            decline: DeclineProof {
                slot: 0,
                proof: vec![8; 135],
            },
            local: true,
            operation_id: Some([9; 32]),
        };
        state.apply(&first).unwrap();
        state.apply(&first).unwrap();
        assert_eq!(state.proposal(&[1; 32]).unwrap().declines.len(), 1);
        assert_eq!(
            state.apply(&LifecycleJournal::Decline {
                txid: [2; 32],
                decline: DeclineProof {
                    slot: 0,
                    proof: vec![8; 135]
                },
                local: true,
                operation_id: Some([9; 32]),
            }),
            Err(LifecycleError::ConflictingRecord)
        );
    }

    #[test]
    fn every_lifecycle_variant_survives_canonical_record_projection() {
        let txid = [4; 32];
        let mut state = LifecycleState::new();
        let records = vec![
            LifecycleJournal::PreparationIntent(PreparationAssociation {
                intent_id: [1; 32],
                request_digest: [2; 32],
                txid,
                incarnation: 1,
            }),
            LifecycleJournal::Origin {
                txid,
                terms: OriginTerms {
                    proof: vec![2; 166],
                    terms_id: [5; 32],
                    header_digest: [5; 32],
                },
            },
            LifecycleJournal::Decline {
                txid,
                decline: DeclineProof {
                    slot: 1,
                    proof: vec![2; 135],
                },
                local: true,
                operation_id: Some([6; 32]),
            },
            LifecycleJournal::ClosureRecorded {
                txid,
                cause: ClosureCause::Declines,
                notice: Some(7),
            },
            LifecycleJournal::DispatchPause {
                txid,
                generation: 2,
                paused: true,
                anchor: [8; 32],
            },
            LifecycleJournal::Quorum { txid },
            LifecycleJournal::Observed { txid },
            LifecycleJournal::BroadcastAttempt { txid, at: 100 },
            LifecycleJournal::ResumeOperation {
                operation_id: [9; 32],
                txid,
                pause_generation: 2,
                review_commitment: [10; 32],
            },
            LifecycleJournal::NoticeAcknowledged { high_water: 7 },
            LifecycleJournal::Discard {
                txid,
                incarnation: 2,
            },
            LifecycleJournal::Closure {
                txid: [11; 32],
                cause: ClosureCause::Declines,
            },
            LifecycleJournal::LocalStop { txid: [12; 32] },
        ];
        state.apply_all(&records).unwrap();
        let mut projected = LifecycleState::new();
        projected.apply_all(&state.records()).unwrap();
        assert_eq!(projected, state);
        let encoded = serde_json::to_vec(&state.snapshot()).unwrap();
        let restored: LifecycleSnapshot = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(LifecycleState::from_snapshot(restored).unwrap(), state);
    }

    #[test]
    fn settlement_removes_the_payment_and_every_receipt_that_names_it() {
        let txid = [4; 32];
        let other = [5; 32];
        let mut state = LifecycleState::new();
        state
            .apply_all(&[
                LifecycleJournal::PreparationIntent(PreparationAssociation {
                    intent_id: [1; 32],
                    request_digest: [2; 32],
                    txid,
                    incarnation: 1,
                }),
                LifecycleJournal::PreparationIntent(PreparationAssociation {
                    intent_id: [3; 32],
                    request_digest: [2; 32],
                    txid: other,
                    incarnation: 1,
                }),
                LifecycleJournal::Decline {
                    txid,
                    decline: DeclineProof {
                        slot: 1,
                        proof: vec![2; 135],
                    },
                    local: true,
                    operation_id: Some([6; 32]),
                },
                LifecycleJournal::ClosureRecorded {
                    txid,
                    cause: ClosureCause::Declines,
                    notice: Some(7),
                },
                LifecycleJournal::ClosureRecorded {
                    txid: other,
                    cause: ClosureCause::Declines,
                    notice: Some(8),
                },
                LifecycleJournal::ResumeOperation {
                    operation_id: [9; 32],
                    txid,
                    pause_generation: 2,
                    review_commitment: [10; 32],
                },
                LifecycleJournal::NoticeAcknowledged { high_water: 7 },
            ])
            .unwrap();
        state.settle(txid).unwrap();
        let snapshot = state.snapshot();
        assert!(!snapshot.proposals.contains_key(&txid));
        assert!(snapshot.proposals.contains_key(&other));
        assert!(snapshot.notices.values().all(|n| n.txid != txid));
        assert_eq!(snapshot.notices.len(), 1);
        assert!(snapshot.resumes.is_empty());
        assert_eq!(snapshot.preparations.len(), 1);
        assert_eq!(
            snapshot.notice_allocator_floor, 8,
            "notice numbers are never reused"
        );
        assert_eq!(snapshot.notices_ack, 7);
        assert_eq!(LifecycleState::from_snapshot(snapshot).unwrap(), state);
        let mut replayed = LifecycleState::new();
        replayed.apply_all(&state.records()).unwrap();
        assert_eq!(replayed.snapshot().proposals, state.snapshot().proposals);
    }

    #[test]
    fn peer_then_local_decline_keeps_its_two_generation_steps() {
        let txid = [17; 32];
        let proof = DeclineProof {
            slot: 2,
            proof: vec![9; 135],
        };
        let mut state = LifecycleState::new();
        state
            .apply(&LifecycleJournal::Decline {
                txid,
                decline: proof.clone(),
                local: false,
                operation_id: None,
            })
            .unwrap();
        state
            .apply(&LifecycleJournal::Decline {
                txid,
                decline: proof,
                local: true,
                operation_id: Some([18; 32]),
            })
            .unwrap();
        assert_eq!(state.proposal(&txid).unwrap().generation, 3);
        let mut replay = LifecycleState::new();
        replay.apply_all(&state.records()).unwrap();
        assert_eq!(replay, state);
    }
}
