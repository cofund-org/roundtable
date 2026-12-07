//! Native proposal lifecycle, exact action authority, and compact projections.
use super::*;
use crate::envelope::open::open_minted_wrap;
use crate::motion::header::Header;
use crate::store::latch::{ChainProof, LatchState};
use crate::store::orderings::RetainedArtifact;
use crate::store::proposals::{
    ClosureNoticeSummary, DeclineProof, ExactAuthorization, MotionFilter, MotionIndexUpdate,
    MotionPage, MotionPageRequest, OriginTerms, ProposalLifecycle,
};
use crate::table::proposal_lifecycle::{DeclineStatement, OriginStamp};
use crate::table::seams::{
    ChainSnapshot, ChainView, InputChainObservation, InputChainState, WalletView,
};

#[cfg(test)]
#[path = "publication_check_observer.rs"]
pub(super) mod check_observer;

/// S17: the first fresh chain fact that settles a payment: this payment, or
/// any transaction spending one of its exact inputs, at `latch::RELEASE_DEPTH`.
/// A stale observation, a mempool spend or a spend without a confirming block
/// proves nothing.
fn settlement_proof(
    txid: &bitcoin::Txid,
    inputs: &std::collections::BTreeSet<bitcoin::OutPoint>,
    observation: &ChainSnapshot,
    facts: &[InputChainObservation],
) -> Option<ChainProof> {
    let own = ChainProof {
        spender: *txid,
        confirmations: observation.confirmations,
        is_fresh: observation.is_fresh,
    };
    if own.releases() {
        return Some(own);
    }
    // Adapters without per-input facts still report the inputs' spender.
    if let (Some(spender), Some(confirmations)) =
        (observation.spender, observation.spender_confirmations)
    {
        let proof = ChainProof {
            spender,
            confirmations,
            is_fresh: observation.is_fresh,
        };
        if proof.releases() {
            return Some(proof);
        }
    }
    facts
        .iter()
        .filter(|fact| inputs.contains(&fact.outpoint))
        .find_map(|fact| match fact.state {
            InputChainState::Spent {
                txid: spender,
                confirmations,
                block: Some(_),
            } => {
                let proof = ChainProof {
                    spender,
                    confirmations,
                    is_fresh: observation.is_fresh,
                };
                proof.releases().then_some(proof)
            }
            _ => None,
        })
}

impl Member {
    /// Read one bounded verified metadata row without decoding its PSBT.
    pub fn proposal_summary(
        &self,
        txid: &bitcoin::Txid,
    ) -> Result<Option<crate::store::proposals::MotionSummary>, SpendError> {
        Ok(self.ledger.motion_summary(txid)?)
    }
    /// Payments that still owe this device private signing work. A chain pass
    /// checks these before paging through history, so a long history never
    /// delays signing (P7). Bounded by the payment capacity.
    pub fn signing_owed_payments(&self) -> Result<Vec<bitcoin::Txid>, SpendError> {
        Ok(self.ledger.fixed_owed_payments()?)
    }
    #[cfg(test)]
    /// Read native current, attention, and capacity aggregates.
    pub fn proposal_counts(&self) -> Result<crate::store::proposals::ProposalCounts, SpendError> {
        Ok(self.ledger.proposal_counts_at(self.identity.my_slot)?)
    }
    /// Counts for this device's ordinary proposal badges, excluding locally
    /// hidden proposals without changing any protocol work selector.
    pub fn display_proposal_counts(
        &self,
    ) -> Result<crate::store::proposals::ProposalCounts, SpendError> {
        Ok(self
            .ledger
            .display_proposal_counts_at(self.identity.my_slot)?)
    }

    /// Report dispatch work across every current proposal, independent of UI pages.
    pub fn has_proposal_dispatch_work(&self) -> Result<bool, SpendError> {
        Ok(!self
            .ledger
            .motion_page_at(&MotionPageRequest {
                limit: 1,
                filter: MotionFilter::DispatchReady,
                ..Default::default()
            })?
            .items
            .is_empty())
    }
    /// Read independently indexed exact input identities.
    pub fn proposal_inputs(
        &self,
        txid: &bitcoin::Txid,
    ) -> Result<Vec<bitcoin::OutPoint>, SpendError> {
        Ok(self.ledger.indexed_inputs(txid)?)
    }
    /// Check whether durable evidence still permits private draft disposal.
    pub fn proposal_is_private(&self, txid: &bitcoin::Txid) -> Result<bool, SpendError> {
        Ok(self.ledger.is_private_preparation(txid)?)
    }
    /// Read a disposable private-draft hint without parsing a transaction.
    pub fn proposal_private_hint(&self, txid: &bitcoin::Txid) -> Result<bool, SpendError> {
        Ok(self.ledger.private_preparation_hint(txid)?)
    }
    /// Remember an explicit human Review visit for subsequent closure notices.
    pub fn remember_proposal_viewed(&mut self, txid: &bitcoin::Txid) -> Result<(), SpendError> {
        Ok(self.ledger.mark_proposal_live(txid)?)
    }
    /// Hide a proposal from this device's ordinary lists and badges. Existing
    /// signing, relay, reservation and Bitcoin observation policy continues.
    pub fn hide_proposal(&mut self, txid: &bitcoin::Txid) -> Result<(), SpendError> {
        Ok(self.ledger.hide_proposal(txid)?)
    }
    /// Restore a locally hidden proposal to this device's ordinary lists.
    pub fn restore_proposal(&mut self, txid: &bitcoin::Txid) -> Result<(), SpendError> {
        Ok(self.ledger.restore_proposal(txid)?)
    }
    /// Read exact local presentation state, including new verified activity.
    pub fn proposal_dismissal(
        &self,
        txid: &bitcoin::Txid,
    ) -> Result<crate::store::ProposalDismissal, SpendError> {
        Ok(self.ledger.proposal_dismissal(txid)?)
    }
    /// Positive proof that this exact review's local approval was committed.
    /// Received signature evidence and unavailable/uncertain stores are not consent.
    pub fn approval_saved_for_review(&self, review: &ReviewedPayment) -> Result<bool, SpendError> {
        self.ensure_usable()?;
        let Some(auth) = self.ledger.exact_authorization(&review.txid())? else {
            return Ok(false);
        };
        let mut expected = review.inputs.clone();
        expected.sort_unstable();
        let mut actual = auth.outpoints;
        actual.sort_unstable();
        Ok(!auth.recovered
            && auth.state != LatchState::Released
            && auth.incarnation == review.incarnation
            && auth.baseline_commitment == review.baseline_commitment
            && auth.review_commitment
                == review
                    .payment_commitment
                    .unwrap_or_else(|| self.exact_review_commitment(review))
            && auth.terms_id == review.terms_id
            && actual == expected)
    }

    /// D9: whether this device may stop working on `txid`: it approved or
    /// proposed it here, nobody finished it, and its delivery window is over.
    /// A stop sends nothing and does not withdraw consent.
    pub fn payment_work_stoppable(
        &self,
        txid: &bitcoin::Txid,
        now: u64,
    ) -> Result<bool, SpendError> {
        self.ensure_usable()?;
        if self.ledger.is_settled(txid)? {
            return Ok(false);
        }
        let Some(state) = self.ledger.proposal_lifecycle(txid)? else {
            return Ok(false);
        };
        if state.local_stopped
            || state.closed()
            || state.local_declined
            || state.discarded
            || state.quorum_complete
            || state.observed_broadcast
            || state.chain_own_present
        {
            return Ok(false);
        }
        if self
            .ledger
            .exact_authorization(txid)?
            .is_none_or(|a| a.recovered)
        {
            return Ok(false);
        }
        Ok(self
            .ledger
            .signing_delivery_episode(txid)?
            .is_none_or(|e| !e.running() || e.expired(now)))
    }

    /// D9: stop working on a payment nobody finished (see
    /// `payment_work_stoppable`). Its place is freed, its delivery and
    /// republication stop, and a later completion is still recognised.
    pub fn stop_payment_work(&mut self, txid: &bitcoin::Txid, now: u64) -> Result<(), SpendError> {
        if !self.payment_work_stoppable(txid, now)? {
            return Err(SpendError::Store(
                crate::store::LedgerError::ProposalIneligible,
            ));
        }
        self.ledger.stop_payment_work(txid)?;
        self.spend_cache.remove(txid);
        self.fixed_session_turn.remove(txid);
        Ok(())
    }

    /// History of a payment this device settled (S17). Presentation only.
    pub fn settled_payment(
        &self,
        txid: &bitcoin::Txid,
    ) -> Result<Option<crate::store::proposals::SettledPayment>, SpendError> {
        Ok(self.ledger.settled_payment(txid)?)
    }

    /// Check durable signing, quorum, execution, and lifecycle guards for Decline.
    pub fn proposal_decline_eligible(&self, txid: &bitcoin::Txid) -> Result<bool, SpendError> {
        if self.ledger.is_private_preparation(txid)? {
            return Ok(false);
        }
        let state = self
            .ledger
            .proposal_lifecycle(txid)?
            .ok_or(SpendError::NoSuchMotion)?;
        let stored = self.ledger.motion(txid)?.ok_or(SpendError::NoSuchMotion)?;
        Ok(state.permits_signing()
            && !state.own_cells
            && !state.quorum_complete
            && !state.observed_broadcast
            && !state.broadcast_attempted
            && !self.ledger.has_signing_intent(txid)
            && stored.broadcast_attempted_at.is_none()
            // A restored or copied device may hold this seat's own approval or
            // plan from the relays before it has processed it: the seat
            // already consented, so a decline would contradict its signature.
            && !self.ledger.fixed_own_object_held(txid, self.identity.my_slot)?)
    }
    /// Commit to the immutable native review, including its proposal incarnation.
    pub fn review_authority_id(&self, review: &ReviewedPayment) -> [u8; 32] {
        self.exact_review_commitment(review)
    }

    /// Read retained original terms and monotonic proposal closure evidence.
    pub fn proposal_lifecycle(
        &self,
        txid: &bitcoin::Txid,
    ) -> Result<Option<ProposalLifecycle>, SpendError> {
        Ok(self.ledger.proposal_lifecycle(txid)?)
    }

    /// Revision of the visible and dismissed history collections in this opening.
    pub fn proposal_collection_revision(&self) -> Result<u64, SpendError> {
        Ok(self.ledger.proposal_collection_revision()?)
    }

    /// Membership and ordering of the selected history filter.
    pub fn proposal_window_revision(&self, dismissed: bool) -> Result<u64, SpendError> {
        Ok(self.ledger.proposal_window_revision(dismissed)?)
    }

    /// Read one stable native metadata page.
    pub fn proposal_page(&self, request: &MotionPageRequest) -> Result<MotionPage, SpendError> {
        Ok(self.ledger.motion_page(request)?)
    }
    /// Read action visibility at the explicit native clock without awaiting a sweep.
    pub fn proposal_page_at(&self, request: &MotionPageRequest) -> Result<MotionPage, SpendError> {
        Ok(self.ledger.motion_page_at(request)?)
    }
    /// Read a bounded bidirectional window using stable proposal sequence keys.
    pub fn proposal_window_at(
        &self,
        request: &MotionPageRequest,
        before: bool,
    ) -> Result<crate::store::proposals::MotionWindow, SpendError> {
        Ok(self.ledger.motion_window_at(request, before)?)
    }
    /// Mark presentation inspection complete even for an unsupported output shape.
    pub fn mark_proposal_details_checked(
        &mut self,
        txid: &bitcoin::Txid,
    ) -> Result<(), SpendError> {
        Ok(self.ledger.mark_proposal_details_checked(txid)?)
    }

    /// Read a bounded page of proposals naming the same indexed inputs.
    pub fn proposal_overlaps(
        &self,
        txid: &bitcoin::Txid,
        request: &MotionPageRequest,
    ) -> Result<MotionPage, SpendError> {
        let inputs = self.ledger.indexed_inputs(txid)?;
        Ok(self.ledger.overlapping_motion_page(&inputs, request)?)
    }

    /// Closure badges for this device's ordinary visible proposals only.
    pub fn proposal_display_notices(&self) -> Result<ClosureNoticeSummary, SpendError> {
        Ok(self.ledger.proposal_display_closure_notices()?)
    }

    /// Durably acknowledge all closure notices through the displayed sequence.
    pub fn acknowledge_proposal_closures(&mut self, high_water: u64) -> Result<(), SpendError> {
        Ok(self.ledger.acknowledge_proposal_closures(high_water)?)
    }

    /// Discard only an unpublished, unsigned private draft of this incarnation.
    pub fn discard_preparation(
        &mut self,
        txid: &bitcoin::Txid,
        incarnation: u64,
    ) -> Result<(), SpendError> {
        if self.musig2_policy().is_some() {
            self.formed_musig2()?;
        }
        self.ledger.discard_private_preparation(txid, incarnation)?;
        self.spend_cache.remove(txid);
        Ok(())
    }

    pub(super) fn original_terms_for_preparation(
        &self,
        header: &Header,
        now: u64,
    ) -> Result<OriginTerms, SpendError> {
        if let Some(state) = self.ledger.proposal_lifecycle(&header.txid)? {
            if state.closed() {
                return Err(LedgerError::ProposalClosed.into());
            }
            if let Some(origin) = state.origin {
                return Ok(origin);
            }
        }
        let stamp = OriginStamp::sign_for_profile(
            &self.context,
            header,
            self.identity.my_slot,
            now,
            &self.seal.secret,
            self.ledger.current_configuration_id()?,
        )
        .map_err(|_| SpendError::InvalidPayment)?;
        Ok(OriginTerms {
            proof: stamp.encode(),
            terms_id: stamp.terms_id(),
            header_digest: stamp.header_digest(),
        })
    }

    pub(super) fn proposal_payload(
        &self,
        header: &Header,
        psbt: &[u8],
    ) -> Result<Payload, SpendError> {
        let state = self
            .ledger
            .proposal_lifecycle(&header.txid)?
            .ok_or(SpendError::NoSuchMotion)?;
        Ok(match state.origin {
            Some(origin) => Payload::PsbtWithTerms {
                wallet_id: self.identity.wallet_id,
                unsigned_txid: header.txid,
                proposer_slot: header.proposer_slot,
                memo: header.memo.clone(),
                replaces: header.replaces,
                psbt: psbt.to_vec(),
                origin_stamp: origin.proof,
            },
            None => return Err(LedgerError::ProposalIneligible.into()),
        })
    }

    /// This lookup is an effect gate, not a claim that retained signatures expire.
    pub(super) fn proposal_artifact_eligible(
        &self,
        artifact: &RetainedArtifact,
    ) -> Result<bool, SpendError> {
        let state = self
            .ledger
            .proposal_lifecycle(&artifact.txid)?
            .ok_or(SpendError::NoSuchMotion)?;
        #[cfg(test)]
        check_observer::inner(artifact.logical_id);
        let opened = crate::envelope::open::open_seal(
            &self.stream,
            &self.identity.wallet_id,
            &artifact.seal_json,
        )
        .map_err(|_| SpendError::InvalidPayment)?;
        self.proposal_artifact_eligible_observed(artifact, &opened.payload, &state)
    }

    // Both callers own the authenticated seal/payload and the current lifecycle
    // of this exact artifact. Reuse those facts within the call, never a saved
    // publication permission; protected release and chain checks remain fresh.
    fn proposal_artifact_eligible_observed(
        &self,
        artifact: &RetainedArtifact,
        payload: &Payload,
        state: &ProposalLifecycle,
    ) -> Result<bool, SpendError> {
        if matches!(payload, Payload::FixedSigning { .. })
            || self.ledger.fixed_payment(&artifact.txid)?.is_some()
                && matches!(payload, Payload::PsbtWithTerms { .. })
        {
            return Ok(state.permits_publication(false)
                && !state.chain_suppressed
                && self.ledger.musig2_chain_fresh(&artifact.txid)
                && self.ledger.fixed_original_released(artifact)?);
        }
        if self.fixed_scheme().is_ok() && !matches!(payload, Payload::ProposalLifecycle { .. }) {
            return Ok(false);
        }
        Ok(state.permits_publication(matches!(payload, Payload::ProposalLifecycle { .. })))
    }

    /// Authenticate the exact queued seal again at the serialized I/O boundary.
    /// SQL delivery rows never grant fresh signing authority. Exact previously
    /// released contributions remain repairable when scheduling changes.
    pub(super) fn proposal_send_allowed(
        &self,
        event: &[u8; 32],
        _now: u64,
    ) -> Result<bool, LedgerError> {
        #[cfg(test)]
        check_observer::send(*event);
        if self.ledger.proposal_publication_chain_paused(event)? {
            return Ok(false);
        }
        let Some(allowed) = self.ledger.proposal_publication_policy(event)? else {
            if self.plane == Plane::Table && self.musig2_policy().is_some() {
                return self.nonce_window_send_allowed(event);
            }
            if self.frost_policy().is_some() {
                return self.nonce_window_send_allowed(event);
            }
            return Ok(self.plane != Plane::Table);
        };
        if !allowed {
            return Ok(false);
        }
        if self.musig2_policy().is_none() && {
            {
                self.frost_policy().is_none()
            }
        } {
            return Ok(true);
        }
        let Some(row) = self.courier.outbox().row(event) else {
            return Ok(false);
        };
        let opened = crate::envelope::open::open_minted_wrap(
            &self.stream,
            &self.identity.wallet_id,
            &crate::socket::event::Minted {
                id: *event,
                event: row.event.clone(),
            },
        );
        let Ok(opened) = opened else {
            return Ok(false);
        };
        let Some(artifact) = RetainedArtifact::from_opened(&opened) else {
            return Ok(false);
        };
        let Some(state) = self.ledger.proposal_lifecycle(&artifact.txid)? else {
            return Ok(false);
        };
        match self.proposal_artifact_eligible_observed(&artifact, &opened.payload, &state) {
            Ok(yes) => Ok(yes),
            Err(SpendError::Store(error)) => Err(error),
            Err(_) => Ok(false),
        }
    }

    pub(super) fn gate_proposal_sends(&mut self, now: u64) -> Result<(), LedgerError> {
        if self.plane != Plane::Table {
            return Ok(());
        }
        for event in self.courier.publication_events() {
            if !self.proposal_send_allowed(&event, now)? {
                self.courier.retire_proposal(&event);
            }
        }
        Ok(())
    }

    /// One bounded native turn: maintain storage and remove only publication
    /// obligations whose durable disposition changed.
    pub fn maintain_proposals(&mut self, now: u64) -> Result<(), SpendError> {
        self.ensure_usable()?;
        // Explicit idle maintenance keeps long-lived proposal sessions bounded
        // without adding a checkpoint inside any signing or inbound fence.
        self.ledger.maintain_wal()?;
        // S17: one settled payment's files and rows per turn. Its charges
        // already returned with the protected settlement record.
        match self.ledger.maintain_settlement() {
            Ok(events) => {
                for event in events {
                    self.courier.retire_proposal(&event);
                }
            }
            // A full journal cannot take the cleanup receipt yet; the
            // idempotent work repeats on a later turn.
            Err(crate::store::LedgerError::Capacity) => {}
            Err(error) => return Err(error.into()),
        }
        // A full retained-state budget must not stop delivery or release of
        // work already promised. Ambiguous maintenance failures still close
        // this owner until it is reopened.
        match self.ledger.maintain_journal() {
            Ok(_) | Err(crate::store::LedgerError::Capacity) => {}
            Err(error) => return Err(error.into()),
        }
        self.ledger.maintain_admission_credit(32)?;
        self.ledger.maintain_local_action_sql(32)?;
        for event in self.ledger.retire_proposal_publications(now, 64)? {
            self.courier.retire_proposal(&event);
        }
        for event in self.courier.publication_events() {
            if self.ledger.proposal_publication_chain_paused(&event)? {
                self.courier.retire_proposal(&event);
                continue;
            }
            if let Some(allowed) = self.ledger.proposal_publication_policy(&event)? {
                if !allowed {
                    self.courier.retire_proposal(&event);
                }
            }
        }
        Ok(())
    }

    /// Index only independently validated facts. A bounded opaque summary may
    /// be attached by the native bridge; it is never consulted by the signer.
    pub fn index_verified_proposal(
        &mut self,
        wallet: &impl WalletView,
        txid: &bitcoin::Txid,
        display: Option<(Vec<u8>, u64, String)>,
    ) -> Result<(), SpendError> {
        if self.frost_policy().is_some() {
            return self.index_frost_proposal(wallet, txid, display);
        }
        if self.musig2_policy().is_some() {
            let stored = self.ledger.motion(txid)?.ok_or(SpendError::NoSuchMotion)?;
            let held = self.musig2_hold(wallet, &stored.psbt, txid)?;
            return self.index_musig2_proposal(txid, &held, display);
        }
        let stored = self.ledger.motion(txid)?.ok_or(SpendError::NoSuchMotion)?;
        let (held, _) = self.hold_cached(wallet, &stored.psbt, txid)?;
        let (own_cells, own_complete) = verified_account_contribution(
            self.spending_policy()?,
            &held,
            &self.account.cosigner().account_xpub(),
        )?;
        let inputs: Vec<_> = held
            .baseline()
            .psbt()
            .unsigned_tx
            .input
            .iter()
            .map(|input| input.previous_output)
            .collect();
        let lifecycle = self
            .ledger
            .proposal_lifecycle(txid)?
            .ok_or(SpendError::NoSuchMotion)?;
        let recovered_authorization = if own_cells && !self.ledger.has_signing_intent(txid) {
            let baseline = sha256::Hash::hash(held.baseline().psbt_bytes()).to_byte_array();
            let mut proof = txid.to_byte_array().to_vec();
            proof.extend_from_slice(&baseline);
            Some(ExactAuthorization {
                txid: *txid,
                outpoints: inputs.clone(),
                baseline_commitment: baseline,
                review_commitment: invitation::tagged(
                    b"MDK/RoundtableRecoveredEvidence/v1",
                    &proof,
                ),
                terms_id: None,
                incarnation: lifecycle.incarnation,
                recovered: true,
                state: LatchState::Signed,
            })
        } else {
            None
        };
        let (summary, amount_sat, recipient) = display
            .map_or((None, None, None), |(bytes, amount, recipient)| {
                (Some(bytes), Some(amount), Some(recipient))
            });
        self.ledger.update_motion_index(&MotionIndexUpdate {
            txid: *txid,
            inputs,
            signatures: held.signatures() as u32,
            threshold: u32::from(self.identity.threshold),
            own_cells,
            own_complete,
            quorum_complete: held.signatures() >= usize::from(self.identity.threshold),
            details_available: summary.is_some(),
            summary,
            amount_sat,
            recipient,
            recovered_authorization,
        })?;
        Ok(())
    }

    pub(super) fn reconcile_own_motion(
        &mut self,
        wallet: &impl WalletView,
        txid: &bitcoin::Txid,
    ) -> Result<(), SpendError> {
        self.index_verified_proposal(wallet, txid, None)
    }

    pub(super) fn proposal_overlap_fingerprint(
        &self,
        txid: &bitcoin::Txid,
        inputs: &[bitcoin::OutPoint],
    ) -> Result<(Option<[u8; 32]>, usize), SpendError> {
        use bitcoin::hashes::HashEngine as _;
        let mut digest = sha256::Hash::engine();
        digest.input(b"MDK/RoundtableOverlapAcknowledgement/v1");
        digest.input(&self.context.commitment());
        digest.input(&txid.to_byte_array());
        let mut count = 0;
        let mut request = MotionPageRequest {
            limit: 64,
            filter: MotionFilter::OverlapRisk,
            ..Default::default()
        };
        loop {
            let page = self.ledger.overlapping_motion_page(inputs, &request)?;
            for motion in page.items {
                if motion.txid == *txid {
                    continue;
                }
                digest.input(&motion.txid.to_byte_array());
                digest.input(&[u8::from(
                    motion.own_cells || self.ledger.has_signing_intent(&motion.txid),
                )]);
                count += 1;
            }
            let Some(next) = page.next_sequence else {
                break;
            };
            request.after_sequence = next;
        }
        Ok((
            (count > 0).then(|| sha256::Hash::from_engine(digest).to_byte_array()),
            count,
        ))
    }

    pub(super) fn exact_review_commitment(&self, review: &ReviewedPayment) -> [u8; 32] {
        let mut bytes = self.context.commitment().to_vec();
        if let Some(configuration) = review.configuration {
            bytes.extend_from_slice(&configuration);
        }
        bytes.extend_from_slice(&review.txid().to_byte_array());
        bytes.extend_from_slice(&review.baseline_commitment);
        if let Some(commitment) = review.payment_commitment {
            bytes.extend_from_slice(&commitment);
        }
        bytes.extend_from_slice(&review.incarnation.to_be_bytes());
        bytes.extend_from_slice(&review.terms_id.unwrap_or([0; 32]));
        bytes.extend_from_slice(
            &crate::table::proposal_lifecycle::header_digest_for_profile(
                &review.header,
                review.configuration,
            )
            .unwrap_or([0; 32]),
        );
        invitation::tagged(b"MDK/RoundtableExactReview/v2", &bytes)
    }

    pub(super) fn ensure_proposal_review_authority(
        &mut self,
        wallet: &impl WalletView,
        chain: &impl ChainView,
        review: &ReviewedPayment,
        acknowledgement: Option<[u8; 32]>,
    ) -> Result<(), SpendError> {
        let current = self.review_motion(wallet, &review.txid())?;
        if current.configuration.is_none() || review.configuration.is_none() {
            return Err(SpendError::InvalidPayment);
        }
        if !current.same_immutable(review) || current.overlap_fingerprint != acknowledgement {
            return Err(SpendError::ReviewChanged);
        }
        self.observe_proposal_chain(&review.txid(), &review.inputs, chain)?;
        let state = self
            .ledger
            .proposal_lifecycle(&review.txid())?
            .ok_or(SpendError::NoSuchMotion)?;
        if !state.permits_signing() {
            return Err(LedgerError::ProposalClosed.into());
        }
        if state.dispatch_paused && state.dispatch_pause_generation != review.pause_generation {
            return Err(SpendError::ReviewChanged);
        }
        let observation = chain.observe_inputs(&review.txid(), &review.inputs);
        if !observation.is_fresh {
            return Err(SpendError::StaleChain);
        }
        if observation.confirmations > 0
            || observation.spender.is_some()
            || !chain.inputs_actionable(&review.inputs)
        {
            return Err(SpendError::InputsUnavailable);
        }
        Ok(())
    }

    /// Record per-input conflicts and durable dispatch pauses from fresh chain facts.
    pub fn observe_proposal_chain(
        &mut self,
        txid: &bitcoin::Txid,
        inputs: &[bitcoin::OutPoint],
        chain: &impl ChainView,
    ) -> Result<(), SpendError> {
        // S17: settled history is never observed, paused or signed again; no
        // chain answer, a reorg included, reopens it.
        if self.ledger.is_settled(txid)? {
            return Ok(());
        }
        let observation = chain.observe_inputs(txid, inputs);
        if self.musig2_policy().is_some() || {
            {
                self.frost_policy().is_some()
            }
        } {
            self.ledger.musig2_chain_checked(
                *txid,
                observation.is_fresh
                    && observation.confirmations == 0
                    && observation.spender.is_none()
                    && chain.inputs_actionable(inputs),
            );
        }
        if !observation.is_fresh {
            return Ok(());
        }
        let facts = chain.input_observations(txid, inputs);
        let exact_inputs = inputs
            .iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>();
        // S17: a payment whose inputs are spent at release depth settles
        // before any other chain effect; every member's charge returns.
        if let Some(proof) = settlement_proof(txid, &exact_inputs, &observation, &facts) {
            let now = self.runtime.now_unix();
            match self
                .ledger
                .settle_payment(txid, proof.spender, self.identity.my_slot, now)
            {
                Ok(true) => {
                    self.spend_cache.remove(txid);
                    self.fixed_session_turn.remove(txid);
                    // Clean up in the same pass, so no view sees its rows
                    // after its protected state is gone. A full journal
                    // leaves the rest to a later maintenance turn.
                    match self.ledger.clean_settled(txid.to_byte_array()) {
                        Ok(events) => {
                            for event in events {
                                self.courier.retire_proposal(&event);
                            }
                        }
                        Err(crate::store::LedgerError::Capacity) => {}
                        Err(error) => return Err(error.into()),
                    }
                    return Ok(());
                }
                // Unfinished admission work or a live signer execution: retry
                // on a later pass.
                Ok(false) => {}
                Err(error) => {
                    let error = SpendError::from(error);
                    if !error.payment_scoped() {
                        return Err(error);
                    }
                }
            }
        }
        let confirmed = facts
            .iter()
            .filter(|fact| exact_inputs.contains(&fact.outpoint))
            .filter_map(|fact| match fact.state {
                InputChainState::Spent {
                    txid: spender,
                    confirmations,
                    block: Some(block),
                } if spender != *txid && confirmations > 0 => Some((fact.outpoint, spender, block)),
                _ => None,
            })
            .collect::<std::collections::BTreeSet<_>>();
        let own_present = observation.confirmations > 0 || observation.spender == Some(*txid);
        if own_present {
            self.ledger.record_observed_proposal(txid)?;
        }
        // Only a positively observed confirmed spend creates a durable
        // conflict pause. A competing mempool transaction is a submission
        // policy question for the node, never a new-signature permission.
        let suppressed = !confirmed.is_empty();
        if !confirmed.is_empty() {
            let mut anchor = Vec::new();
            for (outpoint, spender, block) in &confirmed {
                anchor.extend_from_slice(&outpoint.txid.to_byte_array());
                anchor.extend_from_slice(&outpoint.vout.to_be_bytes());
                anchor.extend_from_slice(&spender.to_byte_array());
                anchor.extend_from_slice(&block.to_byte_array());
            }
            self.ledger
                .pause_dispatch(txid, sha256::Hash::hash(&anchor).to_byte_array())?;
        }
        if own_present || suppressed || chain.inputs_submittable(txid, inputs) {
            self.ledger.set_proposal_chain_state(
                txid,
                suppressed,
                !confirmed.is_empty(),
                own_present,
            )?;
        }
        Ok(())
    }

    /// Explicitly resume this exact reviewed transaction after fresh input checks.
    pub fn resume_motion(
        &mut self,
        wallet: &impl WalletView,
        chain: &impl ChainView,
        review: &ReviewedPayment,
        acknowledgement: Option<[u8; 32]>,
        now: u64,
    ) -> Result<(), SpendError> {
        self.ensure_proposal_review_authority(wallet, chain, review, acknowledgement)?;
        self.start_resume_delivery(review, now)?;
        self.resume_motion_authority(wallet, chain, review, acknowledgement, now)
    }

    fn start_resume_delivery(
        &mut self,
        review: &ReviewedPayment,
        now: u64,
    ) -> Result<(), SpendError> {
        let state = self
            .ledger
            .proposal_lifecycle(&review.txid())?
            .ok_or(SpendError::NoSuchMotion)?;
        let approved = self
            .ledger
            .exact_authorization(&review.txid())?
            .is_some_and(|a| !a.recovered);
        if approved || state.own_cells || state.quorum_complete || state.local_declined {
            self.ledger.start_signing_delivery(
                &review.txid(),
                review.incarnation,
                if state.local_declined {
                    crate::store::signing_delivery::Action::Decline
                } else {
                    crate::store::signing_delivery::Action::Resume
                },
                now,
            )?;
        }
        Ok(())
    }

    pub(super) fn resume_motion_authority(
        &mut self,
        wallet: &impl WalletView,
        chain: &impl ChainView,
        review: &ReviewedPayment,
        acknowledgement: Option<[u8; 32]>,
        _now: u64,
    ) -> Result<(), SpendError> {
        if self.musig2_policy().is_some() {
            self.formed_musig2()?;
        }
        self.ensure_proposal_review_authority(wallet, chain, review, acknowledgement)?;
        let state = self
            .ledger
            .proposal_lifecycle(&review.txid())?
            .ok_or(SpendError::NoSuchMotion)?;
        if state.dispatch_paused {
            self.ledger.resume_dispatch(
                &review.txid(),
                review.pause_generation,
                state.generation,
            )?;
        }
        Ok(())
    }

    /// Resume with a crash-safe operation receipt bound to the exact review and pause.
    pub fn resume_motion_with_operation(
        &mut self,
        wallet: &impl WalletView,
        chain: &impl ChainView,
        review: &ReviewedPayment,
        acknowledgement: Option<[u8; 32]>,
        operation_id: [u8; 32],
        now: u64,
    ) -> Result<(), SpendError> {
        if self.musig2_policy().is_some() {
            self.formed_musig2()?;
        }
        self.ensure_proposal_review_authority(wallet, chain, review, acknowledgement)?;
        let state = self
            .ledger
            .proposal_lifecycle(&review.txid())?
            .ok_or(SpendError::NoSuchMotion)?;
        if !self.ledger.retained_resume_operation(
            &review.txid(),
            &operation_id,
            &self.exact_review_commitment(review),
        )? {
            self.start_resume_delivery(review, now)?;
        }
        self.ledger.resume_dispatch_with_operation(
            &review.txid(),
            review.pause_generation,
            state.generation,
            operation_id,
            self.exact_review_commitment(review),
        )?;
        Ok(())
    }

    /// Durably decline an eligible exact proposal without accessing a Bitcoin backend.
    pub fn decline_motion(
        &mut self,
        wallet: &impl WalletView,
        review: &ReviewedPayment,
        operation_id: [u8; 32],
        now: u64,
    ) -> Result<ProposalLifecycle, SpendError> {
        if self.musig2_policy().is_some() {
            self.formed_musig2()?;
        }
        self.ensure_usable()?;
        let current = self.review_motion(wallet, &review.txid())?;
        if current.configuration.is_none() || review.configuration.is_none() {
            return Err(SpendError::InvalidPayment);
        }
        if !current.same_immutable(review) {
            return Err(SpendError::ReviewChanged);
        }
        let state = self
            .ledger
            .proposal_lifecycle(&review.txid())?
            .ok_or(SpendError::NoSuchMotion)?;
        if state.local_declined {
            return Ok(state);
        }
        if self.ledger.is_private_preparation(&review.txid())? {
            return Err(LedgerError::ProposalIneligible.into());
        }
        if !self.proposal_decline_eligible(&review.txid())? {
            return Err(LedgerError::ProposalIneligible.into());
        }
        self.index_verified_proposal(wallet, &review.txid(), None)?;
        let decline = DeclineStatement::sign(
            &self.context,
            review.txid(),
            self.identity.my_slot,
            &self.seal.secret,
        )
        .map_err(|_| SpendError::InvalidPayment)?;
        let mut declines = state
            .declines
            .iter()
            .map(|proof| (proof.slot, proof.proof.clone()))
            .collect::<std::collections::BTreeMap<_, _>>();
        declines.insert(decline.slot(), decline.encode());
        let payload = Payload::ProposalLifecycle {
            wallet_id: self.identity.wallet_id,
            unsigned_txid: review.txid(),
            origin_stamp: state.origin.as_ref().map(|origin| origin.proof.clone()),
            declines: declines.into_values().collect(),
        };
        let size_class = payload.encode().map_err(|_| SpendError::TooLarge)?.len() as u32;
        let minted = self.mint(&payload, now).map_err(|_| SpendError::TooLarge)?;
        let opened = open_minted_wrap(&self.stream, &self.identity.wallet_id, &minted)
            .map_err(|_| SpendError::InvalidPayment)?;
        let artifact = RetainedArtifact::from_opened(&opened).ok_or(SpendError::InvalidPayment)?;
        self.ledger.start_signing_delivery(
            &review.txid(),
            review.incarnation,
            crate::store::signing_delivery::Action::Decline,
            now,
        )?;
        let state = self.ledger.commit_local_decline(
            &review.txid(),
            &DeclineProof {
                slot: decline.slot(),
                proof: decline.encode(),
            },
            operation_id,
            // The refusal includes the other verified declines we just read. Fence
            // that state, after checking the held review's immutable payment and incarnation.
            state.generation,
            now,
            Some(OutboxRow {
                event_id: &minted.id,
                event_json: &minted.event,
                created_at: now.saturating_sub(60),
                size_class,
                relay_list_hash: &self.relay_list_hash,
            }),
            Some(&artifact),
        )?;
        if state.permits_publication(true) {
            self.courier
                .publish_proposal(review.txid(), minted.id, minted.event, 0);
        }
        Ok(state)
    }

    /// Return `(seat, preparation_or_partial, complete_signature_contribution)`
    /// from verified input facts and authenticated formation identities. For
    /// interactive signing the second flag records nonce preparation only and
    /// the third records the entire share vector for the exact current attempt.
    pub fn proposal_contributions(
        &self,
        wallet: &impl WalletView,
        txid: &bitcoin::Txid,
    ) -> Result<Vec<(u8, bool, bool)>, SpendError> {
        if self.fixed_scheme().is_ok() {
            return self.fixed_contributions(wallet, txid);
        }
        let stored = self.ledger.motion(txid)?.ok_or(SpendError::NoSuchMotion)?;
        let (held, _) = self.hold_cached(wallet, &stored.psbt, txid)?;
        self.negotiated_accounts()?.ok_or(SpendError::NotFormed)?
                .into_iter()
                .map(|(seat, xpub)| {
                    let (any, complete) =
                        verified_account_contribution(self.spending_policy()?, &held, &xpub)?;
                    Ok((seat, any, complete))
                })
                .collect()
    }
}
