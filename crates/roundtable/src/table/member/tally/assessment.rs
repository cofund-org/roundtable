//! Read-only session assessment. It neither fetches peer freshness nor grants
//! a checkpoint/nonce-use permit; the existing private-entry gates remain final.
use super::*;
use crate::{
    motion::{
        sign_protocol::{Approval, ManifestOffer},
        signing_context::{Checked, VerifiedApproval},
        tally_readiness::{self, Assessment, Author, Reason, Resource},
        tally_witness,
    },
    store::orderings::fixed_inbox::Table,
};
#[cfg(any(test, feature = "test-support"))]
pub type TallyTestBoundSession = (
    crate::motion::sign_protocol::Manifest,
    crate::motion::tally_policy::Policy,
);

impl Member {
    /// Recheck public originals from held roots and the fixture's completion
    /// capture, then compare their assembled witnesses to Bitcoin Core.
    #[cfg(any(test, feature = "test-support"))]
    pub fn tally_test_completed_witness_roots(
        &self,
        wallet: &impl crate::table::seams::WalletView,
        txid: &bitcoin::Txid,
        witness: bitcoin::Wtxid,
    ) -> Result<Vec<crate::motion::sign_protocol::Manifest>, SpendError> {
        let mut candidates = Vec::new();
        for root in self.fixed_held_sessions(wallet, txid)? {
            let inputs = self.tally_approval_inputs(&root)?;
            candidates.push((root, inputs));
        }
        for captured in crate::table::cut::completion::evidence(txid) {
            let proposer = captured.manifest.proposal.proposer;
            let checked = self.fixed_check_manifest(wallet, captured.manifest, proposer)?;
            candidates.push((std::sync::Arc::new(checked), captured.approvals));
        }
        let mut matching = std::collections::BTreeMap::new();
        for (root, inputs) in candidates {
            let approvals = inputs
                .into_iter()
                .filter_map(|(author, body)| root.verify_approval(body, author).ok())
                .collect::<Vec<_>>();
            if let Some(completion) = root
                .complete(&approvals)
                .map_err(|_| SpendError::InvalidPayment)?
            {
                let transaction = Self::extract_musig2_tx(completion.psbt())?;
                if transaction.compute_txid() == *txid && transaction.compute_wtxid() == witness {
                    matching.insert(root.id(), root.manifest().clone());
                }
            }
        }
        Ok(matching.into_values().collect())
    }

    /// Read-only authenticated manifest and immutable policy for native boundary
    /// qualification. This exposes no nonce secrets and grants no permission.
    #[cfg(any(test, feature = "test-support"))]
    pub fn tally_test_bound_sessions(
        &self,
        wallet: &impl crate::table::seams::WalletView,
        txid: &bitcoin::Txid,
    ) -> Result<Vec<TallyTestBoundSession>, SpendError> {
        self.fixed_held_sessions(wallet, txid)?
            .into_iter()
            .map(|checked| {
                let manifest = checked.manifest().clone();
                let policy = self.ledger.tally_policy_for_manifest(&manifest)?;
                Ok((manifest, policy))
            })
            .collect()
    }

    /// Reports the original payment and manifest selected for a test-only entry fence.
    #[cfg(any(test, feature = "test-support"))]
    pub fn tally_test_private_original(
        &self,
    ) -> Result<Option<(bitcoin::Txid, [u8; 32])>, SpendError> {
        let Some((txid, _, act)) = self.tally_signing_continuation() else {
            return Ok(None);
        };
        Ok(self
            .ledger
            .fixed_act_lookup(act)?
            .map(|v| (txid, v.plan.manifest)))
    }

    /// Reads the local authorization, own-cell flag and count of saved public results for one payment.
    #[cfg(any(test, feature = "test-support"))]
    pub fn tally_test_saved_facts(
        &self,
        txid: &bitcoin::Txid,
    ) -> Result<(Option<crate::store::latch::LatchState>, bool, usize), SpendError> {
        Ok((
            self.ledger.exact_authorization(txid)?.map(|a| a.state),
            self.ledger
                .proposal_lifecycle(txid)?
                .is_some_and(|s| s.own_cells),
            self.ledger
                .fixed_owned_signatures(txid, self.identity.my_slot)?
                .len(),
        ))
    }

    /// Select only protected peer objects, a released local result, or its
    /// authenticated retired original. Both observation modes use this list.
    pub(in crate::table::member) fn tally_approval_inputs(
        &self,
        checked: &Checked,
    ) -> Result<Vec<(u8, Approval)>, SpendError> {
        let txid = checked
            .manifest()
            .proposal
            .txid()
            .map_err(|_| SpendError::InvalidPayment)?;
        let owners = self.joins.values().map(|(key, _)| *key).collect::<Vec<_>>();
        let table = Table {
            wallet: self.identity.wallet_id,
            configuration: checked.profile().configuration,
            scheme: self.fixed_scheme()?,
            owners: &owners,
            local: Some(self.identity.my_slot),
        };
        let mut inputs = Vec::new();
        for slot in self.ledger.fixed_session_approvals(&txid, checked.id())? {
            let object = self.ledger.fixed_read_object(slot)?;
            if object.verify_origins(&self.stream, &table).is_err() {
                continue;
            }
            if let Ok(body) = Approval::decode(&object.body) {
                if body.manifest == checked.id() {
                    inputs.push((object.author, body));
                }
            }
        }
        let author = self.identity.my_slot;
        let groups = checked
            .manifest()
            .groups
            .iter()
            .filter(|g| g.mask & (1 << author) != 0)
            .map(|g| g.mask)
            .collect::<Vec<_>>();
        if author != checked.profile().proposer && !groups.is_empty() {
            let plan = checked
                .plan(author, &groups)
                .map_err(|_| SpendError::InvalidPayment)?;
            let id = plan.id().map_err(|_| SpendError::InvalidPayment)?;
            if let Some(act) = self.ledger.fixed_act_lookup(id)? {
                if let Some(reference) = act.result.filter(|_| act.released.is_some()) {
                    if let Ok(body) = self.ledger.fixed_read(&reference) {
                        if let Ok(approval) = Approval::decode(&body) {
                            if approval.manifest == checked.id() {
                                inputs.push((author, approval));
                            }
                        }
                    }
                }
            } else if let Some(original) = self.ledger.tally_retired_approval_original(
                &txid,
                checked.profile().proposer,
                &plan,
            )? {
                // Private-work retirement removes the act and its result blob,
                // but retains the original public seal. SQL locates candidates;
                // only authenticated origin and exact partial verification count.
                // No local result bypasses its release gate and no history read
                // authorizes private work or retransmission of this original.
                if let Ok(opened) = crate::envelope::open::open_seal(
                    &self.stream,
                    &self.identity.wallet_id,
                    &original,
                ) {
                    if let Payload::FixedSigning {
                        wallet_id,
                        unsigned_txid,
                        body,
                    } = opened.payload
                    {
                        if wallet_id == self.identity.wallet_id
                            && unsigned_txid == txid
                            && owners.get(usize::from(author)) == Some(&opened.author)
                        {
                            if let Ok(approval) = Approval::decode(&body) {
                                if approval.manifest == checked.id() {
                                    inputs.push((author, approval));
                                }
                            }
                        }
                    }
                }
            }
        }
        Ok(inputs)
    }

    pub(in crate::table::member) fn tally_session_assessment(
        &self,
        checked: &Checked,
    ) -> Result<Assessment, SpendError> {
        let state = self.tally.as_ref().ok_or(SpendError::NotFormed)?;
        let policy = self.ledger.tally_policy_for_manifest(checked.manifest())?;
        let proofs =
            super::super::fixed_session::measure_public_work("tally-contributions", || {
                Ok::<_, SpendError>(
                    self.tally_approval_inputs(checked)?
                        .into_iter()
                        .filter_map(|(author, body)| {
                            checked.verify_observed_approval(body, author).ok()
                        })
                        .collect::<Vec<_>>(),
                )
            })?;
        self.assess_with_policy(state, policy, checked, &proofs)
    }

    pub(in crate::table::member) fn tally_assess_proofs(
        &self,
        checked: &Checked,
        proofs: &[VerifiedApproval],
    ) -> Result<Assessment, SpendError> {
        let state = self.tally.as_ref().ok_or(SpendError::NotFormed)?;
        let policy = self.ledger.tally_policy_for_manifest(checked.manifest())?;
        self.assess_with_policy(state, policy, checked, proofs)
    }

    fn assess_with_policy(
        &self,
        state: &State,
        policy: Policy,
        checked: &Checked,
        proofs: &[VerifiedApproval],
    ) -> Result<Assessment, SpendError> {
        let supply = self.ledger.tally_supply()?;
        let windows = self.ledger.nonce_windows()?;
        let local = self.identity.my_slot;
        let mut authors = Vec::new();
        for author in 0..checked.profile().owners.len() as u8 {
            if author == checked.profile().proposer {
                continue;
            }
            let groups = checked
                .manifest()
                .groups
                .iter()
                .filter(|g| g.mask & (1 << author) != 0)
                .map(|g| g.mask)
                .collect::<Vec<_>>();
            if groups.is_empty() {
                continue;
            }
            let plan = checked
                .plan(author, &groups)
                .map_err(|_| SpendError::InvalidPayment)?;
            let id = plan.id().map_err(|_| SpendError::InvalidPayment)?;
            let evidence = super::super::fixed_session::measure_public_work("tally-heads", || {
                self.ledger
                    .tally_session_heads(&policy, &self.stream, author)
            });
            let mut resources = Vec::new();
            for (handle, mask) in &plan.claims {
                let Some(ManifestOffer::Tally(offer)) = checked
                    .manifest()
                    .offers
                    .iter()
                    .find(|o| o.id().ok() == Some(*handle))
                else {
                    return Err(SpendError::InvalidPayment);
                };
                let header = offer.header.id().map_err(|_| SpendError::InvalidPayment)?;
                let resource = match &evidence {
                    Ok((incomplete, heads)) => {
                        let r = tally_witness::resource(
                            &policy,
                            &offer.header,
                            *mask,
                            checked.id(),
                            id,
                            heads,
                        )
                        .map_err(|_| SpendError::InvalidPayment)?;
                        if *incomplete && !matches!(r, Resource::Unavailable(_)) {
                            Resource::Unknown(Reason::EvidenceMissing)
                        } else {
                            r
                        }
                    }
                    Err(_) => Resource::Unknown(Reason::StorageUnavailable),
                };
                if author != local {
                    resources.push(resource);
                } else {
                    // Own protected allocation facts take precedence over absent
                    // advisory forwards. Explicit peer conflicts still fence work.
                    if matches!(resource, Resource::Unavailable(_)) {
                        resources.push(resource);
                    }
                    let own = match supply.windows.get(&header) {
                        None => Resource::Unavailable(Reason::ContinuityLost),
                        Some(w) if w.retired => Resource::Unavailable(Reason::Retired),
                        Some(w) if w.activated.is_none() => {
                            Resource::Unknown(Reason::EvidenceMissing)
                        }
                        Some(w) => match windows.windows.get(&w.allocation) {
                            None => Resource::Unavailable(Reason::ContinuityLost),
                            Some(a) if a.retired.is_some() => {
                                Resource::Unavailable(Reason::Retired)
                            }
                            Some(a)
                                if a.claims.iter().any(|c| {
                                    c.mask & mask != 0
                                        && (c.owner != checked.id() || c.transcript != id)
                                }) =>
                            {
                                Resource::Unavailable(Reason::OtherAssignment)
                            }
                            Some(a) if a.skipped & mask != 0 => {
                                Resource::Unavailable(Reason::ContinuityLost)
                            }
                            Some(_) => Resource::Eligible,
                        },
                    };
                    resources.push(own);
                }
                use crate::table::tally_chain::Error as ChainError;
                match state
                    .view
                    .as_ref()
                    .map(|v| v.private_eligible(&offer.header, &policy))
                {
                    Some(Ok(())) => {}
                    Some(Err(ChainError::Expired)) => {
                        resources.push(Resource::Unavailable(Reason::Expired))
                    }
                    Some(Err(ChainError::CreationBlock)) => {
                        resources.push(Resource::Unavailable(Reason::CreationBlockChanged))
                    }
                    _ => resources.push(Resource::Unknown(Reason::ChainUnavailable)),
                }
            }
            if author == local {
                if !self.ledger.tally_private_policy_allowed(
                    policy.id().map_err(|_| SpendError::InvalidPayment)?,
                )? {
                    resources.push(Resource::Unavailable(Reason::PolicyChanged));
                }
                if self.ledger.fixed_act_lookup(id)?.is_some_and(|a| {
                    a.tally.as_ref().is_some_and(|t| !t.complete()) && a.result.is_none()
                }) && state
                    .live
                    .as_ref()
                    .and_then(|l| l.signing.as_ref())
                    .is_none_or(|s| s.id() != id)
                {
                    resources.push(Resource::Unavailable(Reason::ContinuityLost));
                }
            }
            authors.push(Author::from_resources(author, &resources));
        }
        tally_readiness::assess(checked, proofs, &authors).map_err(|_| SpendError::InvalidPayment)
    }

    pub(in crate::table::member) fn tally_has_inflight_vector(&self) -> bool {
        self.tally
            .as_ref()
            .and_then(|s| s.live.as_ref())
            .is_some_and(|l| l.signing.is_some())
    }

    pub(in crate::table::member) fn tally_new_action_useful(
        &self,
        checked: &Checked,
    ) -> Result<bool, SpendError> {
        let author = self.identity.my_slot;
        let groups = checked
            .manifest()
            .groups
            .iter()
            .filter(|g| g.mask & (1 << author) != 0)
            .map(|g| g.mask)
            .collect::<Vec<_>>();
        if groups.is_empty() || author == checked.profile().proposer {
            return Ok(false);
        }
        let id = checked
            .plan(author, &groups)
            .map_err(|_| SpendError::InvalidPayment)?
            .id()
            .map_err(|_| SpendError::InvalidPayment)?;
        if self
            .ledger
            .fixed_act_lookup(id)?
            .is_some_and(|a| a.result.is_some() || a.tally.as_ref().is_some_and(|t| t.complete()))
            || self
                .tally
                .as_ref()
                .and_then(|s| s.live.as_ref())
                .and_then(|l| l.signing.as_ref())
                .is_some_and(|s| s.id() == id)
        {
            // Continue already-admitted whole-vector work and public repair.
            // Every own-resource/authority check is still enforced by its gate.
            return Ok(true);
        }
        let assessment = self.tally_session_assessment(checked)?;
        let bit = 1 << author;
        let already_public = assessment
            .groups
            .iter()
            .all(|g| g.mask & bit == 0 || g.verified & bit != 0);
        Ok(already_public || assessment.useful_for(author))
    }
}
