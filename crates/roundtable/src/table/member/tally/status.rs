//! Public, read-only Tally projection. Values explain current work; none is a
//! serialized permit, approval receipt or guarantee of relay retention.
use super::*;
use crate::motion::tally_readiness::{self as assess, Reason};
use crate::table::member::TallyProposalReadiness;

/// Public coordination state of existing immutable signing sessions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TallyWorkState {
    /// No signed manifest is held; a private draft may still be selectable.
    Unbound,
    /// At least one route has potentially useful missing work.
    Pending,
    /// A route might remain, but its missing dependency evidence is unknown.
    Unknown,
    /// Every held route needs known unavailable missing work.
    Blocked,
    /// Verified public contributions cover a compatible group.
    ContributionsComplete,
}
impl From<assess::State> for TallyWorkState {
    fn from(value: assess::State) -> Self {
        match value {
            assess::State::Pending => Self::Pending,
            assess::State::Unknown => Self::Unknown,
            assess::State::Blocked => Self::Blocked,
            assess::State::ContributionsComplete => Self::ContributionsComplete,
        }
    }
}
/// Exact cause of unknown or unavailable resources; contains no remote prose.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TallyReason {
    /// Authenticated resource history is incomplete.
    EvidenceMissing,
    /// A cumulative burn has no retained exact-action attribution.
    UnattributedUse,
    /// A fresh matching chain observation is unavailable.
    ChainUnavailable,
    /// Required local evidence storage could not be read.
    StorageUnavailable,
    /// Authenticated or local evidence fences the old resource.
    Retired,
    /// The original resource has reached its height expiry.
    Expired,
    /// Its creation block differs from the fresh canonical view.
    CreationBlockChanged,
    /// An authenticated conflicting assignment names another action.
    OtherAssignment,
    /// Retained authenticated checkpoints contradict each other.
    HistoryConflict,
    /// This installation cannot continue the exact old private action.
    ContinuityLost,
    /// The original private policy is no longer enabled locally.
    PolicyChanged,
}
impl From<Reason> for TallyReason {
    fn from(r: Reason) -> Self {
        match r {
            Reason::EvidenceMissing => Self::EvidenceMissing,
            Reason::UnattributedUse => Self::UnattributedUse,
            Reason::ChainUnavailable => Self::ChainUnavailable,
            Reason::StorageUnavailable => Self::StorageUnavailable,
            Reason::Retired => Self::Retired,
            Reason::Expired => Self::Expired,
            Reason::CreationBlockChanged => Self::CreationBlockChanged,
            Reason::OtherAssignment => Self::OtherAssignment,
            Reason::HistoryConflict => Self::HistoryConflict,
            Reason::ContinuityLost => Self::ContinuityLost,
            Reason::PolicyChanged => Self::PolicyChanged,
        }
    }
}
/// Capability of the author's entire immutable local-production vector.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TallyAuthorStatus {
    /// Zero-based authenticated roster seat.
    pub owner: u8,
    /// Some required resource is known unusable for new production.
    pub unavailable: bool,
    /// At least one required resource has unknown evidence.
    pub unknown: bool,
    /// Deterministically ordered explanations for this vector.
    pub reasons: Vec<TallyReason>,
}
/// Complete-input contribution facts for one compatible signing group.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TallyGroupStatus {
    /// Roster bitmap fixed in the manifest.
    pub members: u32,
    /// Members with verified matching public contribution vectors.
    pub verified: u32,
    /// Missing members whose complete production vectors are unavailable.
    pub blocked: u32,
    /// Missing members with unknown resource evidence.
    pub unknown: u32,
}
/// Progress and blockers scoped to one exact authenticated manifest.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TallySessionStatus {
    /// Immutable manifest digest; never interpreted as permission.
    pub manifest: [u8; 32],
    /// Zero-based proposer seat.
    pub proposer: u8,
    /// State of this session's current routes.
    pub state: TallyWorkState,
    /// Compatible groups; counters may never be unioned across them.
    pub groups: Vec<TallyGroupStatus>,
    /// Whole-vector capability facts for every nonproposer participant.
    pub authors: Vec<TallyAuthorStatus>,
}
/// Facts shared by list/detail/action presentation for a payment.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TallyPaymentStatus {
    /// Draft selection, only while no local plan or signed session is held.
    pub draft: Option<TallyProposalReadiness>,
    /// Best remaining route across current sessions; does not override lifecycle.
    pub work: TallyWorkState,
    /// Exact local payment approval is durably retained.
    pub approved: bool,
    /// A protected local plan or saved contribution is present.
    pub prepared: bool,
    /// A complete local contribution is saved, independently of handoff.
    pub signature_saved: bool,
    /// Local contribution publication is pending.
    pub signature_queued: bool,
    /// At least one relay accepted a local contribution, not peer receipt.
    pub signature_accepted: bool,
    /// Final payment verification was durably recorded; byte availability and
    /// broadcast permission remain separate existing lifecycle facts.
    pub completion_known: bool,
    /// Number of transaction inputs in the retained proposal.
    pub inputs: u32,
    /// Required members per compatible group.
    pub threshold: u8,
    /// Exact session/group used for the compact signature counter.
    pub display_manifest: Option<[u8; 32]>,
    /// Exact selected display group; absent before a manifest is held.
    pub display_group: Option<u32>,
    /// Count from that group only, or the verified final payment threshold.
    pub signatures: u32,
    /// Advisory approval availability under the current local snapshot.
    pub can_approve: bool,
    /// Approval is refused here for want of a current chain reading, and for
    /// nothing found before that in the order of checks. Whether it would be
    /// on offer under a fresh reading this assessment cannot say.
    pub wants_reading: bool,
    /// Public repair is implemented and can be requested for this payment.
    pub can_check_saved_signatures: bool,
    /// Outcome of this runtime's public check; never an absence proof.
    pub repair: super::repair::TallyRepairStatus,
    /// Every current exact session, with bounded groups and member reasons.
    pub sessions: Vec<TallySessionStatus>,
}
fn rank(state: TallyWorkState) -> u8 {
    match state {
        TallyWorkState::ContributionsComplete => 4,
        TallyWorkState::Pending => 3,
        TallyWorkState::Unknown => 2,
        TallyWorkState::Blocked => 1,
        TallyWorkState::Unbound => 0,
    }
}
impl Member {
    /// Whether this live member has selected the protected Tally engine.
    pub fn tally_is_enabled(&self) -> bool {
        self.tally.is_some()
    }

    #[cfg(test)]
    /// Include replacement advice only on the exact focused read. Preserve
    /// ordinary bounded proof verification and withdraw advice on any pending
    /// observation. Preparing the edited transaction has its own fresh checks.
    pub fn observe_tally_payment_with_chain(
        &mut self,
        wallet: &impl crate::table::seams::WalletView,
        chain: &impl crate::table::seams::ChainView,
        txid: &Txid,
        selected: bool,
    ) -> Result<Option<crate::app::observations::TallyStatus>, SpendError> {
        Ok(self
            .assess_tally_payment_with_chain(wallet, chain, txid, selected)?
            .map(|(status, _)| status))
    }

    /// The same sample, and whether approval was refused in it for want of a
    /// current chain reading alone. A host that holds the sample before it
    /// uses that to let an earlier offer stand
    /// ([`crate::app::observations::TallyStatus::stand_on`]).
    pub fn assess_tally_payment_with_chain(
        &mut self,
        wallet: &impl crate::table::seams::WalletView,
        chain: &impl crate::table::seams::ChainView,
        txid: &Txid,
        selected: bool,
    ) -> Result<Option<(crate::app::observations::TallyStatus, bool)>, SpendError> {
        use crate::app::observations::TallyWorkState as Work;
        let Some((mut status, wants_reading)) =
            self.assess_tally_payment_status(wallet, txid, selected)?
        else {
            return Ok(None);
        };
        if selected
            && self.musig2_policy().is_some()
            && !status.projection_pending
            && status.work == Work::Blocked
            && !matches!(
                status.repair.state,
                crate::app::observations::TallyRepairState::Queued
                    | crate::app::observations::TallyRepairState::Reading
            )
            && !status.completion_known
            && !status.sessions.is_empty()
            && status.sessions.iter().all(|s| s.state == Work::Blocked)
        {
            status.can_review_replacement =
                match self.blocked_replacement_available(wallet, chain, txid, &status) {
                    Ok(available) => available,
                    Err(e) if e.payment_scoped() => false,
                    Err(e) => return Err(e),
                };
        }
        // A payment can still have fresh spendable inputs when the nonce
        // source is lost. Withdraw every positive action at this boundary
        // so all hosts see the same public facts and uncertainty. A reading
        // that only ran out between the assessment and here leaves an
        // approval it offered standing.
        match self.tally_chain_refresh_needed() {
            Ok(false) => {}
            Ok(true)
                if status.can_approve
                    || (wants_reading
                        && status.draft
                            == Some(crate::app::observations::TallyReadiness::Ready)) =>
            {
                status.lapse()
            }
            _ => status.expire(),
        }
        Ok(Some((status, wants_reading)))
    }

    fn blocked_replacement_available(
        &self,
        wallet: &impl crate::table::seams::WalletView,
        chain: &impl crate::table::seams::ChainView,
        txid: &Txid,
        status: &crate::app::observations::TallyStatus,
    ) -> Result<bool, SpendError> {
        let life = self
            .ledger
            .proposal_lifecycle(txid)?
            .ok_or(SpendError::NoSuchMotion)?;
        if !life.permits_dispatch()
            || life.chain_suppressed
            || life.chain_own_present
            || self.ledger.is_settled(txid)?
            || self
                .tally_signing_continuation()
                .is_some_and(|(id, _, _)| id == *txid)
        {
            return Ok(false);
        }
        let parent = self.review_musig2_replacement_parent(wallet, chain, txid)?;
        if let Some(own) = self
            .ledger
            .fixed_proposer_for_payment(txid, self.identity.my_slot)?
        {
            // A bound, unpublished original may still progress. Require its
            // released manifest to be represented in this blocked assessment.
            return Ok(own.released.is_some()
                && own.manifest_id.is_some_and(|id| {
                    status.sessions.iter().any(|s| {
                        s.proposer == self.identity.my_slot
                            && s.manifest == crate::socket::event::lower_hex(&id)
                    })
                }));
        }
        let can_propose = self.ledger.exact_authorization(txid)?.is_some_and(|a| {
            !a.recovered
                && a.state != crate::store::latch::LatchState::Released
                && a.incarnation == life.incarnation
                && Some(a.review_commitment) == parent.payment_commitment
        });
        if !can_propose {
            return Ok(true);
        }
        // An unused proposer slot with exact consent gets first consideration.
        // Unknown supply does not establish exhaustion.
        let stored = self.ledger.motion(txid)?.ok_or(SpendError::NoSuchMotion)?;
        let context = self.fixed_context(wallet, &stored.psbt, self.identity.my_slot)?;
        match self.tally_inspect_proposer_plan(&context, &stored) {
            Err(SpendError::SigningDataNotReady(TallyProposalReadiness::InsufficientSupply)) => {
                Ok(true)
            }
            Ok(_) | Err(SpendError::SigningDataNotReady(_)) => Ok(false),
            Err(cause) => Err(cause),
        }
    }

    #[cfg(test)]
    /// Build a pure local assessment without starting discovery, signing or
    /// storage mutation. Hosts should refresh a bounded set outside rendering.
    pub fn tally_payment_status(
        &self,
        wallet: &impl crate::table::seams::WalletView,
        txid: &Txid,
    ) -> Result<Option<TallyPaymentStatus>, SpendError> {
        if self.tally.is_none() {
            return Ok(None);
        }
        let held = self.fixed_held_sessions(wallet, txid)?;
        self.status_from_sessions(wallet, txid, &held, false, |checked| {
            self.tally_session_assessment(checked)
        })
    }

    pub(in crate::table::member) fn status_from_sessions(
        &self,
        wallet: &impl crate::table::seams::WalletView,
        txid: &Txid,
        held: &[std::sync::Arc<crate::motion::signing_context::Checked>],
        verifying: bool,
        mut assess: impl FnMut(
            &crate::motion::signing_context::Checked,
        ) -> Result<assess::Assessment, SpendError>,
    ) -> Result<Option<TallyPaymentStatus>, SpendError> {
        let Some(state) = &self.tally else {
            return Ok(None);
        };
        let stored = self.ledger.motion(txid)?.ok_or(SpendError::NoSuchMotion)?;
        let lifecycle = self
            .ledger
            .proposal_lifecycle(txid)?
            .ok_or(SpendError::NoSuchMotion)?;
        let view = self.fixed_view(txid)?;
        let mut sessions = Vec::new();
        let mut useful = false;
        for checked in held {
            let a = assess(checked)?;
            useful |= a.useful_for(self.identity.my_slot);
            sessions.push(TallySessionStatus {
                manifest: checked.id(),
                proposer: checked.profile().proposer,
                state: a.state.into(),
                groups: a
                    .groups
                    .into_iter()
                    .map(|g| TallyGroupStatus {
                        members: g.mask,
                        verified: g.verified,
                        blocked: g.blocked,
                        unknown: g.unknown,
                    })
                    .collect(),
                authors: a
                    .authors
                    .into_iter()
                    .map(|a| TallyAuthorStatus {
                        owner: a.owner,
                        unavailable: a.unavailable,
                        unknown: a.unknown,
                        reasons: a.reasons.into_iter().map(Into::into).collect(),
                    })
                    .collect(),
            });
        }
        let mut draft = None;
        if !verifying && held.is_empty() && !view.prepared && !view.approved {
            let context = self.fixed_context(wallet, &stored.psbt, self.identity.my_slot)?;
            let readiness = match self.tally_inspect_proposer_plan(&context, &stored) {
                Ok(_) => TallyProposalReadiness::Ready,
                Err(SpendError::SigningDataNotReady(r)) => r,
                Err(e) => return Err(e),
            };
            useful = readiness == TallyProposalReadiness::Ready;
            draft = Some(readiness);
        }
        let work = sessions
            .iter()
            .map(|s| s.state)
            .max_by_key(|s| rank(*s))
            .unwrap_or(if verifying {
                TallyWorkState::Unknown
            } else {
                TallyWorkState::Unbound
            });
        // Prefer an unblocked route over a larger count from a blocked one.
        // Tie-break by canonical manifest/group, never message arrival order.
        let display = sessions
            .iter()
            .flat_map(|s| s.groups.iter().map(move |g| (s.manifest, g)))
            .max_by_key(|(id, g)| {
                (
                    g.verified == g.members,
                    g.blocked == 0,
                    g.verified.count_ones(),
                    std::cmp::Reverse(*id),
                    std::cmp::Reverse(g.members),
                )
            });
        let (display_manifest, display_group, mut signatures) = display
            .map_or((None, None, 0), |(id, g)| {
                (Some(id), Some(g.members), g.verified.count_ones())
            });
        let complete = self
            .ledger
            .fixed_payment(txid)?
            .is_some_and(|p| p.completion.is_some())
            || lifecycle.quorum_complete;
        if complete {
            signatures = u32::from(self.identity.threshold);
        }
        let inputs = bitcoin::Psbt::deserialize(&stored.psbt)
            .map_err(|_| SpendError::InvalidPayment)?
            .inputs
            .len() as u32;
        // Preserve the original short-circuit order. The first refusal
        // explains this advisory result; it never authorizes signing.
        let refusal = if view.approved {
            Some("already approved")
        } else if view.signature_saved {
            Some("signature saved")
        } else if complete {
            Some("complete")
        } else if !lifecycle.permits_signing() {
            Some("lifecycle")
        } else if lifecycle.dispatch_paused {
            Some("dispatch paused")
        } else if lifecycle.chain_suppressed {
            Some("chain suppressed")
        } else if lifecycle.chain_own_present {
            Some("own transaction present")
        } else if !self.ledger.musig2_chain_fresh(txid) {
            Some("payment chain observation")
        } else if state.view.as_ref().is_none_or(|v| v.tip().is_err()) {
            Some("Tally chain view")
        } else if !useful {
            Some("no useful action")
        } else {
            None
        };
        #[cfg(any(any(test, feature = "test-support"), debug_assertions))]
        if std::env::var_os("MDK_TALLY_TRACE").is_some() {
            eprintln!(
                "Tally approval advice: seat={} txid={txid} draft={draft:?} refusal={refusal:?}",
                self.identity.my_slot
            );
        }
        Ok(Some(TallyPaymentStatus {
            draft,
            work,
            approved: view.approved,
            prepared: view.prepared,
            signature_saved: view.signature_saved,
            signature_queued: view.signature_queued,
            signature_accepted: view.signature_accepted,
            completion_known: complete,
            inputs,
            threshold: u8::try_from(self.identity.threshold)
                .map_err(|_| SpendError::InvalidPayment)?,
            display_manifest,
            display_group,
            signatures,
            can_approve: refusal.is_none(),
            wants_reading: matches!(
                refusal,
                Some("payment chain observation" | "Tally chain view")
            ),
            can_check_saved_signatures: !held.is_empty() && !self.ledger.is_settled(txid)?,
            repair: state.repair.status(txid),
            sessions,
        }))
    }
    /// Refuse known-unready first approval before a host marks its software
    /// command invoked. The actual commit still repeats all authoritative gates.
    pub fn tally_approval_preflight(
        &mut self,
        wallet: &impl crate::table::seams::WalletView,
        review: &crate::table::member::ReviewedPayment,
    ) -> Result<(), SpendError> {
        if self.tally.is_none() {
            return Ok(());
        }
        let current = self.review_motion(wallet, &review.txid())?;
        if !current.same_immutable(review) {
            return Err(SpendError::ReviewChanged);
        }
        if self.approval_saved_for_review(review)? {
            return Ok(());
        }
        let sessions = self.fixed_held_sessions(wallet, &review.txid())?;
        if sessions.is_empty() {
            return match self.tally_proposal_readiness(wallet, &review.txid())? {
                Some(TallyProposalReadiness::Ready) => Ok(()),
                Some(r) => Err(SpendError::SigningDataNotReady(r)),
                None => Ok(()),
            };
        }
        if !sessions.iter().any(|s| {
            s.manifest()
                .groups
                .iter()
                .any(|g| g.mask & (1 << self.identity.my_slot) != 0)
        }) {
            return match self.tally_proposal_readiness(wallet, &review.txid())? {
                Some(TallyProposalReadiness::Ready) => Ok(()),
                Some(r) => Err(SpendError::SigningDataNotReady(r)),
                None => Ok(()),
            };
        }
        for s in &sessions {
            if self.tally_new_action_useful(s)? {
                return Ok(());
            }
        }
        Err(SpendError::SigningRouteBlocked)
    }
}
